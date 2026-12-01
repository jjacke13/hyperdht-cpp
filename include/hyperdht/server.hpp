#pragma once

// Server — listens for incoming HyperDHT connections at a public key.
//
// Usage:
//   Server server(socket, router, handlers);
//   server.listen(keypair, [](const ConnectionInfo& info) {
//       // New encrypted connection from a peer
//   });
//   // ... later ...
//   server.close();
//
// Internally:
//   - Registers in the Router so PEER_HANDSHAKE/HOLEPUNCH are dispatched here
//   - Starts an Announcer to periodically announce on the DHT
//   - Manages per-connection state (ServerConnection) through handshake + holepunch
//   - When a peer connects, creates SecretStream and calls on_connection

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <unordered_map>
#include <vector>

#include "hyperdht/announcer.hpp"
#include "hyperdht/compact.hpp"
#include "hyperdht/async_utils.hpp"
#include "hyperdht/lru_cache.hpp"
#include "hyperdht/noise_wrap.hpp"
#include "hyperdht/peer_connect.hpp"
#include "hyperdht/router.hpp"
#include "hyperdht/rpc.hpp"
#include "hyperdht/rpc_handlers.hpp"
#include "hyperdht/server_connection.hpp"

namespace hyperdht {

// Forward declaration — Server holds a non-owning `HyperDHT*`
// back-pointer (§16) but can't include `dht.hpp` to avoid a circular
// include. Full type is included in `src/server.cpp` where needed.
class HyperDHT;

namespace server {

// ---------------------------------------------------------------------------
// ConnectionInfo — passed to the on_connection callback
// ---------------------------------------------------------------------------

struct ConnectionInfo {
    noise::Key tx_key;
    noise::Key rx_key;
    noise::Hash handshake_hash;
    std::array<uint8_t, 32> remote_public_key;
    compact::Ipv4Address peer_address;
    uint32_t remote_udx_id = 0;     // Peer's UDX stream ID
    uint32_t local_udx_id = 0;      // Our UDX stream ID
    bool is_initiator = false;       // Server is always responder
    udx_stream_t* raw_stream = nullptr;  // Pre-created during handshake (like JS rawStream)
    udx_socket_t* udx_socket = nullptr; // Socket that received the probe (JS: ref.socket)

    // Keeps `udx_socket` alive for the emitted stream's lifetime, exactly like
    // ConnectResult::socket_keepalive on the client side (dht.hpp:203).
    // `udx_socket` is often NOT the DHT's main socket: it is the session's
    // per-session punch socket (or a birthday-paradox holder), and that socket
    // is owned by holepunch state that dies the moment the connection is
    // emitted. A consumer that connects `raw_stream` to `udx_socket` MUST hold
    // this until the stream is destroyed — dropping it early closes the socket
    // under a live stream. Empty when the stream lives on the main socket.
    std::shared_ptr<void> socket_keepalive;

    // Relay→direct upgrade handle (JS PR #266). Set only on the blind-relay
    // emit path; carries the relay control connection + confirmDirectUpgrade
    // state machine (relay_upgrade::UpgradeContext, opaque). The consumer plumbs
    // it into the emitted stream's Duplex via relay_upgrade::attach_to_duplex()
    // so the client's direct nudge migrates this live stream onto the direct
    // path. Empty on the holepunch / direct emit paths.
    std::shared_ptr<void> upgrade;
};

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

class Server {
public:
    using OnConnectionCb = std::function<void(const ConnectionInfo& info)>;
    using FirewallCb = std::function<bool(
        const std::array<uint8_t, 32>& remote_pk,
        const peer_connect::NoisePayload& payload,
        const compact::Ipv4Address& client_addr)>;

    // Async firewall callback — receives a completion handler the user
    // must invoke with the accept/reject decision. JS parity for
    // `await this.firewall(...)` at server.js:251: enables policy
    // lookups that hit a DB / remote service without blocking the
    // event loop.
    //
    // Usage:
    //   server->set_firewall_async([](auto pk, auto payload, auto addr,
    //                                 auto done) {
    //       db->check(pk, [done](bool found) {
    //           done(/*reject=*/!found);
    //       });
    //   });
    //
    // The completion handler must be invoked EXACTLY once. If it's
    // never called, the handshake stalls indefinitely (duplicates keep
    // queueing on the pending entry — JS parity: `await this.firewall`
    // never resolving); close()/suspend() drop the pending state.
    //
    // Sync and async callbacks are mutually exclusive. Installing one
    // clears the other.
    using FirewallDoneCb = std::function<void(bool reject)>;
    using AsyncFirewallCb = std::function<void(
        const std::array<uint8_t, 32>& remote_pk,
        const peer_connect::NoisePayload& payload,
        const compact::Ipv4Address& client_addr,
        FirewallDoneCb done)>;

    // Forward declaration — server can call back into the DHT for the
    // cached validated local-address list (§16).
    Server(rpc::RpcSocket& socket, router::Router& router);

    // §16: constructor overload with a HyperDHT back-pointer so the
    // server can call `dht->local_addresses_now()` when building its
    // handshake reply. Without the back-pointer, `share_local_address`
    // silently drops the LAN addrs.
    Server(rpc::RpcSocket& socket, router::Router& router, HyperDHT* dht);
    ~Server();

    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    // Start listening at the given keypair.
    // on_connection is called for each new peer that connects.
    void listen(const noise::Keypair& keypair, OnConnectionCb on_connection);

    // JS: `emit('listening')` — server.js:195. Fires once the announcer
    // has been started and the server is fully ready to accept peers.
    // Our listen() is synchronous, so the callback fires on the same
    // tick as listen() returns (unlike JS which awaits internal async).
    //
    // A later listen() / close()+listen() cycle re-arms the hook.
    using OnListeningCb = std::function<void()>;
    void on_listening(OnListeningCb cb) { on_listening_cb_ = std::move(cb); }

    // Add an ADDITIONAL connection listener without disturbing the user's own
    // on_connection callback (set via listen()). Every listener plus the
    // primary callback receive each established connection. Used by
    // ConnectionPool::attach_server() to observe connections alongside the
    // user (JS pools listen on the server's 'connection' event — the user's
    // own listener still fires). Listeners persist across close()/listen().
    void add_connection_listener(OnConnectionCb cb) {
        connection_listeners_.push_back(std::move(cb));
    }

    // Test hook: fire the connection fan-out (user callback + listeners)
    // without driving a full handshake/holepunch. Mirrors
    // HyperDHT::fire_network_change_for_test.
    void emit_connection_for_test(const ConnectionInfo& info) {
        emit_connection(info);
    }

    // Stop listening: stop announcer, remove from router, clean up
    // connections.
    //
    // `force = false` (default): announcer emits UNANNOUNCE to its
    // active relays and waits for pending announcements/withdrawals to settle
    // before on_done. Keep the owner/socket alive and run the event loop.
    //
    // `force = true`: skip UNANNOUNCE emission; still stops libuv
    // handles so the event loop can drain. Matches JS
    // `dht.destroy({ force: true })` intent.
    void close(bool force, std::function<void()> on_done = nullptr);
    void close(std::function<void()> on_done = nullptr);  // force=false

    // Set firewall callback (return true to reject a connection)
    // Install a synchronous firewall callback. Clears any async callback.
    void set_firewall(FirewallCb cb) {
        firewall_ = std::move(cb);
        firewall_async_ = nullptr;
    }
    // Install an async firewall callback. Clears any sync callback.
    void set_firewall_async(AsyncFirewallCb cb) {
        firewall_async_ = std::move(cb);
        firewall_ = nullptr;
    }

    // Select a relay for each accepted handshake. When installed, this
    // overrides relay_through, including when it returns no relay.
    using RelayThroughSelector = std::function<std::optional<noise::PubKey>()>;
    void set_relay_through_selector(RelayThroughSelector selector) {
        relay_through_selector_ = selector
            ? std::make_shared<RelayThroughSelector>(std::move(selector)) : nullptr;
    }

    // JS opts.holepunch=false: opt out for subsequent handshakes only.
    // Direct connections and blind relay remain available; enabled by default.
    void set_holepunch_enabled(bool enabled) { holepunch_enabled_ = enabled; }

    // Holepunch veto callback (JS: opts.holepunch when it is a function)
    // Called during holepunch negotiation. Return false to abort.
    // Args: remote_fw, local_fw, remote_addrs, local_addrs
    using HolepunchCb = std::function<bool(
        uint32_t remote_fw, uint32_t local_fw,
        const std::vector<compact::Ipv4Address>& remote_addrs,
        const std::vector<compact::Ipv4Address>& local_addrs)>;
    void set_holepunch(HolepunchCb cb) { holepunch_cb_ = std::move(cb); }

    // Suspend: stop announcer, clear pending holepunches (JS: server.suspend()).
    //
    // Optional `log` sink mirrors JS `server.suspend({ log })` where the
    // log function is called with progress messages across the suspend
    // phases (pre-listening gate, clear-all, announcer.suspend). Pass
    // `nullptr` / default for a silent suspend.
    using LogFn = std::function<void(const char*)>;
    void suspend(LogFn log = nullptr);
    // Resume: restart announcer (JS: server.resume())
    void resume();

    // Refresh announcements
    void refresh();

    // JS: `server.notifyOnline()` — called by the DHT when a network-update
    // fires after coming back online. Wakes the announcer so it re-queries
    // its relays immediately instead of waiting for the next background tick.
    // No-op if closed, suspended, or not listening.
    void notify_online();

    // Server's listening address (JS: `server.address()`).
    //
    // Contract:
    //  - Before listen(): returns an all-zero sentinel (JS returns `null`).
    //    Callers should check `is_listening()` or `public_key != {0}`.
    //  - After listen() but before NAT sampling: `public_key` is set but
    //    `host` is empty and `port` is 0. The NAT sampler needs responses
    //    from ≥1 node to fill them in, and classification takes ≥3 samples.
    //  - After NAT sampling: `host`/`port` reflect the public address as
    //    seen by the network (JS: `dht.host`/`dht.port` → `nat._host/_port`).
    //
    // The bound local socket port is intentionally NOT reported here — it
    // would lie about reachability on NAT'd nodes.
    struct AddressInfo {
        noise::PubKey public_key{};  // zero-initialized; serves as "null" sentinel
        std::string host;
        uint16_t port = 0;
    };
    AddressInfo address() const;

    // State
    bool is_listening() const { return listening_; }
    bool is_closed() const { return closed_; }
    bool is_suspended() const { return suspended_; }
    const noise::PubKey& public_key() const { return keypair_.public_key; }
    const std::vector<peer_connect::RelayInfo>& relay_addresses() const;

    // Configuration (JS: opts)
    bool share_local_address = true;   // JS: opts.shareLocalAddress (default true)
    uint64_t handshake_clear_wait = 10000;  // JS: opts.handshakeClearWait (default 10s)

    // GC backstop for sessions whose punch has STARTED. JS clears the 10s
    // timer entirely once the client declares punching (server.js:548-551)
    // and relies on puncher.onabort for cleanup; we re-arm instead — firing
    // on_abort from Holepuncher::destroy() would tear the puncher down
    // inside its own destroy() frame. Must outlive the longest punch
    // schedule (random spray = 1750 probes x 20ms = 35s).
    uint64_t punch_clear_wait = 45000;

    // Blind-relay pairing watchdog. JS: server.js:646 —
    // `hs.relayTimeout = setTimeout(onabort, 15000)`. On fire the relay
    // control chain for that session is torn down (abort_relay); the
    // session itself and its puncher keep running — holepunch may still
    // win. Overridable so tests don't wait 15s.
    uint64_t relay_timeout = 15000;

    // Blind-relay options (Phase E)
    // JS: server.js:28-29 — this.relayThrough, this.relayKeepAlive
    //
    // `relay_through`: public key of a node to relay through. When set,
    // the server includes `relayThrough: { publicKey, token }` in the
    // Noise payload, enabling the client to connect via relay.
    // Can be empty (default, no relay).
    std::optional<noise::PubKey> relay_through;
    uint64_t relay_keep_alive = 5000;  // JS default: 5000ms
    bool reusable_socket = false;      // JS default: false (holesail sets true)

    // DIAGNOSTIC ONLY — never set this in production.
    //
    // Suppresses the fast-mode ping (JS server.js:528-537), forcing every
    // connection down the slow probe loop instead. That matters because the
    // fast path masks the slow one: field reports of "it only connects when
    // fast-mode fires" are unreproducible unless you can turn fast mode off
    // on demand. With this set, a successful connect proves the probe loop
    // itself works end to end.
    bool disable_fast_mode_ping = false;

private:
    rpc::RpcSocket& socket_;
    router::Router& router_;
    // §16 non-owning back-pointer: optional, may be null for tests that
    // construct Server directly without a HyperDHT owner. When non-null
    // the server calls `dht_->local_addresses_now()` during handshake
    // reply construction if `share_local_address == true` — live, so an
    // interface that appears after bind() is still advertised (Finding I).
    //
    // Lifetime invariant: every Server that carries a non-null `dht_`
    // must outlive its parent HyperDHT's `servers_` vector (the
    // `unique_ptr` ownership guarantees this in normal usage because
    // HyperDHT::destroy() only finishes after all servers have been
    // closed). Standalone test Servers always pass the 2-arg ctor and
    // get `dht_ == nullptr`.
    HyperDHT* dht_ = nullptr;

    noise::Keypair keypair_;
    std::array<uint8_t, 32> target_{};
    std::unique_ptr<announcer::Announcer> announcer_;
    OnConnectionCb on_connection_;
    // Additional connection observers (e.g. ConnectionPool). Fired alongside
    // on_connection_ via emit_connection(); never replaces it.
    std::vector<OnConnectionCb> connection_listeners_;
    FirewallCb firewall_;
    AsyncFirewallCb firewall_async_;
    std::shared_ptr<RelayThroughSelector> relay_through_selector_;
    HolepunchCb holepunch_cb_;
    bool holepunch_enabled_ = true;
    OnListeningCb on_listening_cb_;

    // Deliver an established connection to the user's callback AND every
    // registered listener. Single funnel for both emit sites.
    void emit_connection(const ConnectionInfo& info) {
        if (on_connection_) on_connection_(info);
        for (auto& l : connection_listeners_) {
            if (l) l(info);
        }
    }

    bool listening_ = false;
    bool closed_ = false;
    bool suspended_ = false;

    // Liveness sentinel for async callbacks. Captured by `std::weak_ptr`
    // in user-facing continuation lambdas (notably the `FirewallDoneCb`
    // passed to `AsyncFirewallCb`) so they can safely detect a
    // destroyed Server without dereferencing `this`. Flipped to `false`
    // in `close()` and the destructor — any lambda that locks the
    // weak_ptr and sees `*alive_ == false` must bail out.
    //
    // Matches the `HyperDHT::alive_` pattern (src/dht.cpp, the
    // `*alive_ = false` line in `destroy()`).
    std::shared_ptr<bool> alive_ = std::make_shared<bool>(true);

    // Probe echo listener ID (0 = not installed).
    // Installed once on first holepunch, removed on close.
    uint32_t probe_listener_id_ = 0;

    // Active holepunch sessions indexed by ID
    uint32_t next_hp_id_ = 0;
    std::unordered_map<uint32_t, std::unique_ptr<server_connection::ServerConnection>> connections_;

    // Handshake deduplication — JS: _connects Map keyed by noise hex string.
    // Same noise bytes (same client) arriving via different relays reuse the
    // same session instead of creating duplicates. Maps noise_hex → hp_id.
    // Entries removed when connection completes or times out.
    std::unordered_map<std::string, uint32_t> handshake_dedup_;

    // Retain replies through JS's clear-wait without retaining completed streams.
    struct CompletedHandshake {
        std::vector<uint8_t> reply_noise;
        std::weak_ptr<holepunch::PoolSocket> punch_socket;
    };
#ifdef HYPERDHT_EMBEDDED
    LruCache<std::string, CompletedHandshake> completed_handshakes_{16};
#else
    LruCache<std::string, CompletedHandshake> completed_handshakes_{256};
#endif
    void remember_completed_handshake(
        const std::string& noise_key,
        const server_connection::ServerConnection& conn);

    // Pending punches: connections waiting for the client's UDX packet
    // to arrive via the rawStream firewall. Maps local_udx_id → hp_id.
    std::unordered_map<uint32_t, uint32_t> pending_punch_streams_;

    // server-3 — JS: server.js:464-473 ("The next couple of statements
    // MUST run within the same tick to prevent a malicious peer from
    // flooding us with handshakes"). When the async firewall is in
    // flight, the dedup entry is written synchronously and the hp_id is
    // parked here; duplicate requests arriving during the window queue
    // their reply_fns on the entry. on_handshake_result flushes everyone
    // with the same reply bytes (or silence if the firewall rejected).
    // Cleared in close()/suspend() if the firewall never resolves.
    struct PendingAuthorization {
        std::vector<router::HandshakeReplyFn> replies;
        std::shared_ptr<server_connection::PendingHandshake> handshake;
        std::unique_ptr<async_utils::UvTimer> timer;
    };
    std::unordered_map<uint32_t, PendingAuthorization> pending_handshakes_;
public:
    // Live session by holepunch id, or nullptr. Read-only inspection hook for
    // tests (punch socket, parked rounds) — not part of the public API.
    server_connection::ServerConnection* session(uint32_t hp_id) {
        auto it = connections_.find(hp_id);
        return it == connections_.end() ? nullptr : it->second.get();
    }

    // Called by rawStream firewall callback (static C function needs access)
    void on_raw_stream_firewall(udx_stream_t* stream, udx_socket_t* socket,
                               const struct sockaddr* from);
    // Called by rawStream on_close callback — reactive cleanup when the
    // stream closes without a successful connection (relay died, client
    // gone, etc.). JS: server.js:299-303 rawStream.on('close', ...)
    void on_raw_stream_close(uint32_t local_id);
private:

    // Per-session cleanup — uses configurable handshake_clear_wait
    std::unordered_map<uint32_t, std::unique_ptr<async_utils::UvTimer>> session_timers_;
    void clear_session(uint32_t hp_id);

    // server-8 — per-session blind-relay pairing watchdog + teardown hook.
    // JS: server.js:646 (hs.relayTimeout) + 675-684 (onabort). `timer` is
    // armed when the relay bootstrap starts; `abort` is registered once
    // the relay chain (duplex/mux/client) exists and tears it down.
    // Erased on pairing success (JS: clearRelayTimeout on 'data',
    // server.js:652). While the connect to the relay node is in flight
    // the entry has a timer but no abort fn; the connect continuation
    // treats a missing entry as "aborted" and bails.
    struct RelayPending {
        std::unique_ptr<async_utils::UvTimer> timer;
        std::function<void()> abort;
    };
    std::unordered_map<uint32_t, RelayPending> relay_pending_;
    // JS onabort (server.js:676-684): stats abort, null relayToken,
    // destroy the relay chain. Does NOT clear the session. No-op once
    // the entry is gone. Must be called from a clean frame (timer,
    // clear_session, close) — never from inside a relay-chain callback.
    void abort_relay(uint32_t hp_id);

    // True while a session's blind-relay pairing is still in flight
    // (relay_token set, connection present). While engaged, session
    // teardown must be deferred to the relay callback so ~ServerConnection
    // doesn't destroy the raw_stream the pending relay still holds. JS
    // gates the equivalent teardown on `hs.relayToken !== null`
    // (server.js onabort / _clear). See docs/RELAY-UPGRADE-PORT.md.
    bool session_relay_engaged(uint32_t hp_id) const;

    // Router callbacks
    void on_peer_handshake(const std::vector<uint8_t>& noise,
                           const compact::Ipv4Address& peer_address,
                           const compact::Ipv4Address& from_address,
                           bool relayed,
                           router::HandshakeReplyFn reply_fn);

    void on_peer_holepunch(const std::vector<uint8_t>& value,
                           const compact::Ipv4Address& peer_address,
                           const compact::Ipv4Address& from_address,
                           const compact::Ipv4Address& to_address,
                           router::HolepunchReplyFn reply_fn);

    // Wire the session's punch socket: inbound rounds (PoolSocket::on_request)
    // and the NAT-sampling campaign whose completion releases them.
    // No-op when the session has no punch socket.
    void start_punch_socket(uint32_t hp_id);

    // discover_pool_addresses concluded for this session — release the
    // rounds parked while it ran (JS: `await p.analyze(false)` resolving).
    void on_punch_sampling_done(uint32_t hp_id);

    // Common post-handshake work: send reply, set up rawStream, attach
    // blind-relay (if configured), store session state, arm session timer.
    // Shared by the sync firewall path (called inline from
    // on_peer_handshake) and the async firewall path (called from the
    // user completion callback).
    std::optional<peer_connect::RelayThroughInfo> select_relay_through_();
    void on_handshake_result(
        uint32_t hp_id,
        std::string noise_key,
        compact::Ipv4Address peer_address,
        bool has_remote_addr,
        bool relayed,
        std::optional<peer_connect::RelayThroughInfo> relay_through_info,
        router::HandshakeReplyFn reply_fn,
        std::optional<server_connection::ServerConnection> result);

    // Called when holepunch or direct connect succeeds. `keepalive` owns
    // `udx_sock` when that socket is not the DHT's main one (the session's
    // punch socket, a birthday-paradox holder); it is handed to the consumer
    // through ConnectionInfo::socket_keepalive.
    void on_socket(server_connection::ServerConnection& conn,
                   const compact::Ipv4Address& peer_addr,
                   udx_socket_t* udx_sock = nullptr,
                   std::shared_ptr<void> keepalive = nullptr);
};

}  // namespace server
}  // namespace hyperdht
