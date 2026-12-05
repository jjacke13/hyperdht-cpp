// Server implementation — listens at a public key for incoming
// HyperDHT connections. Registers with the Router, announces
// periodically via the Announcer, and spawns a ServerConnection
// for each accepted PEER_HANDSHAKE.
//
// =========================================================================
// JS FLOW MAP — how this file maps to the JavaScript reference
// =========================================================================
//
// C++ function                       Line  JS file (server.js)       JS lines
// ─────────────────────────────────── ────  ────────────────────────  ────────
// Server::listen                      130  server.js                143-196
// Server::close                       186  server.js                 88-129
// Server::close(force)                190  server.js  129 (destroy {force})
// Server::refresh                     236  server.js                198-200
// Server::notify_online               246  server.js                202-204
// Server::suspend(LogFn)              262  server.js                 63-76
// Server::resume                      289  server.js                 72-76
// Server::address                     298  server.js                 78-86
//
// Server::on_peer_handshake           339  server.js  464-481 (_onpeerhandshake)
//                                                     210-443 (_addHandshake)
//   ├─ Noise dedup                    345  server.js                265-279
//   ├─ decode_handshake                    server_connection.cpp — Noise recv phase
//   ├─ firewall dispatch              436  server.js  251 (sync OR await async)
//   │    ├─ AsyncFirewallCb (deferred)     server.js  251 (await Promise)
//   │    └─ FirewallCb (synchronous)       server.js  251 (sync bool)
//   ├─ finalize_handshake                  server_connection.cpp — Noise send phase
//   └─ on_handshake_result call            shared path (sync + async complete here)
//
// Server::on_handshake_result         502  (shared by sync + async firewall paths)
//   ├─ send reply_noise                    server.js  237 (return h)
//   ├─ rawStream + firewall                server.js                280-303
//   ├─ blind relay start (Phase E)         server.js                397-399, 625-685
//   ├─ OPEN shortcut → on_socket           server.js                390-394
//   └─ session timer (UvTimer)             server.js  431, 440 (prepunching)
//
// Server::on_peer_holepunch           772  server.js                483-600
//   ├─ NAT add + freeze + fw snapshot 790  server.js  509-510, 582-584 (JS order)
//   ├─ handle_holepunch call          821  server.js                492-516
//   ├─ holepunch veto callback        840  server.js                544-546
//   ├─ puncher creation               867  server.js                436-440
//   ├─ puncher->punch()               908  server.js                576
//   └─ probe echo listener (add_*)         server.js  (always-on echo handler)
//
// Server::on_socket                        server.js                305-342
// Server::clear_session                    server.js                450-462
// Server::on_raw_stream_firewall           server.js                282-291
// Server::on_raw_stream_close              server.js                299-303
//
// =========================================================================
//
// C++ diffs from JS:
//   - Per-session timers stored in `session_timers_` map<id, unique_ptr<UvTimer>>
//     vs JS clearing setTimeouts on the `hs` object directly. UvTimer is an
//     RAII wrapper — timer stop + uv_close happen in its destructor, so erasing
//     from the map is sufficient cleanup.
//   - Handshake dedup uses `handshake_dedup_` map<noise_hex, hp_id>
//     vs JS `_connects` Map<noise_hex, Promise<hs>>.
//   - rawStream has two libudx callbacks:
//       on_close:    triggers reactive session cleanup via on_raw_stream_close()
//                    (matches JS rawStream.on('close', → _clearLater))
//       on_finalize: frees RawStreamCtx and the stream struct itself
//     ~ServerConnection nulls raw_stream->data before udx_stream_destroy
//     so on_close won't dereference a dangling Server* during teardown.
//   - Session cleanup happens from 4 paths (all funnel through clear_session):
//       1. Session timer fires (10s timeout)
//       2. rawStream on_close (stream died without connection)
//       3. Puncher on_connect (holepunch succeeded)
//       4. rawStream firewall (client's UDX packet arrived directly)
//     All paths clean connections_, handshake_dedup_, pending_punch_streams_,
//     and session_timers_. Relay success/failure paths also call clear_session.
//   - Holepunch state lives in unique_ptr<ServerConnection> in
//     `connections_` (no JS-style sparse array of `_holepunches`).
//   - Probe echo is a single global listener installed on first holepunch via
//     `add_probe_listener` (multi-listener API), tracked in `probe_listener_id_`
//     and removed on close().
//
// DoS hardening:
//   - Concurrent pending handshakes capped at 256 (on_handshake_result)
//   - Holepunch send_fn_ lambda captures weak alive_ sentinel

#include "hyperdht/server.hpp"

#include "hyperdht/blind_relay.hpp"
#include "hyperdht/dht.hpp"  // §16: Server reads validated_local_addresses() from HyperDHT
#include "hyperdht/relay_upgrade.hpp"

#include <sodium.h>

#include <cstdio>

#include "hyperdht/debug.hpp"

// Context stored in rawStream->data during handshake→connection window
using hyperdht::server_connection::RawStreamCtx;

// Owns the relay control connection after a relay emit (JS PR #266, hazard 2).
// Members are destroyed in reverse declaration order — client, then mux, then
// duplex — which is the correct teardown order (client depends on mux, mux on
// duplex). Handed to relay_upgrade::UpgradeContext via a RelayOwner.
struct ServerRelayHold {
    std::shared_ptr<hyperdht::secret_stream::SecretStreamDuplex> duplex;
    std::shared_ptr<hyperdht::protomux::Mux> mux;
    std::shared_ptr<hyperdht::blind_relay::BlindRelayClient> client;
};

// Firewall callback for pre-created rawStreams. Fires when the client's
// first UDX packet arrives with the REAL peer address.
// Matches JS: rawStream firewall → hs.onsocket(socket, port, host)
static int server_raw_stream_firewall(udx_stream_t* stream, udx_socket_t* socket,
                                       const struct sockaddr* from) {
    auto* ctx = static_cast<RawStreamCtx*>(stream->data);
    if (ctx && ctx->server) {
        ctx->server->on_raw_stream_firewall(stream, socket, from);
    }
    return 0;  // accept (like JS returns false)
}

namespace hyperdht {
namespace server {

// JS: server.js:697-704 (hasSameAddr) — exact host:port membership test.
static bool has_same_addr(const std::vector<compact::Ipv4Address>& addrs,
                          const compact::Ipv4Address& other) {
    for (const auto& addr : addrs) {
        if (addr.port == other.port &&
            addr.host_string() == other.host_string()) return true;
    }
    return false;
}

// Egress socket for anything this session sends toward the client or its
// relays — JS `{ socket: h.puncher && h.puncher.socket }` (server.js:481,
// router.js:233). nullptr = the DHT's active socket.
//
// ALWAYS call this at the send site. Caching the raw pointer outlives the
// PoolSocket: close() nulls its handle and the udx close callback frees it.
static udx_socket_t* punch_egress(
    const server_connection::ServerConnection& conn) {
    if (!conn.punch_socket || conn.punch_socket->is_closing()) return nullptr;
    return conn.punch_socket->socket_handle();
}

static std::string to_hex(const uint8_t* data, size_t len) {
    static const char h[] = "0123456789abcdef";
    std::string out;
    for (size_t i = 0; i < len; i++) {
        out.push_back(h[data[i] >> 4]);
        out.push_back(h[data[i] & 0x0F]);
    }
    return out;
}

Server::Server(rpc::RpcSocket& socket, router::Router& router)
    : socket_(socket), router_(router) {}

Server::Server(rpc::RpcSocket& socket, router::Router& router, HyperDHT* dht)
    : socket_(socket), router_(router), dht_(dht) {}

Server::~Server() {
    if (listening_ || announcer_) close(true);
    // Belt-and-suspenders: even if close() was called already, ensure
    // any async continuation lambdas holding a weak_ptr to alive_ see
    // `expired()`-equivalent semantics via the stored bool flipping
    // false before the shared_ptr control block goes out of scope.
    *alive_ = false;
}

// ---------------------------------------------------------------------------
// listen
//
// JS: .analysis/js/hyperdht/lib/server.js:143-196 (listen + _listen)
//     .analysis/js/hyperdht/lib/server.js:166-175 (target + _router.set)
//
// C++ diffs from JS:
//   - Synchronous: no Promise — caller must already have bound socket.
//   - We do not run the JS dedup loop checking other listening servers
//     for the same publicKey (KEYPAIR_ALREADY_USED) — caller's contract.
//   - Computes target = BLAKE2b-256(publicKey) directly via libsodium
//     instead of JS `unslabbedHash`.
// ---------------------------------------------------------------------------

void Server::listen(const noise::Keypair& keypair, OnConnectionCb on_connection) {
    if (listening_) return;
    listening_ = true;
    keypair_ = keypair;
    on_connection_ = std::move(on_connection);

    // Compute target = BLAKE2b-256(publicKey)
    crypto_generichash(target_.data(), 32,
                       keypair_.public_key.data(), 32,
                       nullptr, 0);

    // Register in the Router
    router::ForwardEntry entry;
    entry.on_peer_handshake = [this](const std::vector<uint8_t>& noise,
                                      const compact::Ipv4Address& peer_addr,
                                      const compact::Ipv4Address& from_addr,
                                      bool relayed,
                                      router::HandshakeReplyFn reply_fn) {
        on_peer_handshake(noise, peer_addr, from_addr, relayed,
                          std::move(reply_fn));
    };
    entry.on_peer_holepunch = [this](const std::vector<uint8_t>& value,
                                      const compact::Ipv4Address& peer_addr,
                                      const compact::Ipv4Address& from_addr,
                                      const compact::Ipv4Address& to_addr,
                                      router::HolepunchReplyFn reply_fn) {
        on_peer_holepunch(value, peer_addr, from_addr, to_addr, std::move(reply_fn));
    };

    // Install the probe echo listener for the server's whole listening
    // lifetime (removed in close()). JS echoes any inbound 1-byte probe
    // from the moment the puncher's socket exists at HANDSHAKE time
    // (holepuncher.js:118-128, non-initiator branch of _onholepunchmessage).
    // This was previously installed on the first should_punch round, so
    // the client's round-1 fast-open and post-round-1 probes were silently
    // dropped (rpc.cpp probe path) and could never complete the punch.
    if (probe_listener_id_ == 0) {
        probe_listener_id_ = socket_.add_probe_listener(
            [this](const compact::Ipv4Address& from) {
                if (closed_) return;
                // Keep older enabled sessions' probe echo after an opt-out.
                if (!holepunch_enabled_ &&
                    std::none_of(connections_.begin(), connections_.end(),
                        [](const auto& entry) {
                            return entry.second && !entry.second->firewalled && entry.second->secure;
                        }))
                    return;
                socket_.send_probe(from);
            });
    }

    // Start the Announcer
    announcer_ = std::make_unique<announcer::Announcer>(socket_, keypair_, target_);
    announcer_->start();

    // Set the peer record on the router entry (updated by announcer later)
    entry.record = announcer_->record();
    router_.set(target_, std::move(entry));

    DHT_LOG( "  [server] Listening on %s\n",
            to_hex(keypair_.public_key.data(), 8).c_str());

    // JS: server.js:195 — `emit('listening')` after announcer.start().
    // Our listen() is synchronous, so fire the hook here on the same
    // tick as listen() returns. Callers that registered on_listening()
    // BEFORE listen() receive the notification immediately.
    if (on_listening_cb_) on_listening_cb_();
}

// ---------------------------------------------------------------------------
// close
//
// JS: .analysis/js/hyperdht/lib/server.js:88-129 (close + _close + _gc)
//     .analysis/js/hyperdht/lib/server.js:131-141 (_clearAll)
//
// C++ diffs from JS:
//   - Each session timer in `session_timers_` is uv_timer_stop'd and
//     uv_close'd individually; JS just clearTimeouts on hs objects.
//   - `handshake_dedup_` (map) replaces JS `_connects` Map.
//   - Connections cleared via std::map.clear() — destructors handle
//     raw_stream cleanup; JS calls hs.rawStream.destroy() in _clearAll.
// ---------------------------------------------------------------------------

void Server::close(std::function<void()> on_done) {
    close(false, std::move(on_done));
}

void Server::close(bool force, std::function<void()> on_done) {
    if (closed_) {
        if (announcer_) {
            if (force) announcer_->stop_without_unannounce();
            announcer_->stop(std::move(on_done));
        } else if (on_done) on_done();
        return;
    }
    closed_ = true;
    listening_ = false;

    // Signal any outstanding async `FirewallDoneCb` lambdas that this
    // Server is no longer valid. They capture `weak_ptr<bool>(alive_)`
    // and bail out when they see this flip, preventing a UAF on
    // `this` after the Server has been destroyed.
    *alive_ = false;

    // Stop new announce cycles before clearing connections; join completion below.
    if (announcer_) {
        if (force) announcer_->stop_without_unannounce();
        else announcer_->stop();
    }

    // server-8: abort in-flight blind-relay pairings (watchdog timers +
    // relay control chains) so their streams are released before the
    // loop drains. abort_relay erases each entry, so this terminates.
    while (!relay_pending_.empty()) {
        abort_relay(relay_pending_.begin()->first);
    }

    // Cancel all session timers (UvTimer RAII handles stop + close)
    session_timers_.clear();
    pending_punch_streams_.clear();

    // Remove probe echo listener
    if (probe_listener_id_ != 0) {
        socket_.remove_probe_listener(probe_listener_id_);
        probe_listener_id_ = 0;
    }

    // Remove from router
    router_.remove(target_);

    // Clear active connections (ServerConnection destructor handles raw_stream)
    connections_.clear();
    handshake_dedup_.clear();
    completed_handshakes_.clear();
    // server-3: drop pending async-firewall entries (queued reply_fns are
    // simply released; the continuation's closed_ guard makes a late
    // firewall completion a no-op).
    pending_handshakes_.clear();

    // Retain the announcer so a pending commit can still withdraw a late record.
    // Finish local cleanup first: a completion callback can re-enter close().
    if (announcer_) {
        announcer_->stop(std::move(on_done));
    } else if (on_done) on_done();
}

void Server::refresh() {
    if (!suspended_ && announcer_) announcer_->refresh();
}

// JS: server.notifyOnline() — wake the announcer from its "offline wait"
// so it immediately re-announces. JS only checks `this._announcer` is
// non-null; it does NOT gate on suspended. Suspending the announcer
// already sets running_ = false, and Announcer::notify_online() is a no-op
// while !running_, so the suspend case is self-handling (and harmless in
// JS too — `online.notify()` fires but no one is waiting).
void Server::notify_online() {
    if (closed_ || !listening_) {
        DHT_LOG("  [server] notify_online: ignored (closed=%d listening=%d)\n",
                closed_ ? 1 : 0, listening_ ? 1 : 0);
        return;
    }
    DHT_LOG("  [server] notify_online: waking announcer\n");
    if (announcer_) announcer_->notify_online();
}

// JS: server.js:63-76 (suspend + resume)
// JS suspend awaits _listening, then sets `suspended = true`, calls
// `_clearAll()`, and awaits `_announcer.suspend()`. We mirror that
// synchronously: stop the announcer, walk our session_timers_ map and
// uv_close each, clear connection / dedup state. Resume restarts the
// announcer (no JS-style `_resumed` Signal needed in our timer model).
void Server::suspend(LogFn log) {
    // JS: server.js:63-70 — phase markers mirror the await points in the
    // async JS implementation. We run synchronously, but we still emit
    // the same three breadcrumbs so operators can reason about where a
    // suspend got stuck (e.g. the announcer failed to stop).
    if (log) log("Suspending hyperdht server");

    if (suspended_) {
        if (log) log("Suspending hyperdht server (already suspended)");
        return;
    }
    suspended_ = true;

    if (log) log("Suspending hyperdht server (post listening)");

    // Stop announcer
    if (announcer_) announcer_->stop();

    if (log) log("Suspending hyperdht server (announcer stopped)");

    // server-8: abort in-flight blind-relay pairings before dropping the
    // sessions they belong to (mirrors the close() path).
    while (!relay_pending_.empty()) {
        abort_relay(relay_pending_.begin()->first);
    }

    // Clear pending holepunches (UvTimer RAII handles stop + close)
    session_timers_.clear();
    connections_.clear();
    handshake_dedup_.clear();
    completed_handshakes_.clear();
    pending_punch_streams_.clear();
    // server-3: drop pending async-firewall entries (see close()).
    pending_handshakes_.clear();
}

void Server::resume() {
    if (!suspended_) return;
    suspended_ = false;

    // Restart announcer
    if (announcer_) announcer_->start();
}

// JS: server.js:78-86 (address)
Server::AddressInfo Server::address() const {
    AddressInfo info;
    // JS: `if (!this._keyPair) return null` — before listen() there is no
    // address yet. In C++ we can't return null; the caller checks
    // `info.public_key` being zero (or `is_listening()`).
    if (!listening_) return info;

    info.public_key = keypair_.public_key;
    // JS: `{ host: this.dht.host, port: this.dht.port }` which resolve to
    //     `this._nat.host` and `this._nat.port`. These are the NAT-sampled
    //     public address — empty / zero until the sampler has classified.
    //     We intentionally do NOT fall back to the bound socket port, since
    //     that is the local ephemeral port and not the public one (lies
    //     about reachability).
    info.host = socket_.nat_sampler().host();
    info.port = socket_.nat_sampler().port();
    return info;
}

const std::vector<peer_connect::RelayInfo>& Server::relay_addresses() const {
    static const std::vector<peer_connect::RelayInfo> empty;
    if (announcer_) return announcer_->relays();
    return empty;
}

// ---------------------------------------------------------------------------
// on_peer_handshake — handle incoming Noise IK msg1
//
// JS: .analysis/js/hyperdht/lib/server.js:464-481 (_onpeerhandshake)
//     .analysis/js/hyperdht/lib/server.js:210-443 (_addHandshake — the
//                                                  full handshake state machine)
//
// C++ diffs from JS:
//   - Dedup uses `handshake_dedup_` map<noise_hex, hp_id> resending the
//     cached `reply_noise`. JS reuses the in-flight Promise via `_connects`.
//   - rawStream is created (`udx_stream_init` + firewall callback) before
//     punching, mirroring JS:280-292 `dht.createRawStream({firewall})`.
//   - Per-session expiry timer stored in `session_timers_[hp_id]`,
//     replacing JS:447 `_clearLater(hs, id, k)` setTimeout chain.
// ---------------------------------------------------------------------------

void Server::on_peer_handshake(const std::vector<uint8_t>& noise,
                                const compact::Ipv4Address& peer_address,
                                const compact::Ipv4Address& from_address,
                                bool relayed,
                                router::HandshakeReplyFn reply_fn) {
    DHT_LOG( "  [server] on_peer_handshake: noise=%zu bytes, from=%s:%u\n",
            noise.size(), peer_address.host_string().c_str(), peer_address.port);
    if (closed_ || suspended_) return;

    // M14: cap dedup map (entries without matching connections are stale).
    // server-3: prune per-entry instead of wholesale — an entry whose
    // firewall decision is still in flight (pending_handshakes_) or whose
    // session is live must survive the sweep, or a duplicate would spawn
    // a second session mid-window.
    if (handshake_dedup_.size() > 512 && handshake_dedup_.size() > connections_.size() * 2) {
        for (auto it = handshake_dedup_.begin(); it != handshake_dedup_.end();) {
            if (connections_.count(it->second) ||
                pending_handshakes_.count(it->second)) {
                ++it;
            } else {
                it = handshake_dedup_.erase(it);
            }
        }
    }

    // Dedup: same noise bytes = same client via different relay.
    // JS: server.js:464-473 (_onpeerhandshake) k = noise.toString('hex');
    //     if (_connects.has(k)) reuse session. We resend cached reply_noise.
    auto noise_key = to_hex(noise.data(), noise.size());
    completed_handshakes_.gc(uv_now(socket_.loop()), handshake_clear_wait);
    if (auto* completed = completed_handshakes_.get(noise_key)) {
        auto socket = completed->punch_socket.lock();
        DHT_LOG("  [server] Dedup: reusing completed handshake\n");
        reply_fn(std::vector<uint8_t>(completed->reply_noise),
                 socket && !socket->is_closing() ? socket->socket_handle() : nullptr);
        return;
    }
    auto dedup_it = handshake_dedup_.find(noise_key);
    if (dedup_it != handshake_dedup_.end()) {
        // server-3 — JS: server.js:464-473. Firewall decision still in
        // flight for these noise bytes: queue this requester on the
        // pending entry (same tick, no Noise re-decode, no second
        // firewall call). on_handshake_result flushes the queue.
        auto pit = pending_handshakes_.find(dedup_it->second);
        if (pit != pending_handshakes_.end()) {
            DHT_LOG("  [server] Dedup: queueing duplicate on pending id=%u\n",
                    dedup_it->second);
            if (pit->second.replies.size() < 32) {
                pit->second.replies.push_back(std::move(reply_fn));
            }
            return;
        }
        // Already processed this handshake — resend the cached reply
        auto conn_it = connections_.find(dedup_it->second);
        if (conn_it != connections_.end()) {
            // server-1 — a firewall-rejected session replays as silence.
            // JS: the duplicate awaits the same promise, gets null, and
            // router.js:99 drops it — zero packets.
            if (conn_it->second->firewalled) return;
            DHT_LOG( "  [server] Dedup: reusing session id=%u for same noise\n",
                    dedup_it->second);
            // Egress socket read HERE, never captured: the session's punch
            // socket may have been closed since the original reply.
            reply_fn(std::vector<uint8_t>(conn_it->second->reply_noise),
                     punch_egress(*conn_it->second));
            return;
        }
        // Session was already completed/cleaned up — remove stale dedup entry
        handshake_dedup_.erase(dedup_it);
    }

    if (connections_.size() + pending_handshakes_.size() >= 256) return;
    uint32_t hp_id = next_hp_id_++;

    // Get our addresses and relay info.
    //
    // `addresses4` layout in the Noise payload (JS `hyperdht/lib/server.js:270-277`):
    //   [0]       = our remote (public) address, from `dht.remoteAddress()`
    //   [1..n]    = validated LAN interface addresses, if
    //               `share_local_address == true` (JS default: true)
    //
    // The client's LAN shortcut (`connect.js:234-251`) walks addresses4
    // looking for an octet-match against its own local interfaces, so
    // populating [1..n] is what enables same-NAT connections without
    // holepunch. Without a HyperDHT back-pointer we can't reach the
    // cached validated list and the LAN advertisement silently no-ops.
    //
    // JS server.js:269-276 — `ourRemoteAddr = this.dht.remoteAddress()` is
    // ONE entry, never a NAT-sampler dump. The dump needed a port-rewrite
    // hack (the shared sampler still holds pre-persistent-transition ports)
    // and the rewrite collapsed the sampler's top-two host:port samples
    // onto the same address — field log 2026-08-17: "Server addr[0]:
    // :58475 addr[1]: :58475". `remote_address()` (dht.hpp:948) already
    // does the port-drift check the rewrite was papering over.
    //
    // Read ONCE: JS keys the addresses4 push, `firewall: OPEN` and
    // `holepunch: null` all off the same `ourRemoteAddr` binding
    // (server.js:271, 357-359). Deriving `has_remote_addr` from
    // `!is_firewalled()` instead let the reply claim OPEN + no holepunch
    // while carrying zero public addresses — a client with nowhere to go.
    const auto ourRemoteAddr =
        dht_ != nullptr ? dht_->remote_address() : std::nullopt;

    std::vector<compact::Ipv4Address> our_addrs;
    if (ourRemoteAddr) our_addrs.push_back(*ourRemoteAddr);
    if (share_local_address && dht_ != nullptr) {
        // Re-enumerate PER HANDSHAKE, matching JS `_localAddresses()`
        // (server.js:206-208, called at server.js:272). Reading a snapshot
        // taken at bind() left same-LAN clients permanently unable to
        // connect (-6) whenever the interface list changed afterwards —
        // field Finding I. Returned by value, so the append loop below
        // cannot observe a mid-flight refresh.
        const auto lan = dht_->local_addresses_now();
        for (const auto& addr : lan) {
            our_addrs.push_back(addr);
        }
    }
    std::vector<peer_connect::RelayInfo> relay_infos;
    if (announcer_) {
        relay_infos = announcer_->relays();
    }

    // JS: server.js:357-359 — `firewall: ourRemoteAddr ? OPEN : ...` and
    // `holepunch: ourRemoteAddr ? null : { id, relays }`. Same binding that
    // fed addresses4 above, so the three can never disagree.
    bool has_remote_addr = ourRemoteAddr.has_value();

    // Phase 1 of the handshake — decode Noise msg1 + extract the
    // client's payload. Keep the NoiseIK responder alive inside the
    // returned PendingHandshake so we can finalise with an async
    // firewall decision without re-running Noise.
    auto pending = server_connection::decode_handshake(keypair_, noise);
    if (!pending) {
        DHT_LOG("  [server] Noise handshake FAILED (decode)\n");
        return;
    }

    // Dispatch on firewall type. Each path eventually calls
    // `on_handshake_result(...)` with the finalised ServerConnection
    // (or std::nullopt on failure).
    if (firewall_async_) {
        // Async path — JS parity: server.js:251 `await this.firewall(...)`.
        // Hand the decoded payload to the user callback; it completes
        // with a bool (reject) via the `done` continuation.
        //
        // Lifetime hazards handled inside the continuation:
        //   (1) Server destroyed before `done` fires — `weak_alive`
        //       sentinel captured by weak_ptr. Lock returns null (or
        //       `*alive == false`) once the Server is torn down in
        //       close() / ~Server, and we bail BEFORE dereferencing
        //       the captured raw `this`.
        //   (2) User calls `done` more than once — `fired_once` flag
        //       (single-threaded event loop, plain bool is enough)
        //       short-circuits subsequent calls. A repeat invocation
        //       would otherwise move-from an already-moved
        //       PendingHandshake → NoiseIK::send() with zeroed key
        //       material → a garbage second ServerConnection → a
        //       leaked udx_stream_t when on_handshake_result overwrites
        //       the `connections_` entry.
        //   (3) User completes while Server is suspended — the inner
        //       on_handshake_result already guards on
        //       `closed_ || suspended_`, but we short-circuit here too
        //       to skip the wasted Noise send + UDX id allocation.
        auto pending_shared = std::make_shared<server_connection::PendingHandshake>(
            std::move(*pending));
        auto fired_once = std::make_shared<bool>(false);
        std::weak_ptr<bool> weak_alive = alive_;

        // server-3 — JS: server.js:464-473. Reserve the dedup entry NOW,
        // in the same tick as the request, BEFORE the user's async
        // firewall runs. Duplicates arriving during the window queue on
        // pending_handshakes_[hp_id] instead of re-decoding Noise and
        // re-invoking the firewall (flood defence). on_handshake_result
        // resolves the entry — reply to all, or silence on reject.
        handshake_dedup_[noise_key] = hp_id;
        auto& authorization = pending_handshakes_[hp_id];
        authorization.handshake = pending_shared;
        authorization.timer = std::make_unique<async_utils::UvTimer>(socket_.loop());
        authorization.timer->start([this, hp_id, noise_key]() {
            pending_handshakes_.erase(hp_id);
            auto it = handshake_dedup_.find(noise_key);
            if (it != handshake_dedup_.end() && it->second == hp_id) {
                handshake_dedup_.erase(it);
            }
        }, handshake_clear_wait);
        std::weak_ptr<server_connection::PendingHandshake> weak_pending = pending_shared;

        firewall_async_(pending_shared->remote_public_key,
                        pending_shared->remote_payload, peer_address,
                        [this, weak_alive, fired_once, weak_pending,
                         hp_id, noise_key, peer_address, has_remote_addr, relayed,
                         from_address, our_addrs,
                         relay_infos, reply_fn](bool reject) mutable {
            // (2) Once-guard.
            if (*fired_once) return;
            *fired_once = true;

            // (1) Liveness guard — Server may be destroyed already.
            auto alive = weak_alive.lock();
            if (!alive || !*alive) return;

            // (3) Early-out on close/suspend BEFORE finalize work.
            if (closed_ || suspended_) return;
            auto pending_shared = weak_pending.lock();
            if (!pending_shared || !pending_handshakes_.contains(hp_id)) return;

            auto relay_through_info = reject ? std::nullopt : select_relay_through_();
            if (!*alive || closed_ || suspended_ || !pending_handshakes_.contains(hp_id)) return;

            auto res = server_connection::finalize_handshake(
                std::move(*pending_shared), hp_id,
                our_addrs, relay_infos, reject,
                has_remote_addr, relay_through_info,
                reusable_socket);
            // Relay hint for the session punch socket (Task 4 consumes it).
            if (res) res->handshake_relay_addr = from_address;
            on_handshake_result(hp_id, noise_key, peer_address, has_remote_addr, relayed,
                                relay_through_info, reply_fn, std::move(res));
        });
        return;
    }

    // Sync path — either no firewall (reject=false) or the legacy
    // synchronous FirewallCb.
    const auto alive = alive_;
    bool rejected = false;
    if (firewall_) {
        rejected = firewall_(pending->remote_public_key,
                             pending->remote_payload, peer_address);
    }
    if (!*alive || closed_ || suspended_) return;
    auto relay_through_info = rejected ? std::nullopt : select_relay_through_();
    if (!*alive || closed_ || suspended_) return;

    auto result = server_connection::finalize_handshake(
        std::move(*pending), hp_id,
        our_addrs, relay_infos, rejected,
        has_remote_addr, relay_through_info,
        reusable_socket);
    // Relay hint for the session punch socket (Task 4 consumes it).
    if (result) result->handshake_relay_addr = from_address;

    on_handshake_result(hp_id, noise_key, peer_address, has_remote_addr, relayed,
                        relay_through_info, reply_fn, std::move(result));
}

std::optional<peer_connect::RelayThroughInfo> Server::select_relay_through_() {
    // JS: server.js:350-352 — choose once and generate a fresh token for this session.
    const auto selector = relay_through_selector_;
    auto public_key = selector ? (*selector)() : relay_through;
    if (!public_key) return std::nullopt;
    peer_connect::RelayThroughInfo info;
    info.version = 1;
    info.public_key = *public_key;
    info.token = blind_relay::generate_token();
    return info;
}

// JS parity: post-handshake work (send reply, rawStream wiring,
// blind-relay bootstrap, session timer). Shared by the sync and
// async firewall paths so neither has to duplicate the ~200 lines
// of state setup below.
void Server::on_handshake_result(
    uint32_t hp_id,
    std::string noise_key,
    compact::Ipv4Address peer_address,
    bool has_remote_addr,
    bool relayed,
    std::optional<peer_connect::RelayThroughInfo> relay_through_info,
    router::HandshakeReplyFn reply_fn,
    std::optional<server_connection::ServerConnection> result) {

    if (closed_ || suspended_) return;

    // server-3: the firewall decision has arrived — resolve the pending
    // entry now, collecting every duplicate requester queued during the
    // async window. All of them get the same outcome as the primary.
    std::vector<router::HandshakeReplyFn> senders;
    senders.push_back(std::move(reply_fn));
    if (auto pit = pending_handshakes_.find(hp_id);
        pit != pending_handshakes_.end()) {
        for (auto& fn : pit->second.replies) senders.push_back(std::move(fn));
        pending_handshakes_.erase(pit);
    }
    // Failure paths below must also drop the dedup entry the async path
    // wrote synchronously (server-3) — otherwise it dangles forever as a
    // silent black hole for these noise bytes. No-op on the sync path
    // (its dedup entry is only written on the success path further down).
    auto drop_dedup = [&]() {
        auto dit = handshake_dedup_.find(noise_key);
        if (dit != handshake_dedup_.end() && dit->second == hp_id) {
            handshake_dedup_.erase(dit);
        }
    };

    // H23: cap concurrent pending handshakes to prevent resource exhaustion
    constexpr size_t MAX_PENDING_HANDSHAKES = 256;
    if (connections_.size() >= MAX_PENDING_HANDSHAKES) {
        drop_dedup();
        return;
    }

    if (!result.has_value()) {
        DHT_LOG("  [server] Noise handshake FAILED (finalize error)\n");
        drop_dedup();
        return;
    }
    DHT_LOG("  [server] Noise handshake OK, error=%u\n", result->error_code);

    auto& conn = *result;

    // JS _neverPunch leaves hs.payload null; also blocks later main-socket rounds.
    if (!holepunch_enabled_) conn.secure.reset();

    // server-1 — JS: server.js:258-261 + router.js:99. A firewall-rejected
    // handshake sends NOTHING (a Noise error reply would leak that a
    // server lives at this key); queued duplicates get the same silence.
    // The session is stored ONLY so duplicate noise bytes keep deduping
    // onto it, and the clear-wait timer reaps it (JS _clearLater).
    if (conn.firewalled) {
        DHT_LOG("  [server] Firewall rejected handshake (id=%u) — silent\n", hp_id);
        conn.created_at = uv_now(socket_.loop());
        connections_[hp_id] =
            std::make_unique<server_connection::ServerConnection>(std::move(conn));
        handshake_dedup_[noise_key] = hp_id;
        auto reject_timer = std::make_unique<async_utils::UvTimer>(socket_.loop());
        reject_timer->start([this, hp_id]() {
            if (!closed_) clear_session(hp_id);
        }, handshake_clear_wait);
        session_timers_[hp_id] = std::move(reject_timer);
        return;
    }

    // JS server.js:390-394 — an OPEN client is connected to directly, with
    // no puncher built. Computed here because the reply (and therefore the
    // punch-socket decision) is committed before the direct-connect branch
    // further down.
    const bool client_open =
        conn.remote_payload.firewall == peer_connect::FIREWALL_OPEN;

#ifndef HYPERDHT_EMBEDDED
    // Acquire the session's punch socket BEFORE the reply goes out: the
    // relay — and through it the client — must learn this address, not the
    // main socket's (JS server.js:481 returns `h.puncher.socket` and dht-rpc
    // egresses the reply from it; the puncher itself was built at
    // server.js:436 with `dht._socketPool.acquire()`).
    //
    // Gated exactly like JS's puncher: a direct handshake (`!peerAddress`),
    // an OPEN client and a server that already knows its public address all
    // return before :436. `has_error` matches server.js:384-388, which
    // destroys the stream and clears before the puncher exists.
    if (relayed && !has_remote_addr && !client_open && !conn.has_error && conn.secure) {
        auto pool = std::make_shared<holepunch::PoolSocket>(
            socket_.loop(), socket_.udx_handle(), &socket_);
        if (pool->bind() == 0) {
            conn.punch_socket = std::move(pool);
            DHT_LOG("  [server] Session id=%u acquired a punch socket\n", hp_id);
        }
        // bind() failed → stay on the main socket (the pre-Task-4 path).
    }
#endif

    // Send the Noise msg2 reply — to the primary requester and every
    // duplicate queued during the async-firewall window (server-3).
    DHT_LOG("  [server] Sending reply: %zu noise bytes (%zu requesters)\n",
            conn.reply_noise.size(), senders.size());
    for (auto& fn : senders) {
        if (fn) fn(std::vector<uint8_t>(conn.reply_noise), punch_egress(conn));
    }

    if (conn.has_error) {
        return;
    }

    // Create rawStream NOW (during handshake, before holepunch starts).
    // JS: server.js:280-292 (hs.rawStream = this.dht.createRawStream({firewall}))
    // The stream is registered on the socket so the client's first UDX
    // packet triggers the firewall callback with the real address.
    auto* raw = new udx_stream_t;
    auto* raw_ctx = new RawStreamCtx{this};
    udx_stream_init(socket_.udx_handle(), raw, conn.local_udx_id,
                    [](udx_stream_t* s, int) {
                        // on_close: trigger reactive session cleanup.
                        // JS: server.js:299-303 rawStream.on('close', ...)
                        // If the stream closes without a connection (relay
                        // died, client gone), clear the session immediately
                        // instead of waiting for the 10s timer.
                        auto* ctx = static_cast<RawStreamCtx*>(s->data);
                        if (ctx && ctx->server && !ctx->server->is_closed()) {
                            ctx->server->on_raw_stream_close(s->local_id);
                        }
                    },
                    [](udx_stream_t* s) {
                        // finalize: free context and stream memory
                        if (s->data) {
                            delete static_cast<RawStreamCtx*>(s->data);
                            s->data = nullptr;
                        }
                        delete s;
                    });
    raw->data = raw_ctx;
    udx_stream_firewall(raw, server_raw_stream_firewall);
    conn.raw_stream = raw;

    auto conn_ptr = std::make_unique<server_connection::ServerConnection>(std::move(conn));

    // JS: server.js:390-394 — if client is OPEN, connect directly
    if (client_open) {
        DHT_LOG("  [server] Client is OPEN, connecting directly\n");
        remember_completed_handshake(noise_key, *conn_ptr);
        // Use the route's observed endpoint, not the client's advertised list.
        on_socket(*conn_ptr, peer_address, relayed ? socket_.active_socket() : nullptr);
        return;
    }

    // Phase E: Start blind relay if either side has relayThrough.
    // JS: server.js:397-399 — if (relayThrough || remotePayload.relayThrough)
    //     this._relayConnection(hs, relayThrough, remotePayload, h)
    //
    // This runs in parallel with holepunch — first to complete wins.
    // The relay path is simpler on the server side: when pairing succeeds,
    // create SecretStream and emit onconnection.
    if (relay_through_info.has_value() ||
        conn_ptr->remote_payload.relay_through.has_value()) {
        DHT_LOG("  [server] Starting blind relay (ours=%s, client=%s)\n",
                relay_through_info.has_value() ? "yes" : "no",
                conn_ptr->remote_payload.relay_through.has_value() ? "yes" : "no");

        if (dht_) {
            dht_->relay_stats().attempts++;
        }

        // server-8 — JS: server.js:646 (hs.relayTimeout = setTimeout(onabort,
        // 15000)). Watchdog over the whole relay bootstrap (connect → mux →
        // pair). On fire, abort_relay tears down the relay chain only — the
        // session and its puncher keep running (gotcha 19a: holepunch runs
        // in parallel and may still win).
        {
            auto& rp = relay_pending_[hp_id];
            rp.timer = std::make_unique<async_utils::UvTimer>(socket_.loop());
            rp.timer->start([this, hp_id]() {
                if (closed_) return;
                DHT_LOG("  [server] Relay pairing timed out, aborting relay (id=%u)\n",
                        hp_id);
                abort_relay(hp_id);
            }, relay_timeout);
        }

        // Determine role: who proposed the relay?
        // JS: server.js:632-639
        bool relay_is_initiator;
        noise::PubKey relay_pk;
        blind_relay::Token relay_tok;

        if (relay_through_info.has_value()) {
            // Server proposed relay — we're initiator
            relay_is_initiator = true;
            relay_pk = relay_through_info->public_key;
            relay_tok = relay_through_info->token;
        } else {
            // Client proposed relay — we're non-initiator
            relay_is_initiator = false;
            relay_pk = conn_ptr->remote_payload.relay_through->public_key;
            relay_tok = conn_ptr->remote_payload.relay_through->token;
        }
        conn_ptr->relay_token = relay_tok;

        // Store handshake keys for SecretStream creation after pairing
        auto relay_hs_tx = conn_ptr->tx_key;
        auto relay_hs_rx = conn_ptr->rx_key;
        auto relay_hs_hash = conn_ptr->handshake_hash;
        auto relay_hs_rpk = conn_ptr->remote_public_key;
        auto relay_local_udx_id = conn_ptr->local_udx_id;
        auto relay_remote_udx_id = conn_ptr->remote_payload.udx.has_value()
            ? conn_ptr->remote_payload.udx->id : 0u;
        auto* relay_raw = conn_ptr->raw_stream;

        // Connect to the relay node — same pattern as client side.
        // JS: server.js:643 — hs.relaySocket = this.dht.connect(publicKey)
        //
        // Liveness: dht_->connect runs `findPeer` + multiple async
        // round-trips, and the `pair` continuation below adds another.
        // The Server may be closed (or destroyed via ~HyperDHT, which
        // drops servers_ unique_ptrs) before any of those fire. Capture
        // a weak_ptr<bool> sentinel and bail before dereferencing the
        // raw `this` pointer. Mirrors the firewall_async_ path above.
        auto* dht_ptr = dht_;
        auto* self = this;
        std::weak_ptr<bool> weak_alive = alive_;
        dht_->connect(relay_pk,
            [self, dht_ptr, weak_alive, hp_id, relay_is_initiator, relay_tok, relay_raw,
             relay_hs_tx, relay_hs_rx, relay_hs_hash, relay_hs_rpk,
             relay_local_udx_id, relay_remote_udx_id,
             relay_keep_alive = relay_keep_alive](
                int err, const ConnectResult& relay_result) {
            // If the Server is gone, the parent HyperDHT may also be in
            // destruction (servers_ is owned by HyperDHT). Skip stats /
            // clear_session — both would dereference dangling memory.
            auto alive = weak_alive.lock();
            if (!alive || !*alive) return;
            if (self->closed_ || !relay_result.success || err != 0) {
                DHT_LOG("  [server] Relay connect failed: %d\n", err);
                // clear_session → abort_relay counts the abort and stops
                // the watchdog (server-8) — no inline stats here or the
                // abort would be double-counted.
                if (!self->closed_) self->clear_session(hp_id);
                return;
            }

            // server-8 — the watchdog fired (or the session was cleared)
            // while this connect was in flight. JS onabort already
            // destroyed hs.relaySocket (server.js:679-682); drop the
            // fresh relay connection and bail instead of pairing.
            if (self->relay_pending_.find(hp_id) == self->relay_pending_.end()) {
                DHT_LOG("  [server] Relay aborted mid-connect, dropping (id=%u)\n",
                        hp_id);
                if (relay_result.raw_stream) {
                    udx_stream_destroy(relay_result.raw_stream);
                }
                return;
            }

            DHT_LOG("  [server] Connected to relay node, pairing\n");

            // Connect the relay raw stream
            if (relay_result.raw_stream) {
                struct sockaddr_in addr{};
                addr.sin_family = AF_INET;
                uv_ip4_addr(relay_result.peer_address.host_string().c_str(),
                            relay_result.peer_address.port, &addr);
                udx_stream_connect(relay_result.raw_stream,
                                   relay_result.udx_socket ? relay_result.udx_socket
                                       : dht_ptr->socket().socket_handle(),
                                   relay_result.remote_udx_id,
                                   reinterpret_cast<const struct sockaddr*>(&addr));
            }

            // Create SecretStream over relay connection
            secret_stream::DuplexHandshake dhs;
            dhs.tx_key = relay_result.tx_key;
            dhs.rx_key = relay_result.rx_key;
            dhs.handshake_hash = relay_result.handshake_hash;
            dhs.remote_public_key = relay_result.remote_public_key;
            dhs.is_initiator = true;

            secret_stream::DuplexOptions dopts;
            dopts.keep_alive_ms = relay_keep_alive;

            auto relay_duplex = std::make_shared<secret_stream::SecretStreamDuplex>(
                relay_result.raw_stream, dhs, dht_ptr->loop(), dopts);

            // Protomux over SecretStream
            auto relay_mux = std::make_shared<protomux::Mux>(
                [duplex = relay_duplex.get()](const uint8_t* data, size_t len) -> bool {
                    const int err = duplex->write(data, len, nullptr);
                    if (err < 0) duplex->destroy(err);
                    return err >= 0;
                });

            relay_duplex->on_message(
                [mux = relay_mux.get()](const uint8_t* data, size_t len) {
                    if (mux && !mux->is_destroyed()) mux->on_data(data, len);
                });
            relay_duplex->on_close(
                [mux = relay_mux.get()](int) { mux->destroy(); });
            // JS: relaySocket.publicKey is the local key of the relay dial.
            const auto& relay_dial_key = dht_ptr->default_keypair().public_key;
            std::vector<uint8_t> channel_id(relay_dial_key.begin(), relay_dial_key.end());
            auto* channel = relay_mux->create_channel(
                blind_relay::PROTOCOL_NAME, channel_id, false);
            if (!channel) {
                DHT_LOG("  [server] Failed to create blind-relay channel\n");
                // server-8 — route through abort_relay like every other
                // failure branch: stops the watchdog and counts the abort
                // exactly once (an inline stats bump would double-count
                // when the watchdog later reaped the orphaned entry).
                self->abort_relay(hp_id);
                return;
            }

            auto relay_client = std::make_shared<blind_relay::BlindRelayClient>(channel);
            // SecretStream rejects writes until its header exchange completes.
            relay_duplex->on_connect(
                [weak = std::weak_ptr<blind_relay::BlindRelayClient>(relay_client)]() {
                    if (auto client = weak.lock()) client->open();
                });

            // server-8 — register the watchdog's teardown now that the
            // chain exists. client->destroy() drops the stored pair
            // request (whose success lambda captures the chain's
            // shared_ptrs — the ref cycle that otherwise keeps everything
            // alive forever) and duplex->destroy() tears down the relay
            // control raw stream (JS: hs.relaySocket.destroy(),
            // server.js:679-682). The chain OBJECTS are then freed when
            // `hold` — the last owner — drops with this std::function:
            // ~ServerRelayHold destroys client → mux → duplex in
            // dependency order. destroy()'s pair-error callback re-enters
            // abort_relay via the deferred path, which no-ops because the
            // entry is erased before `abort` runs.
            {
                auto hold = std::make_shared<ServerRelayHold>();
                hold->duplex = relay_duplex;
                hold->mux    = relay_mux;
                hold->client = relay_client;
                auto rit = self->relay_pending_.find(hp_id);
                if (rit != self->relay_pending_.end()) {
                    rit->second.abort = [hold]() {
                        if (hold->client) hold->client->destroy();
                        if (hold->duplex) hold->duplex->destroy(0);
                    };
                }
            }

            // Pair through the relay
            // JS: server.js:649 — hs.relayClient.pair(isInitiator, token, hs.rawStream)
            //
            // Liveness: same hazard as the outer connect — pair waits on
            // an async exchange with the relay node. Recheck `weak_alive`
            // before touching `self->...`.
            relay_client->pair(
                relay_is_initiator, relay_tok, relay_local_udx_id,
                [self, dht_ptr, weak_alive, hp_id, relay_raw, relay_duplex, relay_mux, relay_client,
                 relay_hs_tx, relay_hs_rx, relay_hs_hash, relay_hs_rpk,
                 relay_local_udx_id, relay_remote_udx_id](uint32_t remote_id) {
                    auto alive = weak_alive.lock();
                    if (!alive || !*alive) return;
                    if (self->closed_) return;

                    DHT_LOG("  [server] Relay pairing succeeded! remote_id=%u\n", remote_id);

                    // server-8 — JS: server.js:652, clearRelayTimeout(hs)
                    // FIRST on 'data'. Erasing drops the watchdog timer and
                    // the abort fn's chain refs; the chain stays alive via
                    // this lambda's captures and is handed to the upgrade
                    // context's ServerRelayHold below.
                    self->relay_pending_.erase(hp_id);

                    if (dht_ptr) dht_ptr->relay_stats().successes++;

                    // Wire our rawStream through the relay
                    // JS: server.js:664-668
                    if (!relay_duplex || !relay_duplex->raw_stream()) return;
                    auto* rrs = relay_duplex->raw_stream();
                    auto* relay_addr = reinterpret_cast<const struct sockaddr_in*>(
                        &rrs->remote_addr);
                    udx_socket_t* relay_socket = rrs->socket;

                    if (relay_raw) {
                        udx_stream_connect(relay_raw, relay_socket, remote_id,
                                           reinterpret_cast<const struct sockaddr*>(relay_addr));
                    }

                    // Detach the rawStream from the stored session BEFORE
                    // clear_session(): ~ServerConnection unconditionally
                    // udx_stream_destroy()s conn.raw_stream — which is the
                    // exact stream we are about to emit to the caller.
                    // Without this the caller receives a destroyed stream
                    // ("connected" but no data ever flows). Also drop the
                    // firewall ctx + pending-punch entry, as on_socket()
                    // does, so later packets can't re-enter server maps
                    // for a session that no longer exists.
                    {
                        auto cit = self->connections_.find(hp_id);
                        if (cit != self->connections_.end() && cit->second &&
                            cit->second->raw_stream == relay_raw) {
                            cit->second->raw_stream = nullptr;
                        }
                    }
                    if (relay_raw) {
                        self->pending_punch_streams_.erase(relay_raw->local_id);
                        if (relay_raw->data) {
                            delete static_cast<RawStreamCtx*>(relay_raw->data);
                            relay_raw->data = nullptr;
                        }
                    }

                    // JS PR #266 — DO NOT clear the session here. The relay
                    // connection is emitted, but the holepunch must keep running
                    // so a later direct nudge from the client can migrate this
                    // live stream onto the direct path. JS keeps the handshake
                    // state alive via `_clearLater`; our session timer already
                    // re-arms to the punch_clear_wait backstop while a relay is
                    // engaged, so the session (and puncher) is GC'd there — the
                    // 2dfa977 semantics are preserved, we only stop the EARLY
                    // clear. The emitted stream was already detached from the
                    // session (raw_stream = nullptr above), so the backstop's
                    // ~ServerConnection never touches it.

                    // Emit connection
                    // JS: server.js:670-672
                    char host[INET_ADDRSTRLEN];
                    uv_ip4_name(relay_addr, host, sizeof(host));
                    auto peer_addr = compact::Ipv4Address::from_string(
                        host, ntohs(relay_addr->sin_port));

                    if (self->on_connection_ ||
                        !self->connection_listeners_.empty()) {
                        ConnectionInfo info;
                        info.tx_key = relay_hs_tx;
                        info.rx_key = relay_hs_rx;
                        info.handshake_hash = relay_hs_hash;
                        info.remote_public_key = relay_hs_rpk;
                        info.peer_address = peer_addr;
                        info.remote_udx_id = relay_remote_udx_id;
                        info.local_udx_id = relay_local_udx_id;
                        info.is_initiator = false;
                        info.raw_stream = relay_raw;
                        info.udx_socket = relay_socket;

                        // Build the upgrade context that owns the relay control
                        // connection (hazard 2) and will migrate this stream when
                        // the client's direct nudge fires the Duplex firewall tap.
                        if (relay_raw) {
                            auto hold = std::make_shared<ServerRelayHold>();
                            hold->duplex = relay_duplex;
                            hold->mux    = relay_mux;
                            hold->client = relay_client;
                            relay_upgrade::RelayOwner owner;
                            owner.refs = hold;
                            owner.close = [hold]() {
                                if (hold->duplex) hold->duplex->end();
                            };
                            owner.destroy = [hold]() {
                                if (hold->duplex) hold->duplex->destroy(0);
                            };
                            auto upgrade =
                                std::make_shared<relay_upgrade::UpgradeContext>(
                                    relay_raw, relay_remote_udx_id, relay_socket);
                            upgrade->set_relay_owner(std::move(owner));
                            info.upgrade = upgrade;
                            // Also store on the kept-alive session so the
                            // puncher's on_connect migrates THIS stream
                            // instead of emitting a second connection.
                            auto cit2 = self->connections_.find(hp_id);
                            if (cit2 != self->connections_.end() && cit2->second) {
                                cit2->second->upgrade = upgrade;
                                // This is an adoption path too: the client's
                                // direct nudge fires the Duplex firewall tap
                                // with the PUNCH socket (udx finds the stream
                                // through its global table), and changeRemote
                                // binds this live stream to it. The session —
                                // sole owner of that socket — is reaped by the
                                // punch_clear_wait backstop, so the upgrade
                                // must hold it, exactly like the punched
                                // client path (connect.cpp:928). Pinned for
                                // the relayed stream's whole life even if no
                                // punch ever lands: one socket per relayed
                                // session, in exchange for never closing one
                                // under a migrated stream.
                                upgrade->set_socket_keepalive(
                                    cit2->second->punch_socket);
                            }
                        }
                        self->emit_connection(info);
                    }
                },
                [self, weak_alive, hp_id](int err) {
                    auto alive = weak_alive.lock();
                    if (!alive || !*alive) return;
                    if (self->closed_) return;
                    DHT_LOG("  [server] Relay pairing failed: %d\n", err);
                    // server-8 — JS: .on('error', onabort) (server.js:650).
                    // onabort destroys the relay chain but does NOT clear
                    // the session — the holepunch runs in parallel and may
                    // still win (the session GC backstop reaps hs later).
                    // This frame is inside a BlindRelayClient callback, so
                    // destroying the chain here would free the client
                    // mid-callback: re-arm the watchdog to 0ms and let
                    // abort_relay run in a clean timer frame. abort_relay
                    // counts the abort (no inline stats — destroy()'s
                    // DESTROYED error re-enters here and would double it).
                    auto rit = self->relay_pending_.find(hp_id);
                    if (rit != self->relay_pending_.end() && rit->second.timer) {
                        rit->second.timer->start([self, hp_id]() {
                            if (!self->closed_) self->abort_relay(hp_id);
                        }, 0);
                    }
                });
            relay_duplex->start();
        });
    }

    // JS: server.js:430-432 — if server has public addr, skip Holepuncher.
    // Response already omitted holepunch info → client connects directly.
    // We still store the connection for rawStream firewall detection.
    if (has_remote_addr) {
        DHT_LOG("  [server] We have public addr, skipping holepuncher (client connects directly)\n");
    }

    // Store connection for holepunch phase
    conn_ptr->created_at = uv_now(socket_.loop());
    connections_[hp_id] = std::move(conn_ptr);
    handshake_dedup_[noise_key] = hp_id;

    // Register rawStream for firewall detection — must happen HERE (at
    // handshake time), not in on_peer_holepunch, so that LAN connections
    // (which skip holepunch entirely) still trigger on_raw_stream_firewall.
    if (connections_[hp_id]->raw_stream) {
        pending_punch_streams_[connections_[hp_id]->local_udx_id] = hp_id;
    }

    // Rounds and NAT sampling start only now that the session is reachable
    // from `connections_` — discover's on_done and the pool's on_request
    // both look it up by id.
    start_punch_socket(hp_id);

    // Per-session timeout (RAII) — JS: server.js:445-462 (_clearLater + _clear)
    auto session_timer = std::make_unique<async_utils::UvTimer>(socket_.loop());
    session_timer->start([this, hp_id]() {
        if (closed_) return;
        // Finding #1: a blind-relay pairing runs findPeer + handshake +
        // pair on the relay node, which routinely exceeds handshake_clear_wait
        // (10s). If this timer fires mid-pairing it would clear_session →
        // ~ServerConnection destroys the raw_stream the pending relay
        // callback still holds (relay_raw) → UAF / emit-of-destroyed-stream.
        // Defer to the relay backstop; the relay success/fail callback owns
        // the clear in that case (JS decouples _clear from rawStream
        // destruction for the same reason). By punch_clear_wait the relay's
        // own bounded timeouts (findPeer + RELAY_TIMEOUT) have resolved, so
        // the deferred clear is a no-op on success and a clean destroy on
        // fail. This changes only WHEN the clear runs, never WHO destroys.
        if (session_relay_engaged(hp_id)) {
            auto tit = session_timers_.find(hp_id);
            if (tit != session_timers_.end()) {
                tit->second->start([this, hp_id]() {
                    if (!closed_) clear_session(hp_id);
                }, punch_clear_wait);
            }
            return;
        }
        clear_session(hp_id);
    }, handshake_clear_wait);
    session_timers_[hp_id] = std::move(session_timer);

    DHT_LOG( "  [server] Handshake complete (id=%d), waiting for holepunch\n", hp_id);
}

void Server::remember_completed_handshake(
    const std::string& noise_key,
    const server_connection::ServerConnection& conn) {
    const auto now = uv_now(socket_.loop());
    completed_handshakes_.gc(now, handshake_clear_wait);
    completed_handshakes_.put(noise_key, {conn.reply_noise, conn.punch_socket}, now);
}

// ---------------------------------------------------------------------------
// start_punch_socket — inbound rounds + NAT sampling for the punch socket
//
// JS: holepuncher.js:14-21 — the Holepuncher acquires a pool socket and
//     immediately `nat.autoSample()`s it; server.js:508-511 shows the rounds
//     arriving on that same socket (`req.socket === p.socket`).
// ---------------------------------------------------------------------------

void Server::start_punch_socket(uint32_t hp_id) {
    auto it = connections_.find(hp_id);
    if (it == connections_.end() || !it->second || !it->second->punch_socket) {
        return;
    }
    auto& conn = *it->second;
    auto& pool = *conn.punch_socket;

    // Probe echo. JS holepuncher.js:118-128 — the non-initiator answers every
    // inbound 1-byte probe from the socket it arrived on, from the moment the
    // puncher's socket exists (handshake time), never marking itself
    // connected. Same policy as the main socket's listener installed in
    // listen(); without it the client's fast-open and post-round-1 probes die
    // here and the punch can only complete via the client's own UDX SYN.
    //
    // weak, not shared: on_probe_ is owned BY the PoolSocket, so a strong
    // capture would be a cycle that never frees the session's socket.
    pool.on_holepunch_probe(
        [weak_pool = std::weak_ptr<holepunch::PoolSocket>(conn.punch_socket)](
            const compact::Ipv4Address& from) {
            if (auto p = weak_pool.lock(); p && !p->is_closing()) {
                p->send_probe(from);
            }
        });

    // Inbound PEER_HOLEPUNCH rounds. The relay observed our handshake reply
    // leaving this socket, so it forwards the client's rounds here.
    //
    // This consumer also owns the session's `p.nat.add(req.to, req.from)`
    // (JS server.js:508-511): it is the only place that knows the round
    // arrived on `p.socket`, and it can run the add in JS's order — after
    // the payload decrypts and after the error!=NONE abort. PoolSocket
    // deliberately does not sample inbound requests itself.
    //
    // The sentinel, not `this`, decides liveness: a punch socket can outlive
    // its Server once the adopted stream holds a reference to it (Task 5).
    auto weak_alive = std::weak_ptr<bool>(alive_);
    pool.on_request([this, weak_alive, hp_id](const messages::Request& req,
                                              const compact::Ipv4Address& from) {
        if (auto a = weak_alive.lock(); !a || !*a) return;
        if (closed_) return;
        // Gate before any state change (JS router.js:206-222 + server.js:487).
        if (req.internal || req.command != messages::CMD_PEER_HOLEPUNCH) return;
        if (!req.value.has_value() || !req.target.has_value()) return;
        // One Router can front several Servers (HyperDHT keeps a vector of
        // them, dht.hpp:1003). A round for another key's target never belongs
        // to this session.
        if (*req.target != target_) return;
        auto hp_msg = holepunch::decode_holepunch_msg(req.value->data(),
                                                      req.value->size());
        if (hp_msg.mode != peer_connect::MODE_FROM_RELAY ||
            !hp_msg.peer_address.has_value()) return;
        auto* live = session(hp_id);
        if (!live || live->id < 0 || !live->secure ||
            hp_msg.id != static_cast<uint32_t>(live->id)) return;

        // JS server.js:491-511, in order: decrypt → `if (error !== NONE)
        // return this._abort(h)` → `if (req.socket === p.socket)
        // p.nat.add(req.to, req.from)`. The sample is the one piece of
        // session state a round mutates ahead of the analyzer, so it sits
        // behind the same authentication as everything else. (The round is
        // decrypted again downstream; SecurePayload::decrypt is stateless
        // and this is one XSalsa pass over ~50 bytes.)
        auto plain = live->secure->decrypt(hp_msg.payload.data(),
                                           hp_msg.payload.size());
        if (!plain) return;
        auto remote = holepunch::decode_holepunch_payload(plain->data(),
                                                          plain->size());
        if (remote.error == peer_connect::ERROR_NONE && live->punch_socket) {
            live->punch_socket->nat_sampler().add(req.to.addr, from);
        }

        DHT_LOG("  [server] Round on punch socket (id=%u) from %s:%u\n",
                hp_msg.id, from.host_string().c_str(), from.port);

        // Answer on the socket the round arrived on (JS router.js:233
        // `{ socket: reply.socket }`). Re-uses the Router's FROM_SERVER
        // wrapping so both arrival paths encode identically.
        router_.handle_peer_holepunch(
            req,
            [this, hp_id](const messages::Response& resp) {
                auto* c = session(hp_id);
                socket_.udp_send(messages::encode_response(resp),
                                 resp.from.addr, c ? punch_egress(*c) : nullptr);
            },
            [this, hp_id](const messages::Request& relay_req,
                          udx_socket_t* via) {
                auto* c = session(hp_id);
                socket_.udp_send(messages::encode_request(relay_req),
                                 relay_req.to.addr,
                                 via ? via : (c ? punch_egress(*c) : nullptr));
            });
    });

    // JS holepuncher.js:20 `this.nat.autoSample()` — until it concludes,
    // `analyze()` blocks every round (server.js:519).
    holepunch::discover_pool_addresses(
        pool, socket_.table(), conn.handshake_relay_addr,
        [this, weak_alive, hp_id](bool ok) {
            if (auto a = weak_alive.lock(); !a || !*a) return;
            if (closed_) return;
            DHT_LOG("  [server] Punch-socket sampling done (id=%u, ok=%d)\n",
                    hp_id, ok ? 1 : 0);
            on_punch_sampling_done(hp_id);
        });
}

// Release the rounds parked while the punch socket was sampling. Fires
// even when sampling failed (ok=false): JS resolves `nat.analyzing` either
// way and lets the round see FIREWALL_UNKNOWN, which punch() then rejects.
void Server::on_punch_sampling_done(uint32_t hp_id) {
    auto it = connections_.find(hp_id);
    if (it == connections_.end() || !it->second) return;
    it->second->punch_sampling_done = true;

    auto parked = std::move(it->second->parked_rounds);
    it->second->parked_rounds.clear();
    for (auto& r : parked) {
        // Each round can clear_session() (abort / veto / punch failure), so
        // re-check liveness instead of hoisting the lookup.
        if (closed_ || connections_.find(hp_id) == connections_.end()) return;
        on_peer_holepunch(r.value, r.peer_address, r.from_address,
                          r.to_address, std::move(r.reply_fn));
    }
}

// ---------------------------------------------------------------------------
// on_peer_holepunch — handle incoming holepunch rounds
//
// JS: .analysis/js/hyperdht/lib/server.js:483-600 (_onpeerholepunch)
//     .analysis/js/hyperdht/lib/server.js:602-623 (_abort — error path)
//
// C++ diffs from JS:
//   - Connections lookup is `connections_[hp_msg.id]` (a map) vs JS
//     `_holepunches[id]` (sparse array reused on null slots).
//   - We instantiate `Holepuncher` lazily on first round here, JS does
//     it inside `_addHandshake` (server.js:436).
//   - A2-A7 (2026-04-14): NAT sampling, stability analysis, fast-mode
//     ping, NAT freeze, random throttle, puncher→onsocket wiring now
//     implemented to match JS server.js:483-600.
// ---------------------------------------------------------------------------

void Server::on_peer_holepunch(const std::vector<uint8_t>& value,
                                const compact::Ipv4Address& peer_address,
                                const compact::Ipv4Address& from_address,
                                const compact::Ipv4Address& to_address,
                                router::HolepunchReplyFn reply_fn) {
    if (closed_) return;

    // Decode the outer message to get the holepunch ID
    auto hp_msg = holepunch::decode_holepunch_msg(value.data(), value.size());
    DHT_LOG("  [server] on_peer_holepunch: id=%u, payload=%zu bytes, from=%s:%u\n",
            hp_msg.id, hp_msg.payload.size(),
            from_address.host_string().c_str(), from_address.port);

    // Find the connection by holepunch ID
    auto it = connections_.find(hp_msg.id);
    if (it == connections_.end()) {
        DHT_LOG("  [server] on_peer_holepunch: unknown session id=%u\n", hp_msg.id);
        return;  // Unknown session
    }

    auto& conn = *it->second;

    // JS server.js:491-493 — `const remotePayload = h.payload.decrypt(...)
    // if (!remotePayload) return null`, BEFORE nat.add / freeze / round.
    // Authenticates the round: without this an unauthenticated datagram
    // could freeze our NAT classification or park rounds. handle_holepunch()
    // below re-decrypts authoritatively; SecurePayload::decrypt is stateless,
    // so this costs one XSalsa pass and changes nothing.
    auto plain = conn.secure
        ? conn.secure->decrypt(hp_msg.payload.data(), hp_msg.payload.size())
        : std::nullopt;
    if (!plain) {
        DHT_LOG("  [server] on_peer_holepunch: payload did not decrypt (id=%u)\n",
                hp_msg.id);
        return;
    }
    auto remote_error =
        holepunch::decode_holepunch_payload(plain->data(), plain->size()).error;

    // JS server.js:518-519 — `let stable = await p.analyze(false)`, which
    // first awaits `nat.analyzing`, the puncher's autoSample campaign
    // (holepuncher.js:20, 85-86). Our equivalent campaign is
    // discover_pool_addresses; until it resolves the session sampler says
    // UNKNOWN and the answer we would send is a lie the client acts on.
    // Park the round; on_punch_sampling_done drains in arrival order.
    if (conn.punch_socket && !conn.punch_sampling_done) {
        constexpr size_t MAX_PARKED_ROUNDS = 8;
        if (conn.parked_rounds.size() >= MAX_PARKED_ROUNDS) {
            conn.parked_rounds.erase(conn.parked_rounds.begin());
        }
        conn.parked_rounds.push_back({value, peer_address, from_address,
                                      to_address, std::move(reply_fn)});
        DHT_LOG("  [server] Round parked until sampling settles (id=%u, %zu queued)\n",
                hp_msg.id, conn.parked_rounds.size());
        return;
    }

    // JS parity — server.js:509-584 order:
    //   1. nat.add(req.to, req.from)        ← feed sampler from request
    //   2. await nat.analyze(false/true)    ← settled above by the deferral
    //   3. if (firewall !== UNKNOWN) nat.freeze()   ← lock classification
    //   4. build reply using p.nat.firewall  ← uses post-add, post-freeze value
    //
    // Previous implementation ran steps 3/4 AFTER reply_fn, which left a
    // tiny window where the reply carried our *pre-add* firewall. Matches
    // JS exactly now.

    // The session's NAT view is the punch socket's when it has one — JS
    // reads `p.nat` throughout, never the DHT's own sampler.
    auto& sampler = conn.punch_socket ? conn.punch_socket->nat_sampler()
                                      : socket_.nat_sampler();

    // A2: feed NAT sampler from the holepunch request.
    //
    // JS server.js:508-511 — `if (req.socket === p.socket) p.nat.add(req.to,
    // req.from)`: ONLY rounds that landed on the session's own socket are
    // sampled, and only past the error!=NONE abort (server.js:499-504).
    // With a punch socket that socket's consumer already did this add
    // (start_punch_socket), and a round that came in on the main socket must
    // not feed it — same gate, expressed by arrival path. Without one the
    // main socket IS the session's socket, so we add here.
    //
    // The first arg is the address the client targeted us at (= our public
    // address as the client sees us). The second is the UDP source — the
    // relaying DHT node — used by the sampler as its dedup key, so the
    // three holepunch relays count as three independent observations.
    //
    // History: this once passed `peer_address` for BOTH arguments, which
    // poisoned the NAT sampler with every connecting client's IP and made
    // the server announce arbitrary client addresses as its own (-5 on
    // every off-LAN client).
    if (!conn.punch_socket && remote_error == peer_connect::ERROR_NONE) {
        sampler.add(to_address, from_address);
    }

    // A5: NAT freeze — once we have a firm classification, lock it so
    // late samples cannot contradict what the reply is about to say.
    if (sampler.firewall() != peer_connect::FIREWALL_UNKNOWN) {
        sampler.freeze();
    }

    // Capture NAT state AFTER add/freeze — this is what the reply
    // advertises (JS server.js:590: `firewall: p.nat.firewall`).
    auto our_fw = sampler.firewall();
    auto our_addrs = sampler.addresses();

    // Check if the request came from one of our relay nodes.
    // JS: server.js:495 — `this._announcer.isRelay(req.from)`, i.e. the
    // UDP source of the request, NOT the client's address. This gates
    // holepunch token issuance (handle_holepunch only returns our token
    // when is_server_relay): comparing against the client meant the token
    // was never issued, every client round 1 came back tokenless
    // ("inconclusive") and burned 1-2.5s on the round-1 retry.
    //
    // The set searched is the announcer's multi-generation gate (JS
    // announcer.js:38-42), NOT relays(): the client is relaying through a node
    // named in the record IT holds, which may be a cycle or two behind the
    // list we advertise right now.
    bool is_relay = announcer_ && announcer_->is_relay(from_address);
    DHT_LOG("  [server] holepunch from=%s:%u is_relay=%d\n",
            from_address.host_string().c_str(), from_address.port,
            is_relay ? 1 : 0);
    if (!is_relay) {
        // One-glance field check: a gate miss now also depends on WHICH
        // socket the round arrived on — the relay's source address as
        // observed by the punch socket must still match the announcer's
        // multi-generation set.
        DHT_LOG("  [server] is_relay MISS: no token for id=%u (arrived on %s socket)\n",
                hp_msg.id, conn.punch_socket ? "punch" : "main");
    }

    // JS parity (server.js:553-574): rate-limit concurrent/too-frequent
    // random-NAT punches at the DHT level. `PunchStats::can_random_punch()`
    // returns false when we are over `random_punch_limit` concurrent random
    // punches OR within `random_punch_interval` (20s) of the last one. The
    // result is passed into handle_holepunch, which swaps the normal
    // PEER_HOLEPUNCH response for `error = TRY_LATER` when appropriate.
    bool random_throttled = false;
    if (dht_) {
        uint64_t now = uv_now(socket_.loop());
        random_throttled = !dht_->punch_stats().can_random_punch(now);
    }

    // Process the holepunch
    auto reply = server_connection::handle_holepunch(
        conn, value, peer_address, our_fw, our_addrs, is_relay,
        random_throttled);

    // Undecodable / undecryptable round — nothing to say (JS returns null).
    if (reply.value.empty()) {
        return;
    }

    // server-2 — JS: server.js:586-599. The reply built above is NOT sent
    // yet: JS commits the PEER_HOLEPUNCH response only at the very END,
    // after the holepunch veto (server.js:544-546) and after p.punch()
    // reported that punching STARTED (server.js:576-578). Both failure
    // paths answer with an encrypted ERROR_ABORTED (_abort) instead. The
    // NAT state inside `reply.value` was captured above (post add/freeze,
    // pre punch) exactly like JS — only the send moves.

    // Fast mode! JS: server.js:528-537 — runs on EVERY round, BEFORE the
    // remoteHolepunching gate, so it fires on round 1 while the client is
    // still `punching=false`. If we are port-consistent and the client has
    // already opened a session to us (its remoteAddress echo matches one
    // of our sampled addresses), fire a quick probe back at the
    // relay-observed source. The client's round-1 TTL fast-open primed its
    // NAT for exactly this packet — on well-behaved NATs the punch
    // completes here, ~1 RTT after handshake, without a round 2.
    if (!disable_fast_mode_ping &&
        (our_fw == peer_connect::FIREWALL_CONSISTENT ||
         our_fw == peer_connect::FIREWALL_OPEN) &&
        reply.remote_address.has_value() &&
        has_same_addr(our_addrs, *reply.remote_address)) {
        DHT_LOG("  [server] Fast-mode ping to %s:%u (peer_address, %s socket)\n",
                peer_address.host_string().c_str(), peer_address.port,
                conn.punch_socket ? "punch" : "main");
        // JS `p.ping(peerAddress)` → `holepunch(this._holder.socket, ...)`
        // (holepuncher.js:77) — the probe must leave the punch socket or the
        // client sees it as coming from an address it never opened toward.
        if (conn.punch_socket) {
            conn.punch_socket->send_probe(peer_address);
        } else {
            socket_.send_probe(peer_address);
        }
    }

    if (reply.should_punch) {
        DHT_LOG("  [server] Client punching (id=%d, fw=%u, %zu addrs)\n",
                hp_msg.id, reply.remote_firewall,
                reply.remote_addresses.size());
        // Diagnostic: the SAME client punch socket as seen by two observers —
        // the relay that forwarded this round (`peer_address`, a fresh
        // third-party observation) versus what the client itself advertises
        // (its own NAT sampling, gossiped in `remote_addresses`). On an
        // endpoint-INdependent (cone) NAT these agree. A persistent
        // disagreement is endpoint-DEPENDENT mapping, i.e. a symmetric NAT
        // that our CONSISTENT classification would be wrong about — and the
        // server then probes a port the client's router never opened for us.
        // This is the one number that distinguishes "client misclassified its
        // NAT" from "the probes are being dropped in flight"; without it both
        // look identical from here.
        for (size_t i = 0; i < reply.remote_addresses.size(); i++) {
            DHT_LOG("  [server]   observers: relay=%s:%u advertised[%zu]=%s:%u%s\n",
                    peer_address.host_string().c_str(), peer_address.port,
                    i, reply.remote_addresses[i].host_string().c_str(),
                    reply.remote_addresses[i].port,
                    (peer_address.port == reply.remote_addresses[i].port &&
                     peer_address.host == reply.remote_addresses[i].host)
                        ? "  [AGREE]" : "  [DISAGREE]");
        }

        // A6: Random punch throttle
        // Enforcement happens inside handle_holepunch (returns
        // `reply.try_later = true` when `random_throttled` fires).
        // The branch below will be short-circuited by the earlier guard
        // (reply.should_punch is cleared in the throttled path).
        bool is_random = (reply.remote_firewall >= peer_connect::FIREWALL_RANDOM) ||
                         (our_fw >= peer_connect::FIREWALL_RANDOM);
        if (is_random) {
            DHT_LOG("  [server] Random NAT detected (remote=%u, local=%u)\n",
                    reply.remote_firewall, our_fw);
        }

        // JS: server.js:544-546 — holepunch veto callback.
        // server-2: `if (!this.holepunch(...)) return this._abort(h)` —
        // the client must see an encrypted ABORTED, not the positive
        // reply (which would leave it hanging waiting for a punch that
        // never starts). Build the abort BEFORE clear_session destroys
        // conn.secure.
        if (holepunch_cb_) {
            // JS passes `p.nat.addresses` (server.js:570) — the session's
            // sampler, already captured in our_addrs.
            if (!holepunch_cb_(reply.remote_firewall, our_fw,
                               reply.remote_addresses, our_addrs)) {
                DHT_LOG("  [server] Holepunch vetoed by callback\n");
                auto abort_value =
                    server_connection::encode_abort_reply(conn, peer_address);
                reply_fn(std::move(abort_value), punch_egress(conn));
                clear_session(hp_msg.id);
                return;
            }
        }

        // JS: server.js:548-551 — clearTimeout(h.prepunching). The 10s
        // handshake timer only bounds how long a session may sit idle
        // BEFORE punching starts. Previously it kept running and
        // clear_session() destroyed the puncher + rawStream mid-punch at
        // t=10s, so every remote punch that needed more than ~10s from
        // HANDSHAKE (not from punch start) failed with -5 on the client.
        // Re-arm to punch_clear_wait instead of erasing (see server.hpp).
        {
            auto tit = session_timers_.find(hp_msg.id);
            if (tit != session_timers_.end()) {
                uint32_t timer_hp_id = hp_msg.id;
                tit->second->start([this, timer_hp_id]() {
                    if (!closed_) clear_session(timer_hp_id);
                }, punch_clear_wait);
            }
        }

        if (!conn.puncher) {
            // JS: hs.puncher = new Holepuncher(dht, ...) — wired to dht._socketPool
            // (birthday sockets for RANDOM+CONSISTENT) and dht._randomPunches
            // (throttle). Without the pool, a RANDOM-local server could never
            // punch a CONSISTENT client (the symmetric-CGNAT-server case).
            conn.puncher = std::make_shared<holepunch::Holepuncher>(
                socket_.loop(), false,
                dht_ ? dht_->socket_pool() : nullptr,
                dht_ ? &dht_->punch_stats() : nullptr);
            auto weak = std::weak_ptr<bool>(alive_);  // H10: sentinel
            uint32_t probe_id = hp_msg.id;
            conn.puncher->set_send_fn([weak, this, probe_id](
                                          const compact::Ipv4Address& addr) {
                if (auto a = weak.lock(); !a || !*a) return;
                if (closed_) return;
                // JS holepuncher.js:77 — probes leave `this._holder.socket`,
                // the session's own socket. Looked up per send: the session
                // (and its socket) can die while the punch schedule runs.
                auto* live = session(probe_id);
                if (live && live->punch_socket &&
                    !live->punch_socket->is_closing()) {
                    live->punch_socket->send_probe(addr);
                    return;
                }
                socket_.send_probe(addr);
            });
            conn.puncher->set_local_firewall(our_fw);

            // A7: Wire puncher→onsocket so probe success triggers connection.
            // JS: server.js:438 — `hs.puncher.onconnect = hs.onsocket`
            // Must clean up session from all maps BEFORE calling on_socket,
            // matching the on_raw_stream_firewall path (line 1062-1073).
            uint32_t session_id = hp_msg.id;
            conn.puncher->on_connect([this, session_id](const holepunch::HolepunchResult& hp) {
                if (closed_) return;
                auto it = connections_.find(session_id);
                if (it == connections_.end()) return;

                // Take ownership and clean up before calling on_socket
                auto conn_ptr = std::move(it->second);
                for (auto dit = handshake_dedup_.begin(); dit != handshake_dedup_.end(); ++dit) {
                    if (dit->second == session_id) {
                        remember_completed_handshake(dit->first, *conn_ptr);
                        handshake_dedup_.erase(dit);
                        break;
                    }
                }
                if (conn_ptr->raw_stream) {
                    pending_punch_streams_.erase(conn_ptr->raw_stream->local_id);
                }
                session_timers_.erase(session_id);
                connections_.erase(it);

                DHT_LOG("  [server] Puncher detected connection from %s:%u\n",
                        hp.address.host_string().c_str(), hp.address.port);

                // JS PR #266: the connection was already emitted over the
                // blind relay. Migrate that live stream onto the direct path
                // instead of emitting a second connection (onsocket branch
                // on rawStream.connected — server.js:305-342).
                if (conn_ptr->upgrade) {
                    struct sockaddr_in da{};
                    da.sin_family = AF_INET;
                    uv_ip4_addr(hp.address.host_string().c_str(),
                                hp.address.port, &da);
                    udx_socket_t* direct =
                        hp.socket ? hp.socket : socket_.socket_handle();
                    // Same rule as on_socket below: the winning holder's
                    // socket is owned by the puncher we are about to drop
                    // (connect.cpp:928 does this on the client side).
                    // Ignored when the firewall tap already migrated this
                    // stream onto the punch socket — set_socket_keepalive
                    // refuses to replace a pin after the one-shot upgrade
                    // (relay_upgrade.hpp).
                    if (hp.socket_keepalive) {
                        conn_ptr->upgrade->set_socket_keepalive(
                            hp.socket_keepalive);
                    }
                    conn_ptr->upgrade->on_socket(
                        direct, reinterpret_cast<const struct sockaddr*>(&da));
                    return;
                }
                // Session kept alive past emit but the stream is gone
                // (detached at relay emit, no upgrade) — nothing to emit.
                if (!conn_ptr->raw_stream) return;

                on_socket(*conn_ptr, hp.address, hp.socket,
                          hp.socket_keepalive);
            });

            // Wire puncher→abort so a FAILED punch clears its session,
            // bounding the dead-session pileup that hits
            // MAX_PENDING_HANDSHAKES (256) during a symmetric-CGNAT
            // reconnect storm (the original 2dfa977 motivation).
            //
            // BUT the clear must not be immediate. JS onabort
            // (server.js:401-412) never erases the session directly: it
            // destroys the raw stream and the session is GC'd via the
            // stream's close → _clearLater → handshakeClearWait (10s).
            // That 10s post-schedule window is the landing pad for a
            // client that is still punching after the server's own probe
            // schedule ended (CGNAT clients retry rounds late; findPeer
            // alone can take 20s+). Clearing at +1ms starved those late
            // rounds — on_peer_holepunch drops unknown sessions silently
            // — so a symmetric-CGNAT client could only connect after a
            // fresh handshake cycle (regression 2dfa977, fixed here).
            //
            // JS also skips the teardown entirely while a relay is
            // engaged (hs.relayToken !== null): the blind-relay pairing
            // may still complete after the puncher gives up. Mirror that
            // with the relay_token check; the punch_clear_wait (45s)
            // backstop timer still owns that case.
            //
            // Reentrancy: on_abort fires from inside Holepuncher::destroy()
            // (driven by the punch timer). Clearing the session here would
            // erase the ServerConnection that owns this puncher, destroying
            // it inside its own callback (UAF). Defer via the session
            // timer — the same proven-safe path the timeout already uses.
            conn.puncher->on_abort([this, session_id]() {
                if (closed_) return;
                // Relay pairing in flight — leave the session to the relay
                // completion / 45s backstop (JS: relayToken gate).
                if (session_relay_engaged(session_id)) return;
                auto tit = session_timers_.find(session_id);
                if (tit != session_timers_.end()) {
                    tit->second->start([this, session_id]() {
                        if (!closed_) clear_session(session_id);
                    }, handshake_clear_wait);
                }
            });
        }
        conn.puncher->set_remote_firewall(reply.remote_firewall);

        // Fast-mode ping happens BEFORE this block on every round (JS
        // server.js:528-537) — see above. It pings `peer_address`, the
        // relay-observed source: for symmetric / port-incrementing CGNAT
        // (Cosmote, Vodafone GR, many mobile carriers) that IS the open
        // NAT pinhole for this round's flow, while the client-reported
        // addresses came from other relays on different flows with
        // different NAT-mapped ports and are dead from our angle.

        // Filter out port-0 addresses and set as remote targets.
        // Include peer_address (the relay-observed source) as the first
        // candidate so the puncher's continuous probes hit a known-open
        // mapping on symmetric / port-incrementing NATs.
        //
        // Mark peer_address.host as VERIFIED so the puncher probes every
        // round (10x) instead of every 4 rounds (~3x). Matches JS
        // server.js:515 — `verified: echoed ? peerAddress.host : null`.
        std::vector<compact::Ipv4Address> valid_addrs;
        valid_addrs.push_back(peer_address);
        for (const auto& addr : reply.remote_addresses) {
            if (addr.port == 0) continue;
            if (addr.host_string() == peer_address.host_string() &&
                addr.port == peer_address.port) continue;
            valid_addrs.push_back(addr);
        }
        conn.puncher->update_remote(valid_addrs, peer_address.host_string());

        // server-2 — JS: server.js:576-578 `const punching = await
        // p.punch(); if (!punching) return this._abort(h)`. punch()
        // returns false when the firewall combo is unpunchable (our own
        // NAT still UNKNOWN, RANDOM+RANDOM, a random branch without a
        // verified remote, or a throttled random punch) — answer with an
        // encrypted ABORTED instead of a positive "punching" reply.
        if (!conn.puncher->punch()) {
            DHT_LOG("  [server] punch() did not start (id=%u) — aborting\n",
                    hp_msg.id);
            auto abort_value =
                server_connection::encode_abort_reply(conn, peer_address);
            reply_fn(std::move(abort_value), punch_egress(conn));
            clear_session(hp_msg.id);
            return;
        }

        // Note: rawStream is already registered in pending_punch_streams_
        // at handshake time (line ~756). No need to register again here.
    }

    // server-2 — commit the reply only now, after the veto passed and the
    // punch (if any) has started (JS: server.js:586-599). The fast-mode
    // ping above already fired toward the client (gotcha 19b), matching
    // JS which pings at server.js:528-537 before returning the reply.
    reply_fn(std::move(reply.value), punch_egress(conn));
}

// ---------------------------------------------------------------------------
// on_socket — connection established
//
// JS: .analysis/js/hyperdht/lib/server.js:305-342 (hs.onsocket closure)
//     .analysis/js/hyperdht/lib/server.js:59-61 (onconnection emit)
//
// C++ diffs from JS:
//   - We pass the actual `udx_socket_t*` (the one that received the
//     probe) through ConnectionInfo so the caller can wire the stream
//     to that exact socket. JS passes (socket, port, host) directly.
//   - rawStream ownership is transferred via raw pointer + nulling
//     `conn.raw_stream`; JS sets `hs.rawStream = null` after connect.
// ---------------------------------------------------------------------------

void Server::on_socket(server_connection::ServerConnection& conn,
                       const compact::Ipv4Address& peer_addr,
                       udx_socket_t* udx_sock,
                       std::shared_ptr<void> keepalive) {
    if (!on_connection_ && connection_listeners_.empty()) return;

    ConnectionInfo info;
    info.tx_key = conn.tx_key;
    info.rx_key = conn.rx_key;
    info.handshake_hash = conn.handshake_hash;
    info.remote_public_key = conn.remote_public_key;
    info.peer_address = peer_addr;
    info.local_udx_id = conn.local_udx_id;
    info.is_initiator = false;
    info.udx_socket = udx_sock;
    // The emitted stream is about to be bound to `udx_sock`, and this session
    // — the only owner of the punch socket — dies as soon as we return (every
    // caller has already erased it from connections_). Hand the consumer a
    // reference so the socket outlives the stream, exactly as the client side
    // does with ConnectResult::socket_keepalive (connect.cpp:553). The
    // fallback covers the arrival-socket path: on_raw_stream_firewall passes
    // the socket the client's SYN landed on, which is this punch socket
    // whenever the punch worked, and udx routes that SYN here through its
    // udx_t-global stream table (udx.c:1474).
    info.socket_keepalive = std::move(keepalive);
    if (!info.socket_keepalive && conn.punch_socket && udx_sock &&
        udx_sock == conn.punch_socket->socket_handle()) {
        info.socket_keepalive = conn.punch_socket;
    }
    // The SYN can equally land on one of the puncher's birthday holders (a
    // RANDOM-firewall server opens 256 of them), which are owned by the
    // SocketPool and released by `conn.puncher.reset()` a few lines below —
    // under the stream we are handing over. Pin whichever pool socket it
    // actually arrived on. Must run BEFORE the puncher is dropped.
    if (!info.socket_keepalive && conn.puncher && udx_sock) {
        info.socket_keepalive = conn.puncher->pin_socket(udx_sock);
    }
    // Transfer rawStream ownership. Clean up the Server's firewall context.
    if (conn.raw_stream && conn.raw_stream->data) {
        delete static_cast<RawStreamCtx*>(conn.raw_stream->data);
        conn.raw_stream->data = nullptr;
    }
    info.raw_stream = conn.raw_stream;
    conn.raw_stream = nullptr;

    if (conn.remote_payload.udx.has_value()) {
        info.remote_udx_id = conn.remote_payload.udx->id;
    }

    // JS: server.js:336-338 — destroy puncher on connection success
    // to stop sending probes and free resources.
    if (conn.puncher) {
        conn.puncher.reset();
    }

    DHT_LOG( "  [server] Connection from %s (udx: us=%u them=%u)\n",
            to_hex(conn.remote_public_key.data(), 8).c_str(),
            info.local_udx_id, info.remote_udx_id);

    emit_connection(info);
}

// ---------------------------------------------------------------------------
// Per-session cleanup — matches JS _clear(hs, id, k)
//
// JS: .analysis/js/hyperdht/lib/server.js:450-462 (_clear)
// ---------------------------------------------------------------------------

bool Server::session_relay_engaged(uint32_t hp_id) const {
    auto it = connections_.find(hp_id);
    if (it == connections_.end() || !it->second) return false;
    const auto& tok = it->second->relay_token;
    return std::any_of(tok.begin(), tok.end(),
                       [](uint8_t b) { return b != 0; });
}

// server-8 — JS: server.js:676-684 (onabort). Tears down the blind-relay
// control chain for ONE session without clearing the session: the
// holepunch runs in parallel and may still win (gotcha 19a). Safe to run
// from inside the watchdog timer's own callback (UvTimer supports
// destruction from its own callback frame — async_utils.hpp); must NOT
// be called from inside a relay-chain callback (the deferred 0ms re-arm
// in the pair-error path exists for exactly that reason).
void Server::abort_relay(uint32_t hp_id) {
    auto it = relay_pending_.find(hp_id);
    if (it == relay_pending_.end()) return;

    // Move the entry out and erase BEFORE tearing down: the teardown
    // fires the client's pair-error callback (RelayError::DESTROYED),
    // which routes back here — the erase makes that re-entry a no-op.
    auto pending = std::move(it->second);
    relay_pending_.erase(it);

    // JS: if (!hs.relayPaired) dht.stats.relaying.aborts++ — entry
    // presence implies not paired (pairing success erases it first).
    if (dht_) dht_->relay_stats().aborts++;

    // JS: hs.relayToken = null — un-gates session_relay_engaged() so the
    // session GC timer no longer defers to a relay that is now dead.
    auto cit = connections_.find(hp_id);
    if (cit != connections_.end() && cit->second) {
        cit->second->relay_token.fill(0);
    }

    // JS: hs.relaySocket.destroy() — registered once the chain was built.
    // Absent while the connect to the relay node is still in flight; the
    // connect continuation sees the erased entry and bails. The chain
    // objects are freed when `pending.abort` (the last ServerRelayHold
    // owner) drops at end of scope, in client → mux → duplex order.
    if (pending.abort) pending.abort();
    // We intentionally skip JS's `if (hs.aborted && hs.rawStream)
    // rawStream.destroy()` — session teardown owns the rawStream here
    // (clear_session / ~ServerConnection), and the session must NOT be
    // cleared from this path.
}

void Server::clear_session(uint32_t hp_id) {
    auto it = connections_.find(hp_id);
    if (it == connections_.end()) return;

    DHT_LOG("  [server] Session cleanup id=%u\n", hp_id);

    // server-8 — a dying session takes its in-flight relay pairing with
    // it (JS reaps the chain via onabort once hs dies). No-op if the
    // pairing already succeeded or aborted.
    abort_relay(hp_id);

    // Remove dedup entry
    for (auto dit = handshake_dedup_.begin(); dit != handshake_dedup_.end(); ++dit) {
        if (dit->second == hp_id) { handshake_dedup_.erase(dit); break; }
    }
    // Remove pending_punch_streams entry for this session's rawStream.
    // Without this, each timed-out session leaks an orphaned entry.
    if (it->second && it->second->raw_stream) {
        pending_punch_streams_.erase(it->second->raw_stream->local_id);
    }
    // Erase session timer (UvTimer RAII handles stop + close).
    // Safe whether the timer fired this call or is being cancelled early.
    session_timers_.erase(hp_id);
    // Erase connection (destructor handles raw_stream cleanup)
    connections_.erase(it);
}

// ---------------------------------------------------------------------------
// rawStream firewall — client's first UDX packet arrived with real address
//
// JS: .analysis/js/hyperdht/lib/server.js:282-291 (firewall callback inside
//     createRawStream — calls hs.onsocket with socket/port/host)
// ---------------------------------------------------------------------------

void Server::on_raw_stream_firewall(udx_stream_t* stream, udx_socket_t* socket,
                                    const struct sockaddr* from) {
    if (closed_) return;

    // Find the pending punch for this stream's local_id
    auto pit = pending_punch_streams_.find(stream->local_id);
    if (pit == pending_punch_streams_.end()) return;

    auto hp_id = pit->second;
    pending_punch_streams_.erase(pit);

    auto it = connections_.find(hp_id);
    if (it == connections_.end()) return;

    // Extract the real peer address from the incoming packet
    auto* addr_in = reinterpret_cast<const struct sockaddr_in*>(from);
    char host[INET_ADDRSTRLEN];
    uv_ip4_name(addr_in, host, sizeof(host));
    auto real_addr = compact::Ipv4Address::from_string(host, ntohs(addr_in->sin_port));

    DHT_LOG("  [server] rawStream firewall: real addr %s:%u (id=%u)\n",
            host, ntohs(addr_in->sin_port), hp_id);

    // Take ownership and clean up
    auto conn_ptr = std::move(it->second);
    for (auto dit = handshake_dedup_.begin(); dit != handshake_dedup_.end(); ++dit) {
        if (dit->second == hp_id) {
            remember_completed_handshake(dit->first, *conn_ptr);
            handshake_dedup_.erase(dit);
            break;
        }
    }
    // Cancel session timer (UvTimer RAII handles stop + close)
    session_timers_.erase(hp_id);
    connections_.erase(it);

    // Connect with the REAL address and the socket that received the probe
    // JS: hs.onsocket(socket, port, host) — uses the exact socket
    on_socket(*conn_ptr, real_addr, socket);
}

// ---------------------------------------------------------------------------
// rawStream on_close — reactive session cleanup when the stream closes
// without a successful connection.
//
// JS: server.js:299-303 — `hs.rawStream.on('close', onrawstreamclose)`
//     where onrawstreamclose calls `this._clearLater(hs, id, k)`.
//
// Re-entrance safe: if clear_session already ran (timer path), it erased
// the pending_punch_streams_ entry, so this is a no-op.
// ---------------------------------------------------------------------------

void Server::on_raw_stream_close(uint32_t local_id) {
    auto pit = pending_punch_streams_.find(local_id);
    if (pit == pending_punch_streams_.end()) return;
    auto hp_id = pit->second;
    pending_punch_streams_.erase(pit);

    // Null the raw_stream pointer so ~ServerConnection doesn't call
    // udx_stream_destroy on a stream libuv is already closing.
    auto cit = connections_.find(hp_id);
    if (cit != connections_.end() && cit->second) {
        cit->second->raw_stream = nullptr;
    }

    clear_session(hp_id);
}

}  // namespace server
}  // namespace hyperdht
