// HyperDHT connect pipeline — findPeer -> handshake -> (relay | direct | LAN | holepunch).
//
// Split from src/dht.cpp. See dht.cpp for the JS flow map overview.

#include "hyperdht/dht.hpp"

#include <sodium.h>

#include <cassert>
#include <deque>
#include <cstdio>
#include <optional>
#include <utility>

#include "hyperdht/async_utils.hpp"
#include "hyperdht/blind_relay.hpp"
#include "hyperdht/debug.hpp"
#include "hyperdht/holepunch.hpp"
#include "hyperdht/peer_connect.hpp"
#include "hyperdht/protomux.hpp"
#include "hyperdht/relay_upgrade.hpp"
#include "hyperdht/secret_stream.hpp"
#include "hyperdht/udx.hpp"
#include "peer_connect_internal.hpp"

// Context stored in client rawStream->data during handshake->connection window.
// Matches JS: rawStream created at connect() time with firewall callback.
namespace hyperdht { struct ConnState; }
struct ClientRawStreamCtx {
    std::weak_ptr<bool> alive;
    std::weak_ptr<hyperdht::ConnState> state;
    void (*on_firewall)(std::shared_ptr<hyperdht::ConnState>, udx_socket_t*,
                        const struct sockaddr*) = nullptr;
};

// Firewall callback for client-side rawStream. Fires when the server's
// first UDX packet arrives with the REAL peer address.
// Matches JS: rawStream firewall -> c.onsocket(socket, port, host)
static int client_raw_stream_firewall(udx_stream_t* stream, udx_socket_t* socket,
                                       const struct sockaddr* from) {
    auto* ctx = static_cast<ClientRawStreamCtx*>(stream->data);
    if (ctx && !ctx->alive.expired() && ctx->on_firewall) {
        if (auto state = ctx->state.lock()) {
            ctx->on_firewall(std::move(state), socket, from);
        }
    }
    return 0;
}

namespace hyperdht {

// ---------------------------------------------------------------------------
// ConnState — shared state for the async connect pipeline.
// Extracted to namespace scope so helper functions (on_handshake_success,
// start_relay_path) can reference it. Previously nested inside do_connect.
// ---------------------------------------------------------------------------
struct ConnState {
    noise::PubKey remote_pk;
    noise::Keypair keypair;
    ConnectCallback on_done;
    compact::Ipv4Address relay_addr;  // Relay used by the winning handshake
    std::vector<compact::Ipv4Address> relays;  // All relays discovered
    peer_connect::HandshakeResult hs_result;
    std::shared_ptr<const peer_connect::HandshakeRequest> hs_request;
    std::shared_ptr<query::Query> query;
    std::weak_ptr<bool> alive;  // Sentinel — expired if HyperDHT destroyed
    rpc::RpcSocket* socket = nullptr;  // Raw pointer, guarded by alive
    HyperDHT* dht = nullptr;  // Raw pointer, guarded by alive
    bool found = false;
    uint32_t our_udx_id = 0;
    udx_stream_t* raw_stream = nullptr;  // Client rawStream (like JS)
    bool completed = false;
    bool local_open = false;  // Snapshot of the firewall advertised in our handshake.

    // connect-4 — the local LAN address list is computed ONCE per connect()
    // and reused by every relay attempt, mirroring JS's `c.requesting` latch
    // (connect.js:386) which memoizes one noisePayload for all attempts.
    // Without this, `local_addresses_now()`'s live re-enumeration would run a
    // `uv_interface_addresses()` syscall per pipelined relay attempt.
    std::optional<std::vector<compact::Ipv4Address>> lan_addresses;

    // §AUDIT-2: pipelining state (replaces relay_idx + try_relay_fn).
    // Handshakes fire as findPeer results stream in, Semaphore(2).
    int handshakes_in_flight = 0;
    int handshakes_started = 0;
    std::deque<compact::Ipv4Address> pending_relays;
    bool query_done = false;  // True after on_done fires
    bool query_seeded = false;

    // Cached early firewall event — JS: c.serverSocket / c.serverAddress.
    // If the server's first UDX packet arrives BEFORE the handshake reply,
    // cache the firewall info here and replay it after hs_result is set.
    udx_socket_t* cached_fw_socket = nullptr;
    compact::Ipv4Address cached_fw_address;
    // Keepalive for the pool socket used by the holepunch probes. Set when
    // the puncher is started so the rawStream firewall callback can pass it
    // through to socket_keepalive in ConnectResult. Without this, the pool
    // socket can be freed while the UDX stream still references it — a
    // use-after-free that Android's scudo allocator exposes (zeroed memory
    // → SIGSEGV in uv_run) but glibc hides (stale data still readable).
    udx_socket_t* pool_socket_handle = nullptr;
    std::shared_ptr<void> pool_socket_keepalive;
    // Passive wait timer (OPEN firewall path) — RAII
    std::unique_ptr<async_utils::UvTimer> passive_timer;
    // §6 ConnectOptions snapshot (copied, not referenced — opts may
    // outlive the original scope once we enter async territory).
    bool fast_open = true;
    bool local_connection = true;
    std::vector<compact::Ipv4Address> relay_addresses;
    // connect-3 — JS: c.reusableSocket = !!opts.reusableSocket (connect.js:67).
    bool reusable_socket = false;
    // connect-7 — JS: opts.holepunch client veto (connect.js:296-307).
    ConnectOptions::HolepunchVetoFn holepunch_veto;

    // Phase E: blind-relay config (from ConnectOptions)
    std::optional<noise::PubKey> relay_through;
    std::array<uint8_t, 32> relay_token{};
    uint64_t relay_keep_alive = 5000;

    // Phase E: relay connection state — RAII struct that guarantees
    // correct teardown order regardless of destruction path.
    struct RelayState {
        bool paired = false;
        // Terminal: relay pairing has reached a final state (paired OR
        // failed/aborted/timed-out). Until then the relay is "in flight" and
        // an error completion from a sibling path (holepunch fail, passive
        // timeout) must hold off — the relay is a valid fallback that may
        // still complete. JS: maybeDestroyEncryptedSocket checks c.relaySocket
        // (connect.js:721) which is non-null until onabort nulls it.
        bool terminal = false;
        std::unique_ptr<async_utils::UvTimer> timeout;
        // Connection resources in dependency order (destroyed bottom-up):
        std::unique_ptr<blind_relay::BlindRelayClient> client;
        std::unique_ptr<protomux::Mux> mux;
        std::unique_ptr<secret_stream::SecretStreamDuplex> duplex;
        udx_stream_t* raw_stream = nullptr;  // owned by duplex

        ~RelayState() {
            client.reset();
            mux.reset();
            duplex.reset();
            raw_stream = nullptr;
            timeout.reset();  // UvTimer RAII handles stop + close
        }
    };
    std::unique_ptr<RelayState> relay;

    // Relay→direct upgrade (JS PR #266). Created when the connection is emitted
    // over the relay; a subsequent punch success migrates the SAME live stream
    // onto the direct path via this context's on_socket(). Held here so the
    // holepunch callback can reach it, AND handed to the consumer (via
    // ConnectResult::upgrade) so the emitted Duplex keeps it alive.
    std::shared_ptr<relay_upgrade::UpgradeContext> upgrade;

    ~ConnState() {
        // Clean up rawStream if not transferred to ConnectResult.
        // Context is freed by the stream's on_finalize callback (RAII).
        //
        // Finding J: this runs from inside a `uv_close` callback whenever the
        // last ConnState reference is dropped by the destruction of the
        // handshake continuation lambdas (RpcSocket::destroy_request). If a
        // teardown of this stream is already in flight, a second
        // udx_stream_destroy() aborts the process — see destroy_stream_once().
        udx::destroy_stream_once(raw_stream);
        raw_stream = nullptr;
        // Relay cleanup is handled by RelayState's destructor
        relay.reset();
    }

    void complete(int err, const ConnectResult& result = {}) {
        if (completed) return;  // Prevent double invocation (firewall + holepunch race)
        completed = true;
        if (passive_timer) passive_timer->stop();

        // JS connect.js:464-468 — prefer the server's hints, then discovery replies.
        if (err == 0 && dht) {
            const auto& advertised = hs_result.remote_payload.relay_addresses;
            dht->cache_relay_addresses(remote_pk, advertised.empty() ? relays : advertised);
        }

        // §AUDIT-6: store route after successful connect.
        // JS: connect.js:473-474 — gated on BOTH sides opting in:
        // `if (c.reusableSocket && payload.udx.reusableSocket)` →
        // socketPool.routes.add(remotePublicKey, rawStream)
        if (err == 0 && reusable_socket &&
            hs_result.remote_payload.udx.has_value() &&
            hs_result.remote_payload.udx->reusable_socket &&
            dht && dht->socket_pool() &&
            result.udx_socket != nullptr) {
            dht->socket_pool()->add_route(
                remote_pk, result.udx_socket, result.peer_address, result.raw_stream);
        }

        auto cb = std::move(on_done);
        on_done = nullptr;
        if (cb) cb(err, result);
    }

    // JS: maybeDestroyEncryptedSocket (connect.js:718-725). An error
    // completion (holepunch failed, no addresses, passive-wait timeout) must
    // NOT tear the connection down while a relay pairing is still in flight —
    // relayThrough is a fallback path and may still complete. Mirrors JS's
    // early-return when c.relaySocket is set. The relay's own terminal-failure
    // paths re-invoke this so the caller's callback still fires if BOTH paths
    // fail (matching JS onabort → maybeDestroyEncryptedSocket).
    bool relay_in_flight() const {
        return relay && !relay->terminal;
    }
    // True while holepunch_connect is running (JS: c.puncher && !destroyed).
    bool holepunch_in_flight = false;
    std::function<void()> cancel_holepunch;
    void complete_error(int err) {
        if (completed) return;
        if (relay_in_flight()) return;    // JS: waiting for the relay
        if (holepunch_in_flight) return;  // JS: waiting for the puncher
        complete(err);
    }

    // Transfer rawStream ownership to result, cleaning up firewall ctx
    void take_raw_stream(ConnectResult& result) {
        if (raw_stream) {
            // A firewall callback may be transferring this stream itself.
            // It has its own state reference and no longer needs the context.
            udx_stream_firewall(raw_stream, nullptr);
            delete static_cast<ClientRawStreamCtx*>(std::exchange(raw_stream->data, nullptr));
            raw_stream->on_finalize = [](udx_stream_t* stream) { delete stream; };
            result.raw_stream = raw_stream;
            raw_stream = nullptr;
        }
    }
};

// Forward declarations for helper functions extracted from do_connect.
// See definitions below.
static void on_handshake_success(std::shared_ptr<ConnState> state,
                                  const peer_connect::HandshakeResult& hs,
                                  bool direct_main_route);
static void start_relay_path(std::shared_ptr<ConnState> state,
                              bool is_initiator,
                              noise::PubKey relay_pk,
                              blind_relay::Token relay_token);
// §AUDIT-2: pipelining helpers
static void fire_handshake(std::shared_ptr<ConnState> state,
                            const compact::Ipv4Address& relay_addr);
static void try_next_relay(std::shared_ptr<ConnState> state);
static void check_exhaustion(std::shared_ptr<ConnState> state);
static void start_find_peer(std::shared_ptr<ConnState> state, bool use_cached = true);
static void abort_relay_chain(const std::shared_ptr<ConnState>& state);

static void cancel_connect(const std::shared_ptr<ConnState>& state) {
    const auto alive = state->alive.lock();
    if (state->completed || !alive || !*alive) return;
    state->completed = true;

    // Tear down outside callbacks that may be using the query or relay chain.
    auto task = std::make_shared<async_utils::UvTimer>(state->socket->loop());
    task->start([state, task, alive] {
        state->passive_timer.reset();
        if (auto query = std::move(state->query)) query->destroy();
        if (*alive) {
            abort_relay_chain(state);
            udx::destroy_stream_once(std::exchange(state->raw_stream, nullptr));
        }
        auto done = std::move(state->on_done);
        if (done) done(ConnectError::DESTROYED, {});
    }, 0);
}

// ---------------------------------------------------------------------------
// connect-4 — local half of the noisePayload, shared by EVERY handshake
// attempt. JS computes ONE payload for all relay attempts including the
// cached-route path (connect.js:386-411): firewall = OPEN iff
// remoteAddress() is stable, addresses4 = public + validated LAN,
// relayThrough if configured.
// ---------------------------------------------------------------------------
struct LocalHandshakeInfo {
    uint32_t firewall = peer_connect::FIREWALL_UNKNOWN;
    std::vector<compact::Ipv4Address> addresses4;
    std::optional<peer_connect::RelayThroughInfo> relay_through;
};

static LocalHandshakeInfo build_local_handshake_info(
        const std::shared_ptr<ConnState>& state) {
    LocalHandshakeInfo info;

    // JS: connect.js:388-394 — addr = dht.remoteAddress(); firewall =
    // addr ? OPEN : UNKNOWN; addresses4 = [addr, ...localAddrs].
    const auto& sampler = state->socket->nat_sampler();
    if (!sampler.host().empty() &&
        sampler.port() != 0 &&
        !state->socket->is_firewalled() &&
        sampler.port() == state->socket->port()) {
        info.firewall = peer_connect::FIREWALL_OPEN;
        info.addresses4.push_back(compact::Ipv4Address::from_string(
            sampler.host(), sampler.port()));
    }

    // LAN addresses (§6 local_connection support). Enumerated LIVE rather
    // than read from the bind-time snapshot, which went stale the moment an
    // interface changed and cost same-LAN peers the LAN path entirely
    // (Finding I). Memoized on ConnState so all attempts of one connect()
    // share a single enumeration — see the field comment for the JS parallel.
    if (state->local_connection) {
        if (!state->lan_addresses.has_value()) {
            state->lan_addresses = state->dht->local_addresses_now();
        }
        for (const auto& la : *state->lan_addresses) {
            info.addresses4.push_back(la);
        }
    }

    // Build relayThrough for the Noise payload (Phase E)
    if (state->relay_through.has_value()) {
        peer_connect::RelayThroughInfo rt;
        rt.version = 1;
        rt.public_key = *state->relay_through;
        rt.token = state->relay_token;
        info.relay_through = rt;
    }

    return info;
}

static auto prepare_handshake(std::shared_ptr<ConnState> state) {
    if (!state->hs_request) {
        auto info = build_local_handshake_info(state);
        state->local_open = info.firewall == peer_connect::FIREWALL_OPEN;
        // JS memoizes the complete Noise request, so every route shares a session.
        state->hs_request = peer_connect::prepare_handshake(
            state->keypair, state->remote_pk, state->our_udx_id,
            state->reusable_socket, info.firewall, info.addresses4, info.relay_through);
    }
    return state->hs_request;
}

// ---------------------------------------------------------------------------
// §AUDIT-2: fire_handshake — start a single PEER_HANDSHAKE through a relay.
// Called as findPeer results stream in, including the cached-only pass.
// JS: connect.js:355-368 (connectThroughNode inside for-await).
// ---------------------------------------------------------------------------
static void fire_handshake(std::shared_ptr<ConnState> state,
                            const compact::Ipv4Address& relay_addr) {
    if (state->completed || state->alive.expired()) return;
    state->handshakes_in_flight++;
    state->handshakes_started++;

    DHT_LOG("  [connect] fire_handshake via %s:%u (%d in flight)\n",
            relay_addr.host_string().c_str(), relay_addr.port,
            state->handshakes_in_flight);

    peer_connect::peer_handshake(*state->socket, relay_addr,
        prepare_handshake(state),
        [state, relay_addr](const peer_connect::HandshakeResult& hs) {
            state->handshakes_in_flight--;
            if (state->completed) return;  // First-success or destruction guard
            // If a sibling handshake already won, drop ours silently.
            // The pool socket from this contestant will be torn down when
            // PunchState would've been built — but we never start a punch
            // here, so no NAT mapping is created. JS parity: the sibling
            // connectThroughNode promises also "win" but their c.connect
            // is already set so nothing meaningful happens past handshake.
            if (state->hs_result.success) {
                try_next_relay(state);  // bails immediately on the new guard
                return;
            }
            if (state->alive.expired()) {
                try_next_relay(state);
                return;
            }
            // connect-8 — JS connect.js:425-436: a Noise-authenticated
            // reply carrying version!=1 / error!=NONE / missing udx is
            // TERMINAL (maybeDestroyEncryptedSocket) — fail the whole
            // connect, do NOT try other relays. Pre-decode garbage
            // (router.js:63-71 BAD_HANDSHAKE_REPLY) stays per-attempt
            // and falls through to try_next_relay below.
            // complete_error, not complete: mirrors maybeDestroy's
            // relay/puncher holdoff. Both are always idle at this point
            // today, but if the pipeline ever starts a speculative relay
            // before the handshake settles, this must not kill it.
            if (hs.terminal) {
                state->complete_error(ConnectError::SERVER_ERROR);
                return;
            }
            if (!hs.success) {
                try_next_relay(state);
                return;
            }
            state->relay_addr = relay_addr;
            state->hs_result = hs;
            // Stop the findPeer query — no more contestants needed.
            // JS connect.js:354 break-out equivalent.
            if (state->query) state->query.reset();
            state->pending_relays.clear();
            on_handshake_success(state, hs, !hs.server_address.has_value());
        });
}

// ---------------------------------------------------------------------------
// §AUDIT-2: check_exhaustion — single shared helper for detecting all
// relays exhausted. Called from both try_next_relay and on_done to avoid
// a termination gap between the two call sites.
// ---------------------------------------------------------------------------
static void check_exhaustion(std::shared_ptr<ConnState> state) {
    if (state->completed) return;
    if (state->handshakes_in_flight > 0) return;  // Still in progress
    if (!state->pending_relays.empty()) return;    // More to try
    if (!state->query_done) return;                // Query still running
    if (state->hs_result.success) return;          // Already succeeded
    if (state->query_seeded) {
        DHT_LOG("  [connect] cached findPeer exhausted, starting normal discovery\n");
        start_find_peer(state, false);
        return;
    }
    state->complete(ConnectError::PEER_CONNECTION_FAILED);
}

// ---------------------------------------------------------------------------
// §AUDIT-2: try_next_relay — drain pending relay queue, Semaphore(2).
// Called when a handshake fails and there are relays waiting.
// ---------------------------------------------------------------------------
static void try_next_relay(std::shared_ptr<ConnState> state) {
    if (state->completed) return;
    // JS connect.js:354 — stop dispatching once a handshake has already
    // produced a connect context. Each extra handshake spawns its own
    // PoolSocket with a fresh NAT mapping, and on carrier-grade NATs
    // those sibling mappings starve the one the server is trying to
    // punch back to. Match JS: one handshake wins, the rest are
    // abandoned (and the in-flight ones become silent no-ops via
    // hs_result.success guards in on_handshake_success).
    if (state->hs_result.success) return;
    while (!state->pending_relays.empty() &&
           state->handshakes_in_flight < 2) {
        auto addr = state->pending_relays.front();
        state->pending_relays.pop_front();
        fire_handshake(state, addr);
    }
    check_exhaustion(state);
}

// ---------------------------------------------------------------------------
// §AUDIT-2: start_find_peer — initiate the Kademlia findPeer query.
// Extracted so the route-shortcut failure path can fall through to it.
// ---------------------------------------------------------------------------
static void start_find_peer(std::shared_ptr<ConnState> state, bool use_cached) {
    auto alive = state->alive.lock();
    if (state->completed || !alive || !*alive) return;
    std::vector<dht_ops::SeedNode> seeds;
    if (use_cached) {
        auto hints = state->relay_addresses;
        if (hints.empty()) hints = state->dht->get_cached_relay_addresses(state->remote_pk);
        for (const auto& addr : hints)
            seeds.push_back({rpc::compute_peer_id(addr), addr});
        // JS connect.js:327-333: a persistent node prefers its own live forward.
        if (state->dht->is_persistent()) {
            const auto target = dht_ops::hash_public_key(state->remote_pk.data(), state->remote_pk.size());
            auto* forward = state->dht->router().get(target);
            if (forward && forward->relay) {
                seeds.clear();
                const auto addr = *forward->relay;
                seeds.push_back({rpc::compute_peer_id(addr), addr});
            }
        }
    }
    const bool seeded = !seeds.empty();
    state->query_seeded = seeded;
    state->query_done = false;
    if (seeded) DHT_LOG("  [connect] findPeer cached pass: %zu hints (retries=1, onlyClosestNodes=1)\n", seeds.size());
    else DHT_LOG("  [connect] findPeer normal pass (retries=3)\n");

    auto q = dht_ops::find_peer(*state->socket,
        state->remote_pk.data(), state->remote_pk.size(),
        // on_reply: fire handshake as results stream in (pipelining)
        [state](const query::QueryReply& reply) {
            if (state->completed) return;
            // JS connect.js:354 — break out of the for-await loop once
            // c.connect is set (a handshake has produced its session
            // context). We mirror that by short-circuiting on
            // hs_result.success: one handshake wins, no new contestants
            // get scheduled. Critical on CGNAT — multiple contestants
            // mean multiple PoolSockets with different external NAT
            // mappings, none of which match what the server's puncher
            // probes back to.
            if (state->hs_result.success) {
                if (state->query) state->query.reset();
                return;
            }
            if (!reply.value.has_value() || reply.value->empty()) return;
            state->found = true;
            state->relays.push_back(reply.from_addr);
            if (state->handshakes_in_flight < 2) {
                fire_handshake(state, reply.from_addr);
            } else {
                state->pending_relays.push_back(reply.from_addr);
            }
        },
        // on_done: handle "nothing found" or let check_exhaustion detect
        // all-failed. Both try_next_relay and on_done call check_exhaustion
        // to prevent termination gaps regardless of interleaving.
        [state](int /*error*/, const std::vector<query::QueryReply>&) {
            state->query.reset();
            state->query_done = true;
            if (state->completed) return;
            if (!state->query_seeded && !state->found && state->handshakes_started == 0) {
                state->complete(ConnectError::PEER_NOT_FOUND);
                return;
            }
            check_exhaustion(state);
        }, &seeds, /*retries=*/seeded ? 1 : 3, /*only_closest_nodes=*/seeded);
    // A filtered seed can finish synchronously and start the fallback inside start().
    if (!state->completed && !state->query_done && state->query_seeded == seeded)
        state->query = std::move(q);
}

// ---------------------------------------------------------------------------
// do_connect — entry point for HyperDHT::connect().
//
// Orchestrates: route shortcut -> cached-only findPeer -> normal fallback ->
// peer_handshake (Semaphore(2)) -> on_handshake_success.
// ---------------------------------------------------------------------------
void HyperDHT::do_connect(const noise::PubKey& remote_pk,
                           const noise::Keypair& keypair,
                           const ConnectOptions& opts,
                           ConnectCallback on_done, ConnectCancel* cancel) {


    auto state = std::make_shared<ConnState>();
    state->remote_pk = remote_pk;
    state->keypair = keypair;
    state->on_done = std::move(on_done);
    state->alive = alive_;
    state->socket = socket_.get();
    state->dht = this;
    state->fast_open = opts.fast_open;
    state->local_connection = opts.local_connection;
    state->relay_addresses = opts.relay_addresses;
    state->relay_keep_alive = opts.relay_keep_alive;
    // connect-3 — JS connect.js:67: c.reusableSocket = !!opts.reusableSocket.
    state->reusable_socket = opts.reusable_socket;
    // connect-7 — JS opts.holepunch veto, threaded into the punch path.
    state->holepunch_veto = opts.holepunch_veto;

    // JS parity (connect.js:842-848): delegate to the ConnectOptions
    // helper which mirrors `selectRelay()` — function form wins, then
    // array (random pick), then literal.
    state->relay_through = opts.select_relay_through();

    // Generate relay token if relay_through is set
    // JS: connect.js:88 — relayToken: relayThrough ? relay.token() : null
    if (state->relay_through.has_value()) {
        auto zero_check = std::array<uint8_t, 32>{};
        if (opts.relay_token == zero_check) {
            state->relay_token = blind_relay::generate_token();
        } else {
            state->relay_token = opts.relay_token;
        }
    }

    // Generate random UDX stream ID
    randombytes_buf(&state->our_udx_id, sizeof(state->our_udx_id));

    // Create rawStream BEFORE the handshake — matching JS connect.js:73.
    // JS creates the rawStream with a firewall callback at the start of
    // the connect flow, not after the handshake reply. This is critical:
    // when the server has a public IP, it sends UDX data to us immediately
    // after processing the handshake. If the rawStream doesn't exist yet,
    // we miss the server's first packet and fall through to holepunch.
    {
        auto* raw = new udx_stream_t;
        auto* raw_ctx = new ClientRawStreamCtx{state->alive, state};
        raw_ctx->on_firewall = [](
            std::shared_ptr<ConnState> st, udx_socket_t* sock,
            const struct sockaddr* from) {
            if (st->completed) return;

            // Phase E: Skip relay traffic — don't treat relay packets as
            // a direct connection. JS: connect.js:124-126
            //   if (c.relaySocket && isRelay(c.relaySocket, socket, port, host))
            //     return false
            if (st->relay && st->relay->raw_stream &&
                st->relay->raw_stream->socket == sock) {
                auto* relay_addr = reinterpret_cast<const struct sockaddr_in*>(
                    &st->relay->raw_stream->remote_addr);
                auto* from_addr = reinterpret_cast<const struct sockaddr_in*>(from);
                if (relay_addr->sin_port == from_addr->sin_port &&
                    relay_addr->sin_addr.s_addr == from_addr->sin_addr.s_addr) {
                    DHT_LOG("  [connect] rawStream firewall: relay traffic, ignoring\n");
                    return;  // Relay traffic — let blind-relay handle it
                }
            }

            // Can't fill keys yet — handshake hasn't completed.
            // Store the firewall info and let the handshake callback
            // check for it. This is a simplified path — the full
            // result will be built when hs_result is available.
            if (!st->hs_result.success) {
                // Handshake not done yet — can't build ConnectResult.
                // Cache the firewall event; the handshake callback will
                // replay it. JS: c.serverSocket = socket; c.serverAddress = {port, host}
                auto* addr_in = reinterpret_cast<const struct sockaddr_in*>(from);
                char host_buf[INET_ADDRSTRLEN];
                uv_ip4_name(addr_in, host_buf, sizeof(host_buf));
                st->cached_fw_socket = sock;
                st->cached_fw_address = compact::Ipv4Address::from_string(
                    host_buf, ntohs(addr_in->sin_port));
                DHT_LOG("  [connect] rawStream firewall cached (handshake pending): %s:%u\n",
                        host_buf, ntohs(addr_in->sin_port));
                return;
            }

            auto* addr_in = reinterpret_cast<const struct sockaddr_in*>(from);
            char host[INET_ADDRSTRLEN];
            uv_ip4_name(addr_in, host, sizeof(host));
            auto real_addr = compact::Ipv4Address::from_string(
                host, ntohs(addr_in->sin_port));

            DHT_LOG("  [connect] rawStream firewall: %s:%u\n",
                    host, ntohs(addr_in->sin_port));

            ConnectResult result;
            result.success = true;
            result.tx_key = st->hs_result.tx_key;
            result.rx_key = st->hs_result.rx_key;
            result.handshake_hash = st->hs_result.handshake_hash;
            result.remote_public_key = st->hs_result.remote_public_key;
            result.peer_address = real_addr;
            result.udx_socket = sock;
            if (sock == st->pool_socket_handle)
                result.socket_keepalive = st->pool_socket_keepalive;
            result.local_udx_id = st->our_udx_id;
            if (st->hs_result.remote_payload.udx.has_value()) {
                result.remote_udx_id = st->hs_result.remote_payload.udx->id;
            }
            st->take_raw_stream(result);
            st->complete(0, result);
        };
        udx_stream_init(state->socket->udx_handle(), raw,
                        state->our_udx_id,
                        [](udx_stream_t*, int) {},
                        [](udx_stream_t* s) {
                            // RAII: delete context when stream closes, regardless
                            // of which callback path fires (firewall, recv, or error).
                            if (s->data) {
                                auto* ctx = static_cast<ClientRawStreamCtx*>(s->data);
                                // A pending query can keep ConnState alive past UDX finalization.
                                if (auto st = ctx->state.lock(); st && st->raw_stream == s) {
                                    st->raw_stream = nullptr;
                                    if (st->passive_timer) st->passive_timer->stop();
                                }
                                delete ctx;
                                s->data = nullptr;
                            }
                            delete s;
                        });
        raw->data = raw_ctx;
        udx_stream_firewall(raw, client_raw_stream_firewall);
        state->raw_stream = raw;
    }

    if (cancel) {
        *cancel = [weak = std::weak_ptr(state)] {
            if (const auto pending = weak.lock()) cancel_connect(pending);
        };
    }

    // §AUDIT-6: Route shortcut — try cached socket+address before findPeer.
    // JS: connect.js:177 — `const route = c.reusableSocket ?
    // _socketPool.routes.get(...) : null` (connect-3: gated on the option),
    // then retryRoute before findAndConnect.
    if (opts.reusable_socket && socket_pool_) {
        auto* route = socket_pool_->get_route(remote_pk);
        if (route) {
            DHT_LOG("  [connect] route shortcut: trying cached route\n");
            state->found = true;
            // Try handshake through cached route. Retryable failures fall through
            // to findPeer. We don't increment handshakes_in_flight because
            // this path returns early (line below) — no pipelining runs
            // concurrently. INVARIANT: the `return` below is load-bearing.
            //
            // connect-4 — JS builds ONE noisePayload for all attempts
            // including this route path (connect.js:386-411): same
            // firewall/addresses/relayThrough as fire_handshake.
            auto route_addr = route->address;
            const bool cached_main_route = route->socket == socket_->socket_handle();
            peer_connect::peer_handshake(*socket_, route_addr,
                prepare_handshake(state),
                [state, route_addr, cached_main_route](const peer_connect::HandshakeResult& hs) {
                    auto alive = state->alive.lock();
                    if (state->completed || !alive || !*alive) return;
                    if (hs.terminal) {
                        state->complete_error(ConnectError::SERVER_ERROR);
                        return;
                    }
                    if (hs.success) {
                        state->relay_addr = route_addr;
                        state->hs_result = hs;
                        on_handshake_success(state, hs, cached_main_route);
                        return;
                    }
                    // Route failed — fall through to findPeer
                    DHT_LOG("  [connect] route shortcut failed, starting findPeer\n");
                    start_find_peer(state);
                });
            return;  // Route attempt in progress — findPeer deferred
        }
    }

    // Step 1: findPeer with pipelining — handshakes fire as results
    // stream in. JS: connect.js:350-362 (for-await + Semaphore(2)).
    start_find_peer(state);
}

// ---------------------------------------------------------------------------
// on_handshake_success — post-handshake decision tree.
//
// Called from do_connect's peer_handshake callback after the handshake
// succeeds. Dispatches to one of the following paths:
//   1. Cached firewall replay (server sent data before handshake reply)
//   2. Blind relay (if either side has relayThrough)
//   3. Direct connect (direct handshake, OPEN firewall or no holepunch info)
//   4. Passive wait (our firewall is OPEN)
//   5. LAN shortcut (same NAT)
//   6. Holepunch
//
// Paths 2, 4, 5, 6 can run in parallel — first to complete wins via
// state->completed guard.
//
// JS: .analysis/js/hyperdht/lib/connect.js:405-503 (post-handshake block
// inside connectThroughNode)
// ---------------------------------------------------------------------------
static void on_handshake_success(std::shared_ptr<ConnState> state,
                                  const peer_connect::HandshakeResult& hs,
                                  bool direct_main_route) {
    // Replay cached firewall event if server's first packet arrived before
    // the handshake reply. JS: connect.js:493-496
    //   if (c.serverSocket) { c.onsocket(c.serverSocket, ...); return }
    if (state->cached_fw_socket && !state->completed) {
        DHT_LOG("  [connect] Replaying cached firewall event\n");
        ConnectResult result;
        result.success = true;
        result.tx_key = hs.tx_key;
        result.rx_key = hs.rx_key;
        result.handshake_hash = hs.handshake_hash;
        result.remote_public_key = hs.remote_public_key;
        result.peer_address = state->cached_fw_address;
        result.udx_socket = state->cached_fw_socket;
        if (state->cached_fw_socket == state->pool_socket_handle)
            result.socket_keepalive = state->pool_socket_keepalive;
        result.local_udx_id = state->our_udx_id;
        if (hs.remote_payload.udx.has_value()) {
            result.remote_udx_id = hs.remote_payload.udx->id;
        }
        state->take_raw_stream(result);
        state->complete(0, result);
        return;
    }

    // Log the server's handshake reply
    DHT_LOG("  [connect] Server reply: fw=%u, addrs4=%zu, hp=%s, relays=%zu, "
            "relayThrough=%s\n",
            hs.remote_payload.firewall,
            hs.remote_payload.addresses4.size(),
            hs.remote_payload.holepunch.has_value() ? "yes" : "no",
            hs.remote_payload.holepunch.has_value()
                ? hs.remote_payload.holepunch->relays.size() : 0,
            hs.remote_payload.relay_through.has_value() ? "yes" : "no");

    // Phase E: Start blind relay if either side has relayThrough.
    // JS: connect.js:489-491 — if (payload.relayThrough || c.relayThrough)
    //     relayConnection(c, c.relayThrough, payload, hs)
    // This runs in PARALLEL with holepunch (not sequential).
    // First to complete wins via state->completed.
    if (hs.remote_payload.relay_through.has_value() ||
        state->relay_through.has_value()) {
        bool is_initiator;
        noise::PubKey relay_pk;
        blind_relay::Token relay_token;

        if (hs.remote_payload.relay_through.has_value()) {
            // Server proposed relay — we're non-initiator
            is_initiator = false;
            relay_pk = hs.remote_payload.relay_through->public_key;
            relay_token = hs.remote_payload.relay_through->token;
        } else {
            // We proposed relay — we're initiator
            is_initiator = true;
            relay_pk = *state->relay_through;
            relay_token = state->relay_token;
        }
        state->relay_token = relay_token;
        start_relay_path(state, is_initiator, relay_pk, relay_token);
    }

    // JS: serverAddress = hs.peerAddress || to (router.js:76) — the relay's
    // fresh observation of the server, falling back to the request
    // destination (which IS the server when the handshake wasn't relayed).
    const compact::Ipv4Address server_addr_js =
        hs.server_address.value_or(state->relay_addr);

    // Check for direct connect (OPEN firewall).
    // connect-5 — pass the serverAddress fallback for getFirstRemoteAddress
    // semantics (connect.js:196-203,212-221).
    holepunch::HolepunchResult hp_result;
    // JS connect.js:499-501: a non-relayed handshake already reached the server.
    const bool direct_main = direct_main_route && server_addr_js == state->relay_addr;
    if (direct_main) hp_result.address = state->relay_addr;
    if (direct_main || holepunch::try_direct_connect(hs, hp_result, server_addr_js)) {
        DHT_LOG("  [connect] *** DIRECT CONNECT (%s) → %s:%u "
                "(no holepunch, no pool socket) ***\n",
                direct_main ? "main route" : "server OPEN",
                hp_result.address.host_string().c_str(), hp_result.address.port);
        ConnectResult result;
        result.success = true;
        result.tx_key = hs.tx_key;
        result.rx_key = hs.rx_key;
        result.handshake_hash = hs.handshake_hash;
        result.remote_public_key = hs.remote_public_key;
        result.peer_address = hp_result.address;
        result.udx_socket = state->socket->socket_handle();
        result.local_udx_id = state->our_udx_id;
        if (hs.remote_payload.udx.has_value()) {
            result.remote_udx_id = hs.remote_payload.udx->id;
        }
        state->take_raw_stream(result);
        state->complete(0, result);
        return;
    }

    // JS: if no holepunch info (server is OPEN or unreachable for holepunching),
    // try direct connect using addresses.
    // connect-5 — JS connect.js:196-203,212-221: the address is the first
    // NON-bogon entry of addresses4, falling back to serverAddress (the
    // relay's fresh observation). Never addresses4[0] blindly.
    if (!hs.remote_payload.holepunch.has_value() ||
        hs.remote_payload.holepunch->relays.empty()) {
        compact::Ipv4Address direct_addr = server_addr_js;
        for (const auto& a : hs.remote_payload.addresses4) {
            if (!holepunch::is_bogon(a)) { direct_addr = a; break; }
        }
        DHT_LOG("  [connect] *** NO HOLEPUNCH INFO → direct connect to %s:%u ***\n",
                direct_addr.host_string().c_str(), direct_addr.port);
        ConnectResult result;
        result.success = true;
        result.tx_key = hs.tx_key;
        result.rx_key = hs.rx_key;
        result.handshake_hash = hs.handshake_hash;
        result.remote_public_key = hs.remote_public_key;
        result.peer_address = direct_addr;
        result.udx_socket = state->socket->socket_handle();
        result.local_udx_id = state->our_udx_id;
        if (hs.remote_payload.udx.has_value()) {
            result.remote_udx_id = hs.remote_payload.udx->id;
        }
        state->take_raw_stream(result);
        state->complete(0, result);
        return;
    }

    auto& hp_info = *hs.remote_payload.holepunch;

    // Use handshake relay if in holepunch relay list. The relay we just
    // completed the handshake through is the right one for round 1/2.
    auto hp_relay = hp_info.relays[0].relay_address;
    auto hp_peer = hp_info.relays[0].peer_address;  // announce-time fallback
    for (const auto& r : hp_info.relays) {
        if (r.relay_address.host_string() == state->relay_addr.host_string() &&
            r.relay_address.port == state->relay_addr.port) {
            hp_relay = r.relay_address;
            hp_peer = r.peer_address;
            break;
        }
    }

    // Finding M — the rest of the announce record, kept as failover legs for
    // Round 1. JS picks one relay and gives up (connect.js:271 "TODO: we
    // should retry here with some of the other relays"); in the field one
    // relay behind an endpoint-dependent NAT was silent to the client while
    // its keepalives kept it healthy from the server's side, making every
    // connect fail -5 with no recovery on either end.
    //
    // Each entry keeps its OWN peer_address: `relays[i]` is a live
    // server<->relay UDP session, not merely an address, and the relay
    // forwards to whatever peerAddress the message names (router.js:214).
    auto hp_fallbacks =
        holepunch::pick_fallback_relays(hp_info.relays, hp_relay);
    // JS: c.connect.serverAddress = hs.peerAddress || to (router.js:46-78).
    // Prefer the relay's *fresh* observation of the server's reply address
    // over the *stale* announce-time `relays[i].peer_address`. Fresh is
    // critical: JS server's fast-mode punch (server.js:530-538) only fires
    // when the client's Round 1 `remoteAddress` matches one of the server's
    // currently sampled NAT addresses. Announce-time addresses on CGNAT are
    // typically stale by the time anyone connects.
    if (hs.server_address.has_value()) {
        hp_peer = *hs.server_address;
    }

    auto fw = state->socket->nat_sampler().firewall();
    auto addrs = state->socket->nat_sampler().addresses();

    // JS uses the OPEN status sent in the handshake, not the NAT classifier.
    // Wait passively for the server to probe us
    // (via rawStream firewall callback). 10s timeout.
    // JS: connect.js:228-231 — passive wait when our firewall is OPEN
    if (state->local_open) {
        DHT_LOG("  [connect] Our firewall is OPEN, waiting passively (10s)\n");
        state->passive_timer = std::make_unique<async_utils::UvTimer>(
            state->socket->loop());
        state->passive_timer->start([state]() {
            // JS connect.js:225 onabort → maybeDestroyEncryptedSocket. Hold
            // off if a relay pairing is still in flight.
            state->complete_error(ConnectError::HOLEPUNCH_TIMEOUT);
        }, 10000);
        return;
    }

    // --- §6: localConnection LAN shortcut ------------------
    // connect-6 — JS: connect.js:234-251 — same-NAT shortcut, EXCLUSIVE of
    // holepunch.
    //
    // Trigger (connect.js:210,234): `c.lan && relayed &&
    // clientAddress.host === serverAddress.host` where
    //   relayed       = diffAddress(serverAddress, relayAddress)
    //   serverAddress = hs.peerAddress || to      (router.js:76)
    //   clientAddress = res.to — OUR address as the relay observed it
    //                   (router.js:77; C++ hs.client_address).
    // Same host seen by the same relay for both peers ⇒ same NAT.
    //
    // When a non-reserved server LAN address exists, JS commits EXCLUSIVELY
    // to the LAN path: ping → onsocket on success, HOLEPUNCH_ABORTED on
    // failure. The holepunch engine is NEVER started in that case.
    {
        // JS connect.js:210 — relayed = diffAddress(serverAddress, relayAddress)
        const bool relayed = server_addr_js != state->relay_addr;

        if (state->local_connection && relayed &&
            hs.client_address.host == server_addr_js.host) {
            // JS connect.js:235 — payload.addresses4.filter(onlyNonReserved)
            std::vector<compact::Ipv4Address> server_addresses;
            for (const auto& a : hs.remote_payload.addresses4) {
                if (!holepunch::is_reserved(a)) server_addresses.push_back(a);
            }

            if (!server_addresses.empty()) {
                auto my_local = holepunch::local_addresses(0);
                auto matched = holepunch::match_address(
                    my_local, server_addresses);
                auto lan_addr = matched.value_or(server_addresses[0]);

                DHT_LOG("  [connect] LAN shortcut: target %s:%u (matched=%s)\n",
                        lan_addr.host_string().c_str(), lan_addr.port,
                        matched.has_value() ? "yes" : "fallback");

                assert(state->dht && "ConnState::dht must be set");
                state->dht->ping(lan_addr,
                    [state, lan_addr](bool ok) {
                        auto alive = state->alive.lock();
                        if (state->completed || !alive || !*alive) return;
                        if (!ok) {
                            // JS connect.js:244-247 — ping failure aborts the
                            // connect (HOLEPUNCH_ABORTED); the holepunch was
                            // never started, so this is terminal (modulo the
                            // relay-in-flight holdoff in complete_error).
                            DHT_LOG("  [connect] LAN ping failed — abort\n");
                            state->complete_error(
                                ConnectError::HOLEPUNCH_TIMEOUT);
                            return;
                        }
                        DHT_LOG("  [connect] LAN ping OK — short-circuiting\n");
                        ConnectResult result;
                        result.success = true;
                        result.tx_key = state->hs_result.tx_key;
                        result.rx_key = state->hs_result.rx_key;
                        result.handshake_hash = state->hs_result.handshake_hash;
                        result.remote_public_key =
                            state->hs_result.remote_public_key;
                        result.peer_address = lan_addr;
                        result.udx_socket = state->socket->socket_handle();
                        result.local_udx_id = state->our_udx_id;
                        if (state->hs_result.remote_payload.udx.has_value()) {
                            result.remote_udx_id =
                                state->hs_result.remote_payload.udx->id;
                        }
                        state->take_raw_stream(result);
                        state->complete(0, result);
                    });
                // JS connect.js:238-250 — EXCLUSIVE: once we commit to the
                // LAN path the holepunch engine is never started.
                return;
            }
        }
    }
    // --- end §6 LAN shortcut ------------------------------

    state->holepunch_in_flight = true;
    holepunch::holepunch_connect(*state->socket, hs,
        hp_relay, hp_peer, hp_info.id, fw, addrs,
        [state](const holepunch::HolepunchResult& hp) {
            state->holepunch_in_flight = false;  // puncher reached a terminal state
            if (state->completed) {
                // JS PR #266 — the relay already won and we emitted the stream,
                // but the punch just landed. Instead of dropping it (which would
                // release the punched pool socket and starve a JS peer that
                // migrates unilaterally), migrate the SAME live stream onto the
                // direct path. on_socket() is one-shot + tolerates a since-closed
                // stream, so this is safe even if the user already tore it down.
                if (state->upgrade && hp.success && hp.socket) {
                    struct sockaddr_in da{};
                    da.sin_family = AF_INET;
                    uv_ip4_addr(hp.address.host_string().c_str(),
                                hp.address.port, &da);
                    // Take over the pool socket keepalive (doc hazard 3) so the
                    // punched socket stays pinned for the stream's life.
                    state->upgrade->set_socket_keepalive(hp.socket_keepalive);
                    state->upgrade->on_socket(
                        hp.socket, reinterpret_cast<const struct sockaddr*>(&da));
                }
                return;  // rawStream firewall / relay already connected
            }
            if (state->alive.expired() || !hp.success) {
                // JS: maybeDestroyEncryptedSocket — hold off if a relay
                // pairing is still in flight (relayThrough fallback).
                // connect-7 — a veto abort maps to JS HOLEPUNCH_ABORTED,
                // which C++ carries as HOLEPUNCH_TIMEOUT (same mapping as
                // the passive-wait timeout).
                state->complete_error(hp.aborted
                    ? ConnectError::HOLEPUNCH_TIMEOUT
                    : ConnectError::HOLEPUNCH_FAILED);
                return;
            }
            ConnectResult result;
            result.success = true;
            result.tx_key = state->hs_result.tx_key;
            result.rx_key = state->hs_result.rx_key;
            result.handshake_hash = state->hs_result.handshake_hash;
            result.remote_public_key = state->hs_result.remote_public_key;
            result.peer_address = hp.address;
            result.udx_socket = hp.socket;  // JS: ref.socket from probe
            result.socket_keepalive = hp.socket_keepalive;
            result.local_udx_id = state->our_udx_id;
            if (state->hs_result.remote_payload.udx.has_value()) {
                result.remote_udx_id = state->hs_result.remote_payload.udx->id;
            }
            state->take_raw_stream(result);
            state->complete(0, result);
        },
        state->fast_open,
        &state->pool_socket_handle,
        &state->pool_socket_keepalive,
        // JS: dht._socketPool + dht-level random-punch throttle counters.
        // Enables the RANDOM+CONSISTENT birthday-paradox strategy (256 pool
        // sockets) and serializes random punches across connections.
        state->dht ? state->dht->socket_pool() : nullptr,
        state->dht ? &state->dht->punch_stats() : nullptr,
        // connect-7 — JS opts.holepunch client veto (connect.js:296-307).
        state->holepunch_veto,
        // Finding M — beyond-JS Round-1 relay failover.
        std::move(hp_fallbacks), &state->cancel_holepunch);
}

// ---------------------------------------------------------------------------
// abort_relay_chain — JS: connect.js:787-794 (onabort).
//
// Marks the relay terminal and destroys the relay control chain.
// duplex->destroy() first so the relay control raw stream is torn down
// like JS `socket.destroy()` (a bare RelayState reset only detaches it);
// then ~RelayState resets client → mux → duplex in dependency order. The
// client's destructor drops its pending pair request WITHOUT firing
// callbacks, which breaks the pair-callback ↔ ConnState shared_ptr cycle
// that otherwise keeps the chain (and ConnState) alive forever when the
// relay never answers.
//
// Only call from a clean frame (a timer callback or the dht->connect
// continuation) — never from inside a relay-chain callback. The
// pair-error path defers here via a 0ms re-arm of the pairing watchdog.
// Destroying the watchdog UvTimer from inside its own callback is safe
// (async_utils.hpp).
// ---------------------------------------------------------------------------
static void abort_relay_chain(const std::shared_ptr<ConnState>& state) {
    if (!state->relay) return;
    state->relay->terminal = true;
    if (state->relay->duplex) state->relay->duplex->destroy(0);
    state->relay.reset();
}

// ---------------------------------------------------------------------------
// start_relay_path — blind relay connection chain.
//
// dht.connect(relay_pk) -> SecretStream -> Protomux -> BlindRelayClient ->
// pair -> wire rawStream through relay.
//
// JS: .analysis/js/hyperdht/lib/connect.js:746-795 (relayConnection function)
// ---------------------------------------------------------------------------
static void start_relay_path(std::shared_ptr<ConnState> state,
                              bool is_initiator,
                              noise::PubKey relay_pk,
                              blind_relay::Token relay_token) {
    DHT_LOG("  [connect] Starting blind relay: initiator=%d, "
            "relay_pk=%02x%02x...\n",
            is_initiator, relay_pk[0], relay_pk[1]);

    // Create relay state (RAII — destructor handles teardown)
    state->relay = std::make_unique<ConnState::RelayState>();

    if (state->dht) {
        state->dht->relay_stats().attempts++;
    }

    // 15-second timeout for relay pairing (RAII — auto-cleaned)
    // JS: connect.js:765 — c.relayTimeout = setTimeout(onabort, 15000)
    state->relay->timeout = std::make_unique<async_utils::UvTimer>(
        state->dht->loop());
    state->relay->timeout->start([state]() {
        if (!state->completed) {
            DHT_LOG("  [connect] Relay pairing timed out (15s)\n");
            if (state->dht) {
                state->dht->relay_stats().aborts++;
            }
        }
        // connect-10 — JS: onabort (connect.js:787-794) destroys
        // c.relaySocket. Destroy the chain (runs even when `completed`:
        // JS's relayTimeout also reaps the relay after a holepunch win),
        // then re-run the error path so the caller's callback fires if
        // the holepunch also failed while we were holding off.
        // JS: onabort → maybeDestroyEncryptedSocket.
        abort_relay_chain(state);
        state->complete_error(ConnectError::RELAY_FAILED);
    }, blind_relay::RELAY_TIMEOUT_MS);

    // Step 1: Connect to the relay node via normal DHT connect.
    // JS: connect.js:762 — c.relaySocket = c.dht.connect(publicKey)
    state->dht->connect(relay_pk,
        [state, is_initiator, relay_token](
            int err, const ConnectResult& relay_result) {
        // connect-10 — the watchdog fired (abort_relay_chain nulled
        // state->relay, like JS onabort nulling c.relaySocket) while this
        // connect was in flight. Drop the fresh relay connection and bail.
        if (state->completed || state->alive.expired() || !state->relay) {
            if (const auto upgrade = std::static_pointer_cast<relay_upgrade::UpgradeContext>(relay_result.upgrade)) {
                upgrade->on_stream_closed();
            }
            udx::destroy_stream_once(relay_result.raw_stream);
            return;
        }
        if (err != 0 || !relay_result.success) {
            DHT_LOG("  [connect] Relay connect to relay node failed: %d\n", err);
            if (state->dht) state->dht->relay_stats().aborts++;
            // connect-10 — JS onabort: destroy the chain (only the
            // watchdog timer exists at this point), then let the
            // (possibly held-off) error path fire.
            abort_relay_chain(state);
            state->complete_error(ConnectError::RELAY_FAILED);
            return;
        }

        DHT_LOG("  [connect] Connected to relay node, setting up Protomux\n");

        // Step 2: Create SecretStream over the relay connection.
        state->relay->raw_stream = relay_result.raw_stream;

        secret_stream::DuplexHandshake relay_hs;
        relay_hs.tx_key = relay_result.tx_key;
        relay_hs.rx_key = relay_result.rx_key;
        relay_hs.handshake_hash = relay_result.handshake_hash;
        relay_hs.remote_public_key = relay_result.remote_public_key;
        relay_hs.is_initiator = true;

        auto duplex_opts = state->dht->make_duplex_options();
        duplex_opts.keep_alive_ms = state->relay_keep_alive;

        // Connect the raw stream to the relay node's address
        if (relay_result.raw_stream) {
            struct sockaddr_in relay_addr{};
            relay_addr.sin_family = AF_INET;
            relay_addr.sin_port = htons(relay_result.peer_address.port);
            uv_ip4_addr(relay_result.peer_address.host_string().c_str(),
                        relay_result.peer_address.port,
                        &relay_addr);
            udx_stream_connect(relay_result.raw_stream,
                               relay_result.udx_socket ? relay_result.udx_socket
                                   : state->dht->socket().socket_handle(),
                               relay_result.remote_udx_id,
                               reinterpret_cast<const struct sockaddr*>(&relay_addr));
        }

        state->relay->duplex = std::make_unique<secret_stream::SecretStreamDuplex>(
            relay_result.raw_stream, relay_hs,
            state->dht->loop(), duplex_opts);

        // Step 3: Create Protomux over the SecretStream.
        state->relay->mux = std::make_unique<protomux::Mux>(
            [duplex = state->relay->duplex.get()](
                const uint8_t* data, size_t len) -> bool {
                if (!duplex) return false;
                const int err = duplex->write(data, len, nullptr);
                if (err < 0) duplex->destroy(err);
                return err >= 0;
            });

        state->relay->duplex->on_message(
            [mux = state->relay->mux.get()](
                const uint8_t* data, size_t len) {
                if (mux && !mux->is_destroyed()) {
                    mux->on_data(data, len);
                }
            });
        state->relay->duplex->on_close(
            [mux = state->relay->mux.get()](int) { mux->destroy(); });

        // Step 4: Create BlindRelayClient over the Protomux channel.
        // JS: relaySocket.publicKey is the local key of the relay dial.
        const auto& relay_dial_key = state->dht->default_keypair().public_key;
        std::vector<uint8_t> channel_id(relay_dial_key.begin(), relay_dial_key.end());
        auto* channel = state->relay->mux->create_channel(
            blind_relay::PROTOCOL_NAME, channel_id, false);
        if (!channel) {
            DHT_LOG("  [connect] Failed to create blind-relay channel\n");
            if (state->dht) state->dht->relay_stats().aborts++;
            // connect-10 — JS onabort: destroy the partial chain
            // (duplex + mux built, no client). Clean frame — we are in
            // the dht->connect continuation, not a chain callback.
            abort_relay_chain(state);
            state->complete_error(ConnectError::RELAY_FAILED);
            return;
        }

        state->relay->client = std::make_unique<blind_relay::BlindRelayClient>(channel);
        // SecretStream rejects writes until its header exchange completes.
        state->relay->duplex->on_connect([weak = std::weak_ptr<ConnState>(state)]() {
            auto st = weak.lock();
            if (st && !st->completed && !st->alive.expired() && st->relay)
                st->relay->client->open();
        });

        // Step 5: Pair our rawStream through the relay.
        // JS: c.relayClient.pair(isInitiator, token, c.rawStream)
        state->relay->client->pair(
            is_initiator, relay_token, state->our_udx_id,
            [state](uint32_t remote_id) {
                // Pair success!
                if (state->completed || state->alive.expired()) return;
                if (!state->relay) return;  // aborted (defensive — see onabort)

                DHT_LOG("  [connect] Relay pairing succeeded! remote_id=%u\n",
                        remote_id);

                // Cancel timeout (RAII handles cleanup)
                // JS: connect.js:770 — clearRelayTimeout(c) FIRST on 'data'.
                state->relay->timeout.reset();

                state->relay->paired = true;
                state->relay->terminal = true;  // relay reached a final state
                if (state->dht) state->dht->relay_stats().successes++;

                // Step 6: Wire our rawStream through the relay.
                auto* relay_raw = state->relay->raw_stream;
                if (!relay_raw || !state->raw_stream) {
                    DHT_LOG("  [connect] Relay paired but streams gone\n");
                    return;
                }

                auto* relay_addr = reinterpret_cast<const struct sockaddr_in*>(
                    &relay_raw->remote_addr);
                udx_socket_t* relay_socket = relay_raw->socket;

                udx_stream_connect(state->raw_stream, relay_socket,
                                   remote_id,
                                   reinterpret_cast<const struct sockaddr*>(relay_addr));

                ConnectResult result;
                result.success = true;
                result.tx_key = state->hs_result.tx_key;
                result.rx_key = state->hs_result.rx_key;
                result.handshake_hash = state->hs_result.handshake_hash;
                result.remote_public_key = state->hs_result.remote_public_key;

                char host[INET_ADDRSTRLEN];
                uv_ip4_name(relay_addr, host, sizeof(host));
                result.peer_address = compact::Ipv4Address::from_string(
                    host, ntohs(relay_addr->sin_port));

                result.udx_socket = relay_socket;
                result.local_udx_id = state->our_udx_id;
                if (state->hs_result.remote_payload.udx.has_value()) {
                    result.remote_udx_id =
                        state->hs_result.remote_payload.udx->id;
                }
                state->take_raw_stream(result);

                // JS PR #266 — the connection is emitted over the relay, but the
                // holepunch is still in flight. Build the upgrade context that
                // owns the relay control connection (doc hazard 2) and can later
                // migrate THIS live stream onto the direct path. Move the relay
                // state out of ConnState (which dies once the puncher resolves)
                // into the context so it survives to the upgrade window.
                if (result.raw_stream) {
                    auto upgrade = std::make_shared<relay_upgrade::UpgradeContext>(
                        result.raw_stream, result.remote_udx_id, relay_socket);
                    std::shared_ptr<ConnState::RelayState> relay_refs(
                        std::move(state->relay));
                    relay_upgrade::RelayOwner owner;
                    owner.refs = relay_refs;
                    owner.close = [relay_refs]() {
                        if (relay_refs && relay_refs->duplex)
                            relay_refs->duplex->end();  // graceful FIN to relay
                    };
                    owner.destroy = [relay_refs]() {
                        if (relay_refs && relay_refs->duplex)
                            relay_refs->duplex->destroy(0);
                    };
                    upgrade->set_relay_owner(std::move(owner));
                    upgrade->set_punch_cancel(std::move(state->cancel_holepunch));
                    result.upgrade = upgrade;   // consumer plumbs into the Duplex
                    state->upgrade = upgrade;   // holepunch callback triggers it
                }
                state->complete(0, result);
            },
            [state](int err) {
                // Pair error — relay failed, holepunch may still work
                if (state->completed) return;
                DHT_LOG("  [connect] Relay pairing failed: %d\n", err);
                if (state->dht) state->dht->relay_stats().aborts++;
                // Relay terminal — re-run the error path (holepunch may have
                // already failed and been held off). JS: relayClient 'error'
                // → onabort → maybeDestroyEncryptedSocket.
                if (state->relay) state->relay->terminal = true;
                // connect-10 — JS onabort also destroys c.relaySocket.
                // This frame is inside a BlindRelayClient callback:
                // destroying the chain here would free the client
                // mid-callback. Defer to a clean timer frame by re-arming
                // the pairing watchdog to 0ms (its 15s shot is otherwise
                // the only reaper, leaving the chain to linger).
                if (state->relay && state->relay->timeout) {
                    state->relay->timeout->start([state]() {
                        abort_relay_chain(state);
                    }, 0);
                }
                state->complete_error(ConnectError::RELAY_FAILED);
            });
        state->relay->duplex->start();
    });
}

}  // namespace hyperdht
