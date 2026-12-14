// PEER_HOLEPUNCH implementation — UDP NAT traversal driver.
// Runs the 4 strategies (consistent/random combinations), drives the
// 2-round PEER_HOLEPUNCH exchange over a DHT relay, fires UDP probes,
// and hands the resulting socket + remote address to the UDX stream.
//
// =========================================================================
// JS FLOW MAP — how this file maps to the JavaScript reference
// =========================================================================
//
// C++ function                        Line  JS file                   JS lines
// ──────────────────────────────────── ────  ────────────────────────  ────────
// SecurePayload::SecurePayload         95   secure-payload.js          6-11
// SecurePayload::encrypt              101   secure-payload.js         31-45
// SecurePayload::decrypt              116   secure-payload.js         13-29
// SecurePayload::token                133   secure-payload.js         47-51
// encode_holepunch_payload            148   messages.js              254-302
// decode_holepunch_payload            187   messages.js              254-302
// try_direct_connect                  231   connect.js               212-221
//
// Holepuncher class                   253   holepuncher.js            13-310
// Holepuncher::punch                  309   holepuncher.js           161-212
// Holepuncher::send_probe             374   holepuncher.js            77-79
// Holepuncher::open_session           382   holepuncher.js            81-83
// Holepuncher::on_message             391   holepuncher.js           124-146
// Holepuncher::consistent_probe       442   holepuncher.js           215-231
// Holepuncher::random_probes          475   holepuncher.js           234-244
// Holepuncher::analyze                535   holepuncher.js            85-93
// Holepuncher::destroy                559   holepuncher.js           297-310
// Holepuncher::open_birthday_sockets  607   holepuncher.js           271-276
// Holepuncher::keep_alive_random_nat  654   holepuncher.js           247-269
//
// PoolSocket class                    712   socket-pool.js           104-217
// PoolSocket::request                 806   (lightweight RPC sender; no JS equivalent —
//                                           JS uses dht.request({socket}) instead)
// discover_pool_addresses             927   nat.js                    25-79
//
// encode_holepunch_msg               1006   messages.js               58-120
// decode_holepunch_msg               1028   messages.js               58-120
//
// PunchState struct                  1065   connect.js                57-93
// holepunch_connect                  1156   connect.js  205-316 (holepunch fn)
//                                                       555-629 (probeRound)
//                                                       631-711 (roundPunch)
//   ├─ discover_pool_addresses       1228   nat.js                    25-79
//   ├─ Round 1 (probe exchange)      1257   connect.js               557-629
//   │  ├─ fast-open probe            1369   connect.js               557
//   │  ├─ post-Round1 probe          1403   connect.js               582-591
//   │  └─ analyze delay              1406   connect.js               607-614
//   └─ Round 2 (punch exchange)      1432   connect.js               631-711
//      ├─ NAT freeze                 1438   connect.js               634
//      ├─ send punching=true         1472   connect.js               687-699
//      └─ puncher->punch()           1542   connect.js               705
//
// local_addresses                    1579   holepuncher.js           337-354
// match_address                      1613   holepuncher.js           356-386
// =========================================================================

#include "hyperdht/holepunch.hpp"

#include "hyperdht/announcer.hpp"
#include "hyperdht/async_utils.hpp"
#include "hyperdht/debug.hpp"
#include "hyperdht/dht_messages.hpp"

#include <sodium.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <memory>

namespace hyperdht {
namespace holepunch {

using compact::State;
using compact::Uint;
using compact::Buffer;
using compact::Fixed32;
using compact::Ipv4Addr;
using compact::Ipv4Address;
using compact::Array;

namespace {
// Send a 1-byte holepunch probe (0x00) from a SPECIFIC udx socket with a TTL.
// JS: holepunch(socket, addr, lowTTL) — socket.send([0], port, host,
//     lowTTL ? HOLEPUNCH_TTL : DEFAULT_TTL) (holepuncher.js:325-327). The
//     birthday-paradox strategy relies on each of the 256 holder sockets
//     punching its OWN NAT hole, so egress MUST come from holders_[i]->socket()
//     — not one shared pool socket. libudx restores the socket's default TTL
//     after a specific-TTL send (udx.c:2084-2090), so no manual restore.
void send_probe_from_socket(udx_socket_t* socket,
                            const compact::Ipv4Address& to, int ttl) {
    if (!socket) return;
    struct SendCtx {
        udx_socket_send_t req{};
        uint8_t buf = 0x00;
    };
    auto* ctx = new SendCtx;
    ctx->req.data = ctx;
    uv_buf_t uv_buf = uv_buf_init(reinterpret_cast<char*>(&ctx->buf), 1);
    struct sockaddr_in dest{};
    uv_ip4_addr(to.host_string().c_str(), to.port, &dest);
    udx_socket_send_ttl(&ctx->req, socket, &uv_buf, 1,
                        reinterpret_cast<const struct sockaddr*>(&dest), ttl,
                        [](udx_socket_send_t* r, int) {
                            delete static_cast<SendCtx*>(r->data);
                        });
}
}  // namespace

// ---------------------------------------------------------------------------
// SecurePayload — XSalsa20-Poly1305 envelope for the holepunch payload,
// keyed by `holepunchSecret = BLAKE2b(NS_PEER_HOLEPUNCH, handshake_hash)`.
//
// JS: .analysis/js/hyperdht/lib/secure-payload.js:5-52 (HolepunchPayload)
//
// C++ diffs from JS:
//   - JS uses crypto_secretbox_open_easy with subarrays into a single
//     buffer (secure-payload.js:13-29). We allocate a fresh plaintext
//     vector to keep ownership obvious.
//   - The `token` helper hashes the host string with BLAKE2b keyed by
//     a per-instance random secret — same as JS (secure-payload.js:47-51).
// ---------------------------------------------------------------------------

SecurePayload::SecurePayload(const std::array<uint8_t, 32>& key)
    : shared_secret_(key) {
    // Generate a random local secret for token generation
    randombytes_buf(local_secret_.data(), 32);
}

SecurePayload::~SecurePayload() {
    // H28: zero secrets on destruction
    sodium_memzero(shared_secret_.data(), 32);
    sodium_memzero(local_secret_.data(), 32);
}

std::vector<uint8_t> SecurePayload::encrypt(const uint8_t* data, size_t len) {
    // Output: nonce(24) + ciphertext(len + 16)
    std::vector<uint8_t> out(24 + len + crypto_secretbox_MACBYTES);

    // Random nonce
    randombytes_buf(out.data(), 24);

    // Encrypt: crypto_secretbox_easy(cipher, msg, msg_len, nonce, key)
    crypto_secretbox_easy(out.data() + 24,
                          data, len,
                          out.data(),  // nonce
                          shared_secret_.data());
    return out;
}

std::optional<std::vector<uint8_t>> SecurePayload::decrypt(const uint8_t* data, size_t len) {
    if (len < 24 + crypto_secretbox_MACBYTES) return std::nullopt;

    const uint8_t* nonce = data;
    const uint8_t* ciphertext = data + 24;
    size_t ct_len = len - 24;

    std::vector<uint8_t> plaintext(ct_len - crypto_secretbox_MACBYTES);

    int rc = crypto_secretbox_open_easy(plaintext.data(),
                                         ciphertext, ct_len,
                                         nonce,
                                         shared_secret_.data());
    if (rc != 0) return std::nullopt;
    return plaintext;
}

std::array<uint8_t, 32> SecurePayload::token(const std::string& host) {
    std::array<uint8_t, 32> out{};
    crypto_generichash(out.data(), 32,
                       reinterpret_cast<const uint8_t*>(host.data()), host.size(),
                       local_secret_.data(), 32);
    return out;
}

// ---------------------------------------------------------------------------
// HolepunchPayload encoding — the encrypted payload exchanged inside
// PEER_HOLEPUNCH messages (firewall, addresses, tokens, punching state).
//
// JS: .analysis/js/hyperdht/lib/messages.js:254-302 (holepunchPayload codec)
// ---------------------------------------------------------------------------

std::vector<uint8_t> encode_holepunch_payload(const HolepunchPayload& p) {
    uint32_t flags = 0;
    if (p.connected) flags |= 1;
    if (p.punching) flags |= 2;
    if (!p.addresses.empty()) flags |= 4;
    if (p.remote_address.has_value()) flags |= 8;
    if (p.token.has_value()) flags |= 16;
    if (p.remote_token.has_value()) flags |= 32;

    State state;
    Uint::preencode(state, flags);
    Uint::preencode(state, p.error);
    Uint::preencode(state, p.firewall);
    Uint::preencode(state, p.round);
    if (!p.addresses.empty()) {
        Array<Ipv4Addr, Ipv4Address>::preencode(state, p.addresses);
    }
    if (p.remote_address.has_value()) Ipv4Addr::preencode(state, *p.remote_address);
    if (p.token.has_value()) Fixed32::preencode(state, *p.token);
    if (p.remote_token.has_value()) Fixed32::preencode(state, *p.remote_token);

    std::vector<uint8_t> buf(state.end);
    state.buffer = buf.data();
    state.start = 0;

    Uint::encode(state, flags);
    Uint::encode(state, p.error);
    Uint::encode(state, p.firewall);
    Uint::encode(state, p.round);
    if (!p.addresses.empty()) {
        Array<Ipv4Addr, Ipv4Address>::encode(state, p.addresses);
    }
    if (p.remote_address.has_value()) Ipv4Addr::encode(state, *p.remote_address);
    if (p.token.has_value()) Fixed32::encode(state, *p.token);
    if (p.remote_token.has_value()) Fixed32::encode(state, *p.remote_token);

    return buf;
}

HolepunchPayload decode_holepunch_payload(const uint8_t* data, size_t len) {
    State state = State::for_decode(data, len);
    HolepunchPayload p;

    uint32_t flags = static_cast<uint32_t>(Uint::decode(state));
    if (state.error) return p;

    p.connected = (flags & 1) != 0;
    p.punching = (flags & 2) != 0;
    p.error = static_cast<uint32_t>(Uint::decode(state));
    if (state.error) return p;
    p.firewall = static_cast<uint32_t>(Uint::decode(state));
    if (state.error) return p;
    if (p.firewall > 3) { state.error = true; return p; }  // M7: validate range
    p.round = static_cast<uint32_t>(Uint::decode(state));
    if (state.error) return p;

    if (flags & 4) {
        p.addresses = Array<Ipv4Addr, Ipv4Address>::decode(state);
        if (state.error) return p;
    }
    if (flags & 8) {
        p.remote_address = Ipv4Addr::decode(state);
        if (state.error) return p;
    }
    if (flags & 16) {
        p.token = Fixed32::decode(state);
        if (state.error) return p;
    }
    if (flags & 32) {
        p.remote_token = Fixed32::decode(state);
        if (state.error) return p;
    }

    return p;
}

// ---------------------------------------------------------------------------
// OPEN firewall shortcut — if the server says it's OPEN, skip holepunching
// and use the first advertised address directly.
//
// JS: .analysis/js/hyperdht/lib/connect.js:212-221 (FIREWALL.OPEN branch
//     inside holepunch())
// ---------------------------------------------------------------------------

bool try_direct_connect(const peer_connect::HandshakeResult& hs,
                        HolepunchResult& result,
                        const std::optional<compact::Ipv4Address>&
                            server_address) {
    if (!hs.success) return false;

    // If remote firewall is OPEN, we can connect directly
    if (hs.remote_payload.firewall == peer_connect::FIREWALL_OPEN) {
        // connect-5 — JS getFirstRemoteAddress (connect.js:196-203):
        // first NON-bogon entry of addresses4, else serverAddress.
        for (const auto& a : hs.remote_payload.addresses4) {
            if (is_bogon(a)) continue;
            result.success = true;
            result.address = a;
            result.firewall = peer_connect::FIREWALL_OPEN;
            return true;
        }
        if (server_address.has_value()) {
            result.success = true;
            result.address = *server_address;
            result.firewall = peer_connect::FIREWALL_OPEN;
            return true;
        }
    }

    return false;
}

// ---------------------------------------------------------------------------
// Bogon classification — port of the npm `bogon` module (mafintosh/bogon,
// used by JS connect.js via `const { isBogon, isReserved } = require('bogon')`).
// IPv4 only — our compact::Ipv4Address never carries IPv6.
// ---------------------------------------------------------------------------

static bool is_private_ip(const std::array<uint8_t, 4>& ip) {
    return
        // 10.0.0.0/8  Private-use networks
        (ip[0] == 10) ||
        // 100.64.0.0/10 Carrier-grade NAT
        (ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127) ||
        // 127.0.0.0/8 Loopback
        (ip[0] == 127) ||
        // 169.254.0.0/16 Link local
        (ip[0] == 169 && ip[1] == 254) ||
        // 172.16.0.0/12 Private-use networks
        (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) ||
        // 192.168.0.0/16 Private-use networks
        (ip[0] == 192 && ip[1] == 168);
}

bool is_reserved(const compact::Ipv4Address& addr) {
    const auto& ip = addr.host;
    return
        // 0.0.0.0/8 "This" network
        (ip[0] == 0) ||
        // 192.0.0.0/24 IETF protocol assignments
        (ip[0] == 192 && ip[1] == 0 && ip[2] == 0) ||
        // 192.0.2.0/24 TEST-NET-1
        (ip[0] == 192 && ip[1] == 0 && ip[2] == 2) ||
        // 198.18.0.0/15 Benchmark testing
        (ip[0] == 198 && (ip[1] == 18 || ip[1] == 19)) ||
        // 198.51.100.0/24 TEST-NET-2
        (ip[0] == 198 && ip[1] == 51 && ip[2] == 100) ||
        // 203.0.113.0/24 TEST-NET-3
        (ip[0] == 203 && ip[1] == 0 && ip[2] == 113) ||
        // 224.0.0.0/4 Multicast, 240.0.0.0/4 Reserved (incl. 255.255.255.255)
        (ip[0] >= 224);
}

bool is_bogon(const compact::Ipv4Address& addr) {
    return is_private_ip(addr.host) || is_reserved(addr);
}

// ---------------------------------------------------------------------------
// Holepuncher — drives the UDP probe loop once the relay-side handshake
// has agreed on firewalls and addresses. Picks one of four strategies
// based on the (local, remote) firewall combination.
//
// JS: .analysis/js/hyperdht/lib/holepuncher.js:12-323 (Holepuncher class)
//
// C++ diffs from JS:
//   - JS owns its socket via `dht._socketPool.acquire()` inside the
//     constructor (holepuncher.js:14). C++ takes the socket pool by
//     pointer and lets the caller (holepunch_connect) supply probe
//     send functions, so the puncher itself is socket-agnostic.
//   - JS coalesces OPEN into CONSISTENT (holepuncher.js:333-335). C++
//     does the same by treating any non-RANDOM firewall as consistent.
//   - All async sleeps in JS (`_sleeper.pause`) become uv_timer reschedules.
// ---------------------------------------------------------------------------

Holepuncher::Holepuncher(uv_loop_t* loop, bool is_initiator,
                         socket_pool::SocketPool* pool,
                         PunchStats* stats)
    : loop_(loop), is_initiator_(is_initiator), pool_(pool), stats_(stats) {
    punch_timer_ = new uv_timer_t;
    uv_timer_init(loop, punch_timer_);
    punch_timer_->data = this;
}

Holepuncher::~Holepuncher() {
    // M10: clear callbacks on all holders to prevent lingering SocketRefs
    // from calling back into destroyed Holepuncher during pool linger period.
    //
    // Releasing them is not optional either. Only `destroy()` used to release,
    // so every path that merely DROPS the puncher leaked its holders back to
    // nobody — and Server::on_socket takes exactly that path on every
    // successful connection (`conn.puncher.reset()`). BIRTHDAY_SOCKETS(256)
    // against MAX_POOL_SOCKETS(512) means acquire() returns nullptr forever
    // after ~2 punches: the server silently loses birthday punching for the
    // rest of the process. `release()` is idempotent (released_ guard), so
    // this is a no-op when destroy() already ran.
    for (auto* h : holders_) {
        h->on_holepunch_message = nullptr;
        h->release();
    }
    holders_.clear();
    // Same story for the process-wide random-punch throttle: a dropped
    // puncher left `stats_->random_punches` incremented, and
    // random_punch_limit is 1 — no random punch of any kind could start
    // again. Also idempotent (randomized_ guard).
    decrement_randomized();
    stop();
    if (punch_timer_ && !uv_is_closing(reinterpret_cast<uv_handle_t*>(punch_timer_))) {
        // Timer outlives us — null the back-pointer so callbacks don't dereference
        punch_timer_->data = nullptr;
        uv_close(reinterpret_cast<uv_handle_t*>(punch_timer_),
                 [](uv_handle_t* h) { delete reinterpret_cast<uv_timer_t*>(h); });
        punch_timer_ = nullptr;
    }
}

void Holepuncher::close(std::function<void()> on_closed) {
    stop();
    closing_ = true;
    if (!punch_timer_ || uv_is_closing(reinterpret_cast<uv_handle_t*>(punch_timer_))) {
        if (on_closed) on_closed();
        return;
    }

    struct CloseCtx { std::function<void()> cb; };
    auto* ctx = new CloseCtx{std::move(on_closed)};
    punch_timer_->data = ctx;

    uv_close(reinterpret_cast<uv_handle_t*>(punch_timer_), [](uv_handle_t* h) {
        auto* ctx = static_cast<CloseCtx*>(reinterpret_cast<uv_timer_t*>(h)->data);
        if (ctx) {
            if (ctx->cb) ctx->cb();
            delete ctx;
        }
        delete reinterpret_cast<uv_timer_t*>(h);
    });
    punch_timer_ = nullptr;
}

// JS: holepuncher.js:161-212 (_punch — picks strategy from firewall combo)
bool Holepuncher::punch() {
    using namespace peer_connect;

    if (connected_) return true;

    // JS: holepuncher.js:161-164 — `if (!this._punching) this._punching =
    // this._punch()`. punch() is called once per incoming punching round
    // (server.cpp on_peer_holepunch); without this guard every round
    // resets punch_round_ / the random budget, so the schedule never
    // exhausts and on_abort never fires — sessions then linger until the
    // 45s backstop instead of clearing at schedule end + grace.
    if (punching_) return true;

    // JS coerceFirewall (holepuncher.js:333-335): OPEN→CONSISTENT, everything
    // else unchanged. UNKNOWN(0) stays UNKNOWN — it matches NO punchable branch
    // (JS requires `local === CONSISTENT` in every branch, holepuncher.js:188,
    // 196, 203), so punch() returns false. The old code coerced UNKNOWN into
    // CONSISTENT and punched blindly — reachable on the server (server.cpp calls
    // punch() from our sampler classification, which is UNKNOWN until enough
    // samples land).
    auto coerce = [](uint32_t fw) {
        return fw == FIREWALL_OPEN ? FIREWALL_CONSISTENT : fw;
    };
    const uint32_t local = coerce(local_firewall_);
    const uint32_t remote = coerce(remote_firewall_);

    if (local == FIREWALL_CONSISTENT && remote == FIREWALL_CONSISTENT) {
        // CONSISTENT+CONSISTENT: 10 rounds, 1s apart. JS holepuncher.js:188 —
        // does NOT require a verified remote address.
        if (stats_) stats_->punches_consistent++;
        punching_ = true;
        punch_round_ = 0;
        consistent_probe();
        return true;
    }

    // JS holepuncher.js:194 — both random branches gate on a verified remote
    // address (and pass it to the probe strategy). Without it, we'd spray
    // unverified/stale addresses.
    const RemoteAddr* vr = verified_remote();
    if (!vr) return false;

    if (local == FIREWALL_CONSISTENT && remote >= FIREWALL_RANDOM) {
        // CONSISTENT+RANDOM: 1750 probes to random ports on the verified host.
        // JS: roundPunch rate-limits random punches
        if (stats_ && !stats_->can_random_punch(uv_now(loop_))) {
            DHT_LOG("  [hp] Random punch throttled (active=%d, limit=%d)\n",
                    stats_->random_punches, stats_->random_punch_limit);
            return false;
        }
        if (stats_) stats_->punches_random++;
        increment_randomized();
        punching_ = true;
        random_probes_left_ = RANDOM_PROBES_COUNT;
        random_probes();
        return true;
    }

    if (local >= FIREWALL_RANDOM && remote == FIREWALL_CONSISTENT) {
        // RANDOM+CONSISTENT: birthday paradox — acquire up to 256 sockets, each
        // punching its own NAT hole toward the verified remote.
        if (!pool_) return false;

        // JS: roundPunch rate-limits random punches
        if (stats_ && !stats_->can_random_punch(uv_now(loop_))) {
            DHT_LOG("  [hp] Random punch throttled (active=%d, limit=%d)\n",
                    stats_->random_punches, stats_->random_punch_limit);
            return false;
        }
        if (stats_) stats_->punches_random++;
        increment_randomized();
        punching_ = true;
        open_birthday_sockets();
        return true;
    }

    // RANDOM+RANDOM (or any UNKNOWN): impossible
    return false;
}

void Holepuncher::stop() {
    punching_ = false;
    if (punch_timer_ && !uv_is_closing(reinterpret_cast<uv_handle_t*>(punch_timer_))) {
        uv_timer_stop(punch_timer_);
    }
}

void Holepuncher::send_probe(const compact::Ipv4Address& addr) {
    if (send_fn_) {
        DHT_LOG("  [hp] Sending probe to %s:%u\n",
                addr.host_string().c_str(), addr.port);
        send_fn_(addr);
    }
}

void Holepuncher::open_session(const compact::Ipv4Address& addr) {
    if (send_ttl_fn_) {
        DHT_LOG("  [hp] openSession (TTL=5) to %s:%u\n",
                addr.host_string().c_str(), addr.port);
        send_ttl_fn_(addr, 5);  // HOLEPUNCH_TTL = 5
    }
}

// JS: holepuncher.js:124-146 (_onholepunchmessage)
void Holepuncher::on_message(const compact::Ipv4Address& from,
                             udx_socket_t* recv_socket,
                             socket_pool::SocketRef* ref) {
    DHT_LOG("  [hp] PROBE RECEIVED from %s:%u!\n",
            from.host_string().c_str(), from.port);
    if (connected_ || destroyed_) return;

    // JS: non-initiator echoes probe back, does NOT set connected
    // (holepuncher.js:125-128 — `holepunch(ref.socket, addr, false)`). The
    // echo MUST leave the SAME socket the probe arrived on, so the initiator
    // sees the reply from the address it targeted. For a birthday holder that
    // is the holder's own socket; only fall back to send_fn_ (main socket)
    // when no per-socket ref was supplied.
    if (!is_initiator_) {
        if (recv_socket) send_probe_from_socket(recv_socket, from, DEFAULT_TTL);
        else send_probe(from);
        return;
    }

    // Initiator: probe echo received → connection established
    connected_ = true;
    punching_ = false;
    if (punch_timer_ && !uv_is_closing(reinterpret_cast<uv_handle_t*>(punch_timer_))) {
        uv_timer_stop(punch_timer_);
    }

    // Release all holders except the winning one (JS: holepuncher.js:135-140)
    if (ref && !holders_.empty()) {
        for (auto* h : holders_) {
            if (h != ref) h->release();
        }
        holders_.clear();
        holders_.push_back(ref);
    }

    decrement_randomized();

    auto cb = std::move(on_connect_);
    if (cb) {
        HolepunchResult result;
        result.success = true;
        result.address = from;
        result.firewall = remote_firewall_;
        result.socket = recv_socket;  // JS: onconnect(ref.socket, port, host)
        if (ref) {
            // Birthday win: the stream will live on this holder's socket,
            // not the caller's PoolSocket. JS keeps the winning ref alive as
            // _allHolders[0] (holepuncher.js:136-142) and hands ref.socket to
            // onconnect (holepuncher.js:145). Our destroy() releases every
            // holder, so pin the winner separately: active() now, inactive()
            // when the consumer drops HolepunchResult.socket_keepalive.
            ref->active();
            result.socket_keepalive = std::shared_ptr<void>(
                ref, [](socket_pool::SocketRef* p) { p->inactive(); });
        }
        cb(result);
    }
}

// ---------------------------------------------------------------------------
// CONSISTENT+CONSISTENT: 10 rounds, 1s apart.
//
// JS: .analysis/js/hyperdht/lib/holepuncher.js:215-231 (_consistentProbe)
//
// C++ diffs: JS uses an async while-loop with await sleeper.pause(1000);
// we re-schedule the same function via uv_timer_start to drive each round.
// ---------------------------------------------------------------------------

void Holepuncher::consistent_probe() {
    if (!punching_ || connected_ || punch_round_ >= 10) {
        // JS holepuncher.js:230 calls `_autoDestroy()` once the 10×1s loop
        // finishes — that's what fires the abort callback so the caller
        // (PunchState) sees the failure. Without this, the puncher silently
        // went idle and only the 15s global cap caught it. Replicate JS.
        if (punching_ && !connected_) {
            punching_ = false;
            destroy();
        }
        return;
    }

    // JS: non-initiator waits 1s before first round (holepuncher.js:217)
    // Gives initiator's openSession time to prime NAT. The wait must not
    // consume a probe round — JS runs the full 10 tries after the sleep.
    if (!is_initiator_ && !did_initial_delay_) {
        did_initial_delay_ = true;
        uv_timer_start(punch_timer_, on_punch_timer, 1000, 0);
        return;
    }

    // JS: `while (this.punching && tries++ < 10)` — tries is incremented
    // before the probe loop, so unverified addrs ((tries & 3) === 0,
    // holepuncher.js:224) are hit on tries 4 and 8. Mirror that by
    // incrementing punch_round_ first.
    punch_round_++;

    for (const auto& ra : remote_addresses_) {
        if (!ra.verified && (punch_round_ & 3) != 0) continue;
        if (ra.addr.port == 0) continue;
        send_probe(ra.addr);
    }

    uv_timer_start(punch_timer_, on_punch_timer, 1000, 0);
}

// ---------------------------------------------------------------------------
// CONSISTENT+RANDOM: 1750 probes to random ports, 20ms apart.
//
// JS: .analysis/js/hyperdht/lib/holepuncher.js:234-244 (_randomProbes)
// ---------------------------------------------------------------------------

void Holepuncher::random_probes() {
    if (!punching_ || connected_) return;
    if (random_probes_left_ <= 0) {
        // JS holepuncher.js:243 — `_autoDestroy()` once the 1750-probe budget
        // is exhausted. Mirror so the abort callback fires (caller learns we
        // gave up); otherwise the puncher just goes idle.
        punching_ = false;
        if (!connected_) destroy();
        return;
    }

    // Send probe to a random port on the VERIFIED remote host.
    // JS holepuncher.js:199,234-238 — _randomProbes(remoteVerifiedAddress).
    auto* vr = verified_remote();
    if (!vr) {
        punching_ = false;
        return;
    }
    // Random port between 1000-65535
    uint16_t random_port = static_cast<uint16_t>(1000 + randombytes_uniform(64536));
    auto probe_addr = Ipv4Address::from_string(vr->addr.host_string(), random_port);
    send_probe(probe_addr);

    random_probes_left_--;

    // Schedule next probe in 20ms
    uv_timer_start(punch_timer_, on_punch_timer, 20, 0);
}

// ---------------------------------------------------------------------------
// NAT stability analysis (JS: analyze, _unstable, _reopen)
//
// JS: .analysis/js/hyperdht/lib/holepuncher.js:85-93 (analyze)
//     .analysis/js/hyperdht/lib/holepuncher.js:95-102 (_unstable)
//     .analysis/js/hyperdht/lib/holepuncher.js:152-160 (_reopen)
// ---------------------------------------------------------------------------

bool Holepuncher::is_unstable() const {
    // JS: _unstable() — holepuncher.js:88-93
    // Returns true if:
    //   - Both local AND remote are RANDOM
    //   - Local firewall is UNKNOWN
    using namespace peer_connect;
    if (remote_firewall_ >= FIREWALL_RANDOM && local_firewall_ >= FIREWALL_RANDOM)
        return true;
    if (local_firewall_ == FIREWALL_UNKNOWN)
        return true;
    return false;
}

void Holepuncher::increment_randomized() {
    if (!randomized_) {
        randomized_ = true;
        if (stats_) stats_->random_punches++;
    }
}

void Holepuncher::decrement_randomized() {
    if (randomized_) {
        randomized_ = false;
        if (stats_) {
            stats_->last_random_punch = uv_now(loop_);
            stats_->random_punches--;
        }
    }
}

void Holepuncher::analyze(bool allow_reopen, OnAnalyzeDone on_done) {
    // JS: analyze(allowReopen) — holepuncher.js:62-72.
    //   async analyze(allowReopen) {
    //     await this.nat.analyzing       // <- waits for sampling to finish
    //     if (this._unstable()) { ... }
    //     return true
    //   }
    //
    // C++ keeps this synchronous: the `await this.nat.analyzing` step is
    // satisfied by `discover_pool_addresses` running BEFORE run_round1
    // (which is what calls analyze()). discover_pool_addresses' callback
    // only fires when all PINGs have either responded or timed out —
    // equivalent to JS's `_resolve()` — so by the time analyze() runs,
    // the pool's NatSampler is in its final post-sampling state. Same
    // reason JS's promise can resolve with `sampled < _minSamples`: if
    // sampling didn't reach 4 successes, the firewall stays UNKNOWN, our
    // is_unstable() returns true, and analyze() reports false → the Fix-1
    // retry path or the "not stable" abort takes over.

    if (is_unstable()) {
        if (!allow_reopen || reopen_count_ >= MAX_REOPENS || is_done() || punching_) {
            if (on_done) on_done(false);
            return;
        }
        reopen_count_++;
        // Signal caller to reset and retry (JS: _reopen → _reset)
        if (on_reset_) {
            on_reset_();
        }
        if (on_done) on_done(false);
        return;
    }

    // Stable — good to proceed
    if (on_done) on_done(true);
}

// JS holepuncher.js:136-142 keeps the socket a connection landed on alive as
// `_allHolders[0]`; we hand the caller a ref instead. Goes through the pool
// rather than scanning holders_ so it also covers a retryRoute socket — the
// question being answered is "does the pool own the socket this stream was
// just bound to", and only the pool can answer it.
std::shared_ptr<void> Holepuncher::pin_socket(udx_socket_t* sock) {
    if (!sock || !pool_) return nullptr;
    auto* ref = pool_->lookup(sock);
    if (!ref || ref->is_closed()) return nullptr;
    ref->active();
    return std::shared_ptr<void>(
        ref, [](socket_pool::SocketRef* p) { p->inactive(); });
}

void Holepuncher::destroy() {
    if (destroyed_) return;
    destroyed_ = true;
    punching_ = false;

    // Clear holepunch callbacks on holders before releasing — prevents
    // lingering SocketRef from calling back into destroyed Holepuncher
    for (auto* h : holders_) {
        h->on_holepunch_message = nullptr;
        h->release();
    }
    holders_.clear();

    // Stop timer
    if (punch_timer_ && !uv_is_closing(reinterpret_cast<uv_handle_t*>(punch_timer_))) {
        uv_timer_stop(punch_timer_);
    }

    // Fire abort if not connected (JS: holepuncher.js:185-188)
    // NOTE: on_abort_ must not delete this Holepuncher synchronously.
    // The caller should use shared_ptr or deferred cleanup.
    if (!connected_) {
        decrement_randomized();
        auto cb = std::move(on_abort_);
        if (cb) cb();
    }

    // Break circular refs AFTER abort fires: these closures capture
    // PunchState shared_ptr, and PunchState owns us → cycle.
    //
    // Move them out before destroying them. One may hold the last PunchState
    // reference; releasing it deletes this Holepuncher. Clearing a member in
    // place (`on_reset_ = nullptr`) let ~Holepuncher destroy the same closure
    // a second time mid-assignment (double free, seen on real NATs). The
    // locals die at scope exit, after the last access to `this`.
    auto send_fn = std::move(send_fn_);
    auto send_ttl_fn = std::move(send_ttl_fn_);
    auto on_connect = std::move(on_connect_);
    auto on_abort = std::move(on_abort_);
    auto on_reset = std::move(on_reset_);  // holepunch_connect wires this capturing PunchState
    send_fn_ = nullptr;
    send_ttl_fn_ = nullptr;
    on_connect_ = nullptr;
    on_abort_ = nullptr;
    on_reset_ = nullptr;
}

// ---------------------------------------------------------------------------
// RANDOM+CONSISTENT: Birthday paradox — open up to 256 sockets so one of
// our random source ports collides with the remote's expected mapping.
//
// JS: .analysis/js/hyperdht/lib/holepuncher.js:271-276 (_openBirthdaySockets)
//     .analysis/js/hyperdht/lib/holepuncher.js:247-269 (_keepAliveRandomNat)
//
// C++ diffs: JS bursts all 256 acquisitions in a single while-loop and
// awaits each `holepunch(...)` send. C++ acquires one socket per timer
// tick to avoid blocking the loop, then enters the cycling phase via
// `keep_alive_random_nat`.
// ---------------------------------------------------------------------------

void Holepuncher::open_birthday_sockets() {
    if (!punching_ || is_done() || !pool_) return;

    auto* vr = verified_remote();
    if (!vr) {
        punching_ = false;
        return;
    }

    // Acquire one socket per timer tick to avoid blocking the loop
    if (holders_.size() < static_cast<size_t>(BIRTHDAY_SOCKETS)) {
        auto* ref = pool_->acquire();
        if (ref) {
            // Attach holepunch message handler to this socket
            ref->on_holepunch_message =
                [this](const uint8_t*, size_t, const compact::Ipv4Address& from,
                       socket_pool::SocketRef* r) {
                    on_message(from, r->socket(), r);
                };
            holders_.push_back(ref);

            // Send low-TTL probe from THIS new socket (JS: holepuncher.js:273-275
            // `holepunch(ref.socket, remoteAddr, HOLEPUNCH_TTL)`). Each holder
            // punches its own NAT hole — the whole point of the birthday paradox.
            // Previously this used send_ttl_fn_ which egresses from the single
            // shared pool socket → all 256 sends left one source port → no
            // birthday effect.
            send_probe_from_socket(ref->socket(), vr->addr, HOLEPUNCH_TTL);
        }
    }

    if (holders_.size() < static_cast<size_t>(BIRTHDAY_SOCKETS)) {
        // More sockets to acquire — schedule next tick
        uv_timer_start(punch_timer_, on_punch_timer, 0, 0);
    } else {
        // All sockets acquired — start keepAliveRandomNat cycling
        birthday_index_ = 0;
        low_ttl_rounds_ = 1;
        random_probes_left_ = RANDOM_PROBES_COUNT;
        // Small delay before cycling (JS: await _sleeper.pause(100))
        uv_timer_start(punch_timer_, on_punch_timer, 100, 0);
    }
}

// ---------------------------------------------------------------------------
// RANDOM+CONSISTENT: Cycle through birthday sockets sending probes.
//
// JS: .analysis/js/hyperdht/lib/holepuncher.js:247-269 (_keepAliveRandomNat)
// ---------------------------------------------------------------------------

void Holepuncher::keep_alive_random_nat() {
    if (!punching_ || is_done()) return;
    if (random_probes_left_ <= 0) {
        punching_ = false;
        if (!connected_) destroy();
        return;
    }

    auto* vr = verified_remote();
    if (!vr || holders_.empty()) {
        punching_ = false;
        return;
    }

    // Cycle through sockets (JS: holepuncher.js:254-266)
    if (birthday_index_ >= holders_.size()) {
        birthday_index_ = 0;
        if (low_ttl_rounds_ > 0) low_ttl_rounds_--;
    }

    // Send probe from the current birthday socket's OWN socket (JS:
    // holepuncher.js:264 `holepunch(this._allHolders[i++].socket, ...)`).
    auto* ref = holders_[birthday_index_++];
    if (ref && !ref->is_closed()) {
        // JS: first full cycle uses low TTL, subsequent use default
        int ttl = (low_ttl_rounds_ > 0) ? HOLEPUNCH_TTL : DEFAULT_TTL;
        send_probe_from_socket(ref->socket(), vr->addr, ttl);
    }

    random_probes_left_--;
    uv_timer_start(punch_timer_, on_punch_timer, RANDOM_PROBE_INTERVAL_MS, 0);
}

void Holepuncher::on_punch_timer(uv_timer_t* timer) {
    auto* self = static_cast<Holepuncher*>(timer->data);
    if (!self || self->is_done()) return;

    // Determine which strategy phase we're in
    if (!self->holders_.empty() &&
        self->holders_.size() < static_cast<size_t>(BIRTHDAY_SOCKETS) &&
        self->local_firewall_ == peer_connect::FIREWALL_RANDOM) {
        // Still acquiring birthday sockets
        self->open_birthday_sockets();
    } else if (!self->holders_.empty() &&
               self->holders_.size() >= static_cast<size_t>(BIRTHDAY_SOCKETS)) {
        // Birthday sockets acquired — cycling keepAlive
        self->keep_alive_random_nat();
    } else if (self->random_probes_left_ > 0) {
        self->random_probes();
    } else {
        self->consistent_probe();
    }
}

// ---------------------------------------------------------------------------
// PoolSocket — lightweight UDP socket for holepunch probing.
//
// JS: .analysis/js/hyperdht/lib/socket-pool.js (SocketPool.acquire — JS
//     manages a pool of UDX sockets keyed by port and hands them out
//     via ref-counted handles). C++ has a simpler single-socket model
//     inside the puncher — the pool socket is created per holepunch_connect
//     invocation, lives for the duration of the punch, and is released
//     when PunchState is destroyed.
// ---------------------------------------------------------------------------

PoolSocket::PoolSocket(uv_loop_t* loop, udx_t* udx,
                       rpc::RpcSocket* rpc_socket)
    : loop_(loop), socket_(new udx_socket_t{}), rpc_socket_(rpc_socket) {
    // Pass libudx a close-cb that frees our heap-alloc'd socket_t. Combined
    // with udx_socket_close() in close(), this ensures the socket gets
    // properly unlinked from udx_t.sockets (via udx__link_remove inside
    // udx_socket_close) before its memory goes away. Passing nullptr + raw
    // uv_close was the prior shape and left a dangling entry in
    // udx_t.sockets — next udx_socket_close on a sibling tripped UAF
    // (ASAN-caught 2026-05-20 during wifi-toggle teardown).
    udx_socket_init(udx, socket_, [](udx_socket_t* s) {
        // UDX teardown may close us while the owner still has retry timers.
        if (auto* self = static_cast<PoolSocket*>(s->data)) self->close();
        delete s;
    });
    socket_->data = this;
    next_tid_ = static_cast<uint16_t>(randombytes_uniform(0xFFFF));
}

PoolSocket::~PoolSocket() {
    if (!closing_) close();
}

int PoolSocket::bind() {
    struct sockaddr_in addr{};
    uv_ip4_addr("0.0.0.0", 0, &addr);
    int rc = udx_socket_bind(socket_, reinterpret_cast<const struct sockaddr*>(&addr), 0);
    if (rc == 0) {
        bound_ = true;
        udx_socket_recv_start(socket_, on_recv);
    }
    return rc;
}

void PoolSocket::on_recv(udx_socket_t* s, ssize_t nread,
                          const uv_buf_t* buf, const struct sockaddr* addr) {
    if (nread <= 0 || !addr) return;
    auto* self = static_cast<PoolSocket*>(s->data);
    if (!self || self->closing_) return;
    self->handle_message(reinterpret_cast<const uint8_t*>(buf->base),
                         static_cast<size_t>(nread),
                         reinterpret_cast<const struct sockaddr_in*>(addr));
}

void PoolSocket::handle_message(const uint8_t* data, size_t len,
                                 const struct sockaddr_in* addr) {
    char host[INET_ADDRSTRLEN];
    uv_ip4_name(addr, host, sizeof(host));
    DHT_LOG("  [pool] Recv %zu bytes from %s:%u (type=0x%02x)\n",
            len, host, ntohs(addr->sin_port), len > 0 ? data[0] : 0);

    // 1-byte probe → holepunch callback.
    // Copy before invoking — the handler may clear on_probe_ during execution
    // (PunchState::complete resets it to break circular refs → UB if we call
    // on_probe_ directly and it's destroyed mid-call).
    if (len == 1 && data[0] == 0x00) {
        auto cb = on_probe_;
        if (cb) {
            char host[INET_ADDRSTRLEN];
            uv_ip4_name(addr, host, sizeof(host));
            auto from = Ipv4Address::from_string(host, ntohs(addr->sin_port));
            cb(from);
        }
        return;
    }

    // Try to decode as RPC message
    if (len < 2) return;
    messages::Request req;
    messages::Response resp;
    auto type = messages::decode_message(data, len, req, resp);

    if (type == messages::RESPONSE_ID) {
        // Match TID → sample + call response callback.
        //
        // Sampling lives INSIDE the tid match. JS only ever samples a reply to
        // a request it sent (dht-rpc io.js dispatches by tid; nat.js /
        // connect.js:578 add from that reply). Sampling every decodable
        // RESPONSE means anyone who knows this socket's address — the
        // connecting client learns it from the handshake reply — can pin the
        // sampler on an address of their choosing with three datagrams from
        // three of their OWN source ports, no spoofing needed, and the session
        // then freezes that address and ships it in the round reply. The
        // NAT-discovery campaign (discover_pool_addresses → JS nat.autoSample)
        // is unaffected: its PINGs are tid-matched by construction.
        for (auto it = inflight_.begin(); it != inflight_.end(); ++it) {
            if ((*it)->tid == resp.tid) {
                auto* inf = *it;
                inflight_.erase(it);

                // resp.from.addr = wire `to` field = our external address as
                // this peer saw it. Added before the callback runs: the
                // discovery campaign's on_response reads sampled().
                //
                // The tid match alone is not enough to sample on. TIDs are
                // sequential from a random seed and this socket's address is
                // handed to the connecting client in the handshake reply, so
                // guessing one is cheap — and this sampler is what the round
                // reply advertises as the server's firewall and addresses.
                // Require the reply to come from where we sent the request.
                // Only the SAMPLE is gated: a legitimately multi-homed node
                // answering from another port still completes its request,
                // it just does not get a vote on our NAT view.
                auto source = Ipv4Address::from_string(host, ntohs(addr->sin_port));
                if (source == inf->dest) {
                    nat_sampler_.add(resp.from.addr, source);
                }

                // Feed the per-peer RTT EMA so subsequent requests adapt
                // their timeout. Mirrors JS dht-rpc/lib/io.js:116-118 where
                // adt.put() runs on every successful response.
                if (rpc_socket_ && inf->sent_at > 0) {
                    uint64_t rtt = uv_now(loop_) - inf->sent_at;
                    rpc_socket_->record_rtt(inf->dest, rtt);
                }

                if (inf->timer) {
                    uv_timer_stop(inf->timer);
                    inf->timer->data = nullptr;  // Prevent timeout callback from using freed inf
                    uv_close(reinterpret_cast<uv_handle_t*>(inf->timer),
                             [](uv_handle_t* h) { delete reinterpret_cast<uv_timer_t*>(h); });
                }
                auto cb = std::move(inf->on_response);
                delete inf;
                if (cb) cb(resp);
                return;
            }
        }
        return;
    }

    if (type == messages::REQUEST_ID) {
        // No consumer wired — drop, like any other unknown traffic. Sampling
        // is deliberately inside the gate: an unowned socket has no session
        // whose NAT view these observations belong to.
        if (!on_request_) return;

        // `host` (top of function) is already the UDP source of this datagram.
        auto from = Ipv4Address::from_string(host, ntohs(addr->sin_port));

        // NO SAMPLING HERE. `p.nat.add(req.to, req.from)` (JS server.js:510)
        // runs only after the payload DECRYPTS and the round reports
        // error==NONE (server.js:491-504). Sampling a request at this layer
        // means any three spoofed sources carrying a chosen `to` can pin the
        // session's advertised address and firewall — which the round reply
        // then freezes and ships. The owner does the add: server.cpp
        // start_punch_socket's consumer, behind that decrypt gate.
        //
        // Mirror the RpcSocket receive path (rpc.cpp:827): the transport-only
        // `from` field is filled in from the datagram source.
        req.from.addr = from;

        auto cb = on_request_;  // copy — the handler may reset it during dispatch
        cb(req, from);
        return;
    }
}

// Send (or re-send) the cached buffer for an Inflight and arm its timer
// for the next attempt. Caller is responsible for inserting `inf` into
// `inflight_` on first send (re-sends use the same TID, so the entry
// stays in the vector). Each call decrements `attempts_left`.
void PoolSocket::send_inflight(Inflight* inf) {
    if (closing_ || !inf) return;

    // Per-send context — the udx send callback frees this; we cannot
    // reuse a single udx_socket_send_t across retries because libudx
    // may still be holding the previous one.
    struct SendCtx {
        udx_socket_send_t req{};
        std::vector<uint8_t> buf;
    };
    auto* ctx = new SendCtx;
    ctx->buf = inf->buffer;          // copy — buffer must outlive the send
    ctx->req.data = ctx;
    uv_buf_t uv_buf = uv_buf_init(
        reinterpret_cast<char*>(ctx->buf.data()),
        (ctx->buf.size() <= UINT_MAX
            ? static_cast<unsigned int>(ctx->buf.size())
            : 0u));
    struct sockaddr_in dest{};
    uv_ip4_addr(inf->dest.host_string().c_str(), inf->dest.port, &dest);

    const int total_attempts = inf->retry ? MAX_REQUEST_ATTEMPTS : 1;
    int attempt_no = total_attempts - inf->attempts_left + 1;
    DHT_LOG("  [pool] Sending request (tid=%u, %zu bytes, attempt %d/%d) to %s:%u\n",
            inf->tid, ctx->buf.size(), attempt_no, total_attempts,
            inf->dest.host_string().c_str(), inf->dest.port);

    int rc = udx_socket_send(&ctx->req, socket_, &uv_buf, 1,
                    reinterpret_cast<const struct sockaddr*>(&dest),
                    [](udx_socket_send_t* r, int status) {
                        if (status < 0) {
                            DHT_LOG("  [pool] Send failed: %d\n", status);
                        }
                        delete static_cast<SendCtx*>(r->data);
                    });
    if (rc < 0) {
        DHT_LOG("  [pool] udx_socket_send returned: %d\n", rc);
    }

    inf->sent_at = uv_now(loop_);
    inf->attempts_left--;

    // Adaptive timeout from RpcSocket if available, else default 1s.
    // Matches JS dht-rpc/lib/io.js:458 — `_adt.get(host:port, sent) || 1000`.
    uint64_t timeout_ms = rpc_socket_
        ? rpc_socket_->timeout_for(inf->dest)
        : 1000;

    if (!inf->timer) {
        inf->timer = new uv_timer_t;
        uv_timer_init(loop_, inf->timer);
        inf->timer->data = inf;
    } else {
        uv_timer_stop(inf->timer);
    }
    uv_timer_start(inf->timer, [](uv_timer_t* t) {
        auto* inf = static_cast<Inflight*>(t->data);
        // Defensive bail-out: close() nulls t->data before deleting Inflight,
        // and uv_timer_stop() removes the timer from libuv's heap before that
        // happens, so this branch shouldn't be reachable today. Keep the
        // explicit check so a future close-path edit cannot regress us into
        // an iterate-and-delete-already-freed-Inflight scenario.
        if (!inf || inf->pool->closing_) return;

        // More attempts left → resend without firing on_timeout.
        // Same TID, so a late response from any prior attempt still matches.
        if (inf->attempts_left > 0) {
            DHT_LOG("  [pool] Timeout on tid=%u, retrying (%d attempt(s) left)\n",
                    inf->tid, inf->attempts_left);
            inf->pool->send_inflight(inf);
            return;
        }

        // All attempts exhausted — drop and fire on_timeout.
        auto& vec = inf->pool->inflight_;
        vec.erase(std::remove(vec.begin(), vec.end(), inf), vec.end());
        auto timeout_cb = std::move(inf->on_timeout);
        inf->timer->data = nullptr;
        uv_close(reinterpret_cast<uv_handle_t*>(inf->timer),
                 [](uv_handle_t* h) { delete reinterpret_cast<uv_timer_t*>(h); });
        uint16_t tid = inf->tid;
        delete inf;
        if (timeout_cb) timeout_cb(tid);
    }, timeout_ms, 0);
}

void PoolSocket::request(const messages::Request& req,
                          rpc::OnResponseCallback on_response,
                          rpc::OnTimeoutCallback on_timeout) {
    request(req, std::move(on_response), std::move(on_timeout), true);
}

void PoolSocket::request(const messages::Request& req,
                          rpc::OnResponseCallback on_response,
                          rpc::OnTimeoutCallback on_timeout, bool retry) {
    auto* inf = new Inflight;
    inf->tid = next_tid_++;
    inf->on_response = std::move(on_response);
    inf->on_timeout = std::move(on_timeout);
    inf->pool = this;
    inf->dest = req.to.addr;
    inf->retry = retry;
    inf->attempts_left = retry ? MAX_REQUEST_ATTEMPTS : 1;

    // Encode once with our TID — re-sends reuse the buffer (same TID, so
    // a late response still matches the inflight on any retry).
    messages::Request msg = req;
    msg.tid = inf->tid;
    inf->buffer = messages::encode_request(msg);

    inflight_.push_back(inf);
    send_inflight(inf);
}

void PoolSocket::send_probe(const Ipv4Address& to) {
    if (closing_) return;
    struct SendCtx {
        udx_socket_send_t req{};
        uint8_t buf = 0x00;
    };
    auto* ctx = new SendCtx;
    ctx->req.data = ctx;
    uv_buf_t uv_buf = uv_buf_init(reinterpret_cast<char*>(&ctx->buf), 1);
    struct sockaddr_in dest{};
    uv_ip4_addr(to.host_string().c_str(), to.port, &dest);
    udx_socket_send(&ctx->req, socket_, &uv_buf, 1,
                    reinterpret_cast<const struct sockaddr*>(&dest),
                    [](udx_socket_send_t* r, int) {
                        delete static_cast<SendCtx*>(r->data);
                    });
}

// Reply on the punch socket itself — JS io.js `_sendReply` sends on the
// socket the request arrived on (RpcSocket::reply, rpc.cpp:556-571, carries
// the same note): a stateful NAT/conntrack drops a reply whose source port
// differs from the port the peer addressed.
void PoolSocket::reply(const messages::Response& resp) {
    if (closing_) return;
    struct SendCtx {
        udx_socket_send_t req{};
        std::vector<uint8_t> buf;
    };
    auto* ctx = new SendCtx;
    ctx->buf = messages::encode_response(resp);
    ctx->req.data = ctx;
    uv_buf_t uv_buf = uv_buf_init(reinterpret_cast<char*>(ctx->buf.data()),
                                  static_cast<unsigned int>(ctx->buf.size()));
    struct sockaddr_in dest{};
    uv_ip4_addr(resp.from.addr.host_string().c_str(), resp.from.addr.port, &dest);
    udx_socket_send(&ctx->req, socket_, &uv_buf, 1,
                    reinterpret_cast<const struct sockaddr*>(&dest),
                    [](udx_socket_send_t* r, int) {
                        delete static_cast<SendCtx*>(r->data);
                    });
}

void PoolSocket::send_probe_ttl(const Ipv4Address& to, int ttl) {
    if (closing_) return;
    struct SendCtx {
        udx_socket_send_t req{};
        uint8_t buf = 0x00;
    };
    auto* ctx = new SendCtx;
    ctx->req.data = ctx;
    uv_buf_t uv_buf = uv_buf_init(reinterpret_cast<char*>(&ctx->buf), 1);
    struct sockaddr_in dest{};
    uv_ip4_addr(to.host_string().c_str(), to.port, &dest);
    udx_socket_send_ttl(&ctx->req, socket_, &uv_buf, 1,
                        reinterpret_cast<const struct sockaddr*>(&dest), ttl,
                        [](udx_socket_send_t* r, int) {
                            delete static_cast<SendCtx*>(r->data);
                        });
}

void PoolSocket::close() {
    if (closing_) return;
    closing_ = true;
    socket_->data = nullptr;
    // Release the inbound-request consumer here rather than at destruction:
    // its capture typically holds the session that owns this socket, so
    // keeping it alive past close() would be a reference cycle. (on_probe_
    // needs no such release — its owner, PunchState::complete, clears it.)
    //
    // Move to a local instead of clearing in place: if that capture holds the
    // LAST reference to the owner, destroying it here would re-enter
    // ~PoolSocket → close(), which early-returns on closing_ and leaves this
    // frame walking freed members. The local defers the destructor to the end
    // of scope, after every member access below. Same discipline as the
    // callback copy in handle_message.
    // (Deliberately no `on_request_ = nullptr` after the move — that assignment
    // would itself run a destructor mid-frame, the very hazard being avoided.
    // Nothing can dispatch after close() anyway: socket_->data is null above,
    // so on_recv never reaches handle_message.)
    auto dead = std::move(on_request_);
    // Clean up inflight
    for (auto* inf : inflight_) {
        if (inf->timer && !uv_is_closing(reinterpret_cast<uv_handle_t*>(inf->timer))) {
            uv_timer_stop(inf->timer);
            inf->timer->data = nullptr;  // H6: null before delete to prevent dangling
            uv_close(reinterpret_cast<uv_handle_t*>(inf->timer),
                     [](uv_handle_t* h) { delete reinterpret_cast<uv_timer_t*>(h); });
        }
        delete inf;
    }
    inflight_.clear();
    if (!uv_is_closing(reinterpret_cast<uv_handle_t*>(socket_))) {
        // Use the libudx API rather than raw uv_close so the socket gets
        // properly unlinked from udx_t.sockets. uv_close alone leaves a
        // dangling entry that the next udx_socket_close walks → UAF.
        // The heap-alloc'd socket_t is freed by the on_close cb we
        // registered in PoolSocket's constructor.
        //
        // A refusal (UV_EBUSY) means a connection was adopted onto this socket
        // and its owner dropped ConnectionInfo::socket_keepalive while the
        // stream was still live. Closing anyway would pull the socket out from
        // under that stream, so we don't: no uv_close, no free, and socket_
        // keeps pointing at what udx still owns (a null socket_ would be a lie
        // the send paths read). See udx::close_socket_unless_busy for the
        // policy and udx::busy_close_count() for the always-on counter — this
        // branch is the keepalive contract failing, and DHT_LOG alone would be
        // invisible in a shipped build.
        if (!udx::close_socket_unless_busy(socket_)) {
            DHT_LOG("  [pool] socket close refused — a stream is still "
                    "attached; leaving the socket open\n");
            return;
        }
    }
    socket_ = nullptr;
    bound_ = false;
}

// ---------------------------------------------------------------------------
// discover_pool_addresses — PING DHT nodes from pool socket for NAT discovery.
//
// JS: .analysis/js/hyperdht/lib/nat.js (Nat.autoSample, invoked from
//     Holepuncher constructor at holepuncher.js:20 — fires background PINGs
//     to populate the NatSampler before the first punch round). C++ makes
//     this explicit as a synchronous PING campaign before Round 1.
// ---------------------------------------------------------------------------

void discover_pool_addresses(
    PoolSocket& pool,
    const routing::RoutingTable& table,
    const compact::Ipv4Address& relay_addr,
    std::function<void(bool)> on_done) {

    struct DiscoverCtx {
        PoolSocket* pool;
        std::function<void(bool)> on_done;
        int pending = 0;
        bool done = false;
    };
    auto ctx = std::make_shared<DiscoverCtx>();
    ctx->pool = &pool;
    ctx->on_done = std::move(on_done);

    // JS `nat.js:9` sets `_minSamples = 4`. We were finishing at 2, which
    // on CGNAT can give a wrong classification (two nearby nodes pointing at
    // the same outgoing mapping → over-confident OPEN/CONSISTENT verdict).
    // Match JS exactly. Like JS, we still resolve when all pings have either
    // responded or timed out — even with `sampled < 4` — so the caller
    // doesn't hang. In that case `ok` is false and the puncher's analyze()
    // will see UNKNOWN and either retry (fix 1) or abort.
    constexpr size_t MIN_SAMPLES = 4;

    // Resolve now, whatever is still in flight. JS `nat.js:172-179` resolves
    // `analyzing` from inside `add()`, the moment the classification lands
    // (CONSISTENT/OPEN — typically the 3rd sample) or `sampled >= _minSamples`.
    // It never waits for stragglers. Outstanding pings keep running and their
    // samples still land in the sampler; they just stop holding the caller.
    auto settle = [ctx](bool ok) {
        if (ctx->done) return;
        ctx->done = true;
        if (ctx->on_done) ctx->on_done(ok);
    };

    // Called after each reply is sampled. Same two exit conditions as JS.
    auto settle_if_decided = [ctx, settle]() {
        if (ctx->done) return;
        const auto& nat = ctx->pool->nat_sampler();
        if (nat.firewall() == peer_connect::FIREWALL_CONSISTENT ||
            nat.firewall() == peer_connect::FIREWALL_OPEN ||
            nat.sampled() >= static_cast<int>(MIN_SAMPLES)) {
            settle(true);
        }
    };

    // Last resort: every ping has replied or timed out and we still could not
    // decide. Resolve anyway so the caller never hangs — `ok` is false and the
    // puncher's analyze() sees UNKNOWN and either retries or aborts.
    // Waiting for THIS was the bug: the slowest of MAX_TARGETS targets, each
    // sent MAX_REQUEST_ATTEMPTS times, gated every parked holepunch round
    // behind one dead node while the client's own round timeout ran out.
    auto exhausted = [ctx, settle]() {
        if (ctx->done) return;
        if (--ctx->pending <= 0) {
            settle(ctx->pool->nat_sampler().sampled() >= static_cast<int>(MIN_SAMPLES));
        }
    };

    // Ping up to MAX_TARGETS DHT nodes — gives cushion above MIN_SAMPLES so a
    // couple of drops on a lossy carrier still yield 4 successes. JS autoSample
    // uses exactly `maxPings = _minSamples = 4`; we err on the side of more
    // attempts because mobile RTT + drop rate is higher than the typical
    // Node.js residential link.
    //
    // We do NOT ping the server's announce address. Earlier we did, intending
    // to seed the server's NAT mapping for our IP, but the server has typically
    // remapped since announce time (CGNAT recycles ports), so the PING reliably
    // times out and burns the full retry budget waiting. JS's
    // nat.autoSample only PINGs routing-table nodes (`nat.js:25-79`); match it.
    constexpr size_t MAX_TARGETS = 7;
    std::vector<compact::Ipv4Address> targets;
    // JS nat.js tracks visited host:port pairs before sending a sampling PING.
    auto add_target = [&targets](const Ipv4Address& addr) {
        if (std::find(targets.begin(), targets.end(), addr) == targets.end()) {
            targets.push_back(addr);
        }
    };
    add_target(relay_addr);

    // JS `nat.js:33`: `skip = nodes.length >= 8 ? 5 : 0` — skip the first
    // 5 closest nodes when the table is well-populated, to spread sampling
    // across IP ranges. Same idea here.
    auto closest = table.closest(routing::NodeId{}, 20);
    int skip = closest.size() >= 8 ? 5 : 0;
    for (size_t i = skip;
         i < closest.size() && targets.size() < MAX_TARGETS; i++) {
        add_target(Ipv4Address::from_string(closest[i]->host, closest[i]->port));
    }

    // Fallback: use bootstrap nodes when routing table is sparse. Try to
    // reach MAX_TARGETS so we still get >= MIN_SAMPLES successes even if
    // the carrier drops a packet or two.
    if (targets.size() < MAX_TARGETS) {
        static const char* bootstrap[] = {
            "88.99.3.86", "142.93.90.113", "138.68.147.8"  // Public HyperDHT bootstrap
        };
        for (const auto& host : bootstrap) {
            if (targets.size() >= MAX_TARGETS) break;
            add_target(Ipv4Address::from_string(host, 49737));
        }
    }

    ctx->pending = static_cast<int>(targets.size()) + 1;  // +1 for initial decrement

    for (const auto& target : targets) {
        messages::Request ping;
        ping.command = messages::CMD_PING;
        ping.internal = true;
        ping.to.addr = target;

        pool.request(ping,
            [ctx, exhausted, settle_if_decided](const messages::Response&) {
                // The sample is already in (PoolSocket::handle_message adds it
                // inside the tid match, before this callback).
                settle_if_decided();
                exhausted();
            },
            [ctx, exhausted](uint16_t) { exhausted(); }, false);  // JS nat.js:59 retry: false.
    }

    exhausted();  // Decrement initial +1
}

// ---------------------------------------------------------------------------
// PEER_HOLEPUNCH message encoding — outer wrapper that sits in req.value
// for PEER_HOLEPUNCH, carrying mode + id + encrypted payload + peer addr.
//
// JS: .analysis/js/hyperdht/lib/messages.js:58-120 (exports.holepunch)
// ---------------------------------------------------------------------------

std::vector<uint8_t> encode_holepunch_msg(const HolepunchMessage& m) {
    State state;
    uint8_t flags = m.peer_address.has_value() ? 1 : 0;
    Uint::preencode(state, flags);
    Uint::preencode(state, m.mode);
    Uint::preencode(state, m.id);
    Buffer::preencode(state, m.payload.data(), m.payload.size());
    if (m.peer_address.has_value()) Ipv4Addr::preencode(state, *m.peer_address);

    std::vector<uint8_t> buf(state.end);
    state.buffer = buf.data();
    state.start = 0;

    Uint::encode(state, flags);
    Uint::encode(state, m.mode);
    Uint::encode(state, m.id);
    Buffer::encode(state, m.payload.data(), m.payload.size());
    if (m.peer_address.has_value()) Ipv4Addr::encode(state, *m.peer_address);

    return buf;
}

HolepunchMessage decode_holepunch_msg(const uint8_t* data, size_t len) {
    State state = State::for_decode(data, len);
    HolepunchMessage m;

    uint64_t flags_raw = Uint::decode(state);                             // M6
    if (state.error || flags_raw > 0xFF) { state.error = true; return m; }
    uint8_t flags = static_cast<uint8_t>(flags_raw);

    uint64_t mode_raw = Uint::decode(state);                             // M6
    if (state.error || mode_raw > 0xFF) { state.error = true; return m; }
    m.mode = static_cast<uint32_t>(mode_raw);

    uint64_t id_raw = Uint::decode(state);                               // M6
    if (state.error || id_raw > UINT32_MAX) { state.error = true; return m; }
    m.id = static_cast<uint32_t>(id_raw);

    auto payload_result = Buffer::decode(state);
    if (state.error) return m;
    if (!payload_result.is_null()) {
        m.payload.assign(payload_result.data, payload_result.data + payload_result.len);
    }

    if (flags & 1) {
        m.peer_address = Ipv4Addr::decode(state);
    }
    return m;
}

// ---------------------------------------------------------------------------
// PunchState — shared state for the async holepunch flow.
//
// C++-only construct. JS tracks the equivalent state inline on the
// connect closure (`c.puncher`, `c.payload`, `c.round`, etc. from
// connect.js:57-93). C++ needs an explicit shared_ptr to thread state
// through the nested response/timeout lambdas, since we don't have
// async/await's closed-over stack frame.
// ---------------------------------------------------------------------------

namespace {

struct PunchState : std::enable_shared_from_this<PunchState> {
    std::shared_ptr<SecurePayload> secure;
    std::shared_ptr<Holepuncher> puncher;
    std::shared_ptr<PoolSocket> pool;  // JS: dht._socketPool.acquire()
    std::shared_ptr<async_utils::Sleeper> sleeper;  // For probe retry / pre-Round-2 delay
    // Separate sleeper for the post-Round-1 sampling-wait poll. We can't share
    // `sleeper` because it's already used at the UNKNOWN-firewall retry path
    // and the 500 ms pre-Round-2 nudge — `Sleeper::pause()` cancels and
    // replaces the prior callback, so reusing it would silently abort either
    // of those if the wait is still polling.
    std::shared_ptr<async_utils::Sleeper> wait_sampler;
    OnHolepunchCallback on_done;
    rpc::RpcSocket* socket = nullptr;
    bool completed = false;
    int round = 0;
    // JS connect.js:611-613 — retry probeRound once when remoteFirewall is
    // UNKNOWN or no token came back. The retry call passes retry=false so it
    // can only fire once. We track the same with this flag.
    bool retried_round1 = false;
    // Set by discover_pool_addresses' on_done callback once all probe PINGs
    // have responded or timed out. Used by run_round1's response handler
    // to gate the analyze() / Round-2 dispatch — JS parity for
    // `await this.nat.analyzing` (holepuncher.js:86).
    bool pool_sampling_done = false;
    // Set by the puncher's on_reset_ (JS _reopen): a reopen was kicked off, so
    // proceed() must defer instead of aborting — the resample's run_round1
    // re-entry takes over. Cleared before each analyze() cycle.
    bool reopening = false;
    // JS connect.js:698-701 — a TRY_LATER reply re-runs roundPunch after a
    // jittered 10-20s sleep. `round2_fn` holds send_round2 so its own response
    // handler can re-invoke it; bounded by `trylater_retries` so a permanently
    // busy server can't pin us forever. Reset in complete() to break the
    // round2_fn → state capture cycle.
    std::shared_ptr<std::function<void()>> round2_fn;
    int trylater_retries = 0;
    // connect-7 — client-side opts.holepunch veto (JS connect.js:296-307).
    HolepunchVetoFn veto;

    void complete(const HolepunchResult& result) {
        if (completed) return;
        completed = true;
        // puncher->destroy() below releases closures that capture this state;
        // they may hold the last reference. Stay alive until we return.
        auto self = shared_from_this();

        // Destroy puncher (stops timer, releases holders, clears callbacks).
        // Don't call close() — destroy() handles cleanup, and close()
        // can race with other handle closures during teardown.
        if (puncher) {
            puncher->destroy();
        }

        // Cancel sleeper timers
        if (sleeper) sleeper->cancel();
        if (wait_sampler) wait_sampler->cancel();

        // Break the round2_fn → state capture cycle (JS: c has no such cycle;
        // our shared functor needs an explicit reset).
        round2_fn = nullptr;

        // Close pool socket on FAILURE only. On success, the caller needs the
        // pool socket alive for udx_stream_connect — the HolepunchResult.socket
        // raw pointer must remain valid. Clear the probe callback to break the
        // circular reference (pool callback → state → pool) so the PunchState
        // can be destroyed when all other refs drop.
        if (pool) {
            pool->on_holepunch_probe(nullptr);  // Break circular ref
            if (!result.success) pool->close();
        }

        // Clear probe listener on main socket
        if (socket) socket->on_holepunch_probe(nullptr);

        auto cb = std::move(on_done);
        if (cb) cb(result);
    }
};

// Inputs to Round 1 — copied so they outlive the calling stack frame
// and survive across a sleeper-driven retry (Fix 1, JS connect.js:611-613).
struct Round1Ctx {
    std::array<uint8_t, 32> target{};
    // Where Round 1 is sent, and the address that relay is told to forward
    // to (router.js:214 uses the message's peerAddress verbatim). Both move
    // together on a Finding-M failover — `relays[i]` is a live server<->relay
    // UDP session, so relay i must be named with relay i's own peer_address.
    compact::Ipv4Address relay_addr;
    compact::Ipv4Address peer_addr;
    // JS `serverAddress` — the freshest observation of the server we have
    // (connect.js:558,565 pass it as probeRound's serverAddress, which lands
    // in the payload as remoteAddress). Constant across a failover: the
    // server matches it against its own NAT samples to fire the fast-mode
    // punch (server.js:530-538), so it must stay the fresh value even when
    // the relay leg changes.
    compact::Ipv4Address server_addr;
    uint32_t holepunch_id = 0;
    std::vector<compact::Ipv4Address> local_addresses;
    // Finding M — untried relays, in announce order. Popped from the front
    // on each failover; empty means the next Round-1 failure is terminal.
    std::vector<peer_connect::RelayInfo> fallbacks;
};

// Forward declaration — body lives below holepunch_connect.
void run_round1(std::shared_ptr<PunchState> state, Round1Ctx ctx);

// ---------------------------------------------------------------------------
// fail_round1 — the Round-1 leg through this relay produced nothing usable.
//
// JS 6.29.1 stops at the first relay failure (connect.js:265-274).
// Native relay failover handles a failed relay request (timeout or
// BAD_HOLEPUNCH_REPLY, router.js:190), an
// undecryptable payload (HOLEPUNCH_INVALID, connect.js:523), and a remote
// error code (REMOTE_ABORTED, connect.js:535). The paths that instead
// `abort()` and return null — double-random NATs, probe timeout — are NOT
// relay failures and stay terminal, exactly as in JS.
//
// Field-observed (Finding M): a relay behind an endpoint-dependent NAT is
// silent to the client while its keepalives keep it looking healthy to the
// server, so nothing on either side evicts it. Trying the next relay in the
// announce record is the whole fix; each attempt costs one bounded RPC.
// ---------------------------------------------------------------------------
void fail_round1(const std::shared_ptr<PunchState>& state, Round1Ctx ctx) {
    if (state->completed) return;

    if (ctx.fallbacks.empty()) {
        state->complete({});
        return;
    }

    const auto next = ctx.fallbacks.front();
    ctx.fallbacks.erase(ctx.fallbacks.begin());
    ctx.relay_addr = next.relay_address;
    ctx.peer_addr = next.peer_address;

    DHT_LOG("  [hp] Round 1 failed via relay — falling over to %s:%u "
            "(peer=%s:%u, %zu left)\n",
            ctx.relay_addr.host_string().c_str(), ctx.relay_addr.port,
            ctx.peer_addr.host_string().c_str(), ctx.peer_addr.port,
            ctx.fallbacks.size());

    // Same pool socket, same puncher, same NAT samples — only the relay leg
    // is retried, so nothing about our own classification is thrown away.
    run_round1(state, std::move(ctx));
}

}  // anonymous namespace

// ---------------------------------------------------------------------------
// holepunch_connect — full 2-round relay exchange + UDP probe flow.
//
// JS: .analysis/js/hyperdht/lib/connect.js:205-316 (holepunch — top level)
//     .analysis/js/hyperdht/lib/connect.js:555-629 (probeRound — round 1)
//     .analysis/js/hyperdht/lib/connect.js:631-711 (roundPunch  — round 2)
//     .analysis/js/hyperdht/lib/connect.js:505-553 (updateHolepunch — relay
//        send/recv with payload encrypt/decrypt)
//
// C++ diffs from JS:
//   - JS schedules an async pipeline of probeRound → roundPunch via
//     await. C++ uses a PunchState shared_ptr threaded through nested
//     response/timeout lambdas plus an overall 15s timeout timer.
//   - C++ derives `holepunchSecret` here (BLAKE2b(NS_PEER_HOLEPUNCH,
//     handshake_hash)). JS computes the same value inside NoiseWrap.final()
//     and passes it via `c.payload = new SecurePayload(hs.holepunchSecret)`.
//   - C++ runs `discover_pool_addresses` (PINGs from the pool socket) to
//     learn the pool socket's external address before round 1 — JS does
//     this lazily inside `Nat.autoSample()` started from the puncher ctor.
//   - JS uses a `Sleeper` for the UNKNOWN-firewall delay (connect.js:594-597).
//     C++ uses `async_utils::Sleeper::pause` which is the same idea.
//   - JS calls `puncher.openSession(serverAddress)` from probeRound BEFORE
//     sending round 1 (connect.js:556-559). C++ ports that as the
//     `fast_open` low-TTL probe issued from the pool socket.
//   - Round 2 in JS is sent via `c.dht._router.peerHolepunch` from the
//     puncher's socket. C++ sends it from the main RPC socket because
//     the relay routing context (token, node IDs) lives there; probes
//     still come from the pool socket.
// ---------------------------------------------------------------------------

std::vector<peer_connect::RelayInfo> pick_fallback_relays(
    const std::vector<peer_connect::RelayInfo>& relays,
    const compact::Ipv4Address& chosen) {
    constexpr size_t MAX_FALLBACKS = announcer::PICK_BEST - 1;

    std::vector<peer_connect::RelayInfo> out;
    for (const auto& r : relays) {
        if (r.relay_address == chosen) continue;
        out.push_back(r);
        if (out.size() == MAX_FALLBACKS) break;
    }
    return out;
}

void holepunch_connect(rpc::RpcSocket& socket,
                       const peer_connect::HandshakeResult& hs_result,
                       const compact::Ipv4Address& relay_addr,
                       const compact::Ipv4Address& peer_addr,
                       uint32_t holepunch_id,
                       uint32_t local_firewall,
                       const std::vector<compact::Ipv4Address>& local_addresses,
                       OnHolepunchCallback on_done,
                       bool fast_open,
                       udx_socket_t** pool_handle_out,
                       std::shared_ptr<void>* pool_keepalive_out,
                       socket_pool::SocketPool* birthday_pool,
                       PunchStats* stats,
                       HolepunchVetoFn veto,
                       std::vector<peer_connect::RelayInfo> fallback_relays) {
    holepunch_connect(socket, hs_result, relay_addr, peer_addr, holepunch_id,
                      local_firewall, local_addresses, std::move(on_done),
                      fast_open, pool_handle_out, pool_keepalive_out, birthday_pool,
                      stats, std::move(veto), std::move(fallback_relays), nullptr);
}

void holepunch_connect(rpc::RpcSocket& socket,
                       const peer_connect::HandshakeResult& hs_result,
                       const compact::Ipv4Address& relay_addr,
                       const compact::Ipv4Address& peer_addr,
                       uint32_t holepunch_id,
                       uint32_t local_firewall,
                       const std::vector<compact::Ipv4Address>& local_addresses,
                       OnHolepunchCallback on_done, bool fast_open,
                       udx_socket_t** pool_handle_out,
                       std::shared_ptr<void>* pool_keepalive_out,
                       socket_pool::SocketPool* birthday_pool,
                       PunchStats* stats, HolepunchVetoFn veto,
                       std::vector<peer_connect::RelayInfo> fallback_relays,
                       std::function<void()>* cancel_out) {

    // Derive holepunchSecret from handshake hash
    // holepunchSecret = BLAKE2b-256(NS_PEER_HOLEPUNCH, key=handshake_hash)
    const auto& ns_hp = dht_messages::ns_peer_holepunch();
    std::array<uint8_t, 32> holepunch_secret{};
    crypto_generichash(holepunch_secret.data(), 32,
                       ns_hp.data(), 32,
                       hs_result.handshake_hash.data(), 64);

    auto state = std::make_shared<PunchState>();
    if (cancel_out) {
        *cancel_out = [weak = std::weak_ptr<PunchState>(state)]() {
            if (auto active = weak.lock()) active->complete({});
        };
    }
    state->secure = std::make_shared<SecurePayload>(holepunch_secret);
    state->sleeper = std::make_shared<async_utils::Sleeper>(socket.loop());
    state->wait_sampler = std::make_shared<async_utils::Sleeper>(socket.loop());
    state->on_done = std::move(on_done);
    state->socket = &socket;
    state->veto = std::move(veto);

    // Create pool socket (JS: dht._socketPool.acquire())
    // Pass &socket so the pool socket reuses the main RPC's per-peer RTT
    // EMA — adaptive timeouts and learned latency, matching JS dht-rpc's
    // shared `_adt` map.
    state->pool = std::make_shared<PoolSocket>(
        socket.loop(), socket.udx_handle(), &socket);
    state->pool->bind();

    // Expose pool socket to caller so the rawStream firewall callback can
    // set socket_keepalive when the server replies via the pool socket.
    if (pool_handle_out)
        *pool_handle_out = state->pool->socket_handle();
    if (pool_keepalive_out)
        *pool_keepalive_out = state->pool;

    // Create puncher EARLY — matching JS connect.js:258.
    // JS creates the Holepuncher (which acquires a pool socket) BEFORE
    // sending the handshake. The puncher's probe listener must exist
    // before the fast-open probe so it can catch the echo. When the
    // server has a public IP, the TTL=5 probe arrives, the server echoes
    // it, and the puncher detects it → connected without holepunch rounds.
    auto puncher = std::make_shared<Holepuncher>(socket.loop(), true,
                                                 birthday_pool, stats);
    puncher->set_local_firewall(local_firewall);
    puncher->set_send_fn([state](const Ipv4Address& addr) {
        if (state->pool) state->pool->send_probe(addr);
    });
    puncher->set_send_ttl_fn([state](const Ipv4Address& addr, int ttl) {
        if (state->pool) state->pool->send_probe_ttl(addr, ttl);
    });
    puncher->on_connect([state](const HolepunchResult& result) {
        auto augmented = result;
        // Common (non-birthday) win: the echo arrives on state->pool, so pin
        // it. RANDOM+CONSISTENT birthday win: the puncher already pinned the
        // winning SocketRef into result.socket_keepalive (see
        // Holepuncher::on_message) — keep that ref so the socket under the
        // UDX stream outlives destroy()'s holder release. Server-side
        // birthday stream COMPLETION remains a separate, live-CGNAT-only
        // concern.
        augmented.socket_keepalive =
            result.socket_keepalive ? result.socket_keepalive : state->pool;
        state->complete(augmented);
    });
    // JS holepuncher.js fires the abort callback when _autoDestroy() runs
    // without a connection (consistent / random / birthday probes all
    // exhausted). Wire it to fail the punch — without this we would hang
    // when probing finishes unsuccessfully.
    puncher->on_abort([state]() {
        if (state->completed) return;
        DHT_LOG("  [hp] Puncher aborted (probes exhausted) — failing punch\n");
        state->complete({});
    });
    state->puncher = puncher;

    // Listen for probes on pool socket (matching JS holepuncher.js:225).
    state->pool->on_holepunch_probe([state](const Ipv4Address& from) {
        if (state->puncher) state->puncher->on_message(from,
            state->pool ? state->pool->socket_handle() : nullptr);
    });

    // Fast-open: TTL=5 probe to server's announced address.
    // JS: probeRound calls `c.puncher.openSession(serverAddress)` before
    // Round 1 (connect.js:557). If the server is reachable (public IP),
    // the probe arrives, the server echoes it, and the puncher detects
    // the echo → connected without holepunch rounds.
    if (fast_open && peer_addr.port != 0) {
        DHT_LOG("  [hp] fast-open: low-TTL probe to %s:%u (from pool)\n",
                peer_addr.host_string().c_str(), peer_addr.port);
        state->pool->send_probe_ttl(peer_addr, 5);  // HOLEPUNCH_TTL = 5
    }

    // Compute target hash (reused for both rounds)
    std::array<uint8_t, 32> target{};
    crypto_generichash(target.data(), 32,
                       hs_result.remote_public_key.data(), 32,
                       nullptr, 0);

    // Kick off pool NAT sampling — fire-and-forget. on_done sets a flag that
    // run_round1's response handler consults before dispatching Round 2 (the
    // payload there carries the firewall classification the SERVER's puncher
    // uses to pick its strategy, so it must reflect post-sampling state).
    //
    // JS parity: holepuncher.js:19-20 `this.nat.autoSample()` runs in the
    // background; `analyze()` (holepuncher.js:86) `await this.nat.analyzing`
    // ONLY between Round 1 and Round 2. Round 1 itself fires immediately with
    // `firewall: UNKNOWN`. We do the same.
    discover_pool_addresses(*state->pool, socket.table(), relay_addr,
        [state](bool addr_ok) {
            state->pool_sampling_done = true;
            DHT_LOG("  [hp] Pool NAT sampling done "
                    "(ok=%d sampled=%d fw=%u)\n",
                    addr_ok ? 1 : 0,
                    state->pool->nat_sampler().sampled(),
                    state->pool->nat_sampler().firewall());
        });

    Round1Ctx ctx{
        .target = target,
        .relay_addr = relay_addr,
        .peer_addr = peer_addr,
        // The first attempt's forward address IS the fresh observation (the
        // caller passes JS's `serverAddress`), so both start out equal and
        // the single-relay path is bit-for-bit what it was.
        .server_addr = peer_addr,
        .holepunch_id = holepunch_id,
        .local_addresses = local_addresses,
        .fallbacks = std::move(fallback_relays),
    };
    // Round 1 fires immediately — does NOT wait for sampling. JS parity.
    run_round1(state, std::move(ctx));
}

// ---------------------------------------------------------------------------
// run_round1 — issue PEER_HOLEPUNCH Round 1 and wire Round 2 in the response.
//
// Extracted from holepunch_connect so the UNKNOWN-firewall retry path
// (JS connect.js:611-613, recursive `probeRound(c, ..., false)`) can call it
// twice. Reads the latest pool-socket NAT classification on every call so a
// retry sees freshly-sampled state.
//
// Round 1 fires IMMEDIATELY after the handshake reply — pool NAT sampling
// runs in parallel via discover_pool_addresses (kicked off in
// holepunch_connect). Round 1's payload may carry `firewall: UNKNOWN` if
// sampling hasn't progressed yet; that's intentional and matches JS
// (holepuncher.js:19-20). The response handler awaits sampling completion
// before dispatching Round 2 — Round 2's payload is what determines the
// server's punch strategy, so it MUST reflect post-sampling state.
// ---------------------------------------------------------------------------
namespace {
void run_round1(std::shared_ptr<PunchState> state, Round1Ctx ctx) {
    if (state->completed) return;

    // Re-derive on every call — a retry may see new samples / addresses.
    auto pool_addrs = state->pool->addresses();
    auto& addrs = pool_addrs.empty() ? ctx.local_addresses : pool_addrs;
    auto pool_fw = state->pool->nat_sampler().firewall();
    state->puncher->set_local_firewall(pool_fw);

    DHT_LOG("  [hp] Pool NAT at Round 1: fw=%u, %zu addrs (retry=%d, "
            "sampling_done=%d, sampled=%d)\n",
            pool_fw, pool_addrs.size(), state->retried_round1 ? 1 : 0,
            state->pool_sampling_done ? 1 : 0,
            state->pool->nat_sampler().sampled());

    // -----------------------------------------------------------------------
    // Round 1: probe exchange — send our firewall info, get server's
    // -----------------------------------------------------------------------
    HolepunchPayload probe;
    probe.error = peer_connect::ERROR_NONE;
    probe.firewall = pool_fw;
    probe.round = 0;
    probe.addresses = addrs;
    // JS connect.js:565 `remoteAddress: serverAddress` — the fresh
    // observation, NOT the per-relay forward address (which is carried in
    // hp_msg.peer_address below). They differ only after a Finding-M failover.
    probe.remote_address = ctx.server_addr;

    auto probe_bytes = encode_holepunch_payload(probe);
    auto encrypted_probe = state->secure->encrypt(probe_bytes.data(),
                                                    probe_bytes.size());

    HolepunchMessage hp_msg;
    hp_msg.mode = peer_connect::MODE_FROM_CLIENT;
    hp_msg.id = ctx.holepunch_id;
    hp_msg.payload = std::move(encrypted_probe);
    hp_msg.peer_address = ctx.peer_addr;

    messages::Request req;
    req.to.addr = ctx.relay_addr;
    req.command = messages::CMD_PEER_HOLEPUNCH;
    req.target = ctx.target;
    req.value = encode_holepunch_msg(hp_msg);

    DHT_LOG("  [hp] Sending round 1 to relay %s:%u (id=%u, peer=%s:%u)\n",
            ctx.relay_addr.host_string().c_str(), ctx.relay_addr.port,
            ctx.holepunch_id,
            ctx.peer_addr.host_string().c_str(), ctx.peer_addr.port);

    // Send Round 1 from POOL socket — JS sends holepunch rounds via
    // c.puncher.socket (connect.js:505-516, updateHolepunch). The relay
    // sets peerAddress = req.from, so using the pool socket ensures the
    // server sees the same address as our probes. Using the main socket
    // would cause a port mismatch on NAT.
    state->pool->request(req,
        [state, ctx](const messages::Response& resp) {
            if (state->completed) return;

            if (!resp.value.has_value() || resp.value->empty()) {
                DHT_LOG("  [hp] Round 1: no response value\n");
                fail_round1(state, ctx);
                return;
            }
            DHT_LOG("  [hp] Round 1: got response (%zu bytes)\n",
                    resp.value->size());

            auto hp_resp = decode_holepunch_msg(
                resp.value->data(), resp.value->size());
            if (hp_resp.payload.empty()) {
                DHT_LOG("  [hp] Round 1: empty payload in decoded msg\n");
                fail_round1(state, ctx);
                return;
            }
            DHT_LOG("  [hp] Round 1: payload %zu bytes, peerAddr=%s\n",
                    hp_resp.payload.size(),
                    hp_resp.peer_address.has_value()
                        ? (hp_resp.peer_address->host_string() + ":" +
                           std::to_string(hp_resp.peer_address->port)).c_str()
                        : "none");

            // Decrypt server's round 1 response
            auto decrypted = state->secure->decrypt(
                hp_resp.payload.data(), hp_resp.payload.size());
            if (!decrypted) {
                // C2: drop this reply on decrypt failure — never fall back to
                // the unauthenticated peerAddress (MITM vector). Retrying the
                // round through a DIFFERENT relay (Finding M) uses no data
                // from this reply, so it does not weaken C2; JS throws
                // HOLEPUNCH_INVALID here, which lands in the same retry catch.
                DHT_LOG("  [hp] Round 1: decrypt FAILED — no usable reply\n");
                fail_round1(state, ctx);
                return;
            }

            auto server_r1 = decode_holepunch_payload(
                decrypted->data(), decrypted->size());
            DHT_LOG("  [hp] Round 1 server: fw=%u err=%u round=%u "
                    "addrs=%zu punching=%d connected=%d token=%s\n",
                    server_r1.firewall, server_r1.error, server_r1.round,
                    server_r1.addresses.size(),
                    server_r1.punching ? 1 : 0, server_r1.connected ? 1 : 0,
                    server_r1.token.has_value() ? "yes" : "no");

            if (server_r1.error != peer_connect::ERROR_NONE) {
                DHT_LOG("  [hp] Round 1: server error %u\n", server_r1.error);
                // JS REMOTE_ABORTED (connect.js:535) throws out of probeRound
                // into the retry catch — the error can be relay-specific (the
                // relay forwarded to a mapping the server no longer owns), so
                // another relay is worth a try.
                fail_round1(state, ctx);
                return;
            }

            uint32_t effective_remote_fw = server_r1.firewall;
            if (effective_remote_fw == peer_connect::FIREWALL_UNKNOWN) {
                DHT_LOG("  [hp] Server firewall UNKNOWN, treating as CONSISTENT\n");
                effective_remote_fw = peer_connect::FIREWALL_CONSISTENT;
            }

            // Collect server's addresses (from payload + relay peerAddress)
            std::vector<Ipv4Address> server_addrs = server_r1.addresses;
            if (hp_resp.peer_address.has_value()) {
                server_addrs.push_back(*hp_resp.peer_address);
            }
            for (size_t i = 0; i < server_addrs.size(); i++) {
                DHT_LOG("  [hp] Server addr[%zu]: %s:%u\n", i,
                        server_addrs[i].host_string().c_str(),
                        server_addrs[i].port);
            }
            if (server_addrs.empty()) {
                // No target to punch at. JS cannot reach this (peerAddress
                // falls back to `to`, router.js:198); treat it as a failed
                // leg rather than a dead end.
                fail_round1(state, ctx);
                return;
            }

            // If server is OPEN, direct connect — no probing needed.
            // No NAT classification or sampling required for this path.
            if (server_r1.firewall == peer_connect::FIREWALL_OPEN) {
                HolepunchResult result;
                result.success = true;
                result.firewall = peer_connect::FIREWALL_OPEN;
                result.address = server_addrs[0];
                state->complete(result);
                return;
            }

            // Use our pool address as the relay sees us (resp.from.addr is
            // the wire `to` field set by the relay = our public mapping).
            Ipv4Address our_addr = resp.from.addr;

            // JS connect.js:578 does `c.puncher.nat.add(reply.to, reply.from)`
            // here. No explicit call is needed: this reply arrived on the pool
            // socket. PoolSocket::handle_message samples the wire `to`
            // field of responses matching the transaction and destination.

            // ------------------------------------------------------------------
            // Delay analysis and Round 2 until sampling settles, enough
            // observations arrive, or the bounded wait expires. The
            // timeout path uses the best classification available.
            // ------------------------------------------------------------------
            auto proceed = [state, ctx, server_r1, server_addrs,
                            our_addr, effective_remote_fw]() mutable {
                if (state->completed) return;

                // Re-derive pool_fw with fresh sampling. The puncher's
                // local_firewall_ was last set at run_round1 entry — it may
                // have been UNKNOWN; refresh it before is_unstable() reads it.
                uint32_t pool_fw_now = state->pool->nat_sampler().firewall();
                state->puncher->set_local_firewall(pool_fw_now);
                DHT_LOG("  [hp] Sampling settled: pool_fw=%u, remote_fw=%u "
                        "(effective=%u)\n",
                        pool_fw_now, server_r1.firewall, effective_remote_fw);

                // JS connect.js:623-625 — double-random NATs trigger a relay retry.
                if (effective_remote_fw >= peer_connect::FIREWALL_RANDOM &&
                    pool_fw_now >= peer_connect::FIREWALL_RANDOM) {
                    DHT_LOG("  [hp] Both sides RANDOM — cannot holepunch\n");
                    HolepunchResult aborted;
                    aborted.aborted = true;
                    state->complete(aborted);
                    return;
                }

                // Update puncher with server addresses from Round 1 response.
                state->puncher->set_remote_firewall(effective_remote_fw);
                std::string verified_host = server_addrs[0].host_string();
                state->puncher->update_remote(server_addrs, verified_host);

                // JS parity (connect.js:600-621): analyze() stability check.
                // Synchronous in C++ (sampling completion is gated above, so
                // by this point pool_fw_now reflects the final classification).
                //
                // JS _reopen (holepuncher.js:104-116,152-159): on an unstable
                // NAT, release the socket, acquire a fresh one, resample, and
                // re-run probeRound (connect.js:608). We wire on_reset_ to
                // reset() the sampler (clears the per-source dedup so the same
                // relay/routing nodes yield fresh samples) and re-run Round 1 —
                // on the SAME pool socket. We deliberately do NOT acquire a
                // fresh socket: the caller's pool_socket_handle/keepalive (the
                // relay→direct upgrade port) is pinned to this socket. That
                // recovers the common UNKNOWN cause (a lossy carrier that didn't
                // land ≥4 samples); the rarer "need a fresh NAT mapping" case is
                // flagged for live CGNAT validation.
                state->puncher->on_reset([state, ctx]() mutable {
                    if (state->completed) return;
                    DHT_LOG("  [hp] reopen: reset sampler + re-run Round 1\n");
                    state->reopening = true;
                    state->pool_sampling_done = false;
                    state->pool->nat_sampler().reset();
                    discover_pool_addresses(*state->pool, state->socket->table(),
                        ctx.relay_addr, [state, ctx](bool) mutable {
                            state->pool_sampling_done = true;
                            if (state->completed) return;
                            run_round1(state, std::move(ctx));
                        });
                });

                bool stable_ok = false;
                state->reopening = false;
                state->puncher->analyze(false, [&stable_ok](bool s) { stable_ok = s; });
                if (!stable_ok) {
                    state->puncher->analyze(true, [&stable_ok](bool s) { stable_ok = s; });
                    // analyze(true) fired on_reset_ → reopen kicked off; defer
                    // to the run_round1 re-entry instead of aborting now.
                    if (state->reopening) return;
                }
                if (!stable_ok) {
                    DHT_LOG("  [hp] NAT unstable after analyze() — abort\n");
                    state->complete({});
                    return;
                }

                // JS connect.js:611-613 — retry probeRound once when remote
                // firewall came back UNKNOWN OR no token was issued.
                const bool inconclusive =
                    server_r1.firewall == peer_connect::FIREWALL_UNKNOWN ||
                    !server_r1.token.has_value();
                if (inconclusive && !state->retried_round1) {
                    state->retried_round1 = true;
                    DHT_LOG("  [hp] Round 1 inconclusive (fw=%u, token=%s); "
                            "retrying in 1s\n",
                            server_r1.firewall,
                            server_r1.token.has_value() ? "yes" : "no");
                    state->sleeper->pause(1000, [state, ctx]() mutable {
                        if (state->completed) return;
                        run_round1(state, std::move(ctx));
                    });
                    return;
                }

                // JS: probeRound:582-591 — post-Round1 probe.
                if (effective_remote_fw < peer_connect::FIREWALL_RANDOM) {
                    DHT_LOG("  [hp] Post-Round1 probe to %s:%u\n",
                            server_addrs[0].host_string().c_str(),
                            server_addrs[0].port);
                    state->puncher->send_probe(server_addrs[0]);
                }

                // connect-7 — JS connect.js:296-307: client opts.holepunch
                // veto, after the probe round + analysis, before punching.
                // Args mirror JS: (puncher.remoteFirewall, nat.firewall,
                // puncher.remoteAddresses, nat.addresses). False → abort
                // (JS: HOLEPUNCH_ABORTED('Client aborted holepunch')).
                if (state->veto &&
                    !state->veto(effective_remote_fw,
                                 state->pool->nat_sampler().firewall(),
                                 server_addrs,
                                 state->pool->addresses())) {
                    DHT_LOG("  [hp] Client vetoed holepunch — aborting\n");
                    HolepunchResult vetoed;
                    vetoed.aborted = true;
                    state->complete(vetoed);
                    return;
                }

                // -------------------------------------------------------------
                // Round 2: punch exchange — tell server to start probing
                // -------------------------------------------------------------
                auto send_round2 = [state, ctx, server_addrs, server_r1,
                                    our_addr]() {
                    if (state->completed) return;

                    // JS: c.puncher.nat.freeze() — prevent NAT updates during punch
                    state->pool->nat_sampler().freeze();
                    DHT_LOG("  [hp] Our pool address (from relay): %s:%u\n",
                            our_addr.host_string().c_str(), our_addr.port);

                    // Re-derive pool_fw AT SEND TIME — the load-bearing fix.
                    // This is what the SERVER uses to pick its punch strategy.
                    uint32_t pool_fw_send = state->pool->nat_sampler().firewall();

                    HolepunchPayload punch;
                    punch.error = peer_connect::ERROR_NONE;
                    punch.firewall = pool_fw_send;
                    punch.round = 1;
                    punch.punching = true;

                    // JS connect.js:654,684 — `addresses: c.puncher.nat.addresses`,
                    // the FULL sampled set, exactly as round 1 sends it
                    // (:567). Sending only the relay's single observation left
                    // the server with one candidate to probe and no
                    // alternative when that mapping was not reachable from it
                    // — while round 1 had already advertised the whole set, so
                    // the two rounds disagreed about who we are.
                    auto punch_addrs = state->pool->addresses();
                    // An UNKNOWN classification yields no addresses at all, so
                    // keep the relay's observation as the safety net — that is
                    // what this round used to send unconditionally, and it is
                    // a real public mapping. Deliberately NOT falling back to
                    // ctx.local_addresses the way round 1 does: those are
                    // RFC1918 (holepunch::local_addresses only filters libuv's
                    // is_internal, i.e. loopback/link-local), and JS never puts
                    // LAN addresses in this field — nat.addresses is null when
                    // UNKNOWN and the encoder simply omits it.
                    if (punch_addrs.empty()) punch_addrs.push_back(our_addr);
                    punch.addresses = std::move(punch_addrs);

                    // Generate our token for address verification
                    punch.token = state->secure->token(server_addrs[0].host_string());
                    // Echo back the server's token
                    if (server_r1.token.has_value()) {
                        punch.remote_token = server_r1.token;
                    }

                auto punch_bytes = encode_holepunch_payload(punch);
                auto encrypted_punch = state->secure->encrypt(
                    punch_bytes.data(), punch_bytes.size());

                HolepunchMessage hp_msg2;
                hp_msg2.mode = peer_connect::MODE_FROM_CLIENT;
                hp_msg2.id = ctx.holepunch_id;
                hp_msg2.payload = std::move(encrypted_punch);
                hp_msg2.peer_address = ctx.peer_addr;

                messages::Request req2;
                req2.to.addr = ctx.relay_addr;
                req2.command = messages::CMD_PEER_HOLEPUNCH;
                req2.target = ctx.target;
                req2.value = encode_holepunch_msg(hp_msg2);

                DHT_LOG("  [hp] Sending round 2 (punching=true) to %s:%u\n",
                        ctx.relay_addr.host_string().c_str(),
                        ctx.relay_addr.port);

                // JS: openSession BEFORE sending round 2 (connect.js:557).
                // Prime our NAT mapping with low-TTL probe.
                if (!server_addrs.empty()) {
                    state->puncher->open_session(server_addrs[0]);
                }

                // Round 2 also via the pool socket — same rationale as Round 1.
                state->pool->request(req2,
                    [state](const messages::Response& r2resp) {
                        if (state->completed) return;
                        if (r2resp.value.has_value() && !r2resp.value->empty()) {
                            auto r2_msg = decode_holepunch_msg(
                                r2resp.value->data(), r2resp.value->size());
                            if (!r2_msg.payload.empty()) {
                                auto r2_dec = state->secure->decrypt(
                                    r2_msg.payload.data(), r2_msg.payload.size());
                                if (r2_dec) {
                                    auto r2_pay = decode_holepunch_payload(
                                        r2_dec->data(), r2_dec->size());
                                    DHT_LOG(
                                        "  [hp] Round 2 server: fw=%u err=%u "
                                        "punching=%d connected=%d addrs=%zu\n",
                                        r2_pay.firewall, r2_pay.error,
                                        r2_pay.punching ? 1 : 0,
                                        r2_pay.connected ? 1 : 0,
                                        r2_pay.addresses.size());

                                    if (r2_pay.error == peer_connect::ERROR_TRY_LATER) {
                                        // JS connect.js:527-533,698-701 — server
                                        // is throttling random punches. Wait a
                                        // jittered 10-20s (JS tryLater,
                                        // connect.js:713-716) and re-send Round 2.
                                        // Bounded so a permanently-busy server
                                        // can't pin us; cancelled by
                                        // state->completed (abort/upgrade).
                                        // NOTE (JS discrepancy): JS gates this on
                                        // c.relayToken (relayThrough only) and is
                                        // otherwise fatal. We retry unconditionally
                                        // — the C++ server keeps the session alive
                                        // on TRY_LATER (does not _abort like JS
                                        // without a relayToken), so a bounded retry
                                        // is the more-robust, internally-consistent
                                        // choice for the symmetric-CGNAT goal.
                                        constexpr int MAX_TRYLATER_RETRIES = 3;
                                        if (state->trylater_retries <
                                                MAX_TRYLATER_RETRIES &&
                                            state->round2_fn) {
                                            state->trylater_retries++;
                                            uint64_t delay =
                                                10000 + randombytes_uniform(10000);
                                            DHT_LOG("  [hp] Round 2: TRY_LATER — "
                                                    "retry %d in %llums\n",
                                                    state->trylater_retries,
                                                    static_cast<unsigned long long>(
                                                        delay));
                                            auto fn = state->round2_fn;
                                            state->sleeper->pause(delay,
                                                [state, fn]() {
                                                    if (state->completed) return;
                                                    (*fn)();
                                                });
                                            return;
                                        }
                                        state->complete({});
                                        return;
                                    }

                                    if (r2_pay.error != peer_connect::ERROR_NONE) {
                                        state->complete({});
                                        return;
                                    }

                                    if (!r2_pay.addresses.empty() && state->puncher) {
                                        std::string verified =
                                            r2_pay.addresses[0].host_string();
                                        state->puncher->update_remote(
                                            r2_pay.addresses, verified);
                                        DHT_LOG("  [hp] Updated puncher addresses "
                                                "from Round 2 (%zu addrs)\n",
                                                r2_pay.addresses.size());
                                    }
                                }
                            }
                        }
                    },
                    [](uint16_t) {
                        DHT_LOG("  [hp] Round 2: TIMEOUT (relay)\n");
                        // Timeout is OK — probing is already in progress
                    });

                // Start probing IMMEDIATELY after sending Round 2 — don't wait
                // for relay response. JS: roundPunch calls punch() right after
                // sending the update.
                state->puncher->punch();
                };  // end send_round2 lambda

                // JS: between Round 1 response and Round 2, connect.js calls
                // `await c.puncher.analyze(false)` which yields to the event
                // loop for ~analyze duration. During that yield the post-Round1
                // probe echo may arrive and complete the connection, skipping
                // Round 2. Approximate that with a 500ms delay before Round 2.
                // Store send_round2 on state so its own Round-2 response handler
                // can re-invoke it on a TRY_LATER reply (JS roundPunch recursion).
                state->round2_fn = std::make_shared<std::function<void()>>(
                    std::move(send_round2));
                auto sr2 = state->round2_fn;
                state->sleeper->pause(500, [state, sr2]() {
                    if (state->completed) return;  // Probe connected us!
                    (*sr2)();
                });
            };  // end proceed lambda

            // Hybrid wait for pool NAT sampling completion. Fast path: if
            // either the on_done flag fired OR we already have ≥ MIN_SAMPLES
            // samples, dispatch immediately. Otherwise poll every 100 ms,
            // capped at 2 s wall-clock so we don't hang on a stuck sampler.
            // JS awaits nat.analyzing. The native wait has a deadline.
            constexpr int MIN_SAMPLES = 4;
            if (state->pool_sampling_done ||
                state->pool->nat_sampler().sampled() >= MIN_SAMPLES) {
                proceed();
            } else {
                auto start = uv_now(state->socket->loop());
                auto poll = std::make_shared<std::function<void()>>();
                *poll = [state, proceed, start, poll]() mutable {
                    if (state->completed) return;
                    bool enough =
                        state->pool->nat_sampler().sampled() >= MIN_SAMPLES ||
                        state->pool_sampling_done;
                    uint64_t elapsed =
                        uv_now(state->socket->loop()) - start;
                    if (enough || elapsed >= 2000) {
                        DHT_LOG("  [hp] Sampling wait done "
                                "(sampled=%d, elapsed=%llums, fw=%u)\n",
                                state->pool->nat_sampler().sampled(),
                                static_cast<unsigned long long>(elapsed),
                                state->pool->nat_sampler().firewall());
                        proceed();
                        return;
                    }
                    state->wait_sampler->pause(100, *poll);
                };
                (*poll)();
            }
        },
        [state, ctx](uint16_t) {
            DHT_LOG("  [hp] Round 1: TIMEOUT (no response from relay)\n");
            // Finding M — the exact field failure: 81/81 attempts timed out
            // on one relay while six other nodes answered in the same
            // millisecond. Terminal only once the fallbacks run out.
            fail_round1(state, ctx);
        });
}
}  // anonymous namespace

// ---------------------------------------------------------------------------
// localAddresses — enumerate non-internal local IPv4 interfaces.
//
// JS: .analysis/js/hyperdht/lib/holepuncher.js:337-354 (localAddresses)
// ---------------------------------------------------------------------------

std::vector<Ipv4Address> local_addresses(uint16_t port) {
    std::vector<Ipv4Address> addrs;

    uv_interface_address_t* info = nullptr;
    int count = 0;
    int rc = uv_interface_addresses(&info, &count);
    if (rc != 0) {
        addrs.push_back(Ipv4Address::from_string("127.0.0.1", port));
        return addrs;
    }

    for (int i = 0; i < count; i++) {
        if (info[i].address.address4.sin_family != AF_INET) continue;
        if (info[i].is_internal) continue;

        char ip[INET_ADDRSTRLEN];
        uv_ip4_name(&info[i].address.address4, ip, sizeof(ip));
        addrs.push_back(Ipv4Address::from_string(ip, port));
    }

    uv_free_interface_addresses(info, count);

    if (addrs.empty()) {
        addrs.push_back(Ipv4Address::from_string("127.0.0.1", port));
    }
    return addrs;
}

// ---------------------------------------------------------------------------
// matchAddress — find best LAN address match by IP prefix.
//
// JS: .analysis/js/hyperdht/lib/holepuncher.js:356-386 (matchAddress)
// ---------------------------------------------------------------------------

std::optional<Ipv4Address> match_address(
    const std::vector<Ipv4Address>& my_addresses,
    const std::vector<Ipv4Address>& remote_addresses) {

    if (remote_addresses.empty()) return std::nullopt;

    int best_segment = 0;
    const Ipv4Address* best_addr = nullptr;

    for (const auto& local : my_addresses) {
        for (const auto& remote : remote_addresses) {
            // Compare octets (JS: split('.') and compare segments)
            if (local.host[0] != remote.host[0]) continue;

            // 1-octet match
            if (best_segment < 1) {
                best_segment = 1;
                best_addr = &remote;
            }

            if (local.host[1] != remote.host[1]) continue;

            // 2-octet match
            if (best_segment < 2) {
                best_segment = 2;
                best_addr = &remote;
            }

            if (local.host[2] != remote.host[2]) continue;

            // 3-octet match — immediate return (best possible).
            // Copy by value so callers don't depend on remote_addresses lifetime.
            return remote;
        }
    }

    if (best_addr) return *best_addr;
    return std::nullopt;
}

}  // namespace holepunch
}  // namespace hyperdht
