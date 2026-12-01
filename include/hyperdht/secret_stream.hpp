#pragma once

// Phase 5: SecretStream — XChaCha20-Poly1305 secretstream encryption
// Wraps Noise IK handshake keys into libsodium's secretstream for
// ongoing encrypted communication.
//
// Wire format:
//   Header (first message): uint24_le(56) + stream_id(32) + secretstream_header(24)
//   Data messages:          uint24_le(len) + encrypted_payload(len)
//     where encrypted_payload = tag(1) + ciphertext + mac(16)

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

#include <sodium.h>
#include <udx.h>
#include <uv.h>

#include "hyperdht/noise_wrap.hpp"

namespace hyperdht {
namespace secret_stream {

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

constexpr size_t KEYBYTES = 32;           // XChaCha20 key
constexpr size_t HEADERBYTES = 24;        // secretstream header
constexpr size_t ABYTES = 17;             // 1 tag byte + 16 MAC
constexpr size_t STREAM_ID_LEN = 32;      // Stream ID (BLAKE2b-256)
constexpr size_t ID_HEADER_BYTES = HEADERBYTES + STREAM_ID_LEN;  // 56

using StreamId = std::array<uint8_t, STREAM_ID_LEN>;
using Key = std::array<uint8_t, KEYBYTES>;

// ---------------------------------------------------------------------------
// Stream ID computation
// ---------------------------------------------------------------------------

// stream_id = BLAKE2b-256(NS_INITIATOR_or_RESPONDER, handshake_hash)
StreamId compute_stream_id(const noise::Hash& handshake_hash, bool is_initiator);

// ---------------------------------------------------------------------------
// uint24_le framing helpers
// ---------------------------------------------------------------------------

void write_uint24_le(uint8_t* buf, uint32_t value);
uint32_t read_uint24_le(const uint8_t* buf);

// ---------------------------------------------------------------------------
// SecretStream — encrypts/decrypts messages using secretstream
// ---------------------------------------------------------------------------

// Callbacks for timer events
using OnTimeoutCallback = std::function<void()>;
using OnKeepaliveCallback = std::function<void()>;

class SecretStream {
public:
    // Initialize from completed Noise IK handshake results
    // tx_key: our transmit key (from Noise split)
    // rx_key: our receive key (from Noise split)
    // handshake_hash: from completed Noise handshake
    // is_initiator: which side of the handshake we are
    // loop: optional libuv event loop for timer support (nullptr to disable)
    SecretStream(const Key& tx_key, const Key& rx_key,
                 const noise::Hash& handshake_hash, bool is_initiator,
                 uv_loop_t* loop = nullptr);

    ~SecretStream();

    // Non-copyable, non-movable (holds crypto state + timer handles)
    SecretStream(const SecretStream&) = delete;
    SecretStream& operator=(const SecretStream&) = delete;
    SecretStream(SecretStream&&) = delete;
    SecretStream& operator=(SecretStream&&) = delete;

    // Generate our header message (59 bytes: 3 + 56)
    // Must be sent as the FIRST message on the stream
    std::vector<uint8_t> create_header_message();

    // Process the remote's header message
    // Input: the 56-byte payload (after stripping uint24_le length prefix)
    // Returns false if stream ID doesn't match or header is invalid
    bool receive_header(const uint8_t* data, size_t len);

    // Is the stream ready for data? (both header sent and received)
    bool is_ready() const;

    // Encrypt a message for sending
    // Returns: framed message (uint24_le(len) + encrypted_payload)
    // Also refreshes the keepalive timer (we just sent data)
    std::vector<uint8_t> encrypt(const uint8_t* data, size_t len);

    // Decrypt a received message
    // Input: the encrypted payload (after stripping uint24_le length prefix)
    // Returns: decrypted plaintext, or nullopt on auth failure
    // Also refreshes the timeout timer (we just received data)
    // Empty messages (0-byte plaintext) are suppressed when keepalive is active
    std::optional<std::vector<uint8_t>> decrypt(const uint8_t* data, size_t len);

    // -----------------------------------------------------------------------
    // Keepalive / Timeout (matches JS @hyperswarm/secret-stream)
    // -----------------------------------------------------------------------

    // Set inactivity timeout (ms). If no data is received within this window,
    // the on_timeout callback fires. 0 = disabled. Refreshed on every decrypt().
    void set_timeout(uint64_t ms, OnTimeoutCallback cb);

    // Set keepalive interval (ms). If no data is sent within this window,
    // the on_keepalive callback fires (caller should send an empty message).
    // 0 = disabled. Refreshed on every encrypt().
    void set_keep_alive(uint64_t ms, OnKeepaliveCallback cb);

    // Stop all timers (call before destroying the stream)
    void stop_timers();

    // Refresh the inactivity timeout. JS refreshes on EVERY inbound raw
    // chunk (_onrawdata), including header bytes and partial frames that
    // don't yet complete a message — not just on fully-decrypted frames.
    void refresh_timeout() {
        if (timeout_timer_ != nullptr) uv_timer_again(timeout_timer_);
    }

    // Current timer values
    uint64_t timeout() const { return timeout_ms_; }
    uint64_t keep_alive() const { return keep_alive_ms_; }

    // Our stream ID and expected remote stream ID
    const StreamId& local_id() const { return local_id_; }
    const StreamId& remote_id() const { return remote_id_; }

    // Buffer size matches actual libsodium state
    static constexpr size_t STATE_BUF_SIZE = sizeof(crypto_secretstream_xchacha20poly1305_state);

private:
    bool is_initiator_;
    bool header_sent_ = false;
    bool header_received_ = false;

    StreamId local_id_;
    StreamId remote_id_;

    alignas(8) uint8_t push_state_[STATE_BUF_SIZE];
    alignas(8) uint8_t pull_state_[STATE_BUF_SIZE];

    Key tx_key_;
    Key rx_key_;
    uint8_t header_bytes_[HEADERBYTES];  // Generated during push init

    // Timer state
    uv_loop_t* loop_ = nullptr;
    uint64_t timeout_ms_ = 0;
    uint64_t keep_alive_ms_ = 0;
    uv_timer_t* timeout_timer_ = nullptr;
    uv_timer_t* keepalive_timer_ = nullptr;
    OnTimeoutCallback on_timeout_;
    OnKeepaliveCallback on_keepalive_;

    void start_timeout_timer();
    void start_keepalive_timer();
    void stop_timer(uv_timer_t*& timer);

    static void on_timeout_cb(uv_timer_t* handle);
    static void on_keepalive_cb(uv_timer_t* handle);
    static void on_timer_close(uv_handle_t* handle);
};

// ---------------------------------------------------------------------------
// SecretStreamDuplex — user-facing Duplex wrapper
//
// Composes a SecretStream crypto primitive with a caller-owned udx_stream_t
// to provide the full JS @hyperswarm/secret-stream API:
//   * Automatic header exchange (sends ours on start, parses theirs on read)
//   * Frame parser (uint24_le length + encrypted body)
//   * write() / end() / destroy() with drain callbacks
//   * on_connect / on_message / on_end / on_close events
//   * send_udp() / try_send_udp() unordered secretbox messages + on_udp_message
//   * set_timeout() / set_keep_alive() (delegates to SecretStream timers)
//
// Lifetime contract: the caller owns the udx_stream_t*. The Duplex installs
// its own read + close callbacks on the stream during start(), stores `this`
// in stream->data, and restores those slots on destruction. The caller MUST
// NOT destroy the stream before the Duplex is destroyed (or fires on_close).
// ---------------------------------------------------------------------------

// Max plaintext size per write — enforced by uint24_le frame length.
// Matches JS MAX_ATOMIC_WRITE = 0xFFFFFF (16 777 215) minus ABYTES.
constexpr size_t MAX_ATOMIC_WRITE = 0xFFFFFF - ABYTES;

// Pre-computed keys passed to SecretStreamDuplex constructor, equivalent to
// JS `handshake = { tx, rx, hash, publicKey, remotePublicKey }`.
struct DuplexHandshake {
    Key tx_key{};
    Key rx_key{};
    noise::Hash handshake_hash{};
    std::array<uint8_t, 32> public_key{};
    std::array<uint8_t, 32> remote_public_key{};
    bool is_initiator = false;
};

struct DuplexOptions {
    uint64_t keep_alive_ms = 0;   // 0 = disabled
    uint64_t timeout_ms    = 0;   // 0 = disabled
    bool enable_send       = true; // enable secretbox send/trySend + on_udp_message
    // Internal DHT observer, called before on_close while the raw stream is live.
    std::function<void(udx_stream_t*, const std::array<uint8_t, 32>&)> on_stream_error;
};

class SecretStreamDuplex {
public:
    // Event callback types
    using OnConnectCb   = std::function<void()>;
    using OnMessageCb   = std::function<void(const uint8_t* data, size_t len)>;
    using OnEndCb       = std::function<void()>;
    using OnCloseCb     = std::function<void(int error)>;
    using OnUdpMsgCb    = std::function<void(const uint8_t* data, size_t len)>;
    using WriteDoneCb   = std::function<void(int status)>;

    // Construct: caller-initialized stream, pre-computed handshake keys,
    // event loop for timers. Does NOT take ownership of the raw_stream.
    SecretStreamDuplex(udx_stream_t* raw_stream,
                       const DuplexHandshake& hs,
                       uv_loop_t* loop,
                       DuplexOptions opts = {});

    ~SecretStreamDuplex();

    SecretStreamDuplex(const SecretStreamDuplex&) = delete;
    SecretStreamDuplex& operator=(const SecretStreamDuplex&) = delete;
    SecretStreamDuplex(SecretStreamDuplex&&) = delete;
    SecretStreamDuplex& operator=(SecretStreamDuplex&&) = delete;

    // Event registration. Set before start() for guaranteed delivery.
    void on_connect(OnConnectCb cb)     { on_connect_ = std::move(cb); }
    void on_message(OnMessageCb cb)     { on_message_ = std::move(cb); }
    void on_end(OnEndCb cb)             { on_end_ = std::move(cb); }
    void on_close(OnCloseCb cb)         { on_close_ = std::move(cb); }
    void on_udp_message(OnUdpMsgCb cb)  { on_udp_message_ = std::move(cb); }

    // Start I/O: installs udx read callback, sends our header frame.
    // Idempotent.
    void start();

    // Write plaintext data. Encrypts + frames + writes to the UDX stream.
    // `cb` fires with 0 on successful drain or a negative error code.
    // Returns 0 on submission success, or negative on error (e.g. too big,
    // not connected, already destroyed).
    int write(const uint8_t* data, size_t len, WriteDoneCb cb = nullptr);

    // Graceful shutdown: marks end-of-stream and triggers UDX write_end.
    // on_close fires once the underlying stream finishes closing.
    void end();

    // Immediate destroy. Passes `error` to on_close. Idempotent.
    void destroy(int error = 0);

    // Unordered UDP messages via secretbox. Bypasses the reliable stream.
    // Returns 0 on submission success, negative on error.
    // Requires enable_send == true in construction options.
    int send_udp(const uint8_t* data, size_t len);
    int try_send_udp(const uint8_t* data, size_t len);

    // Timer configuration (delegates to internal SecretStream).
    // Setting keep_alive > 0 makes the stream auto-write an empty frame
    // on idle; the peer's matching keep_alive will swallow it silently.
    // Setting timeout > 0 auto-destroys on idle receive.
    void set_timeout(uint64_t ms);
    void set_keep_alive(uint64_t ms);

    // --- Relay→direct upgrade taps (JS PR #266 family) ---
    //
    // Optional attachment used ONLY by the relay→direct upgrade
    // (relay_upgrade::UpgradeContext). Zero behaviour change when unset: the
    // taps are null and the installed udx firewall callback just returns
    // "accept". The emitted stream carries the upgrade machinery here so the
    // firewall / remote-changed / raw-activity taps can reach it via
    // stream->data → Duplex → context. See docs/RELAY-UPGRADE-PORT.md.
    //
    //   ctx             opaque owner kept alive for the Duplex's lifetime
    //   on_raw_activity fired on ANY inbound data/message BEFORE framing —
    //                   the doc's `ondirect` signal (direct-path arrival)
    //   on_firewall     fired from the udx firewall callback (packet on a
    //                   socket != the stream's) — isRelay / onsocket hook
    //   on_close        fired when the stream is torn down — liveness gate
    void attach_upgrade(
        std::shared_ptr<void> ctx,
        std::function<void()> on_raw_activity,
        std::function<void(udx_socket_t*, const struct sockaddr*)> on_firewall,
        std::function<void()> on_close);

    // Raw pointer to the attached upgrade context (for the captureless udx
    // remote-changed callback, which reaches it via stream->data → Duplex).
    // Null when no upgrade is attached.
    void* upgrade_ctx() const { return upgrade_attachment_.get(); }

    // State
    bool is_connected() const { return connected_; }
    bool is_destroyed() const { return destroyed_; }
    bool is_ended() const     { return ended_; }

    // Identity / metadata (zero-copy views)
    const StreamId& local_id()  const { return crypto_.local_id(); }
    const StreamId& remote_id() const { return crypto_.remote_id(); }
    const noise::Hash& handshake_hash() const { return hs_.handshake_hash; }
    const std::array<uint8_t, 32>& public_key() const { return hs_.public_key; }
    const std::array<uint8_t, 32>& remote_public_key() const {
        return hs_.remote_public_key;
    }
    bool is_initiator() const { return hs_.is_initiator; }

    // Traffic counters (bytes AFTER our framing + encryption).
    uint64_t raw_bytes_read()    const { return raw_bytes_read_; }
    uint64_t raw_bytes_written() const { return raw_bytes_written_; }

    // JS rawBytesRead/rawBytesWritten predicate, excluding the setup header.
    // Writes count when submitted, without waiting for a transport ACK.
    bool has_exchanged_payload() const { return payload_received_ && payload_submitted_; }

    // Current timer values (delegates to internal SecretStream). Useful
    // for tests that verify `DuplexOptions::keep_alive_ms` was applied.
    uint64_t keep_alive_ms() const { return crypto_.keep_alive(); }
    uint64_t timeout_ms()    const { return crypto_.timeout(); }

    // Access the underlying raw UDX stream (read-only). Caller should NOT
    // install their own callbacks while the Duplex owns the stream.
    udx_stream_t* raw_stream() { return raw_stream_; }

    // Read-side backpressure. `pause_read()` stops UDX from delivering
    // further reliable frames so the peer's congestion window closes;
    // `resume_read()` re-arms delivery. Both are no-ops before `start()`
    // and after `destroy()`, and both are idempotent.
    //
    // JS gets this for free from the Node.js Readable highWaterMark
    // (.analysis/js/@hyperswarm/secret-stream/index.js:123-153 wires the
    // 'data' listener into streamx, which pauses on its own).
    //
    // Unordered datagrams (send_udp / on_udp_message) are NOT affected —
    // they are lossy by contract, so buffering them serves nothing.
    void pause_read();
    void resume_read();
    bool is_read_paused() const { return read_paused_; }

private:
    udx_stream_t* raw_stream_;
    uv_loop_t*    loop_;
    DuplexHandshake hs_;
    DuplexOptions   opts_;
    SecretStream    crypto_;

    // Lifecycle flags
    bool started_   = false;
    bool connected_ = false;   // both headers exchanged
    bool header_sent_ = false;
    bool header_received_ = false;
    bool ended_     = false;   // user called end()
    bool destroyed_ = false;
    bool read_started_ = false;
    bool read_paused_ = false;  // user called pause_read() (see above)
    // UV_EOF that arrived while paused; delivered after recv_buf_ drains so
    // the consumer never sees end-of-stream before the bytes preceding it.
    bool end_pending_ = false;
    int  close_error_ = 0;
    bool on_close_fired_ = false;

    // Incoming frame parser state
    // Byte accumulator. Holds one partial frame normally, but grows to the
    // whole paused backlog while read_paused_ (see pause_read).
    std::vector<uint8_t> recv_buf_;

    // Ceiling on that backlog. Pausing no longer stalls the sender at the
    // wire level, so without this a peer can make a paused stream allocate
    // without limit. Mirrors the pending_messages_ cap: over the line is a
    // resource violation and the stream is destroyed.
    static constexpr size_t kMaxPausedBacklog = 4 * 1024 * 1024;

    // Messages received before on_connect fires (JS buffers these
    // implicitly via Node.js Readable stream internals). Replayed
    // in order from maybe_fire_connect() after on_connect_ fires.
    std::vector<std::vector<uint8_t>> pending_messages_;

    // Unordered secretbox send/recv state (JS `_sendState`)
    bool send_state_ready_ = false;
    std::array<uint8_t, 32> secretbox_tx_key_{};
    std::array<uint8_t, 32> secretbox_rx_key_{};
    std::array<uint8_t, 8>  nonce_counter_{};  // current outgoing counter
    std::array<uint8_t, 8>  nonce_initial_{};  // counter wrap detection

    // Byte counters
    uint64_t raw_bytes_read_    = 0;
    uint64_t raw_bytes_written_ = 0;
    bool payload_received_ = false;
    bool payload_submitted_ = false;

    // Event callbacks
    OnConnectCb   on_connect_;
    OnMessageCb   on_message_;
    OnEndCb       on_end_;
    OnCloseCb     on_close_;
    OnUdpMsgCb    on_udp_message_;

    // Relay→direct upgrade attachment (see attach_upgrade). Null unless the
    // stream was emitted over a relay with a pending direct upgrade. The
    // shared_ptr keeps the upgrade context alive for the Duplex's lifetime;
    // the taps capture the context by RAW pointer (no ownership cycle).
    std::shared_ptr<void> upgrade_attachment_;
    std::function<void()> on_raw_activity_;
    std::function<void(udx_socket_t*, const struct sockaddr*)> on_upgrade_firewall_;
    std::function<void()> on_upgrade_close_;

    // Liveness flag shared with async callbacks. Set to true in the
    // constructor, reset to false in the destructor. Write/send ack
    // callbacks capture a copy of this shared_ptr and check it before
    // touching any instance state — this breaks the dangling-pointer
    // trap where an in-flight UDX callback runs after the Duplex is
    // destroyed.
    std::shared_ptr<bool> alive_;

    // Pending user write-done callbacks keyed by the write request pointer.
    // Stored via heap-alloc WriteCtx (see .cpp).

    // Helpers
    void setup_secret_send();
    void send_header_frame();
    void process_incoming_bytes(const uint8_t* data, size_t len);

    // Extract frames until the buffer is short or the consumer pauses.
    // Returns false if `this` was destroyed mid-drain — callers MUST NOT
    // touch any member after that. try_extract_frame() can reach destroy()
    // (malformed frame) or a user callback that does, and the FFI layer
    // deletes the Duplex synchronously from on_close.
    bool drain_frames();
    bool try_extract_frame();    // returns true if a full frame was consumed
    void handle_frame(std::vector<uint8_t> msg);
    void maybe_fire_connect();
    void fire_close(int err, udx_stream_t* raw = nullptr);
    std::vector<uint8_t> box_message(const uint8_t* data, size_t len);
    bool unbox_message(const uint8_t* data, size_t len,
                       std::vector<uint8_t>& out);

    // UDX callbacks — installed on the raw stream during start().
    static void on_udx_read(udx_stream_t* s, ssize_t nread, const uv_buf_t* buf);
    static void on_udx_close(udx_stream_t* s, int err);
    static void on_udx_recv_message(udx_stream_t* s, ssize_t nread, const uv_buf_t* buf);
    // Relay→direct upgrade firewall (JS PR #266). Routes a socket-mismatched
    // packet to the upgrade tap; returns 0 (accept) always — including when
    // no upgrade is attached, matching prior no-firewall behaviour.
    static int on_udx_firewall(udx_stream_t* s, udx_socket_t* sock,
                               const struct sockaddr* from);
};

}  // namespace secret_stream
}  // namespace hyperdht
