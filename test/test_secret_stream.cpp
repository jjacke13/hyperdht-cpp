#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <sodium.h>
#include <uv.h>

#include "hyperdht/noise_wrap.hpp"
#include "hyperdht/secret_stream.hpp"

using namespace hyperdht::noise;
using namespace hyperdht::secret_stream;

// ---------------------------------------------------------------------------
// Hex helpers
// ---------------------------------------------------------------------------

static std::string to_hex(const uint8_t* data, size_t len) {
    static const char hex_chars[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; i++) {
        out.push_back(hex_chars[data[i] >> 4]);
        out.push_back(hex_chars[data[i] & 0x0F]);
    }
    return out;
}

template <size_t N>
static std::string to_hex(const std::array<uint8_t, N>& arr) {
    return to_hex(arr.data(), N);
}

// ---------------------------------------------------------------------------
// Stream ID — verify against JS namespace values
// ---------------------------------------------------------------------------

TEST(SecretStreamId, ComputeMatchesJS) {
    // Use a known handshake hash (all 0x03) — same as JS test
    Hash hh{};
    hh.fill(0x03);

    auto id_i = compute_stream_id(hh, true);
    auto id_r = compute_stream_id(hh, false);

    // Verify against JS-computed values
    EXPECT_EQ(to_hex(id_i),
        "a4c8a368031ef0728b3c0d42f16e97922e45f2d2b01dfc06708e1973b4585ce3")
        << "Initiator stream ID should match JS";
    EXPECT_EQ(to_hex(id_r),
        "d7f3a6c98dba0cc220b799ee63cf8202d2a5ce2db07afea79aa01231e77e3366")
        << "Responder stream ID should match JS";

    // Initiator ≠ responder
    EXPECT_NE(id_i, id_r);
}

// ---------------------------------------------------------------------------
// uint24_le framing
// ---------------------------------------------------------------------------

TEST(SecretStreamFrame, Uint24LE) {
    uint8_t buf[3];

    write_uint24_le(buf, 56);
    EXPECT_EQ(buf[0], 56);
    EXPECT_EQ(buf[1], 0);
    EXPECT_EQ(buf[2], 0);
    EXPECT_EQ(read_uint24_le(buf), 56u);

    write_uint24_le(buf, 0x123456);
    EXPECT_EQ(read_uint24_le(buf), 0x123456u);
}

// ---------------------------------------------------------------------------
// Header exchange — self test (C++ initiator ↔ C++ responder)
// ---------------------------------------------------------------------------

TEST(SecretStreamHeader, SelfExchange) {
    // Do a Noise handshake to get real keys
    Seed i_seed{};
    i_seed.fill(0x00);
    Seed r_seed{};
    r_seed.fill(0xFF);
    auto i_kp = generate_keypair(i_seed);
    auto r_kp = generate_keypair(r_seed);

    uint8_t prologue[] = {0x00};
    NoiseIK initiator(true, i_kp, prologue, 1, &r_kp.public_key);
    NoiseIK responder(false, r_kp, prologue, 1, nullptr);

    auto msg1 = initiator.send();
    auto p1 = responder.recv(msg1.data(), msg1.size());
    ASSERT_TRUE(p1.has_value());

    auto msg2 = responder.send();
    auto p2 = initiator.recv(msg2.data(), msg2.size());
    ASSERT_TRUE(p2.has_value());

    ASSERT_TRUE(initiator.is_complete());
    ASSERT_TRUE(responder.is_complete());

    // Create SecretStream for both sides
    SecretStream ss_i(initiator.tx_key(), initiator.rx_key(),
                      initiator.handshake_hash(), true);
    SecretStream ss_r(responder.tx_key(), responder.rx_key(),
                      responder.handshake_hash(), false);

    // Stream IDs should be complementary
    EXPECT_EQ(ss_i.local_id(), ss_r.remote_id());
    EXPECT_EQ(ss_i.remote_id(), ss_r.local_id());

    // Create header messages
    auto hdr_i = ss_i.create_header_message();
    auto hdr_r = ss_r.create_header_message();

    EXPECT_EQ(hdr_i.size(), 59u);  // 3 + 56
    EXPECT_EQ(hdr_r.size(), 59u);

    // Verify length prefix
    EXPECT_EQ(read_uint24_le(hdr_i.data()), 56u);
    EXPECT_EQ(read_uint24_le(hdr_r.data()), 56u);

    // Exchange headers (strip the 3-byte length prefix)
    EXPECT_TRUE(ss_i.receive_header(hdr_r.data() + 3, 56));
    EXPECT_TRUE(ss_r.receive_header(hdr_i.data() + 3, 56));

    EXPECT_TRUE(ss_i.is_ready());
    EXPECT_TRUE(ss_r.is_ready());
}

// ---------------------------------------------------------------------------
// Wrong stream ID — header should be rejected
// ---------------------------------------------------------------------------

TEST(SecretStreamHeader, WrongStreamIdRejected) {
    Seed i_seed{};
    i_seed.fill(0x00);
    Seed r_seed{};
    r_seed.fill(0xFF);
    auto i_kp = generate_keypair(i_seed);
    auto r_kp = generate_keypair(r_seed);

    uint8_t prologue[] = {0x00};
    NoiseIK initiator(true, i_kp, prologue, 1, &r_kp.public_key);
    NoiseIK responder(false, r_kp, prologue, 1, nullptr);

    auto msg1 = initiator.send();
    responder.recv(msg1.data(), msg1.size());
    auto msg2 = responder.send();
    initiator.recv(msg2.data(), msg2.size());

    SecretStream ss_i(initiator.tx_key(), initiator.rx_key(),
                      initiator.handshake_hash(), true);

    // Create a fake header with wrong stream ID
    uint8_t fake_header[56] = {};
    std::memset(fake_header, 0xAA, 32);  // Wrong stream ID
    EXPECT_FALSE(ss_i.receive_header(fake_header, 56));
    EXPECT_FALSE(ss_i.is_ready());
}

// ---------------------------------------------------------------------------
// Full encrypt/decrypt round-trip
// ---------------------------------------------------------------------------

TEST(SecretStreamData, EncryptDecryptRoundTrip) {
    Seed i_seed{};
    i_seed.fill(0x00);
    Seed r_seed{};
    r_seed.fill(0xFF);
    auto i_kp = generate_keypair(i_seed);
    auto r_kp = generate_keypair(r_seed);

    uint8_t prologue[] = {0x00};
    NoiseIK initiator(true, i_kp, prologue, 1, &r_kp.public_key);
    NoiseIK responder(false, r_kp, prologue, 1, nullptr);

    auto msg1 = initiator.send();
    responder.recv(msg1.data(), msg1.size());
    auto msg2 = responder.send();
    initiator.recv(msg2.data(), msg2.size());

    SecretStream ss_i(initiator.tx_key(), initiator.rx_key(),
                      initiator.handshake_hash(), true);
    SecretStream ss_r(responder.tx_key(), responder.rx_key(),
                      responder.handshake_hash(), false);

    // Exchange headers
    auto hdr_i = ss_i.create_header_message();
    auto hdr_r = ss_r.create_header_message();
    ASSERT_TRUE(ss_i.receive_header(hdr_r.data() + 3, 56));
    ASSERT_TRUE(ss_r.receive_header(hdr_i.data() + 3, 56));

    // Initiator → Responder
    std::string msg = "hello secret stream";
    auto encrypted = ss_i.encrypt(
        reinterpret_cast<const uint8_t*>(msg.data()), msg.size());

    // Verify framing: uint24_le(len) + encrypted_payload
    uint32_t enc_len = read_uint24_le(encrypted.data());
    EXPECT_EQ(enc_len, msg.size() + ABYTES);
    EXPECT_EQ(encrypted.size(), 3 + enc_len);

    // Decrypt on responder side
    auto decrypted = ss_r.decrypt(encrypted.data() + 3, enc_len);
    ASSERT_TRUE(decrypted.has_value());
    EXPECT_EQ(std::string(decrypted->begin(), decrypted->end()), msg);

    // Responder → Initiator
    std::string reply = "reply from responder";
    auto enc_reply = ss_r.encrypt(
        reinterpret_cast<const uint8_t*>(reply.data()), reply.size());
    uint32_t reply_len = read_uint24_le(enc_reply.data());
    auto dec_reply = ss_i.decrypt(enc_reply.data() + 3, reply_len);
    ASSERT_TRUE(dec_reply.has_value());
    EXPECT_EQ(std::string(dec_reply->begin(), dec_reply->end()), reply);
}

// ---------------------------------------------------------------------------
// Multiple messages maintain secretstream state
// ---------------------------------------------------------------------------

TEST(SecretStreamData, MultipleMessages) {
    Seed i_seed{};
    i_seed.fill(0x00);
    Seed r_seed{};
    r_seed.fill(0xFF);
    auto i_kp = generate_keypair(i_seed);
    auto r_kp = generate_keypair(r_seed);

    uint8_t prologue[] = {0x00};
    NoiseIK initiator(true, i_kp, prologue, 1, &r_kp.public_key);
    NoiseIK responder(false, r_kp, prologue, 1, nullptr);

    auto msg1 = initiator.send();
    responder.recv(msg1.data(), msg1.size());
    auto msg2 = responder.send();
    initiator.recv(msg2.data(), msg2.size());

    SecretStream ss_i(initiator.tx_key(), initiator.rx_key(),
                      initiator.handshake_hash(), true);
    SecretStream ss_r(responder.tx_key(), responder.rx_key(),
                      responder.handshake_hash(), false);

    auto hdr_i = ss_i.create_header_message();
    auto hdr_r = ss_r.create_header_message();
    ss_i.receive_header(hdr_r.data() + 3, 56);
    ss_r.receive_header(hdr_i.data() + 3, 56);

    // Send 10 messages, verify all decrypt correctly
    for (int i = 0; i < 10; i++) {
        std::string msg = "message #" + std::to_string(i);
        auto enc = ss_i.encrypt(
            reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
        uint32_t len = read_uint24_le(enc.data());
        auto dec = ss_r.decrypt(enc.data() + 3, len);
        ASSERT_TRUE(dec.has_value()) << "Failed to decrypt message " << i;
        EXPECT_EQ(std::string(dec->begin(), dec->end()), msg);
    }
}

// ---------------------------------------------------------------------------
// Tampered ciphertext — decryption should fail
// ---------------------------------------------------------------------------

TEST(SecretStreamData, TamperedCiphertextFails) {
    Seed i_seed{};
    i_seed.fill(0x00);
    Seed r_seed{};
    r_seed.fill(0xFF);
    auto i_kp = generate_keypair(i_seed);
    auto r_kp = generate_keypair(r_seed);

    uint8_t prologue[] = {0x00};
    NoiseIK initiator(true, i_kp, prologue, 1, &r_kp.public_key);
    NoiseIK responder(false, r_kp, prologue, 1, nullptr);

    auto msg1 = initiator.send();
    responder.recv(msg1.data(), msg1.size());
    auto msg2 = responder.send();
    initiator.recv(msg2.data(), msg2.size());

    SecretStream ss_i(initiator.tx_key(), initiator.rx_key(),
                      initiator.handshake_hash(), true);
    SecretStream ss_r(responder.tx_key(), responder.rx_key(),
                      responder.handshake_hash(), false);

    auto hdr_i = ss_i.create_header_message();
    auto hdr_r = ss_r.create_header_message();
    ss_i.receive_header(hdr_r.data() + 3, 56);
    ss_r.receive_header(hdr_i.data() + 3, 56);

    std::string msg = "sensitive data";
    auto enc = ss_i.encrypt(
        reinterpret_cast<const uint8_t*>(msg.data()), msg.size());

    // Tamper with encrypted payload
    enc[5] ^= 0xFF;

    uint32_t len = read_uint24_le(enc.data());
    auto dec = ss_r.decrypt(enc.data() + 3, len);
    EXPECT_FALSE(dec.has_value()) << "Tampered ciphertext should fail";
}

// ---------------------------------------------------------------------------
// Helper: create a handshake pair and return ready SecretStreams
// ---------------------------------------------------------------------------

struct StreamPair {
    std::unique_ptr<SecretStream> initiator;
    std::unique_ptr<SecretStream> responder;
};

static StreamPair make_stream_pair(uv_loop_t* loop = nullptr) {
    Seed i_seed{};
    i_seed.fill(0x11);
    Seed r_seed{};
    r_seed.fill(0x22);
    auto i_kp = generate_keypair(i_seed);
    auto r_kp = generate_keypair(r_seed);

    uint8_t prologue[] = {0x00};
    NoiseIK initiator(true, i_kp, prologue, 1, &r_kp.public_key);
    NoiseIK responder(false, r_kp, prologue, 1, nullptr);

    auto msg1 = initiator.send();
    responder.recv(msg1.data(), msg1.size());
    auto msg2 = responder.send();
    initiator.recv(msg2.data(), msg2.size());

    auto ss_i = std::make_unique<SecretStream>(
        initiator.tx_key(), initiator.rx_key(),
        initiator.handshake_hash(), true, loop);
    auto ss_r = std::make_unique<SecretStream>(
        responder.tx_key(), responder.rx_key(),
        responder.handshake_hash(), false, loop);

    auto hdr_i = ss_i->create_header_message();
    auto hdr_r = ss_r->create_header_message();
    ss_i->receive_header(hdr_r.data() + 3, 56);
    ss_r->receive_header(hdr_i.data() + 3, 56);

    return {std::move(ss_i), std::move(ss_r)};
}

// ---------------------------------------------------------------------------
// Timeout timer tests
// ---------------------------------------------------------------------------

TEST(SecretStreamTimeout, FiresOnInactivity) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    auto [ss_i, ss_r] = make_stream_pair(&loop);

    bool timed_out = false;
    ss_r->set_timeout(50, [&timed_out]() { timed_out = true; });

    EXPECT_EQ(ss_r->timeout(), 50u);

    // The timeout timer is uv_unref'd (JS parity — the stream's UDX socket
    // is what keeps the loop alive, not the bookkeeping timer). This unit
    // test has no real socket, so add a ref'd keeper handle to model that
    // liveness; without it UV_RUN_DEFAULT would exit before the unref'd
    // timeout fires.
    uv_timer_t keeper;
    uv_timer_init(&loop, &keeper);
    uv_timer_start(&keeper, [](uv_timer_t* t) {
        uv_close(reinterpret_cast<uv_handle_t*>(t), nullptr);
    }, 200, 0);

    // Run loop — timeout should fire after ~50ms (keeper holds the loop
    // open until 200ms, then closes itself).
    uv_run(&loop, UV_RUN_DEFAULT);

    EXPECT_TRUE(timed_out);

    ss_i->stop_timers();
    ss_r->stop_timers();
    uv_run(&loop, UV_RUN_DEFAULT);  // drain close callbacks
    uv_loop_close(&loop);
}

TEST(SecretStreamTimeout, RefreshedByDecrypt) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    auto [ss_i, ss_r] = make_stream_pair(&loop);

    int timeout_count = 0;
    ss_r->set_timeout(100, [&timeout_count]() { timeout_count++; });

    // After 60ms, send a message to refresh the timer
    uv_timer_t refresh_timer;
    uv_timer_init(&loop, &refresh_timer);
    struct RefreshCtx {
        SecretStream* sender;
        SecretStream* receiver;
    };
    RefreshCtx ctx{ss_i.get(), ss_r.get()};
    refresh_timer.data = &ctx;

    uv_timer_start(&refresh_timer, [](uv_timer_t* t) {
        auto* c = static_cast<RefreshCtx*>(t->data);
        std::string msg = "keepalive data";
        auto enc = c->sender->encrypt(
            reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
        uint32_t len = read_uint24_le(enc.data());
        c->receiver->decrypt(enc.data() + 3, len);  // refreshes timeout
    }, 60, 0);

    // After 180ms, stop everything — timeout should NOT have fired
    // (was refreshed at 60ms, so next fire would be at 160ms... let's check)
    uv_timer_t stop_timer;
    uv_timer_init(&loop, &stop_timer);
    stop_timer.data = &loop;
    uv_timer_start(&stop_timer, [](uv_timer_t* t) {
        uv_stop(static_cast<uv_loop_t*>(t->data));
    }, 130, 0);

    uv_run(&loop, UV_RUN_DEFAULT);

    // Timeout should NOT have fired (refreshed at 60ms → would fire at 160ms)
    EXPECT_EQ(timeout_count, 0);

    ss_i->stop_timers();
    ss_r->stop_timers();
    uv_close(reinterpret_cast<uv_handle_t*>(&refresh_timer), nullptr);
    uv_close(reinterpret_cast<uv_handle_t*>(&stop_timer), nullptr);
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// Keepalive timer tests
// ---------------------------------------------------------------------------

TEST(SecretStreamKeepalive, FiresOnIdle) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    auto [ss_i, ss_r] = make_stream_pair(&loop);

    int keepalive_count = 0;
    ss_i->set_keep_alive(30, [&keepalive_count]() { keepalive_count++; });

    EXPECT_EQ(ss_i->keep_alive(), 30u);

    // Run for 100ms — should fire ~3 times
    uv_timer_t stop_timer;
    uv_timer_init(&loop, &stop_timer);
    stop_timer.data = &loop;
    uv_timer_start(&stop_timer, [](uv_timer_t* t) {
        uv_stop(static_cast<uv_loop_t*>(t->data));
    }, 100, 0);

    uv_run(&loop, UV_RUN_DEFAULT);

    EXPECT_GE(keepalive_count, 2);
    EXPECT_LE(keepalive_count, 4);

    ss_i->stop_timers();
    ss_r->stop_timers();
    uv_close(reinterpret_cast<uv_handle_t*>(&stop_timer), nullptr);
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(SecretStreamKeepalive, RefreshedByEncrypt) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    auto [ss_i, ss_r] = make_stream_pair(&loop);

    int keepalive_count = 0;
    ss_i->set_keep_alive(80, [&keepalive_count]() { keepalive_count++; });

    // Send data every 50ms — keepalive should never fire (refreshed each time)
    uv_timer_t send_timer;
    uv_timer_init(&loop, &send_timer);
    send_timer.data = ss_i.get();
    uv_timer_start(&send_timer, [](uv_timer_t* t) {
        auto* ss = static_cast<SecretStream*>(t->data);
        std::string msg = "data";
        ss->encrypt(reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
    }, 50, 50);

    // Stop after 200ms
    uv_timer_t stop_timer;
    uv_timer_init(&loop, &stop_timer);
    stop_timer.data = &loop;
    uv_timer_start(&stop_timer, [](uv_timer_t* t) {
        uv_stop(static_cast<uv_loop_t*>(t->data));
    }, 200, 0);

    uv_run(&loop, UV_RUN_DEFAULT);

    // Keepalive should NOT have fired (encrypt refreshes it)
    EXPECT_EQ(keepalive_count, 0);

    ss_i->stop_timers();
    ss_r->stop_timers();
    uv_close(reinterpret_cast<uv_handle_t*>(&send_timer), nullptr);
    uv_close(reinterpret_cast<uv_handle_t*>(&stop_timer), nullptr);
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// Empty message suppression
// ---------------------------------------------------------------------------

TEST(SecretStreamKeepalive, EmptyMessageSuppressed) {
    auto [ss_i, ss_r] = make_stream_pair();

    // Set keepalive on responder so empty messages are suppressed
    ss_r->set_keep_alive(1000, []() {});

    // Encrypt an empty message (keepalive heartbeat)
    auto enc = ss_i->encrypt(nullptr, 0);
    ASSERT_FALSE(enc.empty());

    // Decrypt — should return nullopt (suppressed)
    uint32_t len = read_uint24_le(enc.data());
    auto dec = ss_r->decrypt(enc.data() + 3, len);
    EXPECT_FALSE(dec.has_value()) << "Empty keepalive should be suppressed";
}

TEST(SecretStreamKeepalive, EmptyMessagePassesThroughWithoutKeepalive) {
    auto [ss_i, ss_r] = make_stream_pair();

    // No keepalive set — empty messages should pass through
    EXPECT_EQ(ss_r->keep_alive(), 0u);

    auto enc = ss_i->encrypt(nullptr, 0);
    ASSERT_FALSE(enc.empty());

    uint32_t len = read_uint24_le(enc.data());
    auto dec = ss_r->decrypt(enc.data() + 3, len);
    ASSERT_TRUE(dec.has_value());
    EXPECT_TRUE(dec->empty()) << "Empty message should pass through without keepalive";
}

// ============================================================================
// SecretStreamDuplex — full-API tests using a real pair of UDX streams
// on a single libuv event loop.
// ============================================================================

namespace duplex_test {

// Build a full handshake pair (noise) + convert into two DuplexHandshake
// structs back-to-back.
static std::pair<DuplexHandshake, DuplexHandshake> make_handshake_pair() {
    Seed is{}, rs{};
    is.fill(0x11);
    rs.fill(0x22);
    auto ikp = generate_keypair(is);
    auto rkp = generate_keypair(rs);

    uint8_t prologue[] = {0x00};
    NoiseIK initiator(true,  ikp, prologue, 1, &rkp.public_key);
    NoiseIK responder(false, rkp, prologue, 1, nullptr);

    auto m1 = initiator.send();
    auto r1 = responder.recv(m1.data(), m1.size());
    EXPECT_TRUE(r1.has_value());
    auto m2 = responder.send();
    auto r2 = initiator.recv(m2.data(), m2.size());
    EXPECT_TRUE(r2.has_value());

    DuplexHandshake ih{};
    ih.tx_key = initiator.tx_key();
    ih.rx_key = initiator.rx_key();
    ih.handshake_hash = initiator.handshake_hash();
    ih.public_key = ikp.public_key;
    ih.remote_public_key = rkp.public_key;
    ih.is_initiator = true;

    DuplexHandshake rh{};
    rh.tx_key = responder.tx_key();
    rh.rx_key = responder.rx_key();
    rh.handshake_hash = responder.handshake_hash();
    rh.public_key = rkp.public_key;
    rh.remote_public_key = ikp.public_key;
    rh.is_initiator = false;

    return {ih, rh};
}

// Fixture that owns two UDX streams connected via two loopback sockets.
// Mirrors `test_udx.cpp::LoopbackWriteRead` setup. The `shutdown()` method
// tears everything down cleanly from inside a libuv callback: destroy the
// duplexes first (which destroy the streams async), then close the sockets.
struct DuplexLoopback {
    uv_loop_t loop;
    udx_t udx;
    udx_socket_t sock1;
    udx_socket_t sock2;
    udx_stream_t stream1;
    udx_stream_t stream2;
    bool shutdown_called = false;

    DuplexLoopback() {
        uv_loop_init(&loop);
        udx_init(&loop, &udx, nullptr);
        udx_socket_init(&udx, &sock1, nullptr);
        udx_socket_init(&udx, &sock2, nullptr);

        struct sockaddr_in a{};
        uv_ip4_addr("127.0.0.1", 0, &a);
        udx_socket_bind(&sock1, reinterpret_cast<const struct sockaddr*>(&a), 0);
        udx_socket_bind(&sock2, reinterpret_cast<const struct sockaddr*>(&a), 0);

        udx_stream_init(&udx, &stream1, 1, nullptr, nullptr);
        udx_stream_init(&udx, &stream2, 2, nullptr, nullptr);

        struct sockaddr_in b1{}, b2{};
        int len = sizeof(b1);
        udx_socket_getsockname(&sock1, reinterpret_cast<struct sockaddr*>(&b1), &len);
        len = sizeof(b2);
        udx_socket_getsockname(&sock2, reinterpret_cast<struct sockaddr*>(&b2), &len);

        udx_stream_connect(&stream1, &sock1, 2,
                           reinterpret_cast<const struct sockaddr*>(&b2));
        udx_stream_connect(&stream2, &sock2, 1,
                           reinterpret_cast<const struct sockaddr*>(&b1));
    }

    // Call from inside a libuv callback to tear down the whole pair.
    // Destroys both duplexes and closes both sockets so the loop drains.
    // Called from a test to begin shutdown. Uses end() for graceful FIN.
    // Sockets are closed later, after both streams finish closing.
    void begin_shutdown(SecretStreamDuplex* di, SecretStreamDuplex* dr) {
        if (shutdown_called) return;
        shutdown_called = true;
        if (di) di->end();
        if (dr) dr->end();
    }

    // Call from the test's on_close handler after BOTH streams have closed.
    void close_sockets() {
        udx_socket_close(&sock1);
        udx_socket_close(&sock2);
    }

    void dump_handles() {
        fprintf(stderr, "[lb] walk handles:\n");
        uv_walk(&loop, [](uv_handle_t* h, void*) {
            fprintf(stderr, "  handle=%p type=%d active=%d closing=%d\n",
                (void*)h, h->type, uv_is_active(h), uv_is_closing(h));
        }, nullptr);
    }

    ~DuplexLoopback() {
        // Safety net: if the test never began shutdown, force it.
        if (!shutdown_called) {
            udx_stream_destroy(&stream1);
            udx_stream_destroy(&stream2);
            udx_socket_close(&sock1);
            udx_socket_close(&sock2);
            uv_run(&loop, UV_RUN_DEFAULT);
        }
        uv_loop_close(&loop);
    }
};

}  // namespace duplex_test

// Shared ctx for the Duplex tests — kept minimal and heap-free.
namespace duplex_test {
struct TestCtx {
    DuplexLoopback* lb;
    SecretStreamDuplex* i;
    SecretStreamDuplex* r;
    uv_timer_t* watchdog = nullptr;  // closed on normal shutdown
    bool i_connected = false;
    bool r_connected = false;
    std::vector<uint8_t> i_received;
    std::vector<uint8_t> r_received;
    int closes = 0;
    bool writes_sent = false;
    bool shutdown_triggered = false;

    void try_send_writes() {
        if (writes_sent) return;
        if (!i->is_connected() || !r->is_connected()) return;
        writes_sent = true;
        const char* from_i = "hello from initiator";
        const char* from_r = "hello from responder";
        i->write(reinterpret_cast<const uint8_t*>(from_i), 20, nullptr);
        r->write(reinterpret_cast<const uint8_t*>(from_r), 20, nullptr);
    }

    void try_shutdown() {
        if (shutdown_triggered) return;
        if (i_received.empty() || r_received.empty()) return;
        shutdown_triggered = true;
        if (watchdog && !uv_is_closing(reinterpret_cast<uv_handle_t*>(watchdog))) {
            uv_close(reinterpret_cast<uv_handle_t*>(watchdog), nullptr);
        }
        lb->begin_shutdown(i, r);
    }
};
}  // namespace duplex_test

TEST(SecretStreamDuplex, HandshakeAndBidirectionalWrite) {
    using namespace duplex_test;
    DuplexLoopback lb;
    auto [ih, rh] = make_handshake_pair();

    SecretStreamDuplex dup_i(&lb.stream1, ih, &lb.loop);
    SecretStreamDuplex dup_r(&lb.stream2, rh, &lb.loop);

    TestCtx ctx{&lb, &dup_i, &dup_r};

    dup_i.on_connect([&]() {
        EXPECT_FALSE(dup_i.has_exchanged_payload());
        ctx.i_connected = true;
    });
    dup_r.on_connect([&]() {
        EXPECT_FALSE(dup_r.has_exchanged_payload());
        ctx.r_connected = true;
    });

    dup_i.on_message([&](const uint8_t* d, size_t n) {
        ctx.i_received.assign(d, d + n);
        ctx.try_shutdown();
    });
    dup_r.on_message([&](const uint8_t* d, size_t n) {
        ctx.r_received.assign(d, d + n);
        ctx.try_shutdown();
    });

    dup_i.on_close([&](int) {
        ctx.closes++;
        if (ctx.closes == 2) ctx.lb->close_sockets();
    });
    dup_r.on_close([&](int) {
        ctx.closes++;
        if (ctx.closes == 2) ctx.lb->close_sockets();
    });

    dup_i.start();
    dup_r.start();

    // Drive writes from an idle so they happen OUTSIDE of the UDX callback
    // chain (safer and matches how a user would drive it).
    uv_idle_t idle;
    uv_idle_init(&lb.loop, &idle);
    idle.data = &ctx;
    uv_idle_start(&idle, [](uv_idle_t* h) {
        auto* c = static_cast<TestCtx*>(h->data);
        c->try_send_writes();
        if (c->writes_sent) {
            uv_idle_stop(h);
            uv_close(reinterpret_cast<uv_handle_t*>(h), nullptr);
        }
    });

    // Watchdog — force shutdown after 3s.
    uv_timer_t watchdog;
    uv_timer_init(&lb.loop, &watchdog);
    watchdog.data = &ctx;
    ctx.watchdog = &watchdog;
    uv_timer_start(&watchdog, [](uv_timer_t* t) {
        auto* c = static_cast<TestCtx*>(t->data);
        c->watchdog = nullptr;
        uv_close(reinterpret_cast<uv_handle_t*>(t), nullptr);
        c->lb->begin_shutdown(c->i, c->r);
    }, 3000, 0);

    uv_run(&lb.loop, UV_RUN_DEFAULT);

    EXPECT_TRUE(ctx.i_connected);
    EXPECT_TRUE(ctx.r_connected);
    EXPECT_EQ(std::string(ctx.r_received.begin(), ctx.r_received.end()),
              "hello from initiator");
    EXPECT_EQ(std::string(ctx.i_received.begin(), ctx.i_received.end()),
              "hello from responder");
    EXPECT_GE(ctx.closes, 2) << "both sides should fire on_close";

    EXPECT_GT(dup_i.raw_bytes_written(), 90u);
    EXPECT_GT(dup_r.raw_bytes_written(), 90u);
    EXPECT_GT(dup_i.raw_bytes_read(), 90u);
    EXPECT_GT(dup_r.raw_bytes_read(), 90u);
    EXPECT_TRUE(dup_i.has_exchanged_payload());
    EXPECT_TRUE(dup_r.has_exchanged_payload());
}

TEST(SecretStreamDuplex, UdpMessageRoundTrip) {
    using namespace duplex_test;
    DuplexLoopback lb;
    auto [ih, rh] = make_handshake_pair();

    SecretStreamDuplex dup_i(&lb.stream1, ih, &lb.loop);
    SecretStreamDuplex dup_r(&lb.stream2, rh, &lb.loop);

    std::vector<uint8_t> r_got;
    int closes = 0;
    uv_timer_t wd;
    uv_timer_init(&lb.loop, &wd);

    dup_r.on_udp_message([&](const uint8_t* d, size_t n) {
        r_got.assign(d, d + n);
        // Close the watchdog so it stops keeping the loop alive.
        if (!uv_is_closing(reinterpret_cast<uv_handle_t*>(&wd))) {
            uv_close(reinterpret_cast<uv_handle_t*>(&wd), nullptr);
        }
        lb.begin_shutdown(&dup_i, &dup_r);
    });

    auto close_cb = [&](int) {
        closes++;
        if (closes == 2) lb.close_sockets();
    };
    dup_i.on_close(close_cb);
    dup_r.on_close(close_cb);

    dup_i.on_connect([&]() {
        const char* payload = "unordered hello";
        dup_i.send_udp(reinterpret_cast<const uint8_t*>(payload), 15);
    });

    dup_i.start();
    dup_r.start();

    struct WD2 { DuplexLoopback* lb; SecretStreamDuplex* i; SecretStreamDuplex* r; };
    WD2 wdc{&lb, &dup_i, &dup_r};
    wd.data = &wdc;
    uv_timer_start(&wd, [](uv_timer_t* h) {
        auto* w = static_cast<WD2*>(h->data);
        uv_close(reinterpret_cast<uv_handle_t*>(h), nullptr);
        w->lb->begin_shutdown(w->i, w->r);
    }, 3000, 0);

    uv_run(&lb.loop, UV_RUN_DEFAULT);

    EXPECT_EQ(std::string(r_got.begin(), r_got.end()), "unordered hello");
}

TEST(SecretStreamDuplex, RejectsWriteBeforeConnect) {
    using namespace duplex_test;
    DuplexLoopback lb;
    auto [ih, rh] = make_handshake_pair();

    SecretStreamDuplex dup_i(&lb.stream1, ih, &lb.loop);

    // Not started yet — not connected.
    EXPECT_FALSE(dup_i.is_connected());
    const char* msg = "early";
    int rc = dup_i.write(reinterpret_cast<const uint8_t*>(msg), 5);
    EXPECT_LT(rc, 0) << "write before connect must be rejected";
    // lb destructor handles stream and socket cleanup.
}

// Regression: bytes that arrive while the reader is paused must survive.
//
// pause_read() used to call udx_stream_read_stop(), which only nulls
// stream->on_read. libudx's process_data_packet() increments stream->ack and
// *then* delivers `if (stream->on_read != NULL)` (udx.c:1345-1353, and the
// reorder drain at :1557-1566 which frees the packet either way) — so a
// stopped read ACKNOWLEDGES data to the peer and discards it. Every transfer
// large enough for a consumer to pause on came out silently truncated, at a
// whole multiple of the chunk size.
//
// SecretStreamPause's other cases all passed throughout: they assert the
// is_read_paused() flag, which was always correct. Only the bytes were wrong.
TEST(SecretStreamDuplex, PausedReaderLosesNoBytes) {
    using namespace duplex_test;
    DuplexLoopback lb;
    auto [ih, rh] = make_handshake_pair();

    SecretStreamDuplex dup_i(&lb.stream1, ih, &lb.loop);
    SecretStreamDuplex dup_r(&lb.stream2, rh, &lb.loop);

    constexpr size_t kMessages = 200;
    constexpr size_t kChunk = 1024;

    struct Ctx {
        DuplexLoopback* lb;
        SecretStreamDuplex* i;
        SecretStreamDuplex* r;
        size_t sent = 0;
        std::vector<uint8_t> got;
        bool resumed = false;
        int closes = 0;
    } ctx{&lb, &dup_i, &dup_r};

    dup_r.on_connect([&]() { dup_r.pause_read(); });
    dup_r.on_message([&](const uint8_t* d, size_t n) { ctx.got.insert(ctx.got.end(), d, d + n); });

    dup_i.on_close([&](int) { if (++ctx.closes == 2) ctx.lb->close_sockets(); });
    dup_r.on_close([&](int) { if (++ctx.closes == 2) ctx.lb->close_sockets(); });

    dup_i.start();
    dup_r.start();

    // Fill the pipe while the responder is paused, then resume and let the
    // buffered frames drain.
    uv_idle_t idle;
    uv_idle_init(&lb.loop, &idle);
    idle.data = &ctx;
    uv_idle_start(&idle, [](uv_idle_t* h) {
        auto* c = static_cast<Ctx*>(h->data);
        if (!c->i->is_connected() || !c->r->is_connected()) return;
        if (c->sent < kMessages) {
            std::vector<uint8_t> chunk(kChunk, static_cast<uint8_t>(c->sent & 0xff));
            c->i->write(chunk.data(), chunk.size(), nullptr);
            c->sent++;
            return;
        }
        uv_idle_stop(h);
        uv_close(reinterpret_cast<uv_handle_t*>(h), nullptr);
    });

    uv_timer_t resume_timer;
    uv_timer_init(&lb.loop, &resume_timer);
    resume_timer.data = &ctx;
    uv_timer_start(&resume_timer, [](uv_timer_t* t) {
        auto* c = static_cast<Ctx*>(t->data);
        c->resumed = true;
        c->r->resume_read();
    }, 1200, 0);

    uv_timer_t stop_timer;
    uv_timer_init(&lb.loop, &stop_timer);
    stop_timer.data = &ctx;
    uv_timer_start(&stop_timer, [](uv_timer_t* t) {
        auto* c = static_cast<Ctx*>(t->data);
        uv_close(reinterpret_cast<uv_handle_t*>(t), nullptr);
        c->lb->begin_shutdown(c->i, c->r);
    }, 2600, 0);

    uv_run(&lb.loop, UV_RUN_DEFAULT);
    uv_close(reinterpret_cast<uv_handle_t*>(&resume_timer), nullptr);
    uv_run(&lb.loop, UV_RUN_NOWAIT);

    ASSERT_TRUE(ctx.resumed);
    EXPECT_EQ(ctx.sent, kMessages);
    EXPECT_EQ(ctx.got.size(), kMessages * kChunk)
        << "bytes delivered while paused were acked to the peer and dropped";
    for (size_t m = 0; m < kMessages && m * kChunk < ctx.got.size(); m++) {
        EXPECT_EQ(ctx.got[m * kChunk], static_cast<uint8_t>(m & 0xff))
            << "message " << m << " is out of order or missing";
    }
}

// Regression: a malformed frame inside a paused backlog must not leave
// resume_read() touching a freed Duplex.
//
// try_extract_frame() -> handle_frame() calls destroy() on any protocol
// violation (bad header, oversized frame, zero-length frame). destroy() ->
// udx_stream_destroy() reaches on_close synchronously, and every real
// consumer deletes the Duplex there (ffi_internal.hpp stream_fire_close).
// The drain loop in resume_read() then re-read `destroyed_` and `end_pending_`
// out of freed memory — remotely triggerable, since the peer chooses both the
// frame and the moment. `alive_` is what makes it safe: `destroyed_` lives
// inside the object whose existence is in question.
//
// on_close here deletes the duplex exactly as the FFI layer does, so the
// freed access is real and ASan sees it.
TEST(SecretStreamDuplex, MalformedFrameWhilePausedDoesNotUseAfterFree) {
    using namespace duplex_test;
    DuplexLoopback lb;
    auto [ih, rh] = make_handshake_pair();

    SecretStreamDuplex dup_i(&lb.stream1, ih, &lb.loop);
    auto* dup_r = new SecretStreamDuplex(&lb.stream2, rh, &lb.loop);

    struct Ctx {
        DuplexLoopback* lb;
        SecretStreamDuplex* i;
        SecretStreamDuplex** r;
        bool injected = false;
        bool resumed = false;
        bool r_closed = false;
    } ctx{&lb, &dup_i, &dup_r};

    dup_r->on_connect([&]() { (*ctx.r)->pause_read(); });
    dup_r->on_close([&](int) {
        ctx.r_closed = true;
        // Mirror ffi_internal.hpp: the consumer frees the duplex from here.
        delete *ctx.r;
        *ctx.r = nullptr;
    });
    dup_i.on_close([&](int) {});

    dup_i.start();
    dup_r->start();

    // Once connected, push a valid message and then a raw frame with a
    // zero length prefix straight onto the wire — handle_frame() rejects
    // that with destroy(-10) while the reader is still paused.
    uv_idle_t idle;
    uv_idle_init(&lb.loop, &idle);
    idle.data = &ctx;
    uv_idle_start(&idle, [](uv_idle_t* h) {
        auto* c = static_cast<Ctx*>(h->data);
        if (c->injected || !c->i->is_connected() || *c->r == nullptr) return;
        if (!(*c->r)->is_connected()) return;
        c->injected = true;
        const char* msg = "before the bad frame";
        c->i->write(reinterpret_cast<const uint8_t*>(msg), 20, nullptr);

        static uint8_t bad[3] = {0, 0, 0};  // uint24_le(0) — illegal frame
        uv_buf_t b = uv_buf_init(reinterpret_cast<char*>(bad), 3);
        auto* wreq = static_cast<udx_stream_write_t*>(
            std::calloc(1, static_cast<size_t>(udx_stream_write_sizeof(1))));
        udx_stream_write(wreq, &c->lb->stream1, &b, 1,
                         [](udx_stream_write_t* req, int, int) { std::free(req); });

        uv_idle_stop(h);
        uv_close(reinterpret_cast<uv_handle_t*>(h), nullptr);
    });

    uv_timer_t resume_timer;
    uv_timer_init(&lb.loop, &resume_timer);
    resume_timer.data = &ctx;
    uv_timer_start(&resume_timer, [](uv_timer_t* t) {
        auto* c = static_cast<Ctx*>(t->data);
        c->resumed = true;
        uv_close(reinterpret_cast<uv_handle_t*>(t), nullptr);
        if (*c->r) (*c->r)->resume_read();   // <-- freed itself mid-drain
    }, 1200, 0);

    uv_timer_t stop_timer;
    uv_timer_init(&lb.loop, &stop_timer);
    stop_timer.data = &ctx;
    uv_timer_start(&stop_timer, [](uv_timer_t* t) {
        auto* c = static_cast<Ctx*>(t->data);
        uv_close(reinterpret_cast<uv_handle_t*>(t), nullptr);
        c->i->destroy(0);
        c->lb->close_sockets();
    }, 2200, 0);

    uv_run(&lb.loop, UV_RUN_DEFAULT);

    EXPECT_TRUE(ctx.injected);
    EXPECT_TRUE(ctx.resumed);
    EXPECT_TRUE(ctx.r_closed) << "the malformed frame must destroy the stream";
    EXPECT_EQ(dup_r, nullptr) << "consumer freed it from on_close";
    lb.shutdown_called = true;  // both sides already torn down
}
