#include <gtest/gtest.h>

#include <cstdint>
#include <memory>
#include <set>
#include <string>

#include <sodium.h>

#include "hyperdht/holepunch.hpp"
#include "hyperdht/socket_pool.hpp"

using namespace hyperdht::holepunch;
using namespace hyperdht::compact;
using namespace hyperdht::peer_connect;

using Ipv4Address = hyperdht::compact::Ipv4Address;

// ---------------------------------------------------------------------------
// SecurePayload
// ---------------------------------------------------------------------------

TEST(SecurePayload, EncryptDecryptRoundTrip) {
    std::array<uint8_t, 32> key{};
    key.fill(0x42);
    SecurePayload sp(key);

    std::string msg = "holepunch test data";
    auto encrypted = sp.encrypt(
        reinterpret_cast<const uint8_t*>(msg.data()), msg.size());

    // Should be 24 (nonce) + msg.size() + 16 (mac)
    EXPECT_EQ(encrypted.size(), 24 + msg.size() + 16);

    auto decrypted = sp.decrypt(encrypted.data(), encrypted.size());
    ASSERT_TRUE(decrypted.has_value());
    EXPECT_EQ(std::string(decrypted->begin(), decrypted->end()), msg);
}

TEST(SecurePayload, WrongKeyFails) {
    std::array<uint8_t, 32> key1{};
    key1.fill(0x42);
    std::array<uint8_t, 32> key2{};
    key2.fill(0x43);

    SecurePayload sp1(key1);
    SecurePayload sp2(key2);

    std::string msg = "secret";
    auto encrypted = sp1.encrypt(
        reinterpret_cast<const uint8_t*>(msg.data()), msg.size());

    auto decrypted = sp2.decrypt(encrypted.data(), encrypted.size());
    EXPECT_FALSE(decrypted.has_value());
}

TEST(SecurePayload, TokenDeterministic) {
    std::array<uint8_t, 32> key{};
    key.fill(0x42);
    SecurePayload sp(key);

    auto t1 = sp.token("10.0.0.1");
    auto t2 = sp.token("10.0.0.1");
    EXPECT_EQ(t1, t2);

    auto t3 = sp.token("10.0.0.2");
    EXPECT_NE(t1, t3);
}

// ---------------------------------------------------------------------------
// HolepunchPayload encoding
// ---------------------------------------------------------------------------

TEST(HolepunchPayload, EncodeDecodeMinimal) {
    HolepunchPayload p;
    p.error = 0;
    p.firewall = FIREWALL_OPEN;
    p.round = 0;

    auto buf = encode_holepunch_payload(p);
    auto decoded = decode_holepunch_payload(buf.data(), buf.size());

    EXPECT_FALSE(decoded.connected);
    EXPECT_FALSE(decoded.punching);
    EXPECT_EQ(decoded.error, 0u);
    EXPECT_EQ(decoded.firewall, FIREWALL_OPEN);
    EXPECT_EQ(decoded.round, 0u);
    EXPECT_TRUE(decoded.addresses.empty());
    EXPECT_FALSE(decoded.remote_address.has_value());
    EXPECT_FALSE(decoded.token.has_value());
}

TEST(HolepunchPayload, EncodeDecodeWithAll) {
    HolepunchPayload p;
    p.connected = true;
    p.punching = true;
    p.error = 0;
    p.firewall = FIREWALL_CONSISTENT;
    p.round = 5;
    p.addresses.push_back(Ipv4Address::from_string("192.168.1.1", 8001));
    p.remote_address = Ipv4Address::from_string("10.0.0.1", 3000);

    std::array<uint8_t, 32> tok{};
    tok.fill(0xAA);
    p.token = tok;

    std::array<uint8_t, 32> rtok{};
    rtok.fill(0xBB);
    p.remote_token = rtok;

    auto buf = encode_holepunch_payload(p);
    auto decoded = decode_holepunch_payload(buf.data(), buf.size());

    EXPECT_TRUE(decoded.connected);
    EXPECT_TRUE(decoded.punching);
    EXPECT_EQ(decoded.firewall, FIREWALL_CONSISTENT);
    EXPECT_EQ(decoded.round, 5u);
    EXPECT_EQ(decoded.addresses.size(), 1u);
    EXPECT_EQ(decoded.addresses[0].port, 8001u);
    ASSERT_TRUE(decoded.remote_address.has_value());
    EXPECT_EQ(decoded.remote_address->port, 3000u);
    ASSERT_TRUE(decoded.token.has_value());
    EXPECT_EQ((*decoded.token)[0], 0xAA);
    ASSERT_TRUE(decoded.remote_token.has_value());
    EXPECT_EQ((*decoded.remote_token)[0], 0xBB);
}

TEST(HolepunchPayload, EncryptedRoundTrip) {
    std::array<uint8_t, 32> key{};
    key.fill(0x42);
    SecurePayload sp(key);

    HolepunchPayload p;
    p.firewall = FIREWALL_CONSISTENT;
    p.round = 3;
    p.punching = true;
    p.addresses.push_back(Ipv4Address::from_string("192.168.1.1", 8001));

    auto payload_bytes = encode_holepunch_payload(p);
    auto encrypted = sp.encrypt(payload_bytes.data(), payload_bytes.size());
    auto decrypted = sp.decrypt(encrypted.data(), encrypted.size());
    ASSERT_TRUE(decrypted.has_value());

    auto decoded = decode_holepunch_payload(decrypted->data(), decrypted->size());
    EXPECT_EQ(decoded.firewall, FIREWALL_CONSISTENT);
    EXPECT_EQ(decoded.round, 3u);
    EXPECT_TRUE(decoded.punching);
}

// ---------------------------------------------------------------------------
// OPEN firewall shortcut
// ---------------------------------------------------------------------------

TEST(Holepunch, OpenFirewallDirect) {
    HandshakeResult hs;
    hs.success = true;
    hs.remote_payload.firewall = FIREWALL_OPEN;
    hs.remote_payload.addresses4.push_back(
        Ipv4Address::from_string("1.2.3.4", 49737));

    HolepunchResult result;
    EXPECT_TRUE(try_direct_connect(hs, result));
    EXPECT_TRUE(result.success);
    EXPECT_EQ(result.address.port, 49737u);
    EXPECT_EQ(result.address.host_string(), "1.2.3.4");
}

// connect-5 — JS getFirstRemoteAddress skips bogon entries (connect.js:196-199).
TEST(Holepunch, DirectConnectSkipsBogon) {
    HandshakeResult hs;
    hs.success = true;
    hs.remote_payload.firewall = FIREWALL_OPEN;
    hs.remote_payload.addresses4.push_back(
        Ipv4Address::from_string("192.168.1.7", 1000));   // private → skipped
    hs.remote_payload.addresses4.push_back(
        Ipv4Address::from_string("100.100.1.2", 1001));   // CGNAT → skipped
    hs.remote_payload.addresses4.push_back(
        Ipv4Address::from_string("5.6.7.8", 1002));       // public → picked

    HolepunchResult result;
    EXPECT_TRUE(try_direct_connect(hs, result));
    EXPECT_EQ(result.address.host_string(), "5.6.7.8");
    EXPECT_EQ(result.address.port, 1002u);
}

// connect-5 — all-bogon addresses4 falls back to serverAddress
// (JS connect.js:202: `return serverAddress`).
TEST(Holepunch, DirectConnectFallsBackToServerAddress) {
    HandshakeResult hs;
    hs.success = true;
    hs.remote_payload.firewall = FIREWALL_OPEN;
    hs.remote_payload.addresses4.push_back(
        Ipv4Address::from_string("10.0.0.9", 1000));      // private → skipped

    auto server_addr = Ipv4Address::from_string("9.9.9.9", 4321);
    HolepunchResult result;
    EXPECT_TRUE(try_direct_connect(hs, result, server_addr));
    EXPECT_EQ(result.address.host_string(), "9.9.9.9");
    EXPECT_EQ(result.address.port, 4321u);

    // No fallback available → no direct connect.
    HolepunchResult result2;
    EXPECT_FALSE(try_direct_connect(hs, result2));
}

TEST(Holepunch, NonOpenFirewallNoDirect) {
    HandshakeResult hs;
    hs.success = true;
    hs.remote_payload.firewall = FIREWALL_CONSISTENT;
    hs.remote_payload.addresses4.push_back(
        Ipv4Address::from_string("1.2.3.4", 49737));

    HolepunchResult result;
    EXPECT_FALSE(try_direct_connect(hs, result));
}

// ---------------------------------------------------------------------------
// Bogon classification — must match the npm `bogon` module (connect-5/6).
// ---------------------------------------------------------------------------

TEST(Bogon, MatchesNpmBogonSemantics) {
    auto at = [](const char* h) { return Ipv4Address::from_string(h, 1); };

    // Private (isBogon true, isReserved false)
    for (const char* h : {"10.1.2.3", "100.64.0.1", "100.127.255.255",
                          "127.0.0.1", "169.254.10.10", "172.16.0.1",
                          "172.31.255.1", "192.168.1.1"}) {
        EXPECT_TRUE(is_bogon(at(h))) << h;
        EXPECT_FALSE(is_reserved(at(h))) << h;
    }

    // Reserved (both true)
    for (const char* h : {"0.1.2.3", "192.0.0.5", "192.0.2.5",
                          "198.18.0.1", "198.19.255.1", "198.51.100.7",
                          "203.0.113.9", "224.0.0.1", "239.255.255.250",
                          "240.0.0.1", "255.255.255.255"}) {
        EXPECT_TRUE(is_bogon(at(h))) << h;
        EXPECT_TRUE(is_reserved(at(h))) << h;
    }

    // Public (neither)
    for (const char* h : {"8.8.8.8", "100.63.0.1", "100.128.0.1",
                          "172.15.0.1", "172.32.0.1", "192.167.1.1",
                          "192.169.1.1", "198.17.0.1", "198.20.0.1",
                          "223.255.255.255", "88.99.3.86"}) {
        EXPECT_FALSE(is_bogon(at(h))) << h;
        EXPECT_FALSE(is_reserved(at(h))) << h;
    }
}

// ---------------------------------------------------------------------------
// Holepuncher strategy selection
// ---------------------------------------------------------------------------

TEST(Holepuncher, ConsistentConsistent) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    Holepuncher hp(&loop, true);
    hp.set_local_firewall(FIREWALL_CONSISTENT);
    hp.set_remote_firewall(FIREWALL_CONSISTENT);
    hp.set_remote_addresses({Ipv4Address::from_string("10.0.0.1", 3000)});

    EXPECT_TRUE(hp.punch());
    EXPECT_TRUE(hp.is_punching());

    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// JS parity: holepuncher.js:215-231 — the non-initiator sleeps 1s before
// the probe loop but still runs the FULL 10 tries. The lead-in delay must
// not consume a probe round (regression: round 0 was burned → 9 rounds).
// Slow test: drives the real 1s-per-round schedule (~11s wall time).
TEST(Holepuncher, NonInitiatorRunsAllTenRounds) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    Holepuncher hp(&loop, false);
    hp.set_local_firewall(FIREWALL_CONSISTENT);
    hp.set_remote_firewall(FIREWALL_CONSISTENT);
    // Verified address → probed every round (JS holepuncher.js:224)
    hp.update_remote({Ipv4Address::from_string("10.0.0.1", 3000)}, "10.0.0.1");

    int probes = 0;
    hp.set_send_fn([&](const Ipv4Address&) { probes++; });
    bool aborted = false;
    hp.on_abort([&]() { aborted = true; });

    EXPECT_TRUE(hp.punch());
    uv_run(&loop, UV_RUN_DEFAULT);  // run the schedule to exhaustion

    EXPECT_EQ(probes, 10) << "verified addr must be probed once per round, 10 rounds";
    EXPECT_TRUE(aborted) << "exhaustion without connection must fire abort";

    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(Holepuncher, RandomRandomFails) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    Holepuncher hp(&loop, true);
    hp.set_local_firewall(FIREWALL_RANDOM);
    hp.set_remote_firewall(FIREWALL_RANDOM);

    EXPECT_FALSE(hp.punch()) << "RANDOM+RANDOM should fail";
    EXPECT_FALSE(hp.is_punching());

    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(Holepuncher, OnMessageConnect) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    Holepuncher hp(&loop, true);
    hp.set_local_firewall(FIREWALL_CONSISTENT);
    hp.set_remote_firewall(FIREWALL_CONSISTENT);

    bool connected = false;
    bool had_keepalive = true;
    Ipv4Address connected_addr;
    hp.on_connect([&](const HolepunchResult& result) {
        connected = result.success;
        connected_addr = result.address;
        // Plain (non-birthday) win carries no keepalive — the
        // holepunch_connect glue falls back to pinning the PoolSocket.
        had_keepalive = static_cast<bool>(result.socket_keepalive);
    });

    hp.set_remote_addresses({Ipv4Address::from_string("10.0.0.1", 3000)});
    hp.punch();

    // Simulate receiving a UDP probe from the peer
    hp.on_message(Ipv4Address::from_string("10.0.0.1", 3000));

    EXPECT_TRUE(connected);
    EXPECT_TRUE(hp.is_connected());
    EXPECT_FALSE(hp.is_punching());
    EXPECT_EQ(connected_addr.port, 3000u);
    EXPECT_FALSE(had_keepalive);

    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// SendProbeFn wiring
// ---------------------------------------------------------------------------

TEST(Holepuncher, SendProbeCallsSendFn) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    Holepuncher hp(&loop, true);

    std::vector<Ipv4Address> probed_addrs;
    hp.set_send_fn([&](const Ipv4Address& addr) {
        probed_addrs.push_back(addr);
    });

    auto target = Ipv4Address::from_string("10.0.0.1", 5000);
    hp.send_probe(target);
    hp.send_probe(target);

    EXPECT_EQ(probed_addrs.size(), 2u);
    EXPECT_EQ(probed_addrs[0].port, 5000u);

    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(Holepuncher, SendProbeNoop) {
    // Without set_send_fn, send_probe should not crash
    uv_loop_t loop;
    uv_loop_init(&loop);

    Holepuncher hp(&loop, true);
    hp.send_probe(Ipv4Address::from_string("10.0.0.1", 5000));  // No crash

    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(Holepunch, FailedHandshakeNoDirect) {
    HandshakeResult hs;
    hs.success = false;

    HolepunchResult result;
    EXPECT_FALSE(try_direct_connect(hs, result));
}

// ---------------------------------------------------------------------------
// Destroy + on_abort
// ---------------------------------------------------------------------------

TEST(Holepuncher, DestroyFiresAbort) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    Holepuncher hp(&loop, true);
    hp.set_local_firewall(FIREWALL_CONSISTENT);
    hp.set_remote_firewall(FIREWALL_CONSISTENT);
    hp.set_remote_addresses({Ipv4Address::from_string("10.0.0.1", 5000)});
    hp.set_send_fn([](const Ipv4Address&) {});

    bool aborted = false;
    hp.on_abort([&]() { aborted = true; });

    hp.punch();
    EXPECT_TRUE(hp.is_punching());

    hp.destroy();
    EXPECT_TRUE(hp.is_destroyed());
    EXPECT_TRUE(aborted);

    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// Regression: connect's PunchState owns the puncher, and the puncher's
// closures capture the PunchState. When destroy() cleared the closure holding
// the last reference in place, ~Holepuncher ran mid-assignment and destroyed
// that closure again (double free in ~Round1Ctx, seen on a real same-NAT
// connect).
TEST(Holepuncher, DestroyReleasingLastOwnerReferenceIsSafe) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    struct Owner { std::shared_ptr<Holepuncher> puncher; };
    auto owner = std::make_shared<Owner>();
    owner->puncher = std::make_shared<Holepuncher>(&loop, true);
    std::weak_ptr<Owner> weak = owner;
    Holepuncher* hp = owner->puncher.get();

    std::vector<uint8_t> heap_state(64, 0xAB);  // like Round1Ctx: heap-owning captures
    hp->on_reset([owner, heap_state]() {});
    hp->on_abort([owner]() {});
    owner.reset();
    ASSERT_FALSE(weak.expired());

    hp->destroy();  // fires on_abort, then drops on_reset_ (the last Owner ref)
    EXPECT_TRUE(weak.expired());

    uv_run(&loop, UV_RUN_DEFAULT);
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

TEST(Holepuncher, DestroyNoAbortIfConnected) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    Holepuncher hp(&loop, true);
    hp.set_local_firewall(FIREWALL_CONSISTENT);
    hp.set_remote_firewall(FIREWALL_CONSISTENT);
    hp.set_remote_addresses({Ipv4Address::from_string("10.0.0.1", 5000)});
    hp.set_send_fn([](const Ipv4Address&) {});

    bool aborted = false;
    hp.on_abort([&]() { aborted = true; });

    // Simulate connection before destroy
    hp.on_message(Ipv4Address::from_string("10.0.0.1", 5000));
    EXPECT_TRUE(hp.is_connected());

    hp.destroy();
    EXPECT_FALSE(aborted);

    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// NAT stability (analyze / is_unstable)
// ---------------------------------------------------------------------------

TEST(Holepuncher, UnstableWhenBothRandom) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    Holepuncher hp(&loop, true);
    hp.set_local_firewall(FIREWALL_RANDOM);
    hp.set_remote_firewall(FIREWALL_RANDOM);

    EXPECT_TRUE(hp.is_punching() == false);
    // Both RANDOM → unstable
    bool stable = true;
    hp.analyze(false, [&](bool s) { stable = s; });
    EXPECT_FALSE(stable);

    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(Holepuncher, StableWhenConsistent) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    Holepuncher hp(&loop, true);
    hp.set_local_firewall(FIREWALL_CONSISTENT);
    hp.set_remote_firewall(FIREWALL_CONSISTENT);

    bool stable = false;
    hp.analyze(false, [&](bool s) { stable = s; });
    EXPECT_TRUE(stable);

    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(Holepuncher, UnstableWhenLocalUnknown) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    Holepuncher hp(&loop, true);
    hp.set_local_firewall(FIREWALL_UNKNOWN);
    hp.set_remote_firewall(FIREWALL_CONSISTENT);

    bool stable = true;
    hp.analyze(false, [&](bool s) { stable = s; });
    EXPECT_FALSE(stable);

    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// PunchStats tracking
// ---------------------------------------------------------------------------

TEST(Holepuncher, StatsConsistentPunch) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    PunchStats stats;
    Holepuncher hp(&loop, true, nullptr, &stats);
    hp.set_local_firewall(FIREWALL_CONSISTENT);
    hp.set_remote_firewall(FIREWALL_CONSISTENT);
    hp.set_remote_addresses({Ipv4Address::from_string("10.0.0.1", 5000)});
    hp.set_send_fn([](const Ipv4Address&) {});

    hp.punch();
    EXPECT_EQ(stats.punches_consistent, 1);
    EXPECT_EQ(stats.punches_random, 0);
    EXPECT_EQ(stats.random_punches, 0);

    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(Holepuncher, StatsRandomPunch) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    PunchStats stats;
    Holepuncher hp(&loop, true, nullptr, &stats);
    hp.set_local_firewall(FIREWALL_CONSISTENT);
    hp.set_remote_firewall(FIREWALL_RANDOM);

    // Need a verified remote address for random probes
    std::vector<Ipv4Address> addrs = {Ipv4Address::from_string("10.0.0.1", 5000)};
    hp.update_remote(addrs, "10.0.0.1");
    hp.set_send_fn([](const Ipv4Address&) {});

    hp.punch();
    EXPECT_EQ(stats.punches_random, 1);
    EXPECT_EQ(stats.random_punches, 1);
    EXPECT_TRUE(hp.is_randomized());

    // Destroy should decrement
    hp.destroy();
    EXPECT_EQ(stats.random_punches, 0);
    EXPECT_FALSE(hp.is_randomized());

    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// Strategy selection
// ---------------------------------------------------------------------------

TEST(Holepuncher, ConsistentRandomUsesRandomProbes) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    int probe_count = 0;
    Holepuncher hp(&loop, true);
    hp.set_local_firewall(FIREWALL_CONSISTENT);
    hp.set_remote_firewall(FIREWALL_RANDOM);
    hp.set_send_fn([&](const Ipv4Address&) { probe_count++; });

    std::vector<Ipv4Address> addrs = {Ipv4Address::from_string("10.0.0.1", 5000)};
    hp.update_remote(addrs, "10.0.0.1");

    bool started = hp.punch();
    EXPECT_TRUE(started);
    EXPECT_TRUE(hp.is_punching());
    EXPECT_GE(probe_count, 1);  // At least first probe sent

    hp.stop();
    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(Holepuncher, AnalyzeCallsResetOnUnstable) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    Holepuncher hp(&loop, true);
    hp.set_local_firewall(FIREWALL_UNKNOWN);
    hp.set_remote_firewall(FIREWALL_CONSISTENT);

    int reset_count = 0;
    hp.on_reset([&]() { reset_count++; });

    // First analyze — unstable (local UNKNOWN), should trigger reset
    bool stable = true;
    hp.analyze(true, [&](bool s) { stable = s; });
    EXPECT_FALSE(stable);
    EXPECT_EQ(reset_count, 1);
    EXPECT_EQ(hp.reopen_count(), 1);

    // Second analyze — still unstable, should trigger again
    hp.analyze(true, [&](bool s) { stable = s; });
    EXPECT_EQ(reset_count, 2);
    EXPECT_EQ(hp.reopen_count(), 2);

    // Third analyze — still unstable, should trigger one more
    hp.analyze(true, [&](bool s) { stable = s; });
    EXPECT_EQ(reset_count, 3);
    EXPECT_EQ(hp.reopen_count(), 3);

    // Fourth analyze — max reopens reached, should NOT trigger reset
    hp.analyze(true, [&](bool s) { stable = s; });
    EXPECT_EQ(reset_count, 3);  // No more resets

    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// JS parity: connect.js:600 — probeRound calls `analyze(false)` after Round 1
// to gate Round 2 on NAT classification. The synchronous return-true path is
// what the client-side holepunch_connect flow depends on.
TEST(Holepuncher, AnalyzeFalseReturnsTrueWhenStable) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    Holepuncher hp(&loop, true);
    hp.set_local_firewall(FIREWALL_CONSISTENT);
    hp.set_remote_firewall(FIREWALL_CONSISTENT);

    // analyze(false) on stable NAT: no reset, no reopen increment, stable=true.
    int reset_count = 0;
    hp.on_reset([&]() { reset_count++; });

    bool stable = false;
    hp.analyze(false, [&](bool s) { stable = s; });
    EXPECT_TRUE(stable);
    EXPECT_EQ(reset_count, 0);
    EXPECT_EQ(hp.reopen_count(), 0);

    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// JS parity: connect.js:600 — analyze(false) returns false when unstable
// (does NOT call on_reset — that only happens when allow_reopen=true).
// holepunch_connect uses this to detect unstable NAT and abort cleanly.
TEST(Holepuncher, AnalyzeFalseReturnsFalseOnUnstableNoReset) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    Holepuncher hp(&loop, true);
    hp.set_local_firewall(FIREWALL_UNKNOWN);  // unstable
    hp.set_remote_firewall(FIREWALL_CONSISTENT);

    int reset_count = 0;
    hp.on_reset([&]() { reset_count++; });

    bool stable = true;
    hp.analyze(false, [&](bool s) { stable = s; });
    EXPECT_FALSE(stable);
    EXPECT_EQ(reset_count, 0);   // analyze(false) must NOT trigger reset
    EXPECT_EQ(hp.reopen_count(), 0);

    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// localAddresses + matchAddress
// ---------------------------------------------------------------------------

TEST(Holepunch, MatchAddress3Octet) {
    auto my = std::vector<Ipv4Address>{
        Ipv4Address::from_string("192.168.1.100", 5000)
    };
    auto remote = std::vector<Ipv4Address>{
        Ipv4Address::from_string("10.0.0.1", 3000),
        Ipv4Address::from_string("192.168.1.50", 4000),
    };
    auto result = match_address(my, remote);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->host_string(), "192.168.1.50");  // 3-octet match
}

TEST(Holepunch, MatchAddress2Octet) {
    auto my = std::vector<Ipv4Address>{
        Ipv4Address::from_string("192.168.1.100", 5000)
    };
    auto remote = std::vector<Ipv4Address>{
        Ipv4Address::from_string("192.168.2.50", 4000),
    };
    auto result = match_address(my, remote);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->host_string(), "192.168.2.50");  // 2-octet match
}

TEST(Holepunch, MatchAddressNoMatch) {
    auto my = std::vector<Ipv4Address>{
        Ipv4Address::from_string("192.168.1.100", 5000)
    };
    auto remote = std::vector<Ipv4Address>{
        Ipv4Address::from_string("10.0.0.1", 3000),
    };
    auto result = match_address(my, remote);
    EXPECT_FALSE(result.has_value());  // No octet match
}

TEST(Holepunch, MatchAddressEmpty) {
    auto my = std::vector<Ipv4Address>{
        Ipv4Address::from_string("192.168.1.100", 5000)
    };
    std::vector<Ipv4Address> remote;
    auto result = match_address(my, remote);
    EXPECT_FALSE(result.has_value());
}

TEST(Holepunch, MatchAddressPrefers3Over2) {
    auto my = std::vector<Ipv4Address>{
        Ipv4Address::from_string("192.168.1.100", 5000)
    };
    auto remote = std::vector<Ipv4Address>{
        Ipv4Address::from_string("192.168.2.50", 4000),   // 2-octet
        Ipv4Address::from_string("192.168.1.200", 4001),  // 3-octet
    };
    auto result = match_address(my, remote);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->host_string(), "192.168.1.200");  // 3-octet wins
}

TEST(Holepunch, MatchAddressLifetimeIndependent) {
    // Verify the returned value is a copy, not a pointer into either input.
    // This ensures callers can't trip on a use-after-free if either vector
    // is destroyed after the call.
    auto result = []() {
        std::vector<Ipv4Address> my{
            Ipv4Address::from_string("10.20.30.40", 1)
        };
        std::vector<Ipv4Address> remote{
            Ipv4Address::from_string("10.20.30.99", 2)
        };
        return match_address(my, remote);
    }();
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->host_string(), "10.20.30.99");
    EXPECT_EQ(result->port, 2);
}

TEST(Holepunch, PunchStatsThrottling) {
    PunchStats stats;
    stats.random_punch_limit = 1;
    stats.random_punch_interval = 20000;

    // Initially can punch
    EXPECT_TRUE(stats.can_random_punch(0));

    // At limit
    stats.random_punches = 1;
    EXPECT_FALSE(stats.can_random_punch(0));

    // Below limit but within interval
    stats.random_punches = 0;
    stats.last_random_punch = 10000;
    EXPECT_FALSE(stats.can_random_punch(20000));  // 10s since last, need 20s

    // Past interval
    EXPECT_TRUE(stats.can_random_punch(30001));
}

TEST(Holepuncher, RandomConsistentNeedsPool) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    Holepuncher hp(&loop, true);  // No pool
    hp.set_local_firewall(FIREWALL_RANDOM);
    hp.set_remote_firewall(FIREWALL_CONSISTENT);
    std::vector<Ipv4Address> addrs = {Ipv4Address::from_string("10.0.0.1", 5000)};
    hp.update_remote(addrs, "10.0.0.1");

    // Without pool, RANDOM+CONSISTENT should fail
    bool started = hp.punch();
    EXPECT_FALSE(started);

    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// h-3: JS coerceFirewall (holepuncher.js:333-335) leaves UNKNOWN as UNKNOWN,
// which matches NO punchable branch → punch() returns false (JS requires
// `local === CONSISTENT`). The old C++ coerced UNKNOWN into CONSISTENT and
// punched blindly — reachable on the server, whose classification is UNKNOWN
// until enough samples land.
TEST(Holepuncher, UnknownLocalFirewallDoesNotPunch) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    Holepuncher hp(&loop, true);
    hp.set_local_firewall(FIREWALL_UNKNOWN);
    hp.set_remote_firewall(FIREWALL_CONSISTENT);
    hp.update_remote({Ipv4Address::from_string("10.0.0.1", 3000)}, "10.0.0.1");

    EXPECT_FALSE(hp.punch()) << "UNKNOWN local must not punch (JS coerceFirewall)";
    EXPECT_FALSE(hp.is_punching());

    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// h-5: JS holepuncher.js:194 gates BOTH random branches on a verified remote
// address. CONSISTENT+RANDOM with only an unverified address must not punch.
TEST(Holepuncher, RandomRemoteRequiresVerifiedAddress) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    Holepuncher hp(&loop, true);
    hp.set_local_firewall(FIREWALL_CONSISTENT);
    hp.set_remote_firewall(FIREWALL_RANDOM);
    // set_remote_addresses marks addrs UNVERIFIED (verified=false)
    hp.set_remote_addresses({Ipv4Address::from_string("10.0.0.1", 3000)});

    EXPECT_FALSE(hp.punch()) << "random branch requires a verified remote addr";
    EXPECT_FALSE(hp.is_punching());

    hp.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// h-1: RANDOM+CONSISTENT birthday paradox — each acquired holder socket must
// punch its OWN NAT hole, i.e. egress from its own source port. The old code
// sent every probe from one shared pool socket (a single source port); this
// asserts multiple distinct source ports arrive at the target. (A full
// cross-NAT birthday e2e is impossible on loopback — this checks the
// per-socket egress mechanism only.)
TEST(Holepuncher, BirthdayEgressPerSocket) {
    uv_loop_t loop;
    uv_loop_init(&loop);
    udx_t udx;
    udx_init(&loop, &udx, nullptr);

    // Target socket on loopback that records the source port of each probe.
    std::set<uint16_t> src_ports;
    udx_socket_t recv_sock;
    udx_socket_init(&udx, &recv_sock, [](udx_socket_t*) {});
    recv_sock.data = &src_ports;
    struct sockaddr_in raddr;
    uv_ip4_addr("127.0.0.1", 0, &raddr);
    udx_socket_bind(&recv_sock,
                    reinterpret_cast<const struct sockaddr*>(&raddr), 0);
    udx_socket_recv_start(
        &recv_sock,
        [](udx_socket_t* s, ssize_t n, const uv_buf_t*,
           const struct sockaddr* a) {
            if (n <= 0 || !a) return;
            auto* sp = static_cast<std::set<uint16_t>*>(s->data);
            auto* sin = reinterpret_cast<const struct sockaddr_in*>(a);
            sp->insert(ntohs(sin->sin_port));
        });

    struct sockaddr_in bound;
    int blen = sizeof(bound);
    uv_udp_getsockname(reinterpret_cast<uv_udp_t*>(&recv_sock),
                       reinterpret_cast<struct sockaddr*>(&bound), &blen);
    uint16_t recv_port = ntohs(bound.sin_port);

    hyperdht::socket_pool::SocketPool pool(&loop, &udx);
    PunchStats stats;
    Holepuncher hp(&loop, true, &pool, &stats);
    hp.set_local_firewall(FIREWALL_RANDOM);
    hp.set_remote_firewall(FIREWALL_CONSISTENT);
    hp.update_remote({Ipv4Address::from_string("127.0.0.1", recv_port)},
                     "127.0.0.1");

    EXPECT_TRUE(hp.punch()) << "RANDOM+CONSISTENT with a wired pool must punch";

    // Drive the loop until several distinct holder source ports have arrived.
    for (int i = 0; i < 4000 && src_ports.size() < 3; i++) {
        uv_run(&loop, UV_RUN_NOWAIT);
    }
    EXPECT_GE(src_ports.size(), 3u)
        << "each birthday holder must egress from its own socket";

    hp.destroy();
    hp.close();
    pool.destroy();
    udx_socket_close(&recv_sock);
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// The server never wins through on_message (it is the non-initiator: it echoes
// probes and never marks itself connected). Its connection arrives as the
// client's UDX SYN on whichever socket the punch opened — which can be a
// birthday HOLDER, since a RANDOM-firewall server opens 256 of them. The
// adopting side must be able to pin that socket, because Server::on_socket
// drops the puncher (releasing every holder) in the same frame.
// ---------------------------------------------------------------------------

TEST(Holepuncher, PinSocketHoldsPoolSocketAcrossRelease) {
    uv_loop_t loop;
    uv_loop_init(&loop);
    udx_t udx;
    udx_init(&loop, &udx, nullptr);

    hyperdht::socket_pool::SocketPool pool(&loop, &udx);
    Holepuncher hp(&loop, false, &pool);  // non-initiator = the server

    auto* ref = pool.acquire();
    ASSERT_NE(ref, nullptr);

    auto keepalive = hp.pin_socket(ref->socket());
    ASSERT_TRUE(keepalive) << "a pool-owned socket must be pinnable";
    EXPECT_EQ(keepalive.get(), static_cast<void*>(ref));

    ref->release();  // what puncher.reset() does to every holder
    EXPECT_FALSE(ref->is_closed());

    keepalive.reset();  // the adopted stream is finally done
    EXPECT_TRUE(ref->is_closed());

    // A socket the pool does not own is not ours to pin.
    udx_socket_t stranger{};
    udx_socket_init(&udx, &stranger, nullptr);
    EXPECT_EQ(hp.pin_socket(&stranger), nullptr);
    EXPECT_EQ(hp.pin_socket(nullptr), nullptr);
    udx_socket_close(&stranger);

    hp.destroy();
    hp.close();
    pool.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// Birthday win must pin the winning SocketRef, not the caller's PoolSocket.
//
// JS: holepuncher.js:124-146 (_onholepunchmessage) — on the initiator's win
// the ref stays alive as _allHolders[0] and ref.socket is handed to
// onconnect. Our Holepuncher::destroy() releases every holder, so the win
// path must hand the ref to HolepunchResult.socket_keepalive or the socket
// under the UDX stream dies with the puncher.
// ---------------------------------------------------------------------------

TEST(Holepuncher, BirthdayWinPinsWinningRef) {
    uv_loop_t loop;
    uv_loop_init(&loop);
    udx_t udx;
    udx_init(&loop, &udx, nullptr);

    hyperdht::socket_pool::SocketPool pool(&loop, &udx);
    Holepuncher hp(&loop, true, &pool);
    hp.set_local_firewall(FIREWALL_RANDOM);
    hp.set_remote_firewall(FIREWALL_CONSISTENT);

    auto* ref = pool.acquire();
    ASSERT_NE(ref, nullptr);

    HolepunchResult got;
    hp.on_connect([&](const HolepunchResult& r) { got = r; });

    // Probe echo arrives on a birthday holder's socket
    // (JS: _onholepunchmessage(msg, rinfo, ref)).
    hp.on_message(Ipv4Address::from_string("10.0.0.1", 4000),
                  ref->socket(), ref);

    ASSERT_TRUE(got.success);
    EXPECT_EQ(got.socket, ref->socket());
    ASSERT_TRUE(got.socket_keepalive)
        << "birthday win must carry the winning SocketRef as keepalive";
    EXPECT_EQ(got.socket_keepalive.get(), static_cast<void*>(ref));

    // The keepalive must hold the socket open across the puncher-side
    // release (Holepuncher::destroy() releases all holders)...
    ref->release();
    EXPECT_FALSE(ref->is_closed());

    // ...and the socket closes only when the stream drops the keepalive.
    got.socket_keepalive.reset();
    EXPECT_TRUE(ref->is_closed());

    hp.destroy();
    hp.close();
    pool.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// BUG B — dropping a Holepuncher without calling destroy() must still give
// its resources back. Server::on_socket does exactly that on every successful
// connection (server.cpp: `conn.puncher.reset()`), and only destroy() used to
// release the holders: BIRTHDAY_SOCKETS(256) against MAX_POOL_SOCKETS(512)
// means acquire() returns nullptr forever after ~2 punches and the server
// silently loses birthday punching for the rest of the process. The same drop
// also left stats_->random_punches incremented, and random_punch_limit is 1,
// so no random punch of any kind could ever start again.
// ---------------------------------------------------------------------------

TEST(Holepuncher, DropWithoutDestroyReleasesHoldersAndThrottle) {
    uv_loop_t loop;
    uv_loop_init(&loop);
    udx_t udx;
    udx_init(&loop, &udx, nullptr);

    hyperdht::socket_pool::SocketPool pool(&loop, &udx);
    PunchStats stats;

    auto hp = std::make_unique<Holepuncher>(&loop, true, &pool, &stats);
    hp->set_local_firewall(FIREWALL_RANDOM);
    hp->set_remote_firewall(FIREWALL_CONSISTENT);
    hp->update_remote({Ipv4Address::from_string("127.0.0.1", 4242)},
                      "127.0.0.1");

    ASSERT_TRUE(hp->punch()) << "RANDOM+CONSISTENT with a wired pool must punch";
    EXPECT_EQ(stats.random_punches, 1);

    // Let the birthday loop acquire a handful of holders.
    for (int i = 0; i < 4000 && pool.size() < 5; i++) {
        uv_run(&loop, UV_RUN_NOWAIT);
    }
    ASSERT_GE(pool.size(), 5u) << "birthday punch must acquire holder sockets";

    hp.reset();  // exactly what Server::on_socket does on a successful punch

    for (int i = 0; i < 200 && pool.size() > 0; i++) {
        uv_run(&loop, UV_RUN_NOWAIT);
    }
    EXPECT_EQ(pool.size(), 0u)
        << "dropping the puncher must release every birthday holder";
    EXPECT_EQ(stats.random_punches, 0)
        << "dropping the puncher must clear the random-punch throttle";

    pool.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}
