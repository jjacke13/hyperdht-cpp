// Server class tests — listen, close, handshake dispatch through Router.

#include <gtest/gtest.h>

#include <sodium.h>
#include <uv.h>

#include <set>

#include "hyperdht/connection_pool.hpp"
#include "hyperdht/dht.hpp"
#include "hyperdht/noise_wrap.hpp"
#include "hyperdht/router.hpp"
#include "hyperdht/rpc.hpp"
#include "hyperdht/server.hpp"
#include "hyperdht/udx.hpp"

#include <hyperdht/hyperdht.h>

#include "../src/ffi_internal.hpp"

using namespace hyperdht;
using namespace hyperdht::server;

TEST(Server, UnusedDestructorPreservesUnrelatedRoute) {
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    rpc::RpcSocket socket(&loop, routing::NodeId{});
    ASSERT_EQ(socket.bind(0), 0);
    router::Router router;
    router.set(routing::NodeId{}, router::ForwardEntry{});
    {
        Server unused(socket, router);
    }
    EXPECT_EQ(router.size(), 1u);
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

TEST(Server, ListenAndClose) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);

    router::Router router;

    Server srv(socket, router);

    noise::Seed seed{};
    seed.fill(0x11);
    auto kp = noise::generate_keypair(seed);

    EXPECT_FALSE(srv.is_listening());

    srv.listen(kp, [](const ConnectionInfo&) {});

    EXPECT_TRUE(srv.is_listening());
    EXPECT_EQ(router.size(), 1u);  // Registered in router

    bool closed = false;
    srv.close([&] { closed = true; });
    EXPECT_TRUE(closed);
    EXPECT_TRUE(srv.is_closed());
    EXPECT_EQ(router.size(), 0u);  // Removed from router

    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(Server, HandshakeViaRouter) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);

    router::Router router;
    Server srv(socket, router);

    noise::Seed server_seed{};
    server_seed.fill(0x11);
    auto server_kp = noise::generate_keypair(server_seed);

    bool connection_received = false;
    ConnectionInfo received_info;

    srv.listen(server_kp, [&](const ConnectionInfo& info) {
        connection_received = true;
        received_info = info;
    });

    // Simulate a client handshake through the Router
    noise::Seed client_seed{};
    client_seed.fill(0x22);
    auto client_kp = noise::generate_keypair(client_seed);

    // Build client Noise msg1
    const auto& prol = dht_messages::ns_peer_handshake();
    noise::NoiseIK client_noise(true, client_kp, prol.data(), prol.size(),
                                 &server_kp.public_key);

    peer_connect::NoisePayload client_payload;
    client_payload.version = 1;
    client_payload.firewall = peer_connect::FIREWALL_OPEN;  // OPEN = direct connect
    client_payload.udx = peer_connect::UdxInfo{1, false, 12345, 0};
    client_payload.has_secret_stream = true;
    client_payload.addresses4.push_back(
        compact::Ipv4Address::from_string("10.0.0.1", 5000));

    auto payload_bytes = peer_connect::encode_noise_payload(client_payload);
    auto msg1 = client_noise.send(payload_bytes.data(), payload_bytes.size());

    // Build HandshakeMessage
    peer_connect::HandshakeMessage hs_msg;
    hs_msg.mode = peer_connect::MODE_FROM_CLIENT;
    hs_msg.noise = msg1;
    auto hs_value = peer_connect::encode_handshake_msg(hs_msg);

    // Build a fake PEER_HANDSHAKE request
    std::array<uint8_t, 32> target{};
    crypto_generichash(target.data(), 32,
                       server_kp.public_key.data(), 32, nullptr, 0);

    messages::Request req;
    req.target = target;
    req.value = hs_value;
    req.from.addr = compact::Ipv4Address::from_string("10.0.0.1", 5000);
    req.tid = 99;

    // Dispatch through router
    bool handled = router.handle_peer_handshake(req,
        [&](const messages::Response& resp) {
            // Server responded — client can process msg2
            if (resp.value.has_value() && !resp.value->empty()) {
                auto resp_hs = peer_connect::decode_handshake_msg(
                    resp.value->data(), resp.value->size());
                auto decrypted = client_noise.recv(
                    resp_hs.noise.data(), resp_hs.noise.size());
                EXPECT_TRUE(decrypted.has_value());
                EXPECT_TRUE(client_noise.is_complete());
            }
        },
        [](const messages::Request&, udx_socket_t*) {});

    EXPECT_TRUE(handled);

    // Since client is OPEN, server should call on_connection directly
    EXPECT_TRUE(connection_received);
    EXPECT_EQ(received_info.remote_public_key, client_kp.public_key);
    EXPECT_EQ(received_info.remote_udx_id, 12345u);
    EXPECT_FALSE(received_info.is_initiator);

    // Keys should be complementary
    EXPECT_EQ(client_noise.tx_key(), received_info.rx_key);
    EXPECT_EQ(client_noise.rx_key(), received_info.tx_key);

    srv.close();
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

namespace {

// Shared boilerplate for the server-1/2/3 parity tests: client Noise msg1
// wrapped in a PEER_HANDSHAKE request, dispatchable through the Router.
struct ClientHs {
    noise::Keypair client_kp;
    std::shared_ptr<noise::NoiseIK> noise;
    messages::Request req;
};

ClientHs make_handshake_request(const noise::Keypair& server_kp,
                                uint32_t client_fw,
                                uint8_t client_seed_byte = 0x22,
                                std::optional<peer_connect::RelayThroughInfo> relay = std::nullopt) {
    ClientHs out;
    noise::Seed client_seed{};
    client_seed.fill(client_seed_byte);
    out.client_kp = noise::generate_keypair(client_seed);

    const auto& prol = dht_messages::ns_peer_handshake();
    out.noise = std::make_shared<noise::NoiseIK>(
        true, out.client_kp, prol.data(), prol.size(), &server_kp.public_key);

    peer_connect::NoisePayload cp;
    cp.version = 1;
    cp.firewall = client_fw;
    cp.relay_through = relay;
    cp.udx = peer_connect::UdxInfo{1, false, 12345, 0};
    cp.has_secret_stream = true;
    cp.addresses4.push_back(
        compact::Ipv4Address::from_string("10.0.0.1", 5000));
    auto cpb = peer_connect::encode_noise_payload(cp);
    auto msg1 = out.noise->send(cpb.data(), cpb.size());

    peer_connect::HandshakeMessage hs_msg;
    hs_msg.mode = peer_connect::MODE_FROM_CLIENT;
    hs_msg.noise = std::move(msg1);

    std::array<uint8_t, 32> target{};
    crypto_generichash(target.data(), 32,
                       server_kp.public_key.data(), 32, nullptr, 0);

    out.req.target = target;
    out.req.value = peer_connect::encode_handshake_msg(hs_msg);
    out.req.from.addr = compact::Ipv4Address::from_string("10.0.0.1", 5000);
    out.req.tid = 1;
    return out;
}

// Run the loop for `ms` milliseconds (the bound socket keeps the loop
// alive, so stop it explicitly).
void run_loop_for(uv_loop_t* loop, uint64_t ms) {
    uv_timer_t t;
    uv_timer_init(loop, &t);
    uv_timer_start(&t, [](uv_timer_t* h) { uv_stop(h->loop); }, ms, 0);
    uv_run(loop, UV_RUN_DEFAULT);
    uv_close(reinterpret_cast<uv_handle_t*>(&t), nullptr);
    uv_run(loop, UV_RUN_NOWAIT);  // drain the timer close
}

}  // namespace

static void check_completed_handshake_dedup(bool open_client) {
    uv_loop_t loop;
    uv_loop_init(&loop);
    rpc::RpcSocket socket(&loop, {});
    ASSERT_EQ(socket.bind(0), 0);
    router::Router router;
    Server srv(socket, router);
    srv.handshake_clear_wait = 200;
    auto kp = noise::generate_keypair();
    std::vector<ConnectionInfo> emitted;
    srv.listen(kp, [&](const ConnectionInfo& info) { emitted.push_back(info); });
    int firewall_calls = 0;
    srv.set_firewall([&](const auto&, const auto&, const auto&) {
        ++firewall_calls;
        return false;
    });
    auto hs = make_handshake_request(kp, open_client
        ? peer_connect::FIREWALL_OPEN : peer_connect::FIREWALL_CONSISTENT);
    auto msg = peer_connect::decode_handshake_msg(hs.req.value->data(),
                                                  hs.req.value->size());
    auto peer = compact::Ipv4Address::from_string("127.0.0.1", 5000);
    std::vector<std::vector<uint8_t>> replies;
    std::vector<udx_socket_t*> egress;
    auto dispatch = [&]() {
        router.get(*hs.req.target)->on_peer_handshake(msg.noise, peer, peer, true,
            [&](std::vector<uint8_t> reply, udx_socket_t* via) {
                replies.push_back(std::move(reply));
                egress.push_back(via);
            });
    };
    dispatch();
    std::shared_ptr<holepunch::PoolSocket> punch_socket;
    auto complete_pending = [&](uint32_t id) {
        if (open_client) return;
        auto* conn = srv.session(id);
        ASSERT_NE(conn, nullptr);
        punch_socket = conn->punch_socket;
#ifndef HYPERDHT_EMBEDDED
        ASSERT_TRUE(punch_socket);
#endif
        struct sockaddr_in from{};
        uv_ip4_addr("127.0.0.1", 5000, &from);
        srv.on_raw_stream_firewall(conn->raw_stream,
                                  punch_socket ? punch_socket->socket_handle()
                                               : socket.socket_handle(),
                                  reinterpret_cast<const struct sockaddr*>(&from));
    };
    complete_pending(0);
    ASSERT_EQ(emitted.size(), 1u);
    EXPECT_EQ(srv.session(0), nullptr);
    ASSERT_EQ(replies.size(), 1u);
    auto first_reply = replies.front();
    auto first_egress = egress.front();
    dispatch();
    ASSERT_EQ(replies.size(), 2u);
    EXPECT_EQ(replies.back(), first_reply);
    EXPECT_EQ(egress.back(), first_egress);
    EXPECT_EQ(firewall_calls, 1);
    EXPECT_EQ(emitted.size(), 1u);

    if (punch_socket) {
        punch_socket->close();
        dispatch();
        EXPECT_EQ(egress.back(), nullptr) << "a cached reply must not use a closed socket";
        EXPECT_EQ(replies.back(), first_reply);
    }
    run_loop_for(&loop, 80);
    dispatch();
    EXPECT_EQ(firewall_calls, 1);
    run_loop_for(&loop, 160);
    dispatch();
    EXPECT_EQ(firewall_calls, 2) << "duplicates must not extend the grace period";
    EXPECT_NE(replies.back(), first_reply);
    complete_pending(1);
    srv.suspend();
    srv.resume();
    dispatch();
    EXPECT_EQ(firewall_calls, 3) << "suspend must discard completed replies";

    for (auto& info : emitted) udx::destroy_stream_once(info.raw_stream);
    srv.close(true, nullptr);
    emitted.clear();
    punch_socket.reset();
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

TEST(Server, CompletedHandshakeDedupAfterRawStreamArrival) {
    check_completed_handshake_dedup(false);
}

TEST(Server, CompletedHandshakeDedupForOpenClient) {
    check_completed_handshake_dedup(true);
}

TEST(Server, RelaySelectorRunsOncePerAuthorizedHandshake) {
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    {
        rpc::RpcSocket socket(&loop, {});
        ASSERT_EQ(socket.bind(0, "127.0.0.1"), 0);
        router::Router router;
        Server server(socket, router);
        const auto keypair = noise::generate_keypair();
        std::vector<udx_stream_t*> streams;
        server.listen(keypair, [&](const ConnectionInfo& info) { streams.push_back(info.raw_stream); });

        noise::PubKey fixed{}, first{}, second{};
        fixed.fill(0x10);
        first.fill(0x20);
        second.fill(0x30);
        server.relay_through = fixed;
        unsigned selections = 0;
        server.set_relay_through_selector([&]() -> std::optional<noise::PubKey> {
            switch (++selections) {
                case 1: return first;
                case 2: return second;
                default: return std::nullopt;
            }
        });
        Server::FirewallDoneCb authorize;
        server.set_firewall_async([&](const auto&, const auto&, const auto&, auto done) {
            authorize = std::move(done);
        });

        const auto peer = compact::Ipv4Address::from_string("127.0.0.1", 5000);
        std::vector<std::vector<uint8_t>> replies;
        auto dispatch = [&](const ClientHs& handshake) {
            const auto& encoded = *handshake.req.value;
            auto msg = peer_connect::decode_handshake_msg(encoded.data(), encoded.size());
            router.get(*handshake.req.target)->on_peer_handshake(msg.noise, peer, peer, true,
                [&](std::vector<uint8_t> reply, udx_socket_t*) { replies.push_back(std::move(reply)); });
        };
        auto decode = [](const ClientHs& hs, const std::vector<uint8_t>& reply) {
            auto payload = hs.noise->recv(reply.data(), reply.size());
            EXPECT_TRUE(payload);
            return payload ? peer_connect::decode_noise_payload(payload->data(), payload->size())
                           : peer_connect::NoisePayload{};
        };

        auto rejected = make_handshake_request(keypair, peer_connect::FIREWALL_OPEN, 0x41);
        dispatch(rejected);
        EXPECT_EQ(selections, 0u);
        authorize(true);
        EXPECT_EQ(selections, 0u);
        EXPECT_TRUE(replies.empty());

        auto first_handshake = make_handshake_request(keypair, peer_connect::FIREWALL_OPEN, 0x42);
        dispatch(first_handshake);
        dispatch(first_handshake);
        EXPECT_EQ(selections, 0u);
        authorize(false);
        EXPECT_EQ(selections, 1u);
        ASSERT_EQ(replies.size(), 2u);
        EXPECT_EQ(replies[0], replies[1]);
        const auto first_choice = decode(first_handshake, replies[0]).relay_through;
        ASSERT_TRUE(first_choice);
        EXPECT_EQ(first_choice->public_key, first);

        server.set_firewall(nullptr);
        auto second_handshake = make_handshake_request(keypair, peer_connect::FIREWALL_OPEN, 0x43);
        dispatch(second_handshake);
        ASSERT_EQ(replies.size(), 3u);
        const auto second_choice = decode(second_handshake, replies[2]).relay_through;
        ASSERT_TRUE(second_choice);
        EXPECT_EQ(second_choice->public_key, second);
        EXPECT_NE(first_choice->token, second_choice->token);

        auto no_relay = make_handshake_request(keypair, peer_connect::FIREWALL_OPEN, 0x44);
        dispatch(no_relay);
        ASSERT_EQ(replies.size(), 4u);
        EXPECT_FALSE(decode(no_relay, replies[3]).relay_through);
        EXPECT_EQ(selections, 3u);

        for (auto* stream : streams) udx::destroy_stream_once(stream);
        server.close(true, nullptr);
        socket.close();
        uv_run(&loop, UV_RUN_DEFAULT);
    }
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

// server-1 — JS: server.js:251,258-261 + router.js:99. A firewall-rejected
// handshake sends ZERO packets (silence, not a Noise error reply). The
// rejected session stays for dedup — duplicate noise gets the same silence
// without a second firewall call — and is reaped by the clear-wait timer,
// after which the same bytes create a fresh session (firewall consulted
// again).
TEST(Server, FirewallRejectsConnection) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);

    router::Router router;
    Server srv(socket, router);
    srv.handshake_clear_wait = 100;  // fast reap for the test

    noise::Seed server_seed{};
    server_seed.fill(0x11);
    auto server_kp = noise::generate_keypair(server_seed);

    bool connection_received = false;
    srv.listen(server_kp, [&](const ConnectionInfo&) {
        connection_received = true;
    });

    int fw_calls = 0;
    srv.set_firewall([&](const auto&, const auto&, const auto&) {
        fw_calls++;
        return true;
    });

    auto hs = make_handshake_request(server_kp, peer_connect::FIREWALL_OPEN);
    int reply_count = 0;
    auto dispatch = [&]() {
        router.handle_peer_handshake(
            hs.req,
            [&reply_count](const messages::Response&) { reply_count++; },
            [](const messages::Request&, udx_socket_t*) {});
    };

    dispatch();
    EXPECT_EQ(fw_calls, 1);
    EXPECT_EQ(reply_count, 0) << "rejected handshake must send NOTHING";

    // Duplicate noise bytes inside the clear-wait window: dedup'd onto
    // the rejected session — same silence, firewall NOT consulted again.
    dispatch();
    EXPECT_EQ(fw_calls, 1);
    EXPECT_EQ(reply_count, 0);

    // Clear-wait timer reaps the rejected session; the same bytes then
    // create a NEW session (firewall consulted again — still silent).
    run_loop_for(&loop, 300);
    dispatch();
    EXPECT_EQ(fw_calls, 2);
    EXPECT_EQ(reply_count, 0);

    EXPECT_FALSE(connection_received);

    srv.close();
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// JS: server.js:251 `await this.firewall(...)` — the async firewall
// callback receives a completion handler and the handshake response
// is deferred until the callback fires.
TEST(Server, AsyncFirewallDeferredAccept) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);
    router::Router router;
    Server srv(socket, router);

    noise::Seed server_seed{}; server_seed.fill(0x11);
    auto server_kp = noise::generate_keypair(server_seed);

    srv.listen(server_kp, [](const ConnectionInfo&) {});

    // Capture the `done` completion handler — invoke it LATER.
    Server::FirewallDoneCb deferred_done;
    std::array<uint8_t, 32> captured_pk{};
    int fw_calls = 0;

    srv.set_firewall_async(
        [&](const std::array<uint8_t, 32>& pk, const peer_connect::NoisePayload&,
            const compact::Ipv4Address&, Server::FirewallDoneCb done) {
            fw_calls++;
            captured_pk = pk;
            deferred_done = std::move(done);
        });

    // Build + send a client handshake via the router.
    noise::Seed client_seed{}; client_seed.fill(0x22);
    auto client_kp = noise::generate_keypair(client_seed);

    const auto& prol = dht_messages::ns_peer_handshake();
    noise::NoiseIK client_noise(true, client_kp, prol.data(), prol.size(),
                                 &server_kp.public_key);

    peer_connect::NoisePayload client_payload;
    client_payload.version = 1;
    client_payload.firewall = peer_connect::FIREWALL_OPEN;
    client_payload.udx = peer_connect::UdxInfo{1, false, 1, 0};
    client_payload.has_secret_stream = true;
    client_payload.addresses4.push_back(
        compact::Ipv4Address::from_string("10.0.0.1", 5000));

    auto payload_bytes = peer_connect::encode_noise_payload(client_payload);
    auto msg1 = client_noise.send(payload_bytes.data(), payload_bytes.size());

    peer_connect::HandshakeMessage hs_msg;
    hs_msg.mode = peer_connect::MODE_FROM_CLIENT;
    hs_msg.noise = msg1;

    std::array<uint8_t, 32> target{};
    crypto_generichash(target.data(), 32,
                       server_kp.public_key.data(), 32, nullptr, 0);

    messages::Request req;
    req.target = target;
    req.value = peer_connect::encode_handshake_msg(hs_msg);
    req.from.addr = compact::Ipv4Address::from_string("10.0.0.1", 5000);
    req.tid = 1;

    bool reply_sent = false;
    router.handle_peer_handshake(
        req,
        [&reply_sent](const messages::Response&) { reply_sent = true; },
        [](const messages::Request&, udx_socket_t*) {});

    // Firewall was invoked exactly once, but the reply is still
    // pending — `done` wasn't called yet.
    EXPECT_EQ(fw_calls, 1);
    EXPECT_EQ(captured_pk, client_kp.public_key);
    EXPECT_FALSE(reply_sent);
    ASSERT_TRUE(deferred_done);

    // User accepts asynchronously → reply flows now.
    deferred_done(/*reject=*/false);
    EXPECT_TRUE(reply_sent);

    srv.close();
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// Calling `done` twice is a silent no-op on the second call. Previous
// implementation would have moved-from an already-moved
// PendingHandshake and produced a garbage second ServerConnection
// that leaks a udx_stream_t.
TEST(Server, AsyncFirewallDoneCalledTwiceIsNoop) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);
    router::Router router;
    Server srv(socket, router);

    noise::Seed server_seed{}; server_seed.fill(0x11);
    auto server_kp = noise::generate_keypair(server_seed);
    srv.listen(server_kp, [](const ConnectionInfo&) {});

    Server::FirewallDoneCb deferred_done;
    srv.set_firewall_async(
        [&](const auto&, const auto&, const auto&,
            Server::FirewallDoneCb done) { deferred_done = std::move(done); });

    // Build + dispatch handshake
    noise::Seed client_seed{}; client_seed.fill(0x22);
    auto client_kp = noise::generate_keypair(client_seed);
    const auto& prol = dht_messages::ns_peer_handshake();
    noise::NoiseIK client_noise(true, client_kp, prol.data(), prol.size(),
                                 &server_kp.public_key);
    peer_connect::NoisePayload cp;
    cp.version = 1;
    cp.firewall = peer_connect::FIREWALL_OPEN;
    cp.udx = peer_connect::UdxInfo{1, false, 1, 0};
    cp.has_secret_stream = true;
    cp.addresses4.push_back(
        compact::Ipv4Address::from_string("10.0.0.1", 5000));
    auto cpb = peer_connect::encode_noise_payload(cp);
    auto msg1 = client_noise.send(cpb.data(), cpb.size());

    peer_connect::HandshakeMessage hs_msg;
    hs_msg.mode = peer_connect::MODE_FROM_CLIENT;
    hs_msg.noise = msg1;
    std::array<uint8_t, 32> target{};
    crypto_generichash(target.data(), 32,
                       server_kp.public_key.data(), 32, nullptr, 0);
    messages::Request req;
    req.target = target;
    req.value = peer_connect::encode_handshake_msg(hs_msg);
    req.from.addr = compact::Ipv4Address::from_string("10.0.0.1", 5000);
    req.tid = 1;

    int reply_count = 0;
    router.handle_peer_handshake(req,
        [&reply_count](const messages::Response&) { reply_count++; },
        [](const messages::Request&, udx_socket_t*) {});

    ASSERT_TRUE(deferred_done);
    deferred_done(/*reject=*/false);
    EXPECT_EQ(reply_count, 1);

    // Second call must be a silent no-op.
    deferred_done(/*reject=*/true);
    EXPECT_EQ(reply_count, 1) << "second done() must not produce another reply";

    srv.close();
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// If the Server is closed BEFORE the async firewall completes,
// invoking `done` must be a silent no-op (no dispatch, no UAF).
TEST(Server, AsyncFirewallAfterServerCloseIsNoop) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);
    router::Router router;
    Server srv(socket, router);

    noise::Seed server_seed{}; server_seed.fill(0x11);
    auto server_kp = noise::generate_keypair(server_seed);
    srv.listen(server_kp, [](const ConnectionInfo&) {});

    Server::FirewallDoneCb deferred_done;
    srv.set_firewall_async(
        [&](const auto&, const auto&, const auto&,
            Server::FirewallDoneCb done) { deferred_done = std::move(done); });

    noise::Seed client_seed{}; client_seed.fill(0x22);
    auto client_kp = noise::generate_keypair(client_seed);
    const auto& prol = dht_messages::ns_peer_handshake();
    noise::NoiseIK client_noise(true, client_kp, prol.data(), prol.size(),
                                 &server_kp.public_key);
    peer_connect::NoisePayload cp;
    cp.version = 1;
    cp.firewall = peer_connect::FIREWALL_OPEN;
    cp.udx = peer_connect::UdxInfo{1, false, 1, 0};
    cp.has_secret_stream = true;
    cp.addresses4.push_back(
        compact::Ipv4Address::from_string("10.0.0.1", 5000));
    auto cpb = peer_connect::encode_noise_payload(cp);
    auto msg1 = client_noise.send(cpb.data(), cpb.size());
    peer_connect::HandshakeMessage hs_msg;
    hs_msg.mode = peer_connect::MODE_FROM_CLIENT;
    hs_msg.noise = msg1;
    std::array<uint8_t, 32> target{};
    crypto_generichash(target.data(), 32,
                       server_kp.public_key.data(), 32, nullptr, 0);
    messages::Request req;
    req.target = target;
    req.value = peer_connect::encode_handshake_msg(hs_msg);
    req.from.addr = compact::Ipv4Address::from_string("10.0.0.1", 5000);
    req.tid = 1;

    int reply_count = 0;
    router.handle_peer_handshake(req,
        [&reply_count](const messages::Response&) { reply_count++; },
        [](const messages::Request&, udx_socket_t*) {});
    ASSERT_TRUE(deferred_done);

    // Tear down the server BEFORE the user completes the firewall.
    srv.close();

    // done() must not touch `this` (UAF guard via weak_ptr alive_).
    // Can't actually delete the Server here — its stack scope covers
    // the entire test — but close() flips *alive_=false, which the
    // weak_ptr guard treats as "expired".
    deferred_done(/*reject=*/false);
    EXPECT_EQ(reply_count, 0) << "post-close done() must not produce a reply";

    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// server-1 (async path) — a rejected async firewall sends NOTHING: JS
// _addHandshake resolves null and router.js:99 drops it. A duplicate
// handshake after the reject dedups onto the rejected session and gets
// the same silence without re-invoking the firewall.
TEST(Server, AsyncFirewallDeferredReject) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);
    router::Router router;
    Server srv(socket, router);

    noise::Seed server_seed{}; server_seed.fill(0x11);
    auto server_kp = noise::generate_keypair(server_seed);
    srv.listen(server_kp, [](const ConnectionInfo&) {});

    Server::FirewallDoneCb deferred_done;
    int fw_calls = 0;
    srv.set_firewall_async(
        [&](const auto&, const auto&, const auto&,
            Server::FirewallDoneCb done) {
            fw_calls++;
            deferred_done = std::move(done);
        });

    auto hs = make_handshake_request(server_kp, peer_connect::FIREWALL_OPEN);
    int reply_count = 0;
    auto dispatch = [&]() {
        router.handle_peer_handshake(
            hs.req,
            [&reply_count](const messages::Response&) { reply_count++; },
            [](const messages::Request&, udx_socket_t*) {});
    };

    dispatch();
    ASSERT_TRUE(deferred_done);
    deferred_done(/*reject=*/true);
    // server-1: silence — no packet leaves for a rejected peer.
    EXPECT_EQ(reply_count, 0) << "rejected async handshake must send NOTHING";

    // Duplicate after the reject: dedup'd, silent, one firewall call total.
    dispatch();
    EXPECT_EQ(reply_count, 0);
    EXPECT_EQ(fw_calls, 1);

    srv.close();
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// server-3 — JS: server.js:464-473. Duplicate same-noise handshakes
// arriving while the async firewall is still deciding must not re-invoke
// the firewall or spawn a second session; they queue on the pending entry
// and everyone is replied with the SAME bytes when the decision resolves.
TEST(Server, AsyncFirewallDuplicateDuringWindow) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);
    router::Router router;
    Server srv(socket, router);

    noise::Seed server_seed{}; server_seed.fill(0x11);
    auto server_kp = noise::generate_keypair(server_seed);
    srv.listen(server_kp, [](const ConnectionInfo&) {});

    Server::FirewallDoneCb deferred_done;
    int fw_calls = 0;
    srv.set_firewall_async(
        [&](const auto&, const auto&, const auto&,
            Server::FirewallDoneCb done) {
            fw_calls++;
            deferred_done = std::move(done);
        });

    // CONSISTENT client → accepted session is stored (not the OPEN
    // direct-connect shortcut), so the post-resolve dedup can be checked.
    auto hs = make_handshake_request(server_kp,
                                     peer_connect::FIREWALL_CONSISTENT);
    std::vector<std::vector<uint8_t>> replies;
    auto dispatch = [&]() {
        router.handle_peer_handshake(
            hs.req,
            [&replies](const messages::Response& resp) {
                replies.push_back(resp.value.value_or(std::vector<uint8_t>{}));
            },
            [](const messages::Request&, udx_socket_t*) {});
    };

    dispatch();  // primary — firewall dispatched, decision pending
    dispatch();  // duplicate during the window — queued, no 2nd invocation
    EXPECT_EQ(fw_calls, 1) << "duplicate must not re-invoke the firewall";
    EXPECT_TRUE(replies.empty()) << "no reply before the firewall resolves";

    ASSERT_TRUE(deferred_done);
    deferred_done(/*reject=*/false);
    ASSERT_EQ(replies.size(), 2u) << "both requesters replied on resolve";
    EXPECT_EQ(replies[0], replies[1]) << "identical reply bytes";

    // Post-resolve duplicate: the cached reply is resent — still one
    // session, still one firewall invocation.
    dispatch();
    EXPECT_EQ(fw_calls, 1);
    ASSERT_EQ(replies.size(), 3u);
    EXPECT_EQ(replies[2], replies[0]);

    srv.close();
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// server-3 + server-1 — duplicates queued during the async window get the
// same SILENCE when the firewall rejects.
TEST(Server, AsyncFirewallDuplicateDuringWindowReject) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);
    router::Router router;
    Server srv(socket, router);

    noise::Seed server_seed{}; server_seed.fill(0x11);
    auto server_kp = noise::generate_keypair(server_seed);
    srv.listen(server_kp, [](const ConnectionInfo&) {});

    Server::FirewallDoneCb deferred_done;
    int fw_calls = 0;
    srv.set_firewall_async(
        [&](const auto&, const auto&, const auto&,
            Server::FirewallDoneCb done) {
            fw_calls++;
            deferred_done = std::move(done);
        });

    auto hs = make_handshake_request(server_kp,
                                     peer_connect::FIREWALL_CONSISTENT);
    int reply_count = 0;
    auto dispatch = [&]() {
        router.handle_peer_handshake(
            hs.req,
            [&reply_count](const messages::Response&) { reply_count++; },
            [](const messages::Request&, udx_socket_t*) {});
    };

    dispatch();
    dispatch();
    EXPECT_EQ(fw_calls, 1);

    ASSERT_TRUE(deferred_done);
    deferred_done(/*reject=*/true);
    EXPECT_EQ(reply_count, 0) << "rejected: silence for ALL requesters";

    // Dedup keeps answering with silence after the reject resolves.
    dispatch();
    EXPECT_EQ(fw_calls, 1);
    EXPECT_EQ(reply_count, 0);

    srv.close();
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// server-2 — JS: server.js:544-546, 576-578, 586-599. The PEER_HOLEPUNCH
// reply commits only AFTER the holepunch veto and after punch() reports
// that punching started; both failure paths answer with an encrypted
// ERROR_ABORTED (JS _abort) instead of a positive "punching" reply.
// ---------------------------------------------------------------------------

namespace {

// Complete a CONSISTENT-client handshake through the Router and derive
// the client-side holepunch secret + session id.
struct HolepunchHarness {
    ClientHs hs;
    uint32_t hp_id = 0;
    std::shared_ptr<holepunch::SecurePayload> client_secure;
};

HolepunchHarness make_holepunch_harness(router::Router& router,
                                        const noise::Keypair& server_kp) {
    HolepunchHarness h;
    h.hs = make_handshake_request(server_kp, peer_connect::FIREWALL_CONSISTENT);

    bool got_reply = false;
    router.handle_peer_handshake(
        h.hs.req,
        [&](const messages::Response& resp) {
            if (!resp.value.has_value()) return;
            auto resp_hs = peer_connect::decode_handshake_msg(
                resp.value->data(), resp.value->size());
            auto decrypted = h.hs.noise->recv(resp_hs.noise.data(),
                                              resp_hs.noise.size());
            if (!decrypted.has_value()) return;
            auto sp = peer_connect::decode_noise_payload(
                decrypted->data(), decrypted->size());
            if (sp.holepunch.has_value()) h.hp_id = sp.holepunch->id;

            const auto& ns_hp = dht_messages::ns_peer_holepunch();
            std::array<uint8_t, 32> secret{};
            crypto_generichash(secret.data(), 32, ns_hp.data(), 32,
                               h.hs.noise->handshake_hash().data(), 64);
            h.client_secure =
                std::make_shared<holepunch::SecurePayload>(secret);
            got_reply = true;
        },
        [](const messages::Request&, udx_socket_t*) {});
    EXPECT_TRUE(got_reply) << "handshake through router failed";
    return h;
}

// Round-1 "I am punching" PEER_HOLEPUNCH toward the server. The router
// only hands FROM_RELAY messages with a peerAddress to the server handler
// (router.js:221), so model the relay hop: req.from = the relay node,
// msg.peer_address = the client as the relay observed it.
messages::Request make_holepunch_request(const HolepunchHarness& h,
                                         const compact::Ipv4Address& to_addr) {
    holepunch::HolepunchPayload hp;
    hp.firewall = peer_connect::FIREWALL_CONSISTENT;
    hp.round = 1;
    hp.punching = true;
    hp.addresses.push_back(
        compact::Ipv4Address::from_string("10.0.0.1", 5000));
    auto hp_bytes = holepunch::encode_holepunch_payload(hp);
    auto encrypted = h.client_secure->encrypt(hp_bytes.data(), hp_bytes.size());

    holepunch::HolepunchMessage msg;
    msg.mode = peer_connect::MODE_FROM_RELAY;
    msg.id = h.hp_id;
    msg.payload = std::move(encrypted);
    // TEST-NET-3 client address: the positive-control test's punch()
    // sends real UDP probes at it — keep them off routable space.
    msg.peer_address = compact::Ipv4Address::from_string("203.0.113.9", 40000);

    messages::Request req;
    req.target = h.hs.req.target;
    req.value = holepunch::encode_holepunch_msg(msg);
    req.from.addr = compact::Ipv4Address::from_string("203.0.113.50", 49737);
    req.to.addr = to_addr;
    req.tid = 2;
    return req;
}

// Decrypt the server's holepunch reply. A FROM_RELAY request is answered
// via the RELAY callback (a FROM_SERVER request toward the relay node),
// so this takes the raw relayed value.
holepunch::HolepunchPayload decrypt_holepunch_reply(
    const HolepunchHarness& h, const std::vector<uint8_t>& value) {
    holepunch::HolepunchPayload out;
    if (value.empty()) return out;
    auto msg = holepunch::decode_holepunch_msg(value.data(), value.size());
    auto decrypted =
        h.client_secure->decrypt(msg.payload.data(), msg.payload.size());
    if (!decrypted.has_value()) return out;
    return holepunch::decode_holepunch_payload(decrypted->data(),
                                               decrypted->size());
}

}  // namespace

// Veto callback rejects → the client receives an encrypted ERROR_ABORTED,
// NOT the positive ERROR_NONE/punching reply (which would hang it).
TEST(Server, HolepunchVetoRepliesEncryptedAborted) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);
    router::Router router;
    Server srv(socket, router);

    noise::Seed server_seed{}; server_seed.fill(0x11);
    auto server_kp = noise::generate_keypair(server_seed);
    srv.listen(server_kp, [](const ConnectionInfo&) {});

    int veto_calls = 0;
    srv.set_holepunch([&](uint32_t, uint32_t, const auto&, const auto&) {
        veto_calls++;
        return false;  // veto
    });

    auto h = make_holepunch_harness(router, server_kp);
    ASSERT_TRUE(h.client_secure);

    auto req = make_holepunch_request(
        h, compact::Ipv4Address::from_string("198.51.100.7", 55555));
    bool replied = false;
    bool handled = router.handle_peer_holepunch(
        req,
        [](const messages::Response&) {},
        [&](const messages::Request& relay_req, udx_socket_t*) {
            replied = true;
            ASSERT_TRUE(relay_req.value.has_value());
            auto payload = decrypt_holepunch_reply(h, *relay_req.value);
            EXPECT_EQ(payload.error, peer_connect::ERROR_ABORTED);
            EXPECT_EQ(payload.firewall, peer_connect::FIREWALL_UNKNOWN);
            EXPECT_FALSE(payload.punching);
        });

    EXPECT_TRUE(handled);
    EXPECT_EQ(veto_calls, 1);
    EXPECT_TRUE(replied) << "veto must produce an ABORTED reply, not silence";

    srv.close();
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// punch() fails to start (our NAT classification is still UNKNOWN — one
// sample only) → encrypted ERROR_ABORTED, matching JS server.js:576-578.
// Before server-2 this path sent ERROR_NONE with punching=true and the
// client hung waiting for probes that never came.
TEST(Server, HolepunchPunchStartFailureRepliesAborted) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);
    router::Router router;
    Server srv(socket, router);

    noise::Seed server_seed{}; server_seed.fill(0x11);
    auto server_kp = noise::generate_keypair(server_seed);
    srv.listen(server_kp, [](const ConnectionInfo&) {});

    auto h = make_holepunch_harness(router, server_kp);
    ASSERT_TRUE(h.client_secure);

    auto req = make_holepunch_request(
        h, compact::Ipv4Address::from_string("198.51.100.7", 55555));
    bool replied = false;
    router.handle_peer_holepunch(
        req,
        [](const messages::Response&) {},
        [&](const messages::Request& relay_req, udx_socket_t*) {
            replied = true;
            ASSERT_TRUE(relay_req.value.has_value());
            auto payload = decrypt_holepunch_reply(h, *relay_req.value);
            EXPECT_EQ(payload.error, peer_connect::ERROR_ABORTED);
            EXPECT_FALSE(payload.punching);
        });

    EXPECT_TRUE(replied);

    srv.close();
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// Positive control: with a CONSISTENT NAT classification the punch starts
// and the deferred reply still goes out with ERROR_NONE + punching=true
// (guards against the moved send being suppressed).
TEST(Server, HolepunchPunchStartedSendsCommittedReply) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);
    router::Router router;
    Server srv(socket, router);

    noise::Seed server_seed{}; server_seed.fill(0x11);
    auto server_kp = noise::generate_keypair(server_seed);
    srv.listen(server_kp, [](const ConnectionInfo&) {});

    // Prime the NAT sampler to CONSISTENT: 3 distinct observers report
    // the same public address (classification needs ≥3 samples).
    auto our_pub = compact::Ipv4Address::from_string("198.51.100.7", 55555);
    socket.nat_sampler().add(
        our_pub, compact::Ipv4Address::from_string("203.0.113.1", 49737));
    socket.nat_sampler().add(
        our_pub, compact::Ipv4Address::from_string("203.0.113.2", 49737));
    socket.nat_sampler().add(
        our_pub, compact::Ipv4Address::from_string("203.0.113.3", 49737));
    ASSERT_EQ(socket.nat_sampler().firewall(),
              peer_connect::FIREWALL_CONSISTENT);

    auto h = make_holepunch_harness(router, server_kp);
    ASSERT_TRUE(h.client_secure);

    // req.to carries the same public address → 4th consistent sample.
    auto req = make_holepunch_request(h, our_pub);
    bool replied = false;
    router.handle_peer_holepunch(
        req,
        [](const messages::Response&) {},
        [&](const messages::Request& relay_req, udx_socket_t*) {
            replied = true;
            ASSERT_TRUE(relay_req.value.has_value());
            auto payload = decrypt_holepunch_reply(h, *relay_req.value);
            EXPECT_EQ(payload.error, peer_connect::ERROR_NONE);
            EXPECT_TRUE(payload.punching);
            EXPECT_EQ(payload.firewall, peer_connect::FIREWALL_CONSISTENT);
        });

    EXPECT_TRUE(replied) << "deferred reply must still be sent on success";

    srv.close();
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(Server, DoubleListenNoop) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);

    router::Router router;
    Server srv(socket, router);

    noise::Seed seed{};
    seed.fill(0x11);
    auto kp = noise::generate_keypair(seed);

    srv.listen(kp, [](const ConnectionInfo&) {});
    srv.listen(kp, [](const ConnectionInfo&) {});  // Should not crash

    EXPECT_TRUE(srv.is_listening());
    EXPECT_EQ(router.size(), 1u);

    srv.close();
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// dhttop-2: ConnectionPool::attach_server chains onto the Server's connection
// callback WITHOUT clobbering the user's own callback. Both must fire.
// ---------------------------------------------------------------------------

TEST(Server, PoolAttachDoesNotStealUserConnectionCallback) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);

    router::Router router;
    Server srv(socket, router);

    noise::Seed seed{};
    seed.fill(0x11);
    auto kp = noise::generate_keypair(seed);

    int user_count = 0;
    srv.listen(kp, [&](const ConnectionInfo&) { user_count++; });

    connection_pool::ConnectionPool pool;
    int pool_count = 0;
    std::array<uint8_t, 32> pool_remote{};
    pool.set_on_connection([&](const ConnectionInfo& info) {
        pool_count++;
        pool_remote = info.remote_public_key;
    });
    pool.attach_server(srv);  // chains alongside the user callback

    // Fire a synthetic connection.
    ConnectionInfo info;
    info.remote_public_key.fill(0xCD);
    info.is_initiator = false;
    srv.emit_connection_for_test(info);

    EXPECT_EQ(user_count, 1) << "user's own on_connection must still fire";
    EXPECT_EQ(pool_count, 1) << "pool must observe the connection too";
    EXPECT_EQ(pool_remote[0], 0xCD) << "pool received the connection info";
    EXPECT_EQ(pool.connected_count(), 1u) << "pool deduped-tracks the inbound";

    srv.close();
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// Suspend / Resume
// ---------------------------------------------------------------------------

TEST(Server, SuspendResume) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);

    router::Router router;
    Server srv(socket, router);

    noise::Seed seed{};
    seed.fill(0x22);
    auto kp = noise::generate_keypair(seed);

    srv.listen(kp, [](const ConnectionInfo&) {});
    EXPECT_TRUE(srv.is_listening());
    EXPECT_FALSE(srv.is_suspended());

    srv.suspend();
    EXPECT_TRUE(srv.is_suspended());
    EXPECT_TRUE(srv.is_listening());  // Still listening, just suspended

    srv.resume();
    EXPECT_FALSE(srv.is_suspended());

    srv.close();
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// Address — §14: returns NAT-sampled host/port, not bound socket port.
// ---------------------------------------------------------------------------

TEST(Server, AddressEmptyBeforeListen) {
    // JS: `if (!this._keyPair) return null` — in C++ we return a
    // default-constructed AddressInfo (zero public_key + empty host).
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);

    router::Router router;
    Server srv(socket, router);

    auto addr = srv.address();
    EXPECT_TRUE(addr.host.empty());
    EXPECT_EQ(addr.port, 0u);
    // public_key is zero-initialized
    std::array<uint8_t, 32> zero{};
    EXPECT_EQ(addr.public_key, zero);

    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(Server, AddressBeforeNatSample) {
    // Without any NAT samples, host="" and port=0 — the NAT sampler has
    // not classified us yet. The bound socket port is intentionally NOT
    // reported (it's local, not public).
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);

    router::Router router;
    Server srv(socket, router);

    noise::Seed seed{};
    seed.fill(0x33);
    auto kp = noise::generate_keypair(seed);

    srv.listen(kp, [](const ConnectionInfo&) {});

    auto addr = srv.address();
    EXPECT_EQ(addr.public_key, kp.public_key);
    EXPECT_TRUE(addr.host.empty());
    EXPECT_EQ(addr.port, 0u);

    srv.close();
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(Server, AddressReflectsNatSampler) {
    // After feeding a sample into the NAT sampler, the server's address
    // reflects the NAT-detected (public) host/port — matching JS
    // `server.address() → { host: dht.host, port: dht.port }`.
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);

    router::Router router;
    Server srv(socket, router);

    noise::Seed seed{};
    seed.fill(0x33);
    auto kp = noise::generate_keypair(seed);
    srv.listen(kp, [](const ConnectionInfo&) {});

    // Inject a single NAT sample: seen-by node 203.0.113.1 reports us at
    // 198.51.100.7:55555. One sample populates host_/port_ (classification
    // still waits for ≥3 samples, but the "current best" updates immediately).
    auto seen_by = compact::Ipv4Address::from_string("203.0.113.1", 49737);
    auto our_pub = compact::Ipv4Address::from_string("198.51.100.7", 55555);
    ASSERT_TRUE(socket.nat_sampler().add(our_pub, seen_by));

    auto addr = srv.address();
    EXPECT_EQ(addr.public_key, kp.public_key);
    EXPECT_EQ(addr.host, "198.51.100.7");
    EXPECT_EQ(addr.port, 55555u);

    srv.close();
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// NotifyOnline — §8: wakes the announcer's update cycle.
// ---------------------------------------------------------------------------

TEST(Server, NotifyOnlineBeforeListenNoOp) {
    // Must not crash when called before listen() (no announcer yet).
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);

    router::Router router;
    Server srv(socket, router);

    srv.notify_online();  // no-op; must not crash
    EXPECT_FALSE(srv.is_listening());

    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(Server, NotifyOnlineWhileSuspendedNoOp) {
    // JS semantics: notifyOnline is a no-op if the server is suspended,
    // because the announcer is stopped during suspend.
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);

    router::Router router;
    Server srv(socket, router);

    noise::Seed seed{};
    seed.fill(0x77);
    auto kp = noise::generate_keypair(seed);
    srv.listen(kp, [](const ConnectionInfo&) {});

    srv.suspend();
    EXPECT_TRUE(srv.is_suspended());

    srv.notify_online();  // no-op while suspended; must not crash

    srv.resume();
    srv.close();
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(Server, NotifyOnlineIdempotentWhileListening) {
    // Repeated calls while an update is already in flight must be safe.
    // `Announcer::update()` is guarded by `updating_`, so a second call
    // during the same cycle is a no-op.
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);

    router::Router router;
    Server srv(socket, router);

    noise::Seed seed{};
    seed.fill(0x55);
    auto kp = noise::generate_keypair(seed);
    srv.listen(kp, [](const ConnectionInfo&) {});

    srv.notify_online();
    srv.notify_online();
    srv.notify_online();
    EXPECT_TRUE(srv.is_listening());

    srv.close();
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

TEST(Server, ShareLocalAddressDefault) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);

    router::Router router;
    Server srv(socket, router);

    EXPECT_TRUE(srv.share_local_address);  // Default: true
    EXPECT_EQ(srv.handshake_clear_wait, 10000u);  // Default: 10s

    srv.share_local_address = false;
    EXPECT_FALSE(srv.share_local_address);

    srv.handshake_clear_wait = 5000;
    EXPECT_EQ(srv.handshake_clear_wait, 5000u);

    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// JS server.js:269-276 — `addresses4` is `[ourRemoteAddr] + ourLocalAddrs`,
// where `ourRemoteAddr = this.dht.remoteAddress()`: exactly ONE public
// entry, never a NAT-sampler dump. The sampler keeps its top two host:port
// samples even when only one has ≥2 hits (nat_sampler.cpp:196), so dumping
// it and then rewriting every port to the bound port emitted the same
// address twice — field log 2026-08-17: "Server addr[0]: :58475
// addr[1]: :58475".
TEST(Server, Addresses4IsRemoteAddressPlusLanWithoutDuplicates) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);  // empty bootstrap — offline
    ASSERT_EQ(dht.bind(), 0);
    auto& socket = dht.socket();

    // Two ports sampled for the same public host: the bound port (3 hits,
    // the winner remoteAddress() returns) and a stale one (1 hit, still
    // emitted by update_addresses' "always keep the top two" rule).
    const std::string pub_host = "93.184.216.34";
    const auto our_pub =
        compact::Ipv4Address::from_string(pub_host, socket.port());
    for (int i = 1; i <= 3; i++) {
        ASSERT_TRUE(socket.nat_sampler().add(
            our_pub, compact::Ipv4Address::from_string(
                         "203.0.113." + std::to_string(i), 49737)));
    }
    ASSERT_TRUE(socket.nat_sampler().add(
        compact::Ipv4Address::from_string(pub_host, 60000),
        compact::Ipv4Address::from_string("203.0.113.4", 49737)));
    ASSERT_EQ(socket.nat_sampler().firewall(),
              peer_connect::FIREWALL_CONSISTENT);
    ASSERT_EQ(socket.nat_sampler().addresses().size(), 2u)
        << "test needs a two-entry sampler to expose the dump";

    // Not firewalled: remoteAddress() is available, and it is the state in
    // which the old code's port-rewrite collapsed both sampler entries.
    // remoteAddress() itself reads the RING sampler (JS `this._nat`,
    // index.js:126-131), so seed that with the address JS would publish.
    socket.set_firewalled(false);
    for (int i = 0; i < 3; i++) socket.ring_sampler().add(pub_host, socket.port());
    ASSERT_EQ(dht.remote_address(), our_pub);

    auto* srv = dht.create_server();
    ASSERT_NE(srv, nullptr);
    noise::Seed server_seed{};
    server_seed.fill(0x41);
    auto server_kp = noise::generate_keypair(server_seed);
    srv->listen(server_kp, [](const ConnectionInfo&) {});

    auto hs = make_handshake_request(server_kp,
                                     peer_connect::FIREWALL_CONSISTENT, 0x42);

    std::vector<compact::Ipv4Address> addrs;
    std::vector<compact::Ipv4Address> relay_hints;
    bool got_reply = false;
    ASSERT_TRUE(dht.router().handle_peer_handshake(
        hs.req,
        [&](const messages::Response& resp) {
            ASSERT_TRUE(resp.value.has_value());
            auto resp_hs = peer_connect::decode_handshake_msg(
                resp.value->data(), resp.value->size());
            auto decrypted =
                hs.noise->recv(resp_hs.noise.data(), resp_hs.noise.size());
            ASSERT_TRUE(decrypted.has_value());
            const auto payload = peer_connect::decode_noise_payload(
                decrypted->data(), decrypted->size());
            addrs = payload.addresses4;
            relay_hints = payload.relay_addresses;
            got_reply = true;
        },
        [](const messages::Request&, udx_socket_t*) {}));
    ASSERT_TRUE(got_reply);

    ASSERT_FALSE(addrs.empty());
    std::set<std::pair<std::string, uint16_t>> seen;
    int public_count = 0;
    for (const auto& a : addrs) {
        EXPECT_TRUE(seen.insert({a.host_string(), a.port}).second)
            << "duplicate addresses4 entry " << a.host_string() << ":"
            << a.port;
        if (a.host_string() == pub_host) public_count++;
    }
    EXPECT_EQ(public_count, 1) << "addresses4 must carry ONE public entry";
    EXPECT_EQ(addrs[0], our_pub) << "addresses4[0] must be remoteAddress()";
    ASSERT_FALSE(relay_hints.empty());
    EXPECT_EQ(relay_hints.front(), our_pub);

    srv->close();
    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// JS `remoteAddress()` reads `this.host`/`this.port` (dht-rpc/index.js:126-131)
// which are `this._nat.host`/`this._nat.port` — the RING sampler, swapped in
// at rpc.cpp:1424 AFTER the port-preservation check, so its port is the server
// port by construction. Reading the Nat CLASSIFIER instead (which never evicts
// and can be frozen on pre-persistent-transition client-socket ports) makes
// the port-drift guard fire on a perfectly good address, and the reply then
// carries NO public entry where JS has one.
//
// Also pins the JS invariant that `firewall: OPEN`, `holepunch: null` and the
// addresses4 push all key off the SAME `ourRemoteAddr` (server.js:271,357-359).
TEST(Server, RemoteAddressUsesRingSamplerNotStaleClassifier) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);  // empty bootstrap — offline
    ASSERT_EQ(dht.bind(), 0);
    auto& socket = dht.socket();

    const std::string pub_host = "93.184.216.34";
    const uint16_t stale_port = 40001;  // a pre-transition client-socket port
    ASSERT_NE(socket.port(), stale_port);

    // Classifier: frozen on the STALE port. This is what the old
    // remote_address() read, and the drift guard would reject it.
    for (int i = 1; i <= 3; i++) {
        ASSERT_TRUE(socket.nat_sampler().add(
            compact::Ipv4Address::from_string(pub_host, stale_port),
            compact::Ipv4Address::from_string(
                "203.0.113." + std::to_string(i), 49737)));
    }
    ASSERT_EQ(socket.nat_sampler().addresses().front().port, stale_port);

    socket.set_firewalled(false);

    auto* srv = dht.create_server();
    ASSERT_NE(srv, nullptr);
    noise::Seed server_seed{};
    server_seed.fill(0x43);
    auto server_kp = noise::generate_keypair(server_seed);
    srv->listen(server_kp, [](const ConnectionInfo&) {});

    // Decode one handshake reply payload.
    auto reply_payload = [&](uint8_t client_seed_byte) {
        auto hs = make_handshake_request(
            server_kp, peer_connect::FIREWALL_CONSISTENT, client_seed_byte);
        peer_connect::NoisePayload out;
        bool got = false;
        EXPECT_TRUE(dht.router().handle_peer_handshake(
            hs.req,
            [&](const messages::Response& resp) {
                ASSERT_TRUE(resp.value.has_value());
                auto resp_hs = peer_connect::decode_handshake_msg(
                    resp.value->data(), resp.value->size());
                auto dec =
                    hs.noise->recv(resp_hs.noise.data(), resp_hs.noise.size());
                ASSERT_TRUE(dec.has_value());
                out = peer_connect::decode_noise_payload(dec->data(),
                                                         dec->size());
                got = true;
            },
            [](const messages::Request&, udx_socket_t*) {}));
        EXPECT_TRUE(got);
        return out;
    };

    auto count_public = [&](const peer_connect::NoisePayload& p) {
        int n = 0;
        for (const auto& a : p.addresses4)
            if (a.host_string() == pub_host) n++;
        return n;
    };

    // (a) Finding B — ring sampler has published nothing yet, so
    // remoteAddress() is null. JS keys firewall/holepunch/addresses4 on that
    // ONE value: no public entry ⇒ NOT OPEN and holepunch info present.
    // `!is_firewalled()` is not the same value and must not be used.
    {
        auto p = reply_payload(0x51);
        EXPECT_EQ(count_public(p), 0);
        EXPECT_NE(p.firewall, peer_connect::FIREWALL_OPEN)
            << "firewall OPEN with no public address in addresses4";
        EXPECT_TRUE(p.holepunch.has_value())
            << "holepunch omitted with no public address in addresses4";
    }

    // (b) Finding A — ring sampler now publishes the SERVER port while the
    // classifier still holds the stale one. JS reads the ring: one public
    // entry, at the server port, and it leads addresses4.
    for (int i = 0; i < 3; i++) socket.ring_sampler().add(pub_host, socket.port());
    ASSERT_EQ(socket.ring_sampler().host(), pub_host);
    ASSERT_EQ(socket.ring_sampler().port(), socket.port());
    {
        auto p = reply_payload(0x52);
        ASSERT_EQ(count_public(p), 1);
        ASSERT_FALSE(p.addresses4.empty());
        EXPECT_EQ(p.addresses4[0],
                  compact::Ipv4Address::from_string(pub_host, socket.port()));
        EXPECT_EQ(p.firewall, peer_connect::FIREWALL_OPEN);
        EXPECT_FALSE(p.holepunch.has_value());
    }

    srv->close();
    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

class OpenClientShortcut : public ::testing::TestWithParam<int> {};

TEST_P(OpenClientShortcut, UsesObservedEndpoint) {
    const int mode = GetParam();
    const bool relayed = mode & 1, asynchronous = mode & 2, empty_addresses = mode & 4;
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    {
        rpc::RpcSocket socket(&loop, {}), client(&loop, {}), relay(&loop, {});
        ASSERT_EQ(socket.bind(0, "127.0.0.1"), 0);
        ASSERT_EQ(client.bind(0, "127.0.0.1"), 0);
        ASSERT_EQ(relay.bind(0, "127.0.0.1"), 0);
        socket.set_firewalled(!(mode & 8));
        const auto client_addr = compact::Ipv4Address::from_string("127.0.0.1", client.port());
        router::Router router;
        Server srv(socket, router);
        noise::Seed seed{};
        seed.fill(0x63);
        const auto kp = noise::generate_keypair(seed);
        udx_stream_t receiver{};
        ASSERT_EQ(udx_stream_init(client.udx_handle(), &receiver, 12345, nullptr, nullptr), 0);
        struct Receipt {
            bool payload = false;
            uint16_t source_port = 0;
            uint32_t server_id = 0;
        } received;
        receiver.data = &received;
        ASSERT_EQ(udx_stream_read_start(&receiver, [](udx_stream_t* s, ssize_t n, const uv_buf_t* b) {
            if (n > 0) static_cast<Receipt*>(s->data)->payload =
                std::string(b->base, n) == "OPEN server payload";
        }), 0);
        ASSERT_EQ(udx_stream_firewall(&receiver, [](udx_stream_t* s, udx_socket_t* sock,
                                                  const sockaddr* from) {
            auto* receipt = static_cast<Receipt*>(s->data);
            receipt->source_port = ntohs(reinterpret_cast<const sockaddr_in*>(from)->sin_port);
            const int rc = udx_stream_connect(s, sock, receipt->server_id, from);
            EXPECT_EQ(rc, 0);
            return rc < 0 ? 1 : 0;
        }), 0);
        sockaddr_in local{};
        int len = sizeof(local);
        auto* expected = relayed ? socket.active_socket() : socket.socket_handle();
        ASSERT_EQ(udx_socket_getsockname(expected, reinterpret_cast<sockaddr*>(&local), &len), 0);
        const auto expected_port = ntohs(local.sin_port);
        udx_stream_t* adopted = nullptr;
        int connections = 0, replies = 0;
        srv.listen(kp, [&](const ConnectionInfo& info) {
            ++connections;
            adopted = info.raw_stream;
            EXPECT_EQ(info.peer_address, client_addr);
            EXPECT_EQ(info.udx_socket, relayed ? socket.active_socket() : nullptr);
            EXPECT_FALSE(info.socket_keepalive);
            received.server_id = info.local_udx_id;
            sockaddr_in addr{};
            uv_ip4_addr(info.peer_address.host_string().c_str(), info.peer_address.port, &addr);
            auto* egress = info.udx_socket ? info.udx_socket : socket.socket_handle();
            ASSERT_EQ(udx_stream_connect(adopted, egress, info.remote_udx_id,
                reinterpret_cast<const sockaddr*>(&addr)), 0);
            static char payload[] = "OPEN server payload";
            uv_buf_t buf = uv_buf_init(payload, sizeof(payload) - 1);
            auto* write = static_cast<udx_stream_write_t*>(std::calloc(1, udx_stream_write_sizeof(1)));
            ASSERT_NE(write, nullptr);
            const int rc = udx_stream_write(write, adopted, &buf, 1,
                [](udx_stream_write_t* w, int, int) { std::free(w); });
            EXPECT_GE(rc, 0);
            if (rc < 0) std::free(write);
        });
        Server::FirewallDoneCb done;
        if (asynchronous)
            srv.set_firewall_async([&](const auto&, const auto&, const auto& observed,
                                      Server::FirewallDoneCb cb) {
                EXPECT_EQ(observed, client_addr);
                done = std::move(cb);
            });
        seed.fill(0x64);
        const auto client_kp = noise::generate_keypair(seed);
        const auto& prologue = dht_messages::ns_peer_handshake();
        noise::NoiseIK noise(true, client_kp, prologue.data(), prologue.size(), &kp.public_key);
        peer_connect::NoisePayload payload;
        payload.version = 1;
        payload.firewall = peer_connect::FIREWALL_OPEN;
        payload.udx = peer_connect::UdxInfo{1, false, 12345, 0};
        payload.has_secret_stream = true;
        if (!empty_addresses)
            payload.addresses4.push_back(compact::Ipv4Address::from_string("192.0.2.9", 5000));
        auto bytes = peer_connect::encode_noise_payload(payload);
        peer_connect::HandshakeMessage message;
        message.mode = relayed ? peer_connect::MODE_FROM_RELAY : peer_connect::MODE_FROM_CLIENT;
        if (relayed) message.peer_address = client_addr;
        message.noise = noise.send(bytes.data(), bytes.size());
        messages::Request req;
        std::array<uint8_t, 32> target{};
        crypto_generichash(target.data(), target.size(), kp.public_key.data(), kp.public_key.size(), nullptr, 0);
        req.target = target;
        req.value = peer_connect::encode_handshake_msg(message);
        req.from.addr = relayed ? compact::Ipv4Address::from_string("127.0.0.1", relay.port()) : client_addr;
        req.tid = 1;
        auto absorb = [&](const std::vector<uint8_t>& value) {
            ++replies;
            const auto reply = peer_connect::decode_handshake_msg(value.data(), value.size());
            EXPECT_TRUE(noise.recv(reply.noise.data(), reply.noise.size()).has_value());
        };
        ASSERT_TRUE(router.handle_peer_handshake(req, [&](const messages::Response& resp) {
            ASSERT_TRUE(resp.value.has_value());
            absorb(*resp.value);
        }, [&](const messages::Request& forwarded, udx_socket_t*) {
            ASSERT_TRUE(forwarded.value.has_value());
            absorb(*forwarded.value);
        }));
        if (asynchronous) {
            ASSERT_TRUE(done);
            EXPECT_EQ(connections, 0);
            done(false);
        }
        EXPECT_EQ(replies, 1);
        EXPECT_EQ(connections, 1);
        if (adopted) {
            run_loop_for(&loop, 100);
            EXPECT_TRUE(received.payload);
            EXPECT_EQ(received.source_port, expected_port);
            udx::destroy_stream_once(adopted);
        }
        udx::destroy_stream_once(&receiver);
        srv.close();
        socket.close();
        client.close();
        relay.close();
        uv_run(&loop, UV_RUN_DEFAULT);
    }
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

INSTANTIATE_TEST_SUITE_P(Paths, OpenClientShortcut, ::testing::Range(0, 16));

TEST(Server, OpenClientSkipsBlindRelayBootstrap) {
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    {
        HyperDHT dht(&loop);
        ASSERT_EQ(dht.socket().bind(0, "127.0.0.1"), 0);
        Server srv(dht.socket(), dht.router(), &dht);
        noise::Seed seed{};
        seed.fill(0x31);
        auto kp = noise::generate_keypair(seed);
        int connections = 0;
        udx_stream_t* adopted = nullptr;
        srv.listen(kp, [&](const ConnectionInfo& info) {
            ++connections;
            adopted = info.raw_stream;
            EXPECT_EQ(info.peer_address,
                      compact::Ipv4Address::from_string("10.0.0.1", 5000));
        });
        peer_connect::RelayThroughInfo relay;
        relay.public_key.fill(0x55);
        relay.token.fill(0x66);
        auto hs = make_handshake_request(kp, peer_connect::FIREWALL_OPEN, 0x32, relay);
        EXPECT_TRUE(dht.router().handle_peer_handshake(
            hs.req, [](const messages::Response&) {},
            [](const messages::Request&, udx_socket_t*) {}));
        EXPECT_EQ(connections, 1);
        EXPECT_NE(adopted, nullptr);
        EXPECT_EQ(dht.relay_stats().attempts, 0);
        EXPECT_EQ(dht.relay_stats().aborts, 0);
        if (adopted) udx::destroy_stream_once(adopted);
        srv.close();
        dht.destroy();
        uv_run(&loop, UV_RUN_DEFAULT);
    }
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

// ---------------------------------------------------------------------------
// server-8 — blind-relay pairing watchdog (JS: server.js:646, 675-684)
// ---------------------------------------------------------------------------

// A client handshake proposing relayThrough starts the server's relay
// bootstrap: dht->connect(relay_pk) toward a peer that can never be found.
// The only "bootstrap node" is a silent UDP socket, so the findPeer query
// waits out its full RPC timeout (>= 1s) — well past the shortened
// watchdog. The watchdog must:
//   1. abort the relay chain (stats.relaying.aborts++), and
//   2. NOT clear the session — the same noise bytes must still dedup onto
//      the live session afterwards (JS onabort leaves hs alive; the
//      holepunch runs in parallel and may still win — gotcha 19a).
// The session is then reaped by its own GC timer (handshake_clear_wait),
// un-deferred because abort_relay zeroed the relay token, so a re-sent
// handshake afterwards creates a NEW session (attempts == 2). Closing
// with that second pairing still in flight exercises the close() drain.
TEST(Server, RelayWatchdogAbortsChainKeepsSession) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    // Silent "bootstrap": bound UDP socket that never answers.
    uv_udp_t silent;
    uv_udp_init(&loop, &silent);
    struct sockaddr_in silent_addr;
    uv_ip4_addr("127.0.0.1", 0, &silent_addr);
    ASSERT_EQ(uv_udp_bind(&silent,
                          reinterpret_cast<const struct sockaddr*>(&silent_addr), 0), 0);
    int namelen = sizeof(silent_addr);
    uv_udp_getsockname(&silent, reinterpret_cast<struct sockaddr*>(&silent_addr),
                       &namelen);
    uint16_t silent_port = ntohs(silent_addr.sin_port);

    DhtOptions opts;
    opts.bootstrap.push_back(
        compact::Ipv4Address::from_string("127.0.0.1", silent_port));
    HyperDHT dht(&loop, opts);
    ASSERT_EQ(dht.bind(), 0);

    auto* srv = dht.create_server();
    ASSERT_NE(srv, nullptr);
    srv->relay_timeout = 150;         // watchdog fires fast
    srv->handshake_clear_wait = 700;  // session GC fires within the test

    noise::Seed server_seed{};
    server_seed.fill(0x31);
    auto server_kp = noise::generate_keypair(server_seed);

    bool connection_received = false;
    srv->listen(server_kp, [&](const ConnectionInfo&) {
        connection_received = true;
    });

    // Client msg1 proposing relayThrough (client-proposed, so the server
    // pairs as non-initiator). Firewall CONSISTENT so the session is
    // stored instead of direct-connecting.
    noise::Seed client_seed{};
    client_seed.fill(0x32);
    auto client_kp = noise::generate_keypair(client_seed);

    const auto& prol = dht_messages::ns_peer_handshake();
    noise::NoiseIK client_noise(true, client_kp, prol.data(), prol.size(),
                                 &server_kp.public_key);

    peer_connect::NoisePayload client_payload;
    client_payload.version = 1;
    client_payload.firewall = peer_connect::FIREWALL_CONSISTENT;
    client_payload.udx = peer_connect::UdxInfo{1, false, 12345, 0};
    client_payload.has_secret_stream = true;
    client_payload.addresses4.push_back(
        compact::Ipv4Address::from_string("10.0.0.1", 5000));
    peer_connect::RelayThroughInfo rt;
    rt.public_key.fill(0x55);   // unfindable relay peer
    rt.token.fill(0x66);
    client_payload.relay_through = rt;

    auto payload_bytes = peer_connect::encode_noise_payload(client_payload);
    auto msg1 = client_noise.send(payload_bytes.data(), payload_bytes.size());

    peer_connect::HandshakeMessage hs_msg;
    hs_msg.mode = peer_connect::MODE_FROM_CLIENT;
    hs_msg.noise = msg1;
    auto hs_value = peer_connect::encode_handshake_msg(hs_msg);

    std::array<uint8_t, 32> target{};
    crypto_generichash(target.data(), 32,
                       server_kp.public_key.data(), 32, nullptr, 0);

    messages::Request req;
    req.target = target;
    req.value = hs_value;
    req.from.addr = compact::Ipv4Address::from_string("10.0.0.1", 5000);
    req.tid = 7;

    auto dispatch = [&]() {
        return dht.router().handle_peer_handshake(
            req, [](const messages::Response&) {},
            [](const messages::Request&, udx_socket_t*) {});
    };

    // t=0: first handshake — Phase E starts, watchdog armed.
    ASSERT_TRUE(dispatch());
    EXPECT_EQ(dht.relay_stats().attempts, 1);
    EXPECT_EQ(dht.relay_stats().aborts, 0);

    // One-shot scheduling helper (closes its handle on fire).
    struct Later {
        uv_timer_t t{};
        std::function<void()> fn;
        void schedule(uv_loop_t* l, uint64_t ms, std::function<void()> f) {
            fn = std::move(f);
            uv_timer_init(l, &t);
            t.data = this;
            uv_timer_start(&t, [](uv_timer_t* h) {
                auto* s = static_cast<Later*>(h->data);
                uv_close(reinterpret_cast<uv_handle_t*>(h), nullptr);
                s->fn();
            }, ms, 0);
        }
    };
    Later t1, t2, t3;
    bool done = false;

    // t=450ms: watchdog (150ms) has fired — relay aborted, session ALIVE:
    // the same noise bytes must dedup onto the existing session (no new
    // relay attempt).
    t1.schedule(&loop, 450, [&]() {
        EXPECT_EQ(dht.relay_stats().aborts, 1)
            << "relay watchdog did not fire";
        ASSERT_TRUE(dispatch());
        EXPECT_EQ(dht.relay_stats().attempts, 1)
            << "session was cleared by the relay abort (dedup miss)";
    });

    // t=900ms: session GC (700ms) has reaped the session (abort_relay
    // zeroed the relay token, so the GC is not deferred to the 45s punch
    // backstop). Same bytes now create a NEW session + second relay
    // attempt.
    t2.schedule(&loop, 900, [&]() {
        ASSERT_TRUE(dispatch());
        EXPECT_EQ(dht.relay_stats().attempts, 2)
            << "session GC did not run after the relay abort";
        EXPECT_EQ(dht.relay_stats().aborts, 1);
    });

    // t=1000ms: close with the second pairing still in flight — the
    // close() drain must abort it.
    t3.schedule(&loop, 1000, [&]() {
        srv->close();
        EXPECT_EQ(dht.relay_stats().aborts, 2)
            << "close() did not drain the in-flight relay pairing";
        done = true;
    });

    while (!done) uv_run(&loop, UV_RUN_ONCE);

    EXPECT_EQ(dht.relay_stats().successes, 0);
    EXPECT_FALSE(connection_received);

    uv_close(reinterpret_cast<uv_handle_t*>(&silent), nullptr);
    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    // No loop-close assert: HyperDHT::destroy() is known to leave unref'd
    // handles behind (pre-existing; the FFI layer force-closes via
    // uv_walk) — matches the teardown style of test_hyperdht.cpp.
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// FFI firewall polarity (regression)
//
// hyperdht.h documents the C callback as "return 0 to accept, non-zero to
// reject", while the C++ FirewallCb returns true to REJECT. The wrapper in
// ffi_server.cpp has to invert between them, and getting it backwards is
// silent and catastrophic: a private server admits exactly the peers it
// should refuse and refuses the authorised one. Found 2026-07-28 via
// holesail-cpp, whose secure mode could not connect at all.
// ---------------------------------------------------------------------------

namespace {

// Drives one handshake through the router with a C-API firewall installed,
// and reports whether the server replied (accepted) or stayed silent.
struct FfiFirewallProbe {
    int fw_calls = 0;
    int reply_count = 0;
    bool connection_received = false;
};

void run_ffi_firewall_case(hyperdht_firewall_cb cb, FfiFirewallProbe* probe) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId our_id{};
    our_id.fill(0x42);
    rpc::RpcSocket socket(&loop, our_id);
    socket.bind(0);

    router::Router router;
    Server srv(socket, router);

    noise::Seed server_seed{};
    server_seed.fill(0x11);
    auto server_kp = noise::generate_keypair(server_seed);

    srv.listen(server_kp, [probe](const ConnectionInfo&) {
        probe->connection_received = true;
    });

    // Install through the C API — this is the code path under test.
    hyperdht_server_s wrapper{};
    wrapper.server = &srv;
    hyperdht_server_set_firewall(&wrapper, cb, probe);

    auto hs = make_handshake_request(server_kp, peer_connect::FIREWALL_OPEN);
    router.handle_peer_handshake(
        hs.req,
        [probe](const messages::Response&) { probe->reply_count++; },
        [](const messages::Request&, udx_socket_t*) {});

    srv.close();
    socket.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

}  // namespace

TEST(ServerFfiFirewall, ReturningZeroAccepts) {
    FfiFirewallProbe probe;
    run_ffi_firewall_case(
        [](const uint8_t*, const char*, uint16_t, void* ud) -> int {
            static_cast<FfiFirewallProbe*>(ud)->fw_calls++;
            return 0;  // documented: 0 == accept
        },
        &probe);

    EXPECT_EQ(probe.fw_calls, 1);
    EXPECT_GT(probe.reply_count, 0)
        << "a C firewall returning 0 must ACCEPT — the wrapper inverted it";
}

TEST(ServerFfiFirewall, ReturningNonZeroRejects) {
    FfiFirewallProbe probe;
    run_ffi_firewall_case(
        [](const uint8_t*, const char*, uint16_t, void* ud) -> int {
            static_cast<FfiFirewallProbe*>(ud)->fw_calls++;
            return 1;  // documented: non-zero == reject
        },
        &probe);

    EXPECT_EQ(probe.fw_calls, 1);
    EXPECT_EQ(probe.reply_count, 0)
        << "a C firewall returning non-zero must REJECT (silence)";
    EXPECT_FALSE(probe.connection_received);
}

TEST(Server, AsyncFirewallPendingLimitDuplicateBoundAndExpiry) {
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    {
        rpc::RpcSocket socket(&loop, {});
        ASSERT_EQ(socket.bind(0, "127.0.0.1"), 0);
        router::Router router;
        Server srv(socket, router);
        srv.handshake_clear_wait = 100;
        noise::Seed seed{};
        auto kp = noise::generate_keypair(seed);
        srv.listen(kp, [](const ConnectionInfo&) {});
        std::vector<Server::FirewallDoneCb> decisions;
        srv.set_firewall_async([&](const auto&, const auto&, const auto&, auto done) {
            decisions.push_back(std::move(done));
        });
        int replies = 0;
        auto dispatch = [&](const auto& req) {
            router.handle_peer_handshake(req, [&](const auto&) { ++replies; },
                [](const auto&, udx_socket_t*) {});
        };
        auto hs = make_handshake_request(kp, peer_connect::FIREWALL_CONSISTENT);
        dispatch(hs.req);
        for (int i = 0; i < 1000; ++i) dispatch(hs.req);
        decisions[0](false);
        EXPECT_EQ(replies, 33);
        // One live session plus 255 pending authorizations fills the same budget.
        for (int i = 0; i < 300; ++i) {
            auto next = make_handshake_request(kp, peer_connect::FIREWALL_CONSISTENT);
            dispatch(next.req);
        }
        EXPECT_EQ(decisions.size(), 256u);
        uv_sleep(120);
        uv_run(&loop, UV_RUN_NOWAIT);
        for (size_t i = 1; i < decisions.size(); ++i) decisions[i](false);
        EXPECT_EQ(replies, 33); // late completions cannot resurrect expired sessions
        auto fresh = make_handshake_request(kp, peer_connect::FIREWALL_CONSISTENT);
        dispatch(fresh.req);
        EXPECT_EQ(decisions.size(), 257u);
        srv.close(); decisions.clear(); socket.close(); uv_run(&loop, UV_RUN_DEFAULT);
    }
    EXPECT_EQ(uv_loop_close(&loop), 0);
}
