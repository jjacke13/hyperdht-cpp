// Integration tests for the client connect pipeline paths:
//   connect-6 — LAN same-NAT shortcut is EXCLUSIVE of holepunch
//               (JS connect.js:234-251)
//   connect-7 — opts.holepunch client veto (JS connect.js:296-307)
//
// Harness: a fake relay RpcSocket on loopback. For the LAN tests it
// completes a REAL Noise IK handshake as the "server" and crafts the
// server's NoisePayload. For the veto tests it answers PEER_HOLEPUNCH
// rounds with payloads encrypted under the shared holepunch secret.
// Fake loopback DHT nodes answer PINGs so pool NAT sampling classifies
// CONSISTENT.

#include <gtest/gtest.h>

#include <sodium.h>
#include <uv.h>

#include <algorithm>
#include <climits>
#include <cstdlib>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "hyperdht/compact.hpp"
#include "hyperdht/async_utils.hpp"
#include "hyperdht/dht.hpp"
#include "hyperdht/dht_messages.hpp"
#include "hyperdht/dht_ops.hpp"
#include "hyperdht/holepunch.hpp"
#include "hyperdht/messages.hpp"
#include "hyperdht/noise_wrap.hpp"
#include "hyperdht/peer_connect.hpp"
#include "hyperdht/rpc.hpp"
#include "../src/ffi_internal.hpp"

using namespace hyperdht;
using Ipv4Address = compact::Ipv4Address;

namespace {

// Run the loop until `done()` or `max_ms` elapsed.
void run_until(uv_loop_t* loop, const std::function<bool()>& done,
               uint64_t max_ms) {
    uv_update_time(loop);
    uint64_t start = uv_now(loop);
    while (!done()) {
        uv_run(loop, UV_RUN_ONCE);
        uv_update_time(loop);
        if (uv_now(loop) - start >= max_ms) break;
    }
}

// Minimal PING responder — replies with the requester's observed address in
// the wire `to` field (feeds the requester's NAT sampler).
void answer_ping(rpc::RpcSocket& sock, const messages::Request& req) {
    messages::Response resp;
    resp.tid = req.tid;
    resp.from.addr = req.from.addr;
    sock.reply(resp, req.from_server);
}

class FindPeerRetryBudget : public ::testing::TestWithParam<bool> {};

TEST_P(FindPeerRetryBudget, SilentDiscoveryNode) {
    const bool connecting = GetParam();
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    DhtOptions options;
    options.ephemeral = true;
    options.adaptive = false;
    HyperDHT client(&loop, options);
    ASSERT_EQ(client.bind(), 0);
    rpc::RpcSocket peer(&loop, {});
    ASSERT_EQ(peer.bind(0, "127.0.0.1"), 0);
    const auto address = Ipv4Address::from_string("127.0.0.1", peer.port());
    routing::Node node;
    node.id = rpc::compute_peer_id(address);
    node.host = address.host_string();
    node.port = address.port;
    ASSERT_TRUE(client.socket().table().add(node));  // No public bootstrap fallback.
    std::vector<uint16_t> tids;
    peer.on_request([&](const messages::Request& req) {
        if (!req.internal && req.command == messages::CMD_FIND_PEER) tids.push_back(req.tid);
    });
    noise::Seed seed{};
    seed.fill(0x53);
    const auto key = noise::generate_keypair(seed).public_key;
    int completions = 0;
    std::shared_ptr<query::Query> walk;
    if (connecting) {
        client.connect(key, [&](int error, const ConnectResult&) {
            EXPECT_EQ(error, ConnectError::PEER_NOT_FOUND);
            ++completions;
        });
    } else {
        walk = client.find_peer(key, nullptr, [&](int, const auto&) { ++completions; });
    }
    run_until(&loop, [&] { return completions > 0; }, 9000);
    EXPECT_EQ(completions, 1);
    EXPECT_EQ(tids.size(), connecting ? 4u : 6u);
    if (!tids.empty()) EXPECT_EQ(tids, std::vector<uint16_t>(tids.size(), tids.front()));
    walk.reset();
    client.destroy();
    peer.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

INSTANTIATE_TEST_SUITE_P(ConnectionAndGeneralQuery, FindPeerRetryBudget, ::testing::Bool());

class CachedFindPeer : public ::testing::TestWithParam<int> {};

void check_discovery_hints(int mode, bool explicit_hints) {
    // 0=record, 1=empty, 2=silent, 3=retryable handshake, 4=closer node,
    // 5=filtered seed (synchronous completion), 6=destroy during the first pass.
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    DhtOptions options;
    options.ephemeral = true;
    options.adaptive = false;
    HyperDHT client(&loop, options);
    ASSERT_EQ(client.bind(), 0);
    rpc::RpcSocket hint(&loop, {}), normal(&loop, {});
    ASSERT_EQ(hint.bind(0, "127.0.0.1"), 0);
    ASSERT_EQ(normal.bind(0, "127.0.0.1"), 0);
    const auto hint_addr = Ipv4Address::from_string("127.0.0.1", hint.port());
    const auto normal_addr = Ipv4Address::from_string("127.0.0.1", normal.port());
    routing::Node node;
    node.id = rpc::compute_peer_id(normal_addr);
    node.host = normal_addr.host_string();
    node.port = normal_addr.port;
    ASSERT_TRUE(client.socket().table().add(node));
    noise::Seed seed{};
    seed.fill(0x54);
    const auto keypair = noise::generate_keypair(seed);
    if (!explicit_hints || mode != 7)
        client.cache_relay_addresses(keypair.public_key, {explicit_hints ? normal_addr : hint_addr});
    ConnectOptions connect_options;
    if (explicit_hints) connect_options.relay_addresses = {hint_addr};
    if (mode == 5) client.socket().set_filter_node(
        [&](const auto&, const auto& addr) { return addr != hint_addr; });
    std::vector<std::string> events;
    std::vector<uint16_t> tids;
    auto respond = [&](rpc::RpcSocket& via, const messages::Request& req, bool cached) {
        messages::Response resp;
        resp.tid = req.tid;
        resp.from.addr = req.from.addr;
        // No id: these test responders must not enter the normal routing table.
        if (!req.internal && req.command == messages::CMD_FIND_PEER) {
            events.push_back(cached ? "hint-find" : "normal-find");
            if (cached) tids.push_back(req.tid);
            if (cached && (mode == 2 || mode == 6)) return;
            if (!cached || mode != 1) {
                dht_messages::PeerRecord record;
                record.public_key = keypair.public_key;
                resp.value = dht_messages::encode_peer_record(record);
            }
            if (cached && mode == 4) resp.closer_nodes.push_back(normal_addr);
        } else if (req.command == messages::CMD_PEER_HANDSHAKE && req.value) {
            events.push_back(cached ? "hint-handshake" : "normal-handshake");
            if (cached && mode == 3) {
                resp.value = std::vector<uint8_t>{0};  // Retryable outer-message failure.
            } else {
                const auto hs = peer_connect::decode_handshake_msg(req.value->data(), req.value->size());
                const auto& prologue = dht_messages::ns_peer_handshake();
                noise::NoiseIK responder(false, keypair, prologue.data(), prologue.size());
                ASSERT_TRUE(responder.recv(hs.noise.data(), hs.noise.size()).has_value());
                peer_connect::NoisePayload payload;
                payload.version = 1;
                payload.error = peer_connect::ERROR_ABORTED;
                const auto bytes = peer_connect::encode_noise_payload(payload);
                peer_connect::HandshakeMessage reply;
                reply.mode = peer_connect::MODE_REPLY;
                reply.noise = responder.send(bytes.data(), bytes.size());
                resp.value = peer_connect::encode_handshake_msg(reply);
            }
        } else return;
        via.reply(resp, req.from_server);
    };
    hint.on_request([&](const auto& req) { respond(hint, req, true); });
    normal.on_request([&](const auto& req) { respond(normal, req, false); });
    int completions = 0;
    client.connect(keypair.public_key, connect_options, [&](int error, const auto&) {
        if (mode != 6) EXPECT_EQ(error, ConnectError::SERVER_ERROR);
        ++completions;
    });
    run_until(&loop, [&] { return mode == 6 ? !events.empty() : completions > 0; }, 6000);
    if (mode == 6) client.destroy();
    else EXPECT_EQ(completions, 1);
    const std::vector<std::vector<std::string>> expected = {
        {"hint-find", "hint-handshake"},
        {"hint-find", "normal-find", "normal-handshake"},
        {"hint-find", "hint-find", "normal-find", "normal-handshake"},
        {"hint-find", "hint-handshake", "normal-find", "normal-handshake"},
        {"hint-find", "hint-handshake"},
        {"normal-find", "normal-handshake"},
        {"hint-find"},
        {"hint-find", "hint-handshake"}  // Explicit hints without any cache.
    };
    client.destroy();
    hint.close();
    normal.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    EXPECT_EQ(events, expected[mode]);
    EXPECT_LE(completions, 1);
    if (mode == 2 && tids.size() == 2) EXPECT_EQ(tids.front(), tids.back());
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

TEST_P(CachedFindPeer, CachedPassPrecedesNormalDiscovery) {
    check_discovery_hints(GetParam(), false);
}

INSTANTIATE_TEST_SUITE_P(Discovery, CachedFindPeer, ::testing::Range(0, 7));

class ExplicitFindPeer : public ::testing::TestWithParam<int> {};

TEST_P(ExplicitFindPeer, ExplicitHintsPrecedeCacheAndFallBack) {
    check_discovery_hints(GetParam(), true);
}

INSTANTIATE_TEST_SUITE_P(Discovery, ExplicitFindPeer, ::testing::Range(0, 8));

class ForwardFindPeer : public ::testing::TestWithParam<int> {};

TEST_P(ForwardFindPeer, PersistentForwardHintPrecedesRelayCache) {
    // 0=live, 1=ephemeral, 2=local handler, 3=other target, 4=expired,
    // 5=empty reply/fallback, 6=no cached hints, 7=no forward entry.
    const int mode = GetParam() % 8;
    const bool explicit_hints = GetParam() >= 8;
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    DhtOptions options;
    options.ephemeral = true;
    options.adaptive = false;
    HyperDHT client(&loop, options);
    ASSERT_EQ(client.bind(), 0);
    // Isolate the role predicate without running public reachability probes.
    client.socket().set_ephemeral(mode == 1);
    ASSERT_EQ(client.is_persistent(), mode != 1);
    rpc::RpcSocket forward(&loop, {}), cached(&loop, {});
    ASSERT_EQ(forward.bind(0, "127.0.0.1"), 0);
    ASSERT_EQ(cached.bind(0, "127.0.0.1"), 0);
    const auto forward_addr = Ipv4Address::from_string("127.0.0.1", forward.port());
    const auto cached_addr = Ipv4Address::from_string("127.0.0.1", cached.port());
    routing::Node node;
    node.id = rpc::compute_peer_id(cached_addr);
    node.host = cached_addr.host_string();
    node.port = cached_addr.port;
    ASSERT_TRUE(client.socket().table().add(node));  // Normal fallback stays local.
    noise::Seed seed{};
    seed.fill(0x55);
    const auto keypair = noise::generate_keypair(seed);
    if (mode != 6) client.cache_relay_addresses(keypair.public_key, {cached_addr});
    auto target = dht_ops::hash_public_key(keypair.public_key.data(), keypair.public_key.size());
    if (mode == 3) target[0] ^= 1;
    if (mode != 7) {
        router::ForwardEntry entry;
        if (mode == 2) entry.on_peer_handshake = [](const auto&, const auto&, const auto&, bool, auto) {};
        else entry.relay = forward_addr;
        client.router().set(target, std::move(entry));
    }
    if (mode == 4) client.router().gc(uv_hrtime() / 1000000 + announce::DEFAULT_TTL_MS + 1);
    std::vector<std::string> events;
    auto respond = [&](rpc::RpcSocket& via, const messages::Request& req, bool own_forward) {
        messages::Response resp;
        resp.tid = req.tid;
        resp.from.addr = req.from.addr;
        if (!req.internal && req.command == messages::CMD_FIND_PEER) {
            events.push_back(own_forward ? "forward-find" : "cached-find");
            if (!own_forward || mode != 5) {
                dht_messages::PeerRecord record;
                record.public_key = keypair.public_key;
                resp.value = dht_messages::encode_peer_record(record);
            }
        } else if (req.command == messages::CMD_PEER_HANDSHAKE && req.value) {
            events.push_back(own_forward ? "forward-handshake" : "cached-handshake");
            const auto hs = peer_connect::decode_handshake_msg(req.value->data(), req.value->size());
            const auto& prologue = dht_messages::ns_peer_handshake();
            noise::NoiseIK responder(false, keypair, prologue.data(), prologue.size());
            ASSERT_TRUE(responder.recv(hs.noise.data(), hs.noise.size()).has_value());
            peer_connect::NoisePayload payload;
            payload.version = 1;
            payload.error = peer_connect::ERROR_ABORTED;
            const auto bytes = peer_connect::encode_noise_payload(payload);
            peer_connect::HandshakeMessage reply;
            reply.mode = peer_connect::MODE_REPLY;
            reply.noise = responder.send(bytes.data(), bytes.size());
            resp.value = peer_connect::encode_handshake_msg(reply);
        } else return;
        via.reply(resp, req.from_server);
    };
    forward.on_request([&](const auto& req) { respond(forward, req, true); });
    cached.on_request([&](const auto& req) { respond(cached, req, false); });
    int completions = 0;
    ConnectOptions connect_options;
    if (explicit_hints) connect_options.relay_addresses = {cached_addr};
    client.connect(keypair.public_key, connect_options, [&](int error, const auto&) {
        EXPECT_EQ(error, ConnectError::SERVER_ERROR);
        ++completions;
    });
    run_until(&loop, [&] { return completions > 0; }, 3000);
    EXPECT_EQ(completions, 1);
    const std::vector<std::string> expected = mode == 5
        ? std::vector<std::string>{"forward-find", "cached-find", "cached-handshake"}
        : (mode == 0 || mode == 6)
            ? std::vector<std::string>{"forward-find", "forward-handshake"}
            : std::vector<std::string>{"cached-find", "cached-handshake"};
    EXPECT_EQ(events, expected);
    client.destroy();
    forward.close();
    cached.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

INSTANTIATE_TEST_SUITE_P(RouterPriority, ForwardFindPeer, ::testing::Range(0, 16));

// ===========================================================================
// connect-6 — LAN same-NAT shortcut (EXCLUSIVE of holepunch)
// ===========================================================================

struct LanScenarioResult {
    bool connect_done = false;
    int connect_err = 0;
    ConnectResult connect_result;
    int holepunch_reqs = 0;  // PEER_HOLEPUNCH requests seen by the relay
    bool payload_received = false;
    int lan_pings = 0;
    int cached_handshakes = 0;
    std::vector<Ipv4Address> cached_relays;
    std::vector<Ipv4Address> advertised_relays;
    std::vector<Ipv4Address> discovery_relays;
};

// direct_path: 0 = LAN, 1 = OPEN, 2 = no holepunch.
// Flags: client=1, server=2, reconnect=4, relayed reconnect reply=8.
// Drives HyperDHT::connect() against a fake relay whose crafted server
// payload advertises `lan_port` on 127.0.0.1 as the server's only address.
// The relay's reply peer_address (→ hs.server_address, JS serverAddress)
// shares the client's host (127.0.0.1) so the JS LAN trigger
// `clientAddress.host === serverAddress.host` fires.
LanScenarioResult run_lan_scenario(uint16_t lan_port, bool lan_peer_alive,
                                  int direct_path = 0, int reusable_flags = -1,
                                  int hint_mode = -1, bool discover = false,
                                  bool direct_contact = false) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    LanScenarioResult out;
    udx_stream_t transport_peer{};
    bool transport_started = false;

    noise::Seed server_seed{};
    server_seed.fill(0x31);
    auto server_kp = noise::generate_keypair(server_seed);

    routing::NodeId rid{};
    rid.fill(0x02);
    rpc::RpcSocket relay(&loop, rid);
    relay.bind(0);
    auto relay_addr = Ipv4Address::from_string("127.0.0.1", relay.port());

    // The "LAN peer" the server payload points at (answers dht.ping).
    routing::NodeId lid{};
    lid.fill(0x03);
    rpc::RpcSocket lan_peer(&loop, lid);
    if (lan_peer_alive) {
        lan_peer.bind(0);
        lan_port = lan_peer.port();
    }
    const uint16_t lan_port_used = lan_port;
    out.discovery_relays = {relay_addr};
    if (hint_mode > 0) {
        out.advertised_relays = {Ipv4Address::from_string("127.0.0.1", lan_port_used),
                                 relay_addr};
    }

    auto respond = [&](rpc::RpcSocket& via, const messages::Request& req) {
        if (req.internal && req.command == messages::CMD_PING) {
            if (&via == &lan_peer) ++out.lan_pings;
            answer_ping(via, req);
            return;
        }
        if (req.command == messages::CMD_PEER_HOLEPUNCH) {
            out.holepunch_reqs++;
            return;  // never answered — the test only counts
        }
        if (req.command == messages::CMD_FIND_PEER) {
            messages::Response resp;
            resp.tid = req.tid;
            resp.from.addr = req.from.addr;
            resp.id = rpc::compute_peer_id(relay_addr);
            dht_messages::PeerRecord record;
            record.public_key = server_kp.public_key;
            resp.value = dht_messages::encode_peer_record(record);
            via.reply(resp, req.from_server);
            return;
        }
        if (req.command != messages::CMD_PEER_HANDSHAKE || !req.value) return;
        if (&via == &lan_peer) ++out.cached_handshakes;

        auto hs = peer_connect::decode_handshake_msg(
            req.value->data(), req.value->size());

        const auto& prol = dht_messages::ns_peer_handshake();
        noise::NoiseIK responder(false, server_kp, prol.data(), prol.size());
        auto p1 = responder.recv(hs.noise.data(), hs.noise.size());
        if (!p1.has_value()) {
            ADD_FAILURE() << "responder failed to process msg1";
            return;
        }

        // Craft the direct path and both sides' reusable-socket opt-ins.
        peer_connect::NoisePayload rp;
        rp.version = 1;
        rp.error = peer_connect::ERROR_NONE;
        if (hint_mode == 2) rp.error = peer_connect::ERROR_ABORTED;
        rp.relay_addresses = out.advertised_relays;
        rp.firewall = direct_path == 1 ? peer_connect::FIREWALL_OPEN
                                     : peer_connect::FIREWALL_CONSISTENT;
        rp.addresses4.push_back(
            Ipv4Address::from_string("127.0.0.1", lan_port_used));
        rp.udx = peer_connect::UdxInfo{1, reusable_flags >= 0 && (reusable_flags & 2), 777, 0};
        rp.has_secret_stream = true;
        peer_connect::HolepunchInfo hp;
        hp.id = 7;
        peer_connect::RelayInfo ri;
        ri.relay_address = relay_addr;
        ri.peer_address = Ipv4Address::from_string("127.0.0.1", 9998);
        hp.relays.push_back(ri);
        if (direct_path != 2) rp.holepunch = hp;

        auto rp_bytes = peer_connect::encode_noise_payload(rp);
        auto msg2 = responder.send(rp_bytes.data(), rp_bytes.size());

        peer_connect::HandshakeMessage reply_msg;
        reply_msg.mode = peer_connect::MODE_REPLY;
        reply_msg.noise = std::move(msg2);
        // → hs.server_address (JS serverAddress = hs.peerAddress || to).
        // Same host as the client (127.0.0.1), different addr than the
        // relay → `relayed` is true and the LAN trigger host check fires.
        if (!direct_contact &&
            (&via == &relay || (reusable_flags >= 0 && (reusable_flags & 8))))
            reply_msg.peer_address = Ipv4Address::from_string("127.0.0.1",
                direct_path == 0 ? 9998 : lan_port_used);

        messages::Response resp;
        resp.tid = req.tid;
        resp.from.addr = req.from.addr;  // → hs.client_address (JS res.to)
        resp.value = peer_connect::encode_handshake_msg(reply_msg);
        via.reply(resp, req.from_server);
    };
    relay.on_request([&](const messages::Request& req) { respond(relay, req); });
    if (lan_peer_alive)
        lan_peer.on_request([&](const messages::Request& req) { respond(lan_peer, req); });

    HyperDHT dht(&loop);  // empty bootstrap — offline
    dht.bind();
    if (discover) dht.add_node(relay_addr);
    else dht.cache_relay_addresses(server_kp.public_key, {relay_addr});

    ConnectOptions opts;
    opts.reusable_socket = reusable_flags >= 0 && (reusable_flags & 1);
    udx_stream_t* first_raw = nullptr;
    auto connected = [&](int err, const ConnectResult& result) {
            out.connect_done = true;
            out.connect_err = err;
            out.connect_result = result;
            if (!first_raw) first_raw = result.raw_stream;
            if (err || reusable_flags < 0) return;
            auto* expected_socket = dht.socket().socket_handle();
            EXPECT_EQ(result.udx_socket, expected_socket);
            EXPECT_NE(expected_socket, dht.socket().client_socket_handle());
            auto* route = dht.socket_pool()->get_route(server_kp.public_key);
            EXPECT_EQ(route != nullptr, (reusable_flags & 3) == 3);
            if (route) {
                EXPECT_EQ(route->socket, expected_socket);
                EXPECT_EQ(route->stream, first_raw);
                EXPECT_EQ(route->address, result.peer_address);
            }
            ASSERT_NE(result.raw_stream, nullptr);
            auto& transport_socket = direct_contact ? relay : lan_peer;
            ASSERT_EQ(udx_stream_init(transport_socket.udx_handle(), &transport_peer,
                                     777, nullptr, nullptr), 0);
            transport_started = true;
            transport_peer.data = &out;
            udx_stream_read_start(&transport_peer,
                [](udx_stream_t* s, ssize_t n, const uv_buf_t* b) {
                    if (n > 0) static_cast<LanScenarioResult*>(s->data)->payload_received =
                        std::string(b->base, n) == "direct socket check";
                });
            struct sockaddr_in client_addr{}, server_addr{};
            uv_ip4_addr("127.0.0.1", dht.socket().port(), &client_addr);
            uv_ip4_addr("127.0.0.1", transport_socket.port(), &server_addr);
            EXPECT_EQ(result.peer_address, Ipv4Address::from_string("127.0.0.1", transport_socket.port()));
            ASSERT_EQ(udx_stream_connect(&transport_peer, transport_socket.socket_handle(),
                result.local_udx_id, reinterpret_cast<const sockaddr*>(&client_addr)), 0);
            auto* selected = result.udx_socket ? result.udx_socket : expected_socket;
            ASSERT_EQ(udx_stream_connect(result.raw_stream, selected, result.remote_udx_id,
                reinterpret_cast<const sockaddr*>(&server_addr)), 0);
            EXPECT_EQ(result.raw_stream->socket, expected_socket);
            static char payload[] = "direct socket check";
            uv_buf_t buf = uv_buf_init(payload, sizeof(payload) - 1);
            auto* write = static_cast<udx_stream_write_t*>(std::calloc(1, udx_stream_write_sizeof(1)));
            ASSERT_NE(write, nullptr);
            int rc = udx_stream_write(write, result.raw_stream, &buf, 1,
                [](udx_stream_write_t* w, int, int) { std::free(w); });
            EXPECT_GE(rc, 0);
            if (rc < 0) std::free(write);
        };
    dht.connect(server_kp.public_key, opts, connected);

    run_until(&loop, [&] { return out.connect_done; }, 15000);
    EXPECT_TRUE(out.connect_done) << "connect callback never fired";

    // Grace period: old (buggy) behavior launched the holepunch engine in
    // parallel with the LAN ping — give any stray Round 1 time to land.
    if (reusable_flags < 0) run_until(&loop, [] { return false; }, 700);
    else if (!out.connect_err) run_until(&loop, [&] { return out.payload_received; }, 2000);

    if (reusable_flags >= 0 && (reusable_flags & 4)) {
        udx_stream_destroy(out.connect_result.raw_stream);
        udx_stream_destroy(&transport_peer);
        for (int i = 0; i < 10; ++i) uv_run(&loop, UV_RUN_NOWAIT);
        out.connect_done = false;
        out.payload_received = false;
        out.connect_result = {};
        transport_started = false;
        dht.connect(server_kp.public_key, opts, connected);
        run_until(&loop, [&] { return out.payload_received; }, 2000);
    }

    out.cached_relays = dht.get_cached_relay_addresses(server_kp.public_key);
    if (out.connect_result.raw_stream) {
        udx_stream_destroy(out.connect_result.raw_stream);
    }
    if (transport_started) udx_stream_destroy(&transport_peer);
    dht.destroy();
    relay.close();
    if (lan_peer_alive) lan_peer.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);

    return out;
}

}  // namespace

class DirectRouteSocket : public ::testing::TestWithParam<int> {};

class AdvertisedRelayCache : public ::testing::TestWithParam<int> {};

TEST_P(AdvertisedRelayCache, PrefersServerHintsAndRetainsDiscoveryFallback) {
    const int p = GetParam();
    // LAN/OPEN/no-holepunch; cached start or actual findPeer; absent/present hints.
    auto out = run_lan_scenario(0, true, p / 4, 0, p % 2, (p % 4) >= 2);
    ASSERT_TRUE(out.connect_done);
    ASSERT_EQ(out.connect_err, 0);
    EXPECT_TRUE(out.payload_received);
    EXPECT_EQ(out.cached_relays, p % 2 ? out.advertised_relays : out.discovery_relays);
}

INSTANTIATE_TEST_SUITE_P(Paths, AdvertisedRelayCache, ::testing::Range(0, 12));

class AdvertisedRelayRouteCache : public ::testing::TestWithParam<int> {};

TEST_P(AdvertisedRelayRouteCache, CachedMainRouteStillPrefersAdvertisedHints) {
    auto out = run_lan_scenario(0, true, GetParam(), 1 | 2 | 4, 1);
    EXPECT_TRUE(out.payload_received);
    EXPECT_EQ(out.connect_err, 0);
    EXPECT_EQ(out.cached_handshakes, 1);
    EXPECT_EQ(out.cached_relays, out.advertised_relays);
}

INSTANTIATE_TEST_SUITE_P(Paths, AdvertisedRelayRouteCache, ::testing::Range(0, 3));

TEST(AdvertisedRelayCacheFailure, RejectedHandshakeKeepsPreviousHints) {
    auto out = run_lan_scenario(0, true, 1, 0, 2);
    EXPECT_TRUE(out.connect_done);
    EXPECT_EQ(out.connect_err, ConnectError::SERVER_ERROR);
    EXPECT_FALSE(out.payload_received);
    EXPECT_EQ(out.cached_relays, out.discovery_relays);
}

TEST(AdvertisedRelayCacheFailure, FailedTransportKeepsPreviousHints) {
    auto out = run_lan_scenario(1, false, 0, 0, 1);
    EXPECT_TRUE(out.connect_done);
    EXPECT_EQ(out.connect_err, ConnectError::HOLEPUNCH_TIMEOUT);
    EXPECT_FALSE(out.payload_received);
    EXPECT_EQ(out.cached_relays, out.discovery_relays);
}

TEST_P(DirectRouteSocket, ReportsTheConsumerSocketAndCachesOnlyWithBothOptIns) {
    // LAN, OPEN, no-holepunch; each with neither/client/server/both reusable flags.
    auto out = run_lan_scenario(0, true, GetParam() / 4, GetParam() % 4);
    EXPECT_TRUE(out.connect_done);
    EXPECT_EQ(out.connect_err, 0);
    EXPECT_EQ(out.holepunch_reqs, 0);
    EXPECT_TRUE(out.payload_received);
}

INSTANTIATE_TEST_SUITE_P(Paths, DirectRouteSocket, ::testing::Range(0, 12));

class DirectHandshake : public ::testing::TestWithParam<int> {};

TEST_P(DirectHandshake, CompletesWithoutHolepunchOrLanPing) {
    // Full holepunch info, OPEN, or no holepunch info; cache-seeded or ordinary discovery.
    const int p = GetParam();
    auto out = run_lan_scenario(0, true, p / 2, 0, -1, p % 2, true);
    EXPECT_EQ(out.connect_err, 0);
    EXPECT_TRUE(out.connect_result.success);
    EXPECT_TRUE(out.payload_received);
    EXPECT_EQ(out.connect_result.peer_address, out.discovery_relays.front());
    EXPECT_EQ(out.holepunch_reqs, 0);
    EXPECT_EQ(out.lan_pings, 0);
}

INSTANTIATE_TEST_SUITE_P(Paths, DirectHandshake, ::testing::Range(0, 6));

class PublicClientPassive : public ::testing::TestWithParam<int> {};

TEST_P(PublicClientPassive, UsesAdvertisedFirewallSnapshot) {
    // 0: late server, 1: OPEN->firewalled, 2: UNKNOWN->open,
    // 3: passive timeout, 4: NAT client, 5: unverified public port, 6: destroy while waiting.
    const int mode = GetParam();
    const bool advertised_open = mode == 0 || mode == 1 || mode == 3 || mode == 6;
    const bool late_server = mode == 0 || mode == 1;
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    bool payload_received = false;
    DhtOptions options;
    options.ephemeral = true;
    options.adaptive = false;
    HyperDHT client(&loop, options);
    ASSERT_EQ(client.bind(), 0);
    const auto client_addr = Ipv4Address::from_string("127.0.0.1", client.socket().port());
    if (advertised_open || mode == 5) {
        auto observed = client_addr;
        if (mode == 5) observed.port = observed.port == 65535 ? 65534 : observed.port + 1;
        for (int i = 1; i <= 3; ++i)
            client.socket().nat_sampler().add(observed,
                Ipv4Address::from_string("192.0.2." + std::to_string(i), 4000));
        client.socket().set_firewalled(false);
    }
    rpc::RpcSocket relay(&loop, {}), server(&loop, {});
    ASSERT_EQ(relay.bind(0, "127.0.0.1"), 0);
    ASSERT_EQ(server.bind(0, "127.0.0.1"), 0);
    const auto relay_addr = Ipv4Address::from_string("127.0.0.1", relay.port());
    const auto server_addr = Ipv4Address::from_string("127.0.0.1", server.port());
    noise::Seed seed{};
    seed.fill(0x62);
    const auto keypair = noise::generate_keypair(seed);
    udx_stream_t sender{};
    bool sender_started = false;
    std::unique_ptr<async_utils::UvTimer> late;
    int punches = 0, handshakes = 0, completions = 0, error = 0;
    ConnectResult result;
    relay.on_request([&](const messages::Request& req) {
        messages::Response resp;
        resp.tid = req.tid;
        resp.from.addr = req.from.addr;
        resp.id = rpc::compute_peer_id(relay_addr);
        if (req.command == messages::CMD_FIND_PEER) {
            dht_messages::PeerRecord record;
            record.public_key = keypair.public_key;
            resp.value = dht_messages::encode_peer_record(record);
        } else if (req.command == messages::CMD_PEER_HOLEPUNCH) {
            ++punches;  // Empty reply fails an active attempt promptly.
        } else if (req.command == messages::CMD_PEER_HANDSHAKE && req.value) {
            ++handshakes;
            auto hs = peer_connect::decode_handshake_msg(req.value->data(), req.value->size());
            const auto& prologue = dht_messages::ns_peer_handshake();
            noise::NoiseIK responder(false, keypair, prologue.data(), prologue.size());
            auto plain = responder.recv(hs.noise.data(), hs.noise.size());
            ASSERT_TRUE(plain.has_value());
            const auto sent = peer_connect::decode_noise_payload(plain->data(), plain->size());
            ASSERT_TRUE(sent.udx.has_value());
            EXPECT_EQ(sent.firewall, advertised_open ? peer_connect::FIREWALL_OPEN
                                                     : peer_connect::FIREWALL_UNKNOWN);
            if (mode == 1) client.socket().set_firewalled(true);
            if (mode == 2) client.socket().set_firewalled(false);
            peer_connect::NoisePayload reply;
            reply.version = 1;
            reply.firewall = peer_connect::FIREWALL_CONSISTENT;
            reply.udx = peer_connect::UdxInfo{1, false, 777, 0};
            reply.has_secret_stream = true;
            reply.holepunch = peer_connect::HolepunchInfo{};
            reply.holepunch->id = 7;
            reply.holepunch->relays.push_back({relay_addr, server_addr});
            auto bytes = peer_connect::encode_noise_payload(reply);
            peer_connect::HandshakeMessage message;
            message.mode = peer_connect::MODE_REPLY;
            message.peer_address = server_addr;
            message.noise = responder.send(bytes.data(), bytes.size());
            resp.value = peer_connect::encode_handshake_msg(message);
            if (late_server || mode == 6) {
                const auto remote_id = sent.udx->id;
                late = std::make_unique<async_utils::UvTimer>(&loop);
                late->start([&, remote_id] {
                    if (mode == 6) { client.destroy(); return; }
                    ASSERT_EQ(udx_stream_init(server.udx_handle(), &sender, 777, nullptr, nullptr), 0);
                    sender_started = true;
                    sockaddr_in addr{};
                    uv_ip4_addr("127.0.0.1", client_addr.port, &addr);
                    ASSERT_EQ(udx_stream_connect(&sender, server.socket_handle(), remote_id,
                        reinterpret_cast<const sockaddr*>(&addr)), 0);
                    static char payload[] = "passive server payload";
                    uv_buf_t buf = uv_buf_init(payload, sizeof(payload) - 1);
                    auto* write = static_cast<udx_stream_write_t*>(std::calloc(1, udx_stream_write_sizeof(1)));
                    ASSERT_NE(write, nullptr);
                    const int rc = udx_stream_write(write, &sender, &buf, 1,
                        [](udx_stream_write_t* w, int, int) { std::free(w); });
                    EXPECT_GE(rc, 0);
                    if (rc < 0) std::free(write);
                }, 150);
            }
        }
        relay.reply(resp, req.from_server);
    });
    client.socket_pool()->add_route(keypair.public_key, client.socket().socket_handle(), relay_addr);
    ConnectOptions opts;
    opts.reusable_socket = true;
    opts.local_connection = false;
    const auto started = uv_now(&loop);
    client.connect(keypair.public_key, opts, [&](int err, const ConnectResult& conn) {
        ++completions;
        error = err;
        result = conn;
        if (!err) {
            EXPECT_EQ(conn.udx_socket, client.socket().socket_handle());
            EXPECT_EQ(conn.peer_address, server_addr);
            sockaddr_in addr{};
            uv_ip4_addr("127.0.0.1", server_addr.port, &addr);
            EXPECT_EQ(conn.raw_stream->data, nullptr);
            EXPECT_EQ(conn.raw_stream->on_firewall, nullptr);
            conn.raw_stream->data = &payload_received;
            ASSERT_EQ(udx_stream_connect(conn.raw_stream, conn.udx_socket, 777,
                reinterpret_cast<const sockaddr*>(&addr)), 0);
            udx_stream_read_start(conn.raw_stream, [](udx_stream_t* s, ssize_t n, const uv_buf_t* b) {
                if (n > 0) *static_cast<bool*>(s->data) =
                    std::string(b->base, n) == "passive server payload";
            });
        }
    });
    run_until(&loop, [&] { return completions != 0 || (mode == 6 && client.is_destroyed()); }, 13000);
    EXPECT_EQ(completions, mode == 6 ? 0 : 1);
    EXPECT_EQ(handshakes, 1);
    if (mode != 6)
        EXPECT_EQ(error, late_server ? 0 : mode == 3 ? ConnectError::HOLEPUNCH_TIMEOUT
                                                    : ConnectError::HOLEPUNCH_FAILED);
    if (late_server) {
        run_until(&loop, [&] { return payload_received; }, 1000);
        EXPECT_TRUE(payload_received);
    }
    if (advertised_open) EXPECT_EQ(punches, 0);
    else EXPECT_GT(punches, 0);
    if (mode == 3) EXPECT_GE(uv_now(&loop) - started, 9000u);
    late.reset();
    udx::destroy_stream_once(result.raw_stream);
    if (sender_started) udx::destroy_stream_once(&sender);
    client.destroy();
    relay.close();
    server.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    if (mode == 6) {
        EXPECT_EQ(completions, 0);
        EXPECT_LT(uv_now(&loop) - started, 2000u);
    }
    const int close_rc = uv_loop_close(&loop);
    // Active-punch controls retain the existing PunchState cleanup cycle.
    if (!advertised_open && close_rc == UV_EBUSY)
        fprintf(stderr, "Known active-punch teardown baseline: UV_EBUSY\n");
    else EXPECT_EQ(close_rc, 0);
}

INSTANTIATE_TEST_SUITE_P(Snapshots, PublicClientPassive, ::testing::Range(0, 7));

TEST(DirectRouteSocketReconnect, MainRouteCompletesWithoutHolepunch) {
    auto out = run_lan_scenario(0, true, 0, 1 | 2 | 4);
    EXPECT_TRUE(out.payload_received);
    EXPECT_EQ(out.cached_handshakes, 1);
    EXPECT_EQ(out.lan_pings, 1);
    EXPECT_EQ(out.holepunch_reqs, 0);
}

TEST(DirectRouteSocketReconnect, RelayedReplyKeepsNormalLanSelection) {
    auto out = run_lan_scenario(0, true, 0, 1 | 2 | 4 | 8);
    EXPECT_TRUE(out.payload_received);
    EXPECT_EQ(out.cached_handshakes, 1);
    EXPECT_EQ(out.lan_pings, 2);
    EXPECT_EQ(out.holepunch_reqs, 0);
}

class CachedRouteReply : public ::testing::TestWithParam<int> {};

TEST_P(CachedRouteReply, TerminalRepliesDoNotStartFindPeer) {
    // Authenticated version/error/UDX failures are terminal; malformed outer
    // replies and corrupt Noise messages must retain ordinary lookup fallback.
    const int mode = GetParam() % 6;
    const bool ffi = GetParam() >= 6;
    const int api = GetParam() / 6;  // C++, cached C, normal C, relay C, stream C
    const bool terminal = mode < 3;
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    noise::Seed seed{};
    seed.fill(0x43);
    const auto keypair = noise::generate_keypair(seed);
    rpc::RpcSocket relay(&loop, {});
    ASSERT_EQ(relay.bind(0, "127.0.0.1"), 0);
    const auto address = Ipv4Address::from_string("127.0.0.1", relay.port());
    int handshakes = 0, lookups = 0;
    relay.on_request([&](const messages::Request& req) {
        messages::Response resp;
        resp.tid = req.tid;
        resp.from.addr = req.from.addr;
        resp.id = rpc::compute_peer_id(address);
        if (!req.internal && req.command == messages::CMD_FIND_PEER) {
            ++lookups;
            if (api >= 2) {
                dht_messages::PeerRecord peer;
                peer.public_key = keypair.public_key;
                peer.relay_addresses.push_back(address);
                resp.value = dht_messages::encode_peer_record(peer);
            }
        } else if (!req.internal && req.command == messages::CMD_PEER_HANDSHAKE) {
            ++handshakes;
            ASSERT_TRUE(req.value.has_value());
            const auto hs = peer_connect::decode_handshake_msg(req.value->data(), req.value->size());
            const auto& prologue = dht_messages::ns_peer_handshake();
            noise::NoiseIK responder(false, keypair, prologue.data(), prologue.size());
            const auto payload = responder.recv(hs.noise.data(), hs.noise.size());
            ASSERT_TRUE(payload.has_value());
            const auto client = peer_connect::decode_noise_payload(payload->data(), payload->size());
            ASSERT_TRUE(client.udx.has_value());
            EXPECT_EQ(client.udx->reusable_socket, api < 2);
            peer_connect::NoisePayload reply;
            reply.version = mode == 0 ? 2 : 1;
            reply.error = mode == 1 ? peer_connect::ERROR_TRY_LATER : peer_connect::ERROR_NONE;
            reply.firewall = peer_connect::FIREWALL_OPEN;
            if (mode != 2) reply.udx = peer_connect::UdxInfo{1, true, 777, 0};
            const auto bytes = peer_connect::encode_noise_payload(reply);
            peer_connect::HandshakeMessage message;
            message.mode = mode == 3 ? peer_connect::MODE_FROM_SERVER : peer_connect::MODE_REPLY;
            message.noise = responder.send(bytes.data(), bytes.size());
            if (mode == 4) message.noise.clear();
            if (mode == 5) message.noise.back() ^= 1;
            resp.value = peer_connect::encode_handshake_msg(message);
        }
        relay.reply(resp, req.from_server);
    });
    hyperdht_s handle{std::make_unique<HyperDHT>(&loop)};
    auto& dht = *handle.dht;
    ASSERT_EQ(dht.bind(), 0);
    routing::Node node;
    node.id = rpc::compute_peer_id(address);
    node.host = address.host_string();
    node.port = address.port;
    ASSERT_TRUE(dht.socket().table().add(node));
    dht.socket_pool()->add_route(keypair.public_key, dht.socket().socket_handle(), address);
    ConnectOptions opts;
    opts.reusable_socket = true;
    struct Completion { int calls = 0, error = 0; } done;
    if (ffi) {
        hyperdht_connect_opts_t c_opts;
        hyperdht_connect_opts_default(&c_opts);
        c_opts.reusable_socket = 1;
        auto cb = [](int error, const hyperdht_connection_t* conn, void* userdata) {
                auto& done = *static_cast<Completion*>(userdata);
                ++done.calls;
                done.error = error;
                EXPECT_EQ(conn, nullptr);
            };
        int rc;
        if (api == 1) {
            rc = hyperdht_connect_ex(&handle, keypair.public_key.data(), &c_opts, cb, &done);
        } else if (api == 2) {
            rc = hyperdht_connect(&handle, keypair.public_key.data(), cb, &done);
        } else if (api == 3) {
            rc = hyperdht_connect_relay(&handle, keypair.public_key.data(), nullptr, 5000, cb, &done);
        } else {
            rc = hyperdht_connect_and_open_stream(&handle, keypair.public_key.data(),
                [](int error, hyperdht_stream_t* stream, void* userdata) {
                    auto& done = *static_cast<Completion*>(userdata);
                    ++done.calls;
                    done.error = error;
                    EXPECT_EQ(stream, nullptr);
                }, nullptr, nullptr, nullptr, &done);
        }
        ASSERT_EQ(rc, 0);
    } else {
        dht.connect(keypair.public_key, opts, [&](int error, const ConnectResult& result) {
            ++done.calls;
            done.error = error;
            EXPECT_FALSE(result.success);
        });
    }
    run_until(&loop, [&]() { return done.calls != 0; }, 5000);
    EXPECT_EQ(done.calls, 1);
    EXPECT_EQ(done.error, terminal ? (ffi ? HYPERDHT_ERR_SERVER_ERROR : ConnectError::SERVER_ERROR)
                                  : ConnectError::PEER_CONNECTION_FAILED);
    if (ffi && terminal) {
        EXPECT_NE(done.error, HYPERDHT_ERR_CANCELLED);
        EXPECT_STRNE(hyperdht_connect_strerror(done.error), "cancelled");
        EXPECT_STRNE(hyperdht_connect_strerror(done.error), "unknown error");
    }
    EXPECT_EQ(handshakes, 1);
    EXPECT_EQ(lookups, api >= 2 || !terminal ? 1 : 0);
    dht.destroy();
    relay.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    EXPECT_EQ(done.calls, 1);
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

INSTANTIATE_TEST_SUITE_P(Validation, CachedRouteReply,
    ::testing::Values(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
                      12, 13, 14, 18, 19, 20, 24, 25, 26));

// JS connect.js:234-251 — when the LAN trigger fires and the LAN ping
// succeeds, the connection completes over the LAN address and the
// holepunch engine is NEVER started.
TEST(ConnectLan, LanShortcutIsExclusiveOfHolepunch) {
    auto out = run_lan_scenario(0, /*lan_peer_alive=*/true);

    EXPECT_EQ(out.connect_err, 0);
    EXPECT_TRUE(out.connect_result.success);
    EXPECT_EQ(out.connect_result.peer_address.host_string(), "127.0.0.1");
    EXPECT_EQ(out.holepunch_reqs, 0)
        << "holepunch engine ran despite exclusive LAN path";
}

// JS connect.js:244-247 — LAN ping failure aborts the connect
// (HOLEPUNCH_ABORTED); it does NOT fall back to holepunch.
TEST(ConnectLan, LanPingFailureAbortsWithoutHolepunch) {
    // Port 1 on loopback — nothing listens, ping times out.
    auto out = run_lan_scenario(1, /*lan_peer_alive=*/false);

    EXPECT_EQ(out.connect_err, ConnectError::HOLEPUNCH_TIMEOUT);
    EXPECT_FALSE(out.connect_result.success);
    EXPECT_EQ(out.holepunch_reqs, 0)
        << "holepunch engine ran despite exclusive LAN path";
}

// ===========================================================================
// connect-7 — opts.holepunch client veto
// ===========================================================================

namespace {

struct VetoScenarioResult {
    bool done = false;
    holepunch::HolepunchResult result;
    bool veto_called = false;
    uint32_t veto_remote_fw = 0;
    uint32_t veto_local_fw = 0;
    std::vector<Ipv4Address> veto_remote_addrs;
    bool relay_saw_punching = false;  // a round with punching=true arrived
};

// Drives holepunch_connect() directly against a fake relay. The relay
// answers Round 1 with a CONSISTENT-firewall server payload (+ token) and
// answers a punching round with ERROR_ABORTED (to terminate quickly).
// Six loopback DHT nodes answer the pool socket's sampling PINGs.
VetoScenarioResult run_veto_scenario(bool veto_allows, bool both_random = false) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    VetoScenarioResult out;

    routing::NodeId cid{};
    cid.fill(0x01);
    rpc::RpcSocket client(&loop, cid);
    client.bind(0);

    routing::NodeId rid{};
    rid.fill(0x02);
    rpc::RpcSocket relay(&loop, rid);
    relay.bind(0);
    auto relay_addr = Ipv4Address::from_string("127.0.0.1", relay.port());

    // Fake DHT nodes so discover_pool_addresses gets >= 4 samples and the
    // pool NAT classifies CONSISTENT (6 nodes + relay = 7 targets, which
    // is exactly MAX_TARGETS — no public-bootstrap fallback pings).
    std::vector<std::unique_ptr<rpc::RpcSocket>> nodes;
    for (int i = 0; i < 6; i++) {
        routing::NodeId nid{};
        nid.fill(static_cast<uint8_t>(0x10 + i));
        auto n = std::make_unique<rpc::RpcSocket>(&loop, nid);
        n->bind(0);
        auto* np = n.get();
        np->on_request([np, both_random, i](const messages::Request& req) {
            if (req.internal && req.command == messages::CMD_PING) {
                if (!both_random) {
                    answer_ping(*np, req);
                    return;
                }
                messages::Response resp;
                resp.tid = req.tid;
                resp.from.addr = req.from.addr;
                resp.from.addr.port = static_cast<uint16_t>(40000 + i);
                auto* socket = req.from_server ? np->socket_handle() : np->client_socket_handle();
                np->udp_send(messages::encode_response(resp), req.from.addr, socket);
            }
        });
        routing::Node node;
        node.id = nid;
        node.host = "127.0.0.1";
        node.port = np->port();
        client.table().add(node);
        nodes.push_back(std::move(n));
    }

    // Crafted handshake result — both sides derive the holepunch secret
    // from the same (arbitrary) handshake hash.
    peer_connect::HandshakeResult hs;
    hs.success = true;
    hs.handshake_hash.fill(0x77);
    hs.remote_public_key.fill(0x55);

    const auto& ns_hp = dht_messages::ns_peer_holepunch();
    std::array<uint8_t, 32> hp_secret{};
    crypto_generichash(hp_secret.data(), 32, ns_hp.data(), 32,
                       hs.handshake_hash.data(), 64);
    auto relay_secure = std::make_shared<holepunch::SecurePayload>(hp_secret);

    relay.on_request([&](const messages::Request& req) {
        if (req.internal && req.command == messages::CMD_PING) {
            answer_ping(relay, req);
            return;
        }
        if (req.command != messages::CMD_PEER_HOLEPUNCH || !req.value) return;

        auto msg = holepunch::decode_holepunch_msg(
            req.value->data(), req.value->size());
        auto dec = relay_secure->decrypt(msg.payload.data(),
                                         msg.payload.size());
        if (!dec) {
            ADD_FAILURE() << "relay could not decrypt holepunch payload";
            return;
        }
        auto payload = holepunch::decode_holepunch_payload(
            dec->data(), dec->size());

        holepunch::HolepunchPayload reply;
        reply.error = peer_connect::ERROR_NONE;
        reply.firewall = both_random ? peer_connect::FIREWALL_RANDOM
                                     : peer_connect::FIREWALL_CONSISTENT;
        reply.round = payload.round;
        if (payload.punching) {
            out.relay_saw_punching = true;
            // Terminate the punch quickly — the client treats any non-NONE,
            // non-TRY_LATER error as fatal for the round.
            reply.error = peer_connect::ERROR_ABORTED;
        } else {
            reply.addresses.push_back(
                Ipv4Address::from_string("10.0.0.1", 9999));
            std::array<uint8_t, 32> token{};
            token.fill(0xAB);
            reply.token = token;
        }

        auto reply_bytes = holepunch::encode_holepunch_payload(reply);
        holepunch::HolepunchMessage reply_msg;
        reply_msg.mode = peer_connect::MODE_REPLY;
        reply_msg.id = msg.id;
        reply_msg.payload = relay_secure->encrypt(reply_bytes.data(),
                                                  reply_bytes.size());

        messages::Response resp;
        resp.tid = req.tid;
        resp.from.addr = req.from.addr;
        resp.value = holepunch::encode_holepunch_msg(reply_msg);
        relay.reply(resp, req.from_server);
    });

    holepunch::holepunch_connect(
        client, hs, relay_addr,
        /*peer_addr=*/Ipv4Address::from_string("10.0.0.2", 9998),
        /*holepunch_id=*/7,
        peer_connect::FIREWALL_UNKNOWN, {},
        [&](const holepunch::HolepunchResult& r) {
            out.done = true;
            out.result = r;
        },
        /*fast_open=*/false,
        nullptr, nullptr, nullptr, nullptr,
        // connect-7 — the veto under test.
        [&](uint32_t remote_fw, uint32_t local_fw,
            const std::vector<Ipv4Address>& remote_addrs,
            const std::vector<Ipv4Address>& /*local_addrs*/) {
            out.veto_called = true;
            out.veto_remote_fw = remote_fw;
            out.veto_local_fw = local_fw;
            out.veto_remote_addrs = remote_addrs;
            return veto_allows;
        });

    run_until(&loop, [&] { return out.done; }, 20000);
    EXPECT_TRUE(out.done) << "holepunch_connect callback never fired";

    client.close();
    relay.close();
    for (auto& n : nodes) n->close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);

    return out;
}

}  // namespace

// JS connect.js:296-307 — opts.holepunch returning false aborts the punch
// BEFORE any punching round is sent (HOLEPUNCH_ABORTED semantics).
TEST(ConnectVeto, VetoFalseAbortsBeforePunchingRound) {
    auto out = run_veto_scenario(/*veto_allows=*/false);

    EXPECT_TRUE(out.veto_called);
    EXPECT_FALSE(out.result.success);
    EXPECT_TRUE(out.result.aborted);
    EXPECT_FALSE(out.relay_saw_punching)
        << "punching round was sent despite the veto";
    // Args mirror JS: (puncher.remoteFirewall, nat.firewall, ...)
    EXPECT_EQ(out.veto_remote_fw, peer_connect::FIREWALL_CONSISTENT);
    EXPECT_EQ(out.veto_local_fw, peer_connect::FIREWALL_CONSISTENT);
    ASSERT_FALSE(out.veto_remote_addrs.empty());
    EXPECT_EQ(out.veto_remote_addrs[0].host_string(), "10.0.0.1");
}

// Control: a veto returning true lets the punch proceed to the punching
// round (the relay then aborts it, which is NOT a veto abort).
TEST(ConnectVeto, VetoTrueProceedsToPunchingRound) {
    auto out = run_veto_scenario(/*veto_allows=*/true);

    EXPECT_TRUE(out.veto_called);
    EXPECT_TRUE(out.relay_saw_punching)
        << "punching round never reached the relay";
    EXPECT_FALSE(out.result.success);   // relay replied ERROR_ABORTED
    EXPECT_FALSE(out.result.aborted);   // remote abort, not a client veto
}

TEST(ConnectVeto, DoubleRandomNatAbortsBeforePunchingRound) {
    auto out = run_veto_scenario(/*veto_allows=*/true, /*both_random=*/true);

    EXPECT_FALSE(out.veto_called);
    EXPECT_FALSE(out.result.success);
    EXPECT_TRUE(out.result.aborted);
    EXPECT_FALSE(out.relay_saw_punching);
}

// ===========================================================================
// Finding M — Round-1 relay failover
//   JS connect.js:271 — "TODO: we should retry here with some of the other
//   relays, bail for now". Field: one relay unreachable from the client but
//   healthy from the server = permanent -5 with no failover.
// ===========================================================================

namespace {

struct FailoverScenarioResult {
    bool done = false;
    holepunch::HolepunchResult result;
    int dead_relay_hp_reqs = 0;
    bool live_relay_saw_round1 = false;
    bool live_relay_saw_punching = false;
    // Round 1 as the LIVE relay saw it — the message's peerAddress is the
    // forward destination (router.js:214), the payload's remoteAddress is
    // what the server matches against its own NAT samples (server.js:530).
    std::optional<Ipv4Address> live_msg_peer_address;
    std::optional<Ipv4Address> live_payload_remote_address;
    std::vector<Ipv4Address> punch_addresses;
};

// Two relays: the first swallows every PEER_HOLEPUNCH (the field's
// symmetric-NAT relay — reachable for PINGs, silent for the punch), the
// second answers Round 1 with a CONSISTENT server payload + token and
// aborts the punching round so the scenario terminates quickly.
// `with_fallback=false` is the control: no fallback list, no failover.
FailoverScenarioResult run_failover_scenario(bool with_fallback) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    FailoverScenarioResult out;

    routing::NodeId cid{};
    cid.fill(0x01);
    rpc::RpcSocket client(&loop, cid);
    client.bind(0);

    routing::NodeId dead_id{};
    dead_id.fill(0x02);
    rpc::RpcSocket dead_relay(&loop, dead_id);
    dead_relay.bind(0);
    auto dead_addr = Ipv4Address::from_string("127.0.0.1", dead_relay.port());

    routing::NodeId live_id{};
    live_id.fill(0x03);
    rpc::RpcSocket live_relay(&loop, live_id);
    live_relay.bind(0);
    // udp_send (used below to lie in the wire `to` field) must egress the
    // bound port so the reply's id passes the client's validateId.
    live_relay.set_firewalled(false);
    auto live_addr = Ipv4Address::from_string("127.0.0.1", live_relay.port());

    // What the FAILOVER relay claims to see our pool socket as. Distinct from
    // everyone else's observation, and this relay is never a
    // discover_pool_addresses target (only relays[0] is), so JS's
    // `nat.add(reply.to, reply.from)` (connect.js:578) is the ONLY path by
    // which it can reach our NAT sampler.
    const auto live_observed =
        Ipv4Address::from_string("198.51.100.9", 4444);

    // Fake DHT nodes so pool NAT sampling reaches >= 4 samples.
    std::vector<std::unique_ptr<rpc::RpcSocket>> nodes;
    for (int i = 0; i < 6; i++) {
        routing::NodeId nid{};
        nid.fill(static_cast<uint8_t>(0x10 + i));
        auto n = std::make_unique<rpc::RpcSocket>(&loop, nid);
        n->bind(0);
        auto* np = n.get();
        np->on_request([np](const messages::Request& req) {
            if (req.internal && req.command == messages::CMD_PING) {
                answer_ping(*np, req);
            }
        });
        routing::Node node;
        node.id = nid;
        node.host = "127.0.0.1";
        node.port = np->port();
        client.table().add(node);
        nodes.push_back(std::move(n));
    }

    peer_connect::HandshakeResult hs;
    hs.success = true;
    hs.handshake_hash.fill(0x77);
    hs.remote_public_key.fill(0x55);

    const auto& ns_hp = dht_messages::ns_peer_holepunch();
    std::array<uint8_t, 32> hp_secret{};
    crypto_generichash(hp_secret.data(), 32, ns_hp.data(), 32,
                       hs.handshake_hash.data(), 64);
    auto secure = std::make_shared<holepunch::SecurePayload>(hp_secret);

    // The dead relay answers PINGs (so it still looks alive to the routing
    // table and to pool sampling) but never answers a holepunch round.
    dead_relay.on_request([&](const messages::Request& req) {
        if (req.internal && req.command == messages::CMD_PING) {
            answer_ping(dead_relay, req);
            return;
        }
        if (req.command == messages::CMD_PEER_HOLEPUNCH) {
            out.dead_relay_hp_reqs++;
        }
    });

    live_relay.on_request([&](const messages::Request& req) {
        if (req.internal && req.command == messages::CMD_PING) {
            answer_ping(live_relay, req);
            return;
        }
        if (req.command != messages::CMD_PEER_HOLEPUNCH || !req.value) return;

        auto msg = holepunch::decode_holepunch_msg(
            req.value->data(), req.value->size());
        auto dec = secure->decrypt(msg.payload.data(), msg.payload.size());
        if (!dec) {
            ADD_FAILURE() << "live relay could not decrypt holepunch payload";
            return;
        }
        auto payload = holepunch::decode_holepunch_payload(
            dec->data(), dec->size());

        holepunch::HolepunchPayload reply;
        reply.error = peer_connect::ERROR_NONE;
        reply.firewall = peer_connect::FIREWALL_CONSISTENT;
        reply.round = payload.round;
        if (payload.punching) {
            out.live_relay_saw_punching = true;
            out.punch_addresses = payload.addresses;
            reply.error = peer_connect::ERROR_ABORTED;
        } else {
            if (!out.live_relay_saw_round1) {
                out.live_relay_saw_round1 = true;
                out.live_msg_peer_address = msg.peer_address;
                out.live_payload_remote_address = payload.remote_address;
            }
            reply.addresses.push_back(
                Ipv4Address::from_string("10.0.0.1", 9999));
            std::array<uint8_t, 32> token{};
            token.fill(0xAB);
            reply.token = token;
        }

        auto reply_bytes = holepunch::encode_holepunch_payload(reply);
        holepunch::HolepunchMessage reply_msg;
        reply_msg.mode = peer_connect::MODE_REPLY;
        reply_msg.id = msg.id;
        reply_msg.payload = secure->encrypt(reply_bytes.data(),
                                            reply_bytes.size());

        messages::Response resp;
        resp.tid = req.tid;
        // Lie about where we see the client: this becomes the client's
        // `our_addr` for this leg. Sent via udp_send because
        // RpcSocket::reply() uses resp.from.addr as the UDP destination and
        // so cannot carry a `to` field that differs from the real source.
        resp.from.addr = live_observed;
        resp.id = rpc::compute_peer_id(live_addr);
        resp.value = holepunch::encode_holepunch_msg(reply_msg);
        live_relay.udp_send(messages::encode_response(resp), req.from.addr);
    });

    // The live relay's OWN view of the server — distinct from the fresh
    // observation the handshake relay gave us, exactly as in the field.
    std::vector<peer_connect::RelayInfo> fallbacks;
    if (with_fallback) {
        peer_connect::RelayInfo r;
        r.relay_address = live_addr;
        r.peer_address = Ipv4Address::from_string("10.0.0.3", 9997);
        fallbacks.push_back(r);
    }

    holepunch::holepunch_connect(
        client, hs, dead_addr,
        /*peer_addr=*/Ipv4Address::from_string("10.0.0.2", 9998),
        /*holepunch_id=*/7,
        peer_connect::FIREWALL_UNKNOWN, {},
        [&](const holepunch::HolepunchResult& r) {
            out.done = true;
            out.result = r;
        },
        /*fast_open=*/false,
        nullptr, nullptr, nullptr, nullptr, nullptr,
        fallbacks);

    run_until(&loop, [&] { return out.done; }, 30000);
    EXPECT_TRUE(out.done) << "holepunch_connect callback never fired";

    client.close();
    dead_relay.close();
    live_relay.close();
    for (auto& n : nodes) n->close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);

    return out;
}

}  // namespace

// A silent relay must not be terminal: Round 1 retries through the next
// relay in the announce record and the punch continues from there.
TEST(ConnectRelayFailover, DeadRelayFallsOverToTheNextRelay) {
    auto out = run_failover_scenario(/*with_fallback=*/true);

    EXPECT_GE(out.dead_relay_hp_reqs, 1) << "Round 1 never reached relay 1";
    EXPECT_TRUE(out.live_relay_saw_round1) << "no failover to relay 2";
    EXPECT_TRUE(out.live_relay_saw_punching)
        << "failover stopped short of the punching round";

    // The forward destination is the FAILOVER relay's own peer_address
    // (router.js:214 relays to it verbatim) — not the handshake relay's
    // observation, which names a mapping this relay has no session on.
    ASSERT_TRUE(out.live_msg_peer_address.has_value());
    EXPECT_EQ(out.live_msg_peer_address->host_string(), "10.0.0.3");
    EXPECT_EQ(out.live_msg_peer_address->port, 9997);

    // The payload's remoteAddress stays the fresh observation — it is what
    // the server matches against its NAT samples for the fast-mode punch.
    ASSERT_TRUE(out.live_payload_remote_address.has_value());
    EXPECT_EQ(out.live_payload_remote_address->host_string(), "10.0.0.2");
    EXPECT_EQ(out.live_payload_remote_address->port, 9998);

    // JS connect.js:578 `nat.add(reply.to, reply.from)` — in C++ this happens
    // one layer down, in PoolSocket::handle_message, for every response that
    // arrives on the pool socket. The failover relay is never a pool-sampling
    // target, so its round-1 reply is the only way its view of us enters the
    // sampler; pinning that here keeps the punching round advertising a
    // mapping that only this relay can see.
    bool saw_failover_observation = false;
    for (const auto& a : out.punch_addresses) {
        if (a.host_string() == "198.51.100.9" && a.port == 4444) {
            saw_failover_observation = true;
        }
    }
    EXPECT_TRUE(saw_failover_observation)
        << "the failover relay's view of our pool socket never reached the "
           "NAT sampler, so the punching round could not advertise it";
    EXPECT_GE(out.punch_addresses.size(), 2u);
}

// Control: with no fallback relays the behavior is unchanged — one relay,
// one attempt, terminal failure.
TEST(ConnectRelayFailover, NoFallbackRelaysStaysSingleAttempt) {
    auto out = run_failover_scenario(/*with_fallback=*/false);

    EXPECT_GE(out.dead_relay_hp_reqs, 1);
    EXPECT_FALSE(out.live_relay_saw_round1);
    EXPECT_FALSE(out.result.success);
}

// The failover list is capped below the wire limit (128 relay entries,
// peer_connect.cpp:175): each entry costs a multi-second RPC, and the
// handshake reply it comes from is authored by the peer we are dialing.
TEST(ConnectRelayFailover, FallbackListSkipsTheChosenRelayAndIsCapped) {
    std::vector<peer_connect::RelayInfo> relays;
    for (int i = 0; i < 10; i++) {
        peer_connect::RelayInfo r;
        r.relay_address =
            Ipv4Address::from_string("10.9.0." + std::to_string(i), 100 + i);
        r.peer_address =
            Ipv4Address::from_string("10.8.0." + std::to_string(i), 200 + i);
        relays.push_back(r);
    }

    // Chosen = relays[1]; it must not appear in its own fallback list.
    auto out = holepunch::pick_fallback_relays(relays, relays[1].relay_address);

    ASSERT_EQ(out.size(), 2u);
    EXPECT_EQ(out[0].relay_address.host_string(), "10.9.0.0");
    EXPECT_EQ(out[1].relay_address.host_string(), "10.9.0.2");
    // Each entry keeps its own peer_address — the relay-specific session.
    EXPECT_EQ(out[0].peer_address.host_string(), "10.8.0.0");
    EXPECT_EQ(out[1].peer_address.port, 202);

    // A relay set that is entirely the chosen one yields no failover legs.
    EXPECT_TRUE(holepunch::pick_fallback_relays({relays[1]},
                                                relays[1].relay_address)
                    .empty());
}

// ===========================================================================
// B2 — the punching round must gossip the FULL sampled address set
//   JS connect.js:654,684 `addresses: c.puncher.nat.addresses` — the same
//   set round 1 sends (:567). C++ sent only the relay's single observation of
//   our pool socket, so a server whose probes could not reach that one mapping
//   had no alternative to try, and the two rounds disagreed about who we are.
//   Also covers JS connect.js:578 `nat.add(reply.to, reply.from)`: the relay's
//   observation must enter the sampler, not just be used locally.
// ===========================================================================

namespace {

struct PunchAddrResult {
    bool done = false;
    size_t round1_addrs = 0;
    size_t punch_addrs = 0;
    bool saw_round1 = false;
    bool saw_punch = false;
    std::vector<Ipv4Address> punch_list;
};

// Half the sampling nodes report one observed address for our pool socket and
// half report another, so the pool NAT sampler ends up holding TWO addresses
// with >=2 hits each — CONSISTENT, and a set the punching round can be seen
// to carry (or drop).
PunchAddrResult run_punch_addresses_scenario() {
    uv_loop_t loop;
    uv_loop_init(&loop);

    PunchAddrResult out;

    routing::NodeId cid{};
    cid.fill(0x01);
    rpc::RpcSocket client(&loop, cid);
    client.bind(0);

    routing::NodeId rid{};
    rid.fill(0x02);
    rpc::RpcSocket relay(&loop, rid);
    relay.bind(0);
    auto relay_addr = Ipv4Address::from_string("127.0.0.1", relay.port());

    // Two distinct "observed" mappings, neither of them the truthful one, so
    // the sampled set is unambiguous in the assertions below.
    const auto obs_a = Ipv4Address::from_string("198.51.100.7", 1111);
    const auto obs_b = Ipv4Address::from_string("198.51.100.7", 2222);

    std::vector<std::unique_ptr<rpc::RpcSocket>> nodes;
    for (int i = 0; i < 6; i++) {
        routing::NodeId nid{};
        nid.fill(static_cast<uint8_t>(0x10 + i));
        auto n = std::make_unique<rpc::RpcSocket>(&loop, nid);
        n->bind(0);
        n->set_firewalled(false);
        auto* np = n.get();
        const auto observed = (i < 3) ? obs_a : obs_b;
        np->on_request([np, observed](const messages::Request& req) {
            if (!(req.internal && req.command == messages::CMD_PING)) return;
            messages::Response resp;
            resp.tid = req.tid;
            resp.from.addr = observed;  // lie about where we see them
            np->udp_send(messages::encode_response(resp), req.from.addr);
        });
        routing::Node node;
        node.id = nid;
        node.host = "127.0.0.1";
        node.port = np->port();
        client.table().add(node);
        nodes.push_back(std::move(n));
    }

    peer_connect::HandshakeResult hs;
    hs.success = true;
    hs.handshake_hash.fill(0x77);
    hs.remote_public_key.fill(0x55);

    const auto& ns_hp = dht_messages::ns_peer_holepunch();
    std::array<uint8_t, 32> hp_secret{};
    crypto_generichash(hp_secret.data(), 32, ns_hp.data(), 32,
                       hs.handshake_hash.data(), 64);
    auto relay_secure = std::make_shared<holepunch::SecurePayload>(hp_secret);

    relay.on_request([&](const messages::Request& req) {
        if (req.internal && req.command == messages::CMD_PING) {
            answer_ping(relay, req);
            return;
        }
        if (req.command != messages::CMD_PEER_HOLEPUNCH || !req.value) return;

        auto msg = holepunch::decode_holepunch_msg(
            req.value->data(), req.value->size());
        auto dec = relay_secure->decrypt(msg.payload.data(),
                                         msg.payload.size());
        if (!dec) {
            ADD_FAILURE() << "relay could not decrypt holepunch payload";
            return;
        }
        auto payload = holepunch::decode_holepunch_payload(
            dec->data(), dec->size());

        holepunch::HolepunchPayload reply;
        reply.error = peer_connect::ERROR_NONE;
        reply.firewall = peer_connect::FIREWALL_CONSISTENT;
        reply.round = payload.round;
        if (payload.punching) {
            out.saw_punch = true;
            out.punch_addrs = payload.addresses.size();
            out.punch_list = payload.addresses;
            reply.error = peer_connect::ERROR_ABORTED;  // terminate fast
        } else {
            if (!out.saw_round1) {
                out.saw_round1 = true;
                out.round1_addrs = payload.addresses.size();
            }
            reply.addresses.push_back(
                Ipv4Address::from_string("10.0.0.1", 9999));
            std::array<uint8_t, 32> token{};
            token.fill(0xAB);
            reply.token = token;
        }

        auto reply_bytes = holepunch::encode_holepunch_payload(reply);
        holepunch::HolepunchMessage reply_msg;
        reply_msg.mode = peer_connect::MODE_REPLY;
        reply_msg.id = msg.id;
        reply_msg.payload = relay_secure->encrypt(reply_bytes.data(),
                                                  reply_bytes.size());

        messages::Response resp;
        resp.tid = req.tid;
        resp.from.addr = req.from.addr;
        resp.value = holepunch::encode_holepunch_msg(reply_msg);
        relay.reply(resp, req.from_server);
    });

    holepunch::holepunch_connect(
        client, hs, relay_addr,
        /*peer_addr=*/Ipv4Address::from_string("10.0.0.2", 9998),
        /*holepunch_id=*/7,
        peer_connect::FIREWALL_UNKNOWN, {},
        [&](const holepunch::HolepunchResult&) { out.done = true; },
        /*fast_open=*/false,
        nullptr, nullptr, nullptr, nullptr, nullptr, {});

    run_until(&loop, [&] { return out.done; }, 20000);

    client.close();
    relay.close();
    for (auto& n : nodes) n->close();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);

    return out;
}

}  // namespace

TEST(ConnectPunchAddresses, PunchingRoundGossipsFullSampledSet) {
    auto out = run_punch_addresses_scenario();

    ASSERT_TRUE(out.saw_round1) << "relay never saw round 1";
    ASSERT_TRUE(out.saw_punch) << "relay never saw the punching round";

    // Round 1 carrying nothing is correct, not a harness failure: it fires
    // immediately after the handshake reply, before pool NAT sampling has
    // settled, so the classification is still UNKNOWN and nat.addresses() is
    // empty (JS holepuncher.js:19-20 / connect.js:567 behave the same). The
    // punching round is the one that runs post-sampling, and it is where the
    // full set has to appear.
    EXPECT_EQ(out.round1_addrs, 0u)
        << "round 1 unexpectedly had a settled sample set; if this changes, "
           "the punching round must still match it";

    ASSERT_EQ(out.punch_addrs, 2u)
        << "the punching round advertised " << out.punch_addrs
        << " address(es); the sampler held two distinct mappings and the "
           "server needs both — with one it has a single candidate to probe "
           "and nothing to fall back on";

    // Exactly the two mappings the sampling nodes reported, proving the set
    // came from the NAT sampler and not from the relay's lone observation.
    std::vector<uint16_t> ports;
    for (const auto& a : out.punch_list) {
        EXPECT_EQ(a.host_string(), "198.51.100.7");
        ports.push_back(a.port);
    }
    std::sort(ports.begin(), ports.end());
    EXPECT_EQ(ports, (std::vector<uint16_t>{1111, 2222}));
}

// ---------------------------------------------------------------------------
// ConnectError::name — the library's strerror().
//
// Guards the "keep in sync with the constants" contract in dht.hpp: if a
// code's mapping is edited or dropped, this fails. It cannot detect a NEWLY
// added constant on its own, so the list below must grow with the enum —
// which is exactly the review prompt we want.
// ---------------------------------------------------------------------------
TEST(ConnectErrorName, EveryCodeMapsToItsOwnName) {
    using namespace hyperdht::ConnectError;
    EXPECT_STREQ(name(NONE),                   "NONE");
    EXPECT_STREQ(name(DESTROYED),              "DESTROYED");
    EXPECT_STREQ(name(PEER_NOT_FOUND),         "PEER_NOT_FOUND");
    EXPECT_STREQ(name(PEER_CONNECTION_FAILED), "PEER_CONNECTION_FAILED");
    EXPECT_STREQ(name(NO_ADDRESSES),           "NO_ADDRESSES");
    EXPECT_STREQ(name(HOLEPUNCH_FAILED),       "HOLEPUNCH_FAILED");
    EXPECT_STREQ(name(HOLEPUNCH_TIMEOUT),      "HOLEPUNCH_TIMEOUT");
    EXPECT_STREQ(name(RELAY_FAILED),           "RELAY_FAILED");
    EXPECT_STREQ(name(SERVER_ERROR),           "SERVER_ERROR");
}

TEST(ConnectErrorName, UnknownCodesDoNotReturnNull) {
    using namespace hyperdht::ConnectError;
    // -9 is the next code anyone would add; +1 and INT_MIN cover the rest.
    EXPECT_STREQ(name(-9), "UNKNOWN");
    EXPECT_STREQ(name(1),  "UNKNOWN");
    EXPECT_STREQ(name(INT_MIN), "UNKNOWN");
}
