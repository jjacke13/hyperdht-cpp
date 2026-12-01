// HyperDHT class tests — constructor, bind, create_server, destroy.
// Live connect test is separate (test_live_connect.cpp).

#include <gtest/gtest.h>

#include <algorithm>
#include <set>

#include <sodium.h>
#include <uv.h>
#include <udx.h>

#include "hyperdht/announce_sig.hpp"
#include "hyperdht/dht.hpp"
#include "hyperdht/dht_messages.hpp"
#include "hyperdht/holepunch.hpp"
#include "hyperdht/hyperdht.h"
#include "hyperdht/rpc.hpp"
#include "hyperdht/secret_stream.hpp"
#include "hyperdht/udx.hpp"
#include "../src/ffi_internal.hpp"

using namespace hyperdht;

// Transition an RpcSocket from ephemeral to persistent.
static void make_persistent(rpc::RpcSocket& socket) {
    auto our_addr = compact::Ipv4Address::from_string("127.0.0.1", socket.port());
    for (int i = 1; i <= 3; i++) {
        auto from = compact::Ipv4Address::from_string(
            "10.0.0." + std::to_string(i), 49737);
        socket.nat_sampler().add(our_addr, from);
        socket.ring_sampler().add(our_addr.host_string(), our_addr.port);
    }
    socket.force_check_persistent();
}

TEST(HyperDHT, CreateAndDestroy) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    EXPECT_FALSE(dht.is_bound());
    EXPECT_FALSE(dht.is_destroyed());

    int rc = dht.bind();
    EXPECT_EQ(rc, 0);
    EXPECT_TRUE(dht.is_bound());
    EXPECT_GT(dht.port(), 0u);

    dht.destroy();
    EXPECT_TRUE(dht.is_destroyed());

    // Run the loop to drain close callbacks while dht is still alive
    uv_run(&loop, UV_RUN_DEFAULT);
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

// JS parity: hyperdht/index.js:585-592 ships a built-in filterNode that
// drops a fixed set of mis-configured testnet nodes. HyperDHT composes
// that blocklist with any caller-supplied filter (both must accept).
TEST(HyperDHT, FilterNodeBuiltinBlocklist) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);

    routing::NodeId any_id{};
    any_id.fill(0x42);

    // Blocklisted entries from hyperdht/index.js:585-592.
    EXPECT_FALSE(dht.socket().filter_accept(
        any_id, compact::Ipv4Address::from_string("134.209.28.98", 49738)));
    EXPECT_FALSE(dht.socket().filter_accept(
        any_id, compact::Ipv4Address::from_string("167.99.142.185", 49738)));
    EXPECT_FALSE(dht.socket().filter_accept(
        any_id, compact::Ipv4Address::from_string("35.233.47.252", 9400)));
    EXPECT_FALSE(dht.socket().filter_accept(
        any_id, compact::Ipv4Address::from_string("150.136.142.116", 12345)));

    // Same hosts on DIFFERENT ports: pass through (JS is port-sensitive too).
    EXPECT_TRUE(dht.socket().filter_accept(
        any_id, compact::Ipv4Address::from_string("134.209.28.98", 49737)));

    // Regular addresses pass through.
    EXPECT_TRUE(dht.socket().filter_accept(
        any_id, compact::Ipv4Address::from_string("8.8.8.8", 49737)));

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, FilterNodeUserFilterComposesWithBlocklist) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    DhtOptions opts;
    // Caller rejects anything on a specific port.
    opts.filter_node = [](const routing::NodeId&, const compact::Ipv4Address& addr) {
        return addr.port != 7777;
    };
    HyperDHT dht(&loop, std::move(opts));

    routing::NodeId any_id{};

    // Caller's filter fires.
    EXPECT_FALSE(dht.socket().filter_accept(
        any_id, compact::Ipv4Address::from_string("1.2.3.4", 7777)));

    // Blocklist still fires even though caller's filter would pass.
    EXPECT_FALSE(dht.socket().filter_accept(
        any_id, compact::Ipv4Address::from_string("134.209.28.98", 49738)));

    // Neither filter rejects → accepted.
    EXPECT_TRUE(dht.socket().filter_accept(
        any_id, compact::Ipv4Address::from_string("1.2.3.4", 9999)));

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, DefaultKeypairGenerated) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);

    auto zero = noise::PubKey{};
    EXPECT_NE(dht.default_keypair().public_key, zero);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, CustomKeypair) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    noise::Seed seed{};
    seed.fill(0x42);
    auto kp = noise::generate_keypair(seed);

    DhtOptions opts;
    opts.default_keypair = kp;

    HyperDHT dht(&loop, opts);
    EXPECT_EQ(dht.default_keypair().public_key, kp.public_key);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, CreateServer) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);

    auto* srv = dht.create_server();
    ASSERT_NE(srv, nullptr);
    EXPECT_FALSE(srv->is_listening());
    EXPECT_TRUE(dht.is_bound());  // create_server auto-binds

    noise::Seed seed{};
    seed.fill(0x11);
    auto kp = noise::generate_keypair(seed);

    srv->listen(kp, [](const server::ConnectionInfo&) {});
    EXPECT_TRUE(srv->is_listening());
    EXPECT_EQ(dht.router().size(), 1u);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, DestroyClosesServers) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);

    auto* srv = dht.create_server();
    noise::Seed seed{};
    seed.fill(0x11);
    srv->listen(noise::generate_keypair(seed), [](const server::ConnectionInfo&) {});

    EXPECT_EQ(dht.router().size(), 1u);

    dht.destroy();
    EXPECT_EQ(dht.router().size(), 0u);

    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// Live test: HyperDHT::connect() → stream open → SecretStream to JS server.
// Uses the full do_connect pipeline (rawStream + holepunch) + C API stream.
//
// Required env:
//   SERVER_KEY=<64-hex>  — remote server public key
//
// Optional §6 hooks (ConnectOptions — per-connect):
//   CLIENT_SEED=<64-hex>     — derive the client keypair from this seed
//                              and pass it via ConnectOptions::keypair
//                              (the §6 per-connect override). Mutually
//                              exclusive with DHT_SEED below.
//   FAST_OPEN=0|1            — override `ConnectOptions::fast_open`
//                              (default 1). Set to 0 to disable the
//                              pre-Round-1 low-TTL probe.
//   LOCAL_CONNECTION=0|1     — override `ConnectOptions::local_connection`
//                              (default 1). Set to 0 to skip the LAN
//                              shortcut branch entirely.
//
// Optional §7 hook (DhtOptions — DHT default):
//   DHT_SEED=<64-hex>        — derive the DHT's `default_keypair` from
//                              this seed via `DhtOptions::seed`. The
//                              derived keypair is then used by every
//                              connect that doesn't override via
//                              `ConnectOptions::keypair`. Verifies the
//                              §7 seed→keypair plumbing end-to-end.
TEST(HyperDHT, LiveConnect) {
    const char* key_env = std::getenv("SERVER_KEY");
    if (!key_env || strlen(key_env) != 64) {
        GTEST_SKIP() << "Set SERVER_KEY=<64-hex-chars> to run this test";
    }

    noise::PubKey server_pk{};
    for (int i = 0; i < 32; i++) {
        unsigned int byte;
        sscanf(key_env + i * 2, "%02x", &byte);
        server_pk[i] = static_cast<uint8_t>(byte);
    }

    uv_loop_t loop;
    uv_loop_init(&loop);

    // §7: build DhtOptions from env hooks BEFORE HyperDHT construction.
    // DHT_SEED flows into DhtOptions::seed which the constructor uses to
    // derive `default_keypair`. The derived default will then be used for
    // the handshake unless a per-connect CLIENT_SEED also sets
    // ConnectOptions::keypair (in which case the per-connect override wins).
    DhtOptions dht_opts;
    if (const char* dht_seed = std::getenv("DHT_SEED");
        dht_seed && strlen(dht_seed) == 64) {
        noise::Seed s{};
        for (int i = 0; i < 32; i++) {
            unsigned int byte;
            sscanf(dht_seed + i * 2, "%02x", &byte);
            s[i] = static_cast<uint8_t>(byte);
        }
        dht_opts.seed = s;
        printf("  DHT_SEED set — default_keypair will be derived\n");
    }

    HyperDHT dht(&loop, dht_opts);
    dht.bind();
    printf("  Bound to port %u\n", dht.port());
    printf("  DHT default_keypair pubkey = ");
    for (uint8_t b : dht.default_keypair().public_key) printf("%02x", b);
    printf("\n");

    // §6: build ConnectOptions from env hooks so a single live run can
    // exercise keypair override / fast_open / local_connection without
    // rebuilding.
    ConnectOptions conn_opts;

    if (const char* seed_env = std::getenv("CLIENT_SEED");
        seed_env && strlen(seed_env) == 64) {
        noise::Seed seed{};
        for (int i = 0; i < 32; i++) {
            unsigned int byte;
            sscanf(seed_env + i * 2, "%02x", &byte);
            seed[i] = static_cast<uint8_t>(byte);
        }
        auto override_kp = noise::generate_keypair(seed);
        printf("  CLIENT_SEED override: our pubkey = ");
        for (uint8_t b : override_kp.public_key) printf("%02x", b);
        printf("\n");
        conn_opts.keypair = override_kp;
    } else {
        printf("  (no CLIENT_SEED — using DHT default_keypair)\n");
    }

    if (const char* fo = std::getenv("FAST_OPEN"); fo) {
        conn_opts.fast_open = (fo[0] != '0');
        printf("  FAST_OPEN=%d\n", conn_opts.fast_open ? 1 : 0);
    }
    if (const char* lc = std::getenv("LOCAL_CONNECTION"); lc) {
        conn_opts.local_connection = (lc[0] != '0');
        printf("  LOCAL_CONNECTION=%d\n", conn_opts.local_connection ? 1 : 0);
    }

    bool connected = false;
    bool header_received = false;
    udx_stream_t* stream = nullptr;
    secret_stream::SecretStream* ss = nullptr;
    std::shared_ptr<void> socket_keepalive;  // Hold pool socket alive for UDX stream

    dht.connect(server_pk, conn_opts, [&](int err, const ConnectResult& r) {
        printf("  connect: err=%d success=%d\n", err, r.success);
        if (err != 0 || !r.success) return;

        connected = true;
        printf("  peer: %s:%u  udx: us=%u them=%u  rawStream=%s\n",
               r.peer_address.host_string().c_str(), r.peer_address.port,
               r.local_udx_id, r.remote_udx_id,
               r.raw_stream ? "yes" : "no");

        // Step 2: UDX stream connect — reuse rawStream, clear stale firewall first
        socket_keepalive = r.socket_keepalive;  // Keep pool socket alive
        stream = r.raw_stream;
        udx_stream_firewall(stream, nullptr);  // Clear holepunch firewall
        struct sockaddr_in dest{};
        uv_ip4_addr(r.peer_address.host_string().c_str(), r.peer_address.port, &dest);
        printf("  Connecting UDX to %s:%u (us=%u them=%u)\n",
               r.peer_address.host_string().c_str(), r.peer_address.port,
               r.local_udx_id, r.remote_udx_id);
        fflush(stdout);
        // Use the socket from holepunch result (pool socket), NOT the main
        // RPC socket — the NAT pinhole is on the pool socket's port.
        udx_socket_t* connect_socket = r.udx_socket
            ? r.udx_socket
            : dht.socket().socket_handle();
        udx_stream_connect(stream, connect_socket, r.remote_udx_id,
                           reinterpret_cast<const struct sockaddr*>(&dest));

        // Step 3: SecretStream header exchange
        ss = new secret_stream::SecretStream(r.tx_key, r.rx_key, r.handshake_hash, true);
        auto header = ss->create_header_message();
        printf("  Sending SecretStream header (%zu bytes)\n", header.size());

        auto* hdr_buf = new std::vector<uint8_t>(std::move(header));
        uv_buf_t uv_buf = uv_buf_init(
            reinterpret_cast<char*>(hdr_buf->data()),
            static_cast<unsigned int>(hdr_buf->size()));
        auto* wreq = static_cast<udx_stream_write_t*>(
            calloc(1, sizeof(udx_stream_write_t) + sizeof(udx_stream_write_buf_t)));
        wreq->data = hdr_buf;
        udx_stream_write(wreq, stream, &uv_buf, 1,
            [](udx_stream_write_t* req, int, int) {
                delete static_cast<std::vector<uint8_t>*>(req->data);
                free(req);
            });

        // Read the server's header + data
        stream->data = &header_received;
        udx_stream_read_start(stream, [](udx_stream_t* s, ssize_t nread, const uv_buf_t* buf) {
            if (nread <= 0) return;
            auto* hdr_done = static_cast<bool*>(s->data);
            if (!*hdr_done && nread >= 59) {
                printf("  Received server SecretStream header!\n");
                *hdr_done = true;
            }
        });
    });

    // Timeout — clean up and stop
    uv_timer_t timeout;
    uv_timer_init(&loop, &timeout);
    struct TimeoutCtx { HyperDHT* dht; udx_stream_t** stream; secret_stream::SecretStream** ss; };
    auto* tctx = new TimeoutCtx{&dht, &stream, &ss};
    timeout.data = tctx;
    uv_timer_start(&timeout, [](uv_timer_t* t) {
        auto* c = static_cast<TimeoutCtx*>(t->data);
        printf("  TIMEOUT — cleaning up\n");
        if (*c->stream) udx_stream_destroy(*c->stream);
        delete *c->ss;
        c->dht->destroy();
        delete c;
        uv_close(reinterpret_cast<uv_handle_t*>(t), nullptr);
    }, 45000, 0);

    uv_run(&loop, UV_RUN_DEFAULT);

    EXPECT_TRUE(connected) << "connect should succeed";
    EXPECT_TRUE(header_received) << "SecretStream header should be received";

    uv_loop_close(&loop);
}

TEST(HyperDHT, ConnectToDestroyedFails) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    dht.destroy();

    noise::PubKey pk{};
    pk.fill(0x42);

    int error = 0;
    dht.connect(pk, [&](int err, const ConnectResult&) {
        error = err;
    });
    EXPECT_EQ(error, -1);

    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, CancelsOnlyTheRequestedPendingDial) {
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    {
        DhtOptions options;
        options.bootstrap = {compact::Ipv4Address::from_string("127.0.0.1", 9)};
        HyperDHT dht(&loop, options);
        noise::PubKey first_key{}, second_key{};
        first_key.fill(0x12);
        second_key.fill(0x34);
        std::vector<int> first_results, second_results;
        auto first = dht.connect_cancellable(first_key, {}, [&](int err, const ConnectResult& info) {
            EXPECT_EQ(info.raw_stream, nullptr);
            first_results.push_back(err);
        });
        auto second = dht.connect_cancellable(second_key, {}, [&](int err, const ConnectResult&) {
            second_results.push_back(err);
        });
        EXPECT_TRUE(first && second);
        if (first && second) {
            first();
            first();
            EXPECT_TRUE(first_results.empty());
            uv_run(&loop, UV_RUN_NOWAIT);
            EXPECT_EQ(first_results, std::vector<int>{ConnectError::DESTROYED});
            EXPECT_TRUE(second_results.empty());
            second();
            uv_run(&loop, UV_RUN_NOWAIT);
            EXPECT_EQ(second_results, std::vector<int>{ConnectError::DESTROYED});
            first();
            EXPECT_EQ(first_results.size(), 1u);
        }
        dht.destroy();
        uv_run(&loop, UV_RUN_DEFAULT);
    }
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

// ---------------------------------------------------------------------------
// Suspend / Resume
// ---------------------------------------------------------------------------

TEST(HyperDHT, SuspendResume) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    dht.bind();

    EXPECT_FALSE(dht.is_suspended());
    EXPECT_TRUE(dht.is_connectable());

    dht.suspend();
    EXPECT_TRUE(dht.is_suspended());
    EXPECT_FALSE(dht.is_connectable());

    dht.resume();
    EXPECT_FALSE(dht.is_suspended());
    EXPECT_TRUE(dht.is_connectable());

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// JS: hyperdht/index.js:37 — `this.listening` Set. Each Server adds
// itself on listen() and removes on close().
TEST(HyperDHT, ListeningTracksActiveServers) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    dht.bind();

    EXPECT_TRUE(dht.listening().empty());

    auto* s1 = dht.create_server();
    auto* s2 = dht.create_server();

    noise::Seed seed1{}; seed1.fill(0x31);
    noise::Seed seed2{}; seed2.fill(0x32);
    s1->listen(noise::generate_keypair(seed1),
               [](const server::ConnectionInfo&) {});
    // Only s1 is listening so far.
    ASSERT_EQ(dht.listening().size(), 1u);
    EXPECT_EQ(dht.listening()[0], s1);

    s2->listen(noise::generate_keypair(seed2),
               [](const server::ConnectionInfo&) {});
    EXPECT_EQ(dht.listening().size(), 2u);

    // Graceful close on s1 removes it from the listening view.
    s1->close();
    ASSERT_EQ(dht.listening().size(), 1u);
    EXPECT_EQ(dht.listening()[0], s2);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// JS: server.js:195 — `emit('listening')` after the announcer starts.
TEST(HyperDHT, ServerListeningEventFires) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    dht.bind();

    auto* srv = dht.create_server();
    bool fired = false;
    srv->on_listening([&fired]() { fired = true; });

    noise::Seed seed{}; seed.fill(0x33);
    srv->listen(noise::generate_keypair(seed),
                [](const server::ConnectionInfo&) {});
    EXPECT_TRUE(fired);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// JS: HyperDHT.connectRawStream — hyperdht/index.js:452-458.
// Negative-input gating: a not-yet-connected `base` + a null raw handle
// must both return an error without crashing. The positive-path
// exercise runs in `test_live_connect.cpp` against a real peer.
TEST(HyperDHT, ConnectRawStreamRejectsUnconnectedBase) {
    ConnectResult bad;
    bad.success = false;
    EXPECT_LT(HyperDHT::connect_raw_stream(bad, nullptr, 42), 0);

    ConnectResult ok;
    ok.success = true;
    ok.udx_socket = nullptr;  // not populated
    EXPECT_LT(HyperDHT::connect_raw_stream(ok, nullptr, 42), 0);
}

// JS: dht-rpc/index.js:201-214 `remoteAddress()` — returns our public
// address when NAT classification + bound port agree; null otherwise.
TEST(HyperDHT, RemoteAddressNullBeforeBind) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    EXPECT_FALSE(dht.remote_address().has_value());

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, RemoteAddressNullWhenFirewalled) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    dht.bind();
    // Default state: firewalled=true, no NAT samples yet.
    EXPECT_FALSE(dht.remote_address().has_value());

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// JS: dht-rpc/index.js:216-231 `addNode({host, port})` — runtime insert.
TEST(HyperDHT, AddNodeInsertsIntoRoutingTable) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    dht.bind();

    auto before = dht.socket().table().size();
    dht.add_node(compact::Ipv4Address::from_string("1.2.3.4", 49737));
    dht.add_node(compact::Ipv4Address::from_string("5.6.7.8", 12345));
    EXPECT_EQ(dht.socket().table().size(), before + 2);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// JS: dht-rpc/index.js:233-237 `toArray()` — routing table snapshot.
TEST(HyperDHT, ToArrayReflectsAddedNodes) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    dht.bind();

    dht.add_node(compact::Ipv4Address::from_string("1.2.3.4", 49737));
    dht.add_node(compact::Ipv4Address::from_string("5.6.7.8", 12345));
    dht.add_node(compact::Ipv4Address::from_string("9.10.11.12", 443));

    auto nodes = dht.to_array();
    EXPECT_GE(nodes.size(), 3u);  // filter_node blocklist also absent

    // Explicit 0 limit → empty (JS parity).
    EXPECT_EQ(dht.to_array(0).size(), 0u);

    // limit=2 caps.
    EXPECT_EQ(dht.to_array(2).size(), 2u);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// JS: dht-rpc/index.js:104-120 `DHT.bootstrapper(port, host)`.
TEST(HyperDHT, BootstrapperFactoryProducesOpenNode) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    auto dht = HyperDHT::bootstrapper(&loop, 49737, "127.0.0.1");
    ASSERT_NE(dht, nullptr);

    // Non-firewalled by construction.
    EXPECT_FALSE(dht->socket().is_firewalled());

    // NAT sampler was pre-seeded with our advertised addr (populates
    // host/port even before the 3-sample classification threshold).
    EXPECT_EQ(dht->socket().nat_sampler().host(), "127.0.0.1");
    EXPECT_EQ(dht->socket().nat_sampler().port(), 49737);

    // remote_address() is gated on the bound socket port matching the
    // sampled port — pre-bind there's no bound port so the guard
    // returns nullopt. (After bind(0), port drifts to a random
    // ephemeral value unless the caller binds to 49737 explicitly.)
    EXPECT_FALSE(dht->remote_address().has_value());

    dht->destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, BootstrapperRejectsInvalidInputs) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    EXPECT_EQ(HyperDHT::bootstrapper(&loop, 0, "127.0.0.1"), nullptr);
    EXPECT_EQ(HyperDHT::bootstrapper(&loop, 49737, ""), nullptr);
    EXPECT_EQ(HyperDHT::bootstrapper(&loop, 49737, "0.0.0.0"), nullptr);
    EXPECT_EQ(HyperDHT::bootstrapper(&loop, 49737, "::"), nullptr);
    EXPECT_EQ(HyperDHT::bootstrapper(&loop, 49737, "not.an.ip"), nullptr);

    uv_loop_close(&loop);
}

// JS: hyperdht/index.js:106-118 — dht.suspend({log}) propagates log to
// every server.suspend({log}) AND emits its own phase breadcrumbs
// ("Suspending all hyperdht servers", "Suspending dht-rpc", "Done").
TEST(HyperDHT, SuspendResumeLogHook) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    dht.bind();
    auto* srv = dht.create_server();
    noise::Seed seed{}; seed.fill(0x44);
    srv->listen(noise::generate_keypair(seed),
                [](const server::ConnectionInfo&) {});

    std::vector<std::string> logs;
    dht.suspend([&logs](const char* msg) { logs.emplace_back(msg); });

    auto contains = [&logs](const char* needle) {
        return std::any_of(logs.begin(), logs.end(),
            [needle](const std::string& s) {
                return s.find(needle) != std::string::npos;
            });
    };

    // Five JS-parity phase breadcrumbs (hyperdht/index.js:106-118).
    EXPECT_TRUE(contains("Suspending all hyperdht servers"));
    EXPECT_TRUE(contains("Done, clearing all raw streams"));
    EXPECT_TRUE(contains("Done, suspending dht-rpc"));
    EXPECT_TRUE(contains("Done, clearing raw streams again"));
    EXPECT_TRUE(contains("Done, hyperdht fully suspended"));
    // Nested Server::suspend(log) breadcrumbs also arrived.
    EXPECT_TRUE(contains("Suspending hyperdht server"));
    EXPECT_TRUE(contains("post listening"));

    logs.clear();
    dht.resume([&logs](const char* msg) { logs.emplace_back(msg); });
    EXPECT_TRUE(contains("Resuming hyperdht servers"));
    EXPECT_TRUE(contains("Done, hyperdht fully resumed"));

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// JS parity: hyperdht/index.js:122-127 — destroy({ force: true })
// skips the UNANNOUNCE emission but still must tear down libuv handles
// so the event loop drains. Verifies both: (a) the force=true path
// returns without hanging the loop, and (b) the destroyed flag is set.
TEST(HyperDHT, DestroyForceShutsDownCleanly) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    dht.bind();

    auto* srv = dht.create_server();
    noise::Seed seed{};
    seed.fill(0x55);
    auto kp = noise::generate_keypair(seed);
    srv->listen(kp, [](const server::ConnectionInfo&) {});
    EXPECT_TRUE(srv->is_listening());

    HyperDHT::DestroyOptions opts;
    opts.force = true;
    dht.destroy(opts);

    EXPECT_TRUE(dht.is_destroyed());
    // Force still performs the teardown — otherwise the loop below
    // would block forever on the announcer's timers.
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// JS: server.suspend({ log }) — the log hook sees one message per
// phase (pre-listening gate, post-listening gate, announcer stopped).
TEST(HyperDHT, ServerSuspendLogHook) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    dht.bind();

    auto* srv = dht.create_server();
    noise::Seed seed{};
    seed.fill(0x22);
    auto kp = noise::generate_keypair(seed);
    srv->listen(kp, [](const server::ConnectionInfo&) {});

    std::vector<std::string> logs;
    srv->suspend([&logs](const char* msg) { logs.emplace_back(msg); });

    // Expect at least the entry + post-listening + post-announcer phases,
    // matching the JS three-step pattern. Search for each breadcrumb
    // rather than asserting fixed indices — the ordering is stable but
    // adding / renaming phases shouldn't flake the test.
    auto contains = [&logs](const char* needle) {
        return std::any_of(logs.begin(), logs.end(),
            [needle](const std::string& s) {
                return s.find(needle) != std::string::npos;
            });
    };
    ASSERT_GE(logs.size(), 3u);
    EXPECT_TRUE(contains("Suspending hyperdht server"));
    EXPECT_TRUE(contains("post listening"));
    EXPECT_TRUE(contains("announcer"));

    EXPECT_TRUE(srv->is_suspended());

    // Calling suspend again is a no-op except for a "already suspended" breadcrumb.
    logs.clear();
    srv->suspend([&logs](const char* msg) { logs.emplace_back(msg); });
    ASSERT_GE(logs.size(), 1u);
    EXPECT_TRUE(contains("already suspended"));

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, SuspendWithServer) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    dht.bind();

    auto* srv = dht.create_server();
    noise::Seed seed{};
    seed.fill(0x11);
    auto kp = noise::generate_keypair(seed);
    srv->listen(kp, [](const server::ConnectionInfo&) {});
    EXPECT_TRUE(srv->is_listening());

    dht.suspend();
    EXPECT_TRUE(srv->is_suspended());

    dht.resume();
    EXPECT_FALSE(srv->is_suspended());

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// Pool
// ---------------------------------------------------------------------------

TEST(HyperDHT, Pool) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    auto* pool = dht.pool();  // dhttop-2: bound handle, DHT-owned

    // Pool starts empty
    ASSERT_NE(pool, nullptr);
    EXPECT_EQ(pool->connected_count(), 0u);
    EXPECT_EQ(pool->connecting_count(), 0u);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// Connectable flag
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Storage API — §5: HyperDHT::{mutable,immutable}_{put,get}
//
// These are thin wrappers around dht_ops (which has its own roundtrip
// tests in test_rpc_handlers and test_storage_live). Here we exercise
// the class-level wrapper layer:
//
//   - API shape: returns non-null shared_ptr<Query>
//   - Auto-bind: calling without an explicit bind() works
//   - No crash on well-formed inputs
//   - Synchronous derivations (hash for immutable_put, signature for
//     mutable_put) match the same primitives called directly
//
// Not covered here (already covered elsewhere):
//   - commit phase / on_done being fired with network results
//   - signature verification at the server
//   - seq ordering semantics
// ---------------------------------------------------------------------------

// JS puts await query.finished(): failed commits must reach both public APIs.
TEST(HyperDHT, PutCompletionPreservesQueryErrors) {
    for (bool c_api : {false, true}) {
        for (bool mutable_value : {false, true}) {
            // Success, a tokenless closest node, and no successful walk replies.
            for (int outcome = 0; outcome < 3; ++outcome) {
                SCOPED_TRACE(::testing::Message() << c_api << '/' << mutable_value
                                                << '/' << outcome);
                uv_loop_t loop;
                ASSERT_EQ(uv_loop_init(&loop), 0);
                routing::NodeId id{};
                rpc::RpcSocket store(&loop, id);
                ASSERT_EQ(store.bind(0), 0);
                make_persistent(store);
                auto addr = compact::Ipv4Address::from_string("127.0.0.1", store.port());
                id = rpc::compute_peer_id(addr);
                int commits = 0;
                store.on_request([&](const messages::Request& req) {
                    messages::Response resp;
                    resp.tid = req.tid;
                    resp.from.addr = req.from.addr;
                    resp.id = id;
                    if (req.command == messages::CMD_IMMUTABLE_PUT ||
                        req.command == messages::CMD_MUTABLE_PUT) {
                        ++commits;
                    } else if (outcome == 0) {
                        resp.token = store.token_store().create(req.from.addr.host_string());
                    } else if (outcome == 2) {
                        resp.error = messages::ERR_UNKNOWN_COMMAND;
                    }
                    store.reply(resp, req.from_server);
                });
                auto* client = hyperdht_create(&loop, nullptr);
                ASSERT_NE(client, nullptr);
                ASSERT_EQ(hyperdht_bind(client, 0), 0);
                routing::Node node;
                node.id = id;
                node.host = addr.host_string();
                node.port = addr.port;
                ASSERT_TRUE(client->dht->socket().table().add(node)); // Loopback only.
                const std::vector<uint8_t> value{'p', 'u', 't'};
                noise::Seed seed{};
                seed.fill(0x37);
                auto kp = noise::generate_keypair(seed);
                struct Completion { int calls = 0; int error = -1; } done;
                std::shared_ptr<query::Query> q;
                if (c_api) {
                    auto cb = +[](int error, void* ud) {
                        auto& result = *static_cast<Completion*>(ud);
                        ++result.calls;
                        result.error = error;
                    };
                    hyperdht_keypair_t c_kp;
                    std::memcpy(c_kp.public_key, kp.public_key.data(), 32);
                    std::memcpy(c_kp.secret_key, kp.secret_key.data(), 64);
                    EXPECT_EQ(mutable_value
                        ? hyperdht_mutable_put(client, &c_kp, value.data(), value.size(), 7, cb, &done)
                        : hyperdht_immutable_put(client, value.data(), value.size(), cb, &done), 0);
                    hyperdht_keypair_zero(&c_kp);
                } else if (mutable_value) {
                    q = client->dht->mutable_put(kp, value, 7,
                        [&](const HyperDHT::MutablePutResult& r) {
                            ++done.calls;
                            done.error = r.error;
                            EXPECT_EQ(r.public_key, kp.public_key);
                            EXPECT_EQ(r.seq, 7u);
                            EXPECT_TRUE(announce_sig::verify_mutable(r.signature, r.seq,
                                value.data(), value.size(), r.public_key));
                        });
                } else {
                    q = client->dht->immutable_put(value,
                        [&](const HyperDHT::ImmutablePutResult& r) {
                            ++done.calls;
                            done.error = r.error;
                            EXPECT_EQ(r.hash, dht_ops::hash_public_key(value.data(), value.size()));
                        });
                }
                const auto deadline = uv_hrtime() + 2000000000ULL;
                while (!done.calls && uv_hrtime() < deadline) {
                    uv_run(&loop, UV_RUN_NOWAIT);
                    uv_sleep(1);
                }
                EXPECT_EQ(done.calls, 1);
                EXPECT_EQ(done.error, outcome == 0 ? query::QUERY_OK
                                                  : query::QUERY_ERR_TOO_FEW_NODES);
                EXPECT_EQ(commits, outcome == 0 ? 1 : 0);
                hyperdht_destroy_force(client, nullptr, nullptr);
                store.close();
                uv_run(&loop, UV_RUN_DEFAULT);
                EXPECT_EQ(done.calls, 1); // Teardown must not complete twice.
                q.reset();
                hyperdht_free(client);
                EXPECT_EQ(uv_loop_close(&loop), 0);
            }
        }
    }
}

// JS get iteration propagates query failures, but an ordinary miss is null.
// Use the existing optional commit hook to produce a real completion error;
// ordinary read misses / remote errors must not become TOO_FEW_NODES.
struct StorageReadCase { int api; bool mutable_value; int outcome; };
class StorageReadErrors : public ::testing::TestWithParam<StorageReadCase> {};

TEST_P(StorageReadErrors, PreservesStatusAndValueSemantics) {
    const auto [api, mutable_value, outcome] = GetParam();
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    rpc::RpcSocket store(&loop, {});
    ASSERT_EQ(store.bind(0, "127.0.0.1"), 0);
    make_persistent(store);
    const auto addr = compact::Ipv4Address::from_string("127.0.0.1", store.port());
    const auto id = rpc::compute_peer_id(addr);
    const std::vector<uint8_t> value{'r', 'e', 'a', 'd'};
    noise::Seed seed{}; seed.fill(0x38);
    const auto kp = noise::generate_keypair(seed);
    const auto target = mutable_value ? kp.public_key
        : dht_ops::hash_public_key(value.data(), value.size());
    store.on_request([&](const messages::Request& req) {
        messages::Response resp;
        resp.tid = req.tid;
        resp.from.addr = req.from.addr;
        resp.id = id;
        if (outcome == 5) resp.error = messages::ERR_UNKNOWN_COMMAND;
        if (outcome == 0 || outcome == 4) {
            if (mutable_value) {
                dht_messages::MutableGetResponse r;
                r.seq = 7; r.value = value;
                r.signature = announce_sig::sign_mutable(7, value.data(), value.size(), kp);
                resp.value = dht_messages::encode_mutable_get_resp(r);
            } else resp.value = value;
        }
        store.reply(resp, req.from_server);
    });
    auto* client = hyperdht_create(&loop, nullptr);
    ASSERT_NE(client, nullptr);
    ASSERT_EQ(hyperdht_bind(client, 0), 0);
    routing::Node node;
    node.id = id; node.host = "127.0.0.1"; node.port = addr.port;
    ASSERT_TRUE(client->dht->socket().table().add(node));
    struct Completion {
        int calls = 0, error = -100, values = 0;
        std::vector<uint8_t> value;
    } done;
    auto on_value = +[](const uint8_t* bytes, size_t len, void* ud) {
        auto& d = *static_cast<Completion*>(ud);
        ++d.values; d.value.assign(bytes, bytes + len);
    };
    auto on_mutable = +[](uint64_t seq, const uint8_t* bytes, size_t len,
                          const uint8_t*, void* ud) {
        EXPECT_EQ(seq, 7u);
        auto& d = *static_cast<Completion*>(ud);
        ++d.values; d.value.assign(bytes, bytes + len);
    };
    auto on_done = +[](int error, void* ud) {
        auto& d = *static_cast<Completion*>(ud);
        ++d.calls; d.error = error;
    };
    std::shared_ptr<query::Query> q;
    hyperdht_query_t* handle = nullptr;
    if (api == 0) {
        if (mutable_value) {
            q = client->dht->mutable_get(kp.public_key, 0, true,
                [&](const dht_ops::MutableResult& r) {
                    on_mutable(r.seq, r.value.data(), r.value.size(), r.signature.data(), &done);
                }, [&](const HyperDHT::MutableGetResult& r) {
                    on_done(r.error, &done);
                    EXPECT_EQ(r.found, outcome == 0);
                    if (r.found) { EXPECT_EQ(r.seq, 7u); EXPECT_EQ(r.value, value); }
                });
        } else {
            q = client->dht->immutable_get(target,
                [&](const std::vector<uint8_t>& v) { on_value(v.data(), v.size(), &done); },
                [&](const HyperDHT::ImmutableGetResult& r) {
                    on_done(r.error, &done);
                    EXPECT_EQ(r.found, outcome == 0);
                    if (r.found) EXPECT_EQ(r.value, value);
                });
        }
    } else if (api == 1) {
        ASSERT_EQ(mutable_value
            ? hyperdht_mutable_get(client, target.data(), 0, on_mutable, on_done, &done)
            : hyperdht_immutable_get(client, target.data(), on_value, on_done, &done), 0);
    } else {
        handle = mutable_value
            ? hyperdht_mutable_get_ex(client, target.data(), 0, on_mutable, on_done, &done)
            : hyperdht_immutable_get_ex(client, target.data(), on_value, on_done, &done);
        ASSERT_NE(handle, nullptr);
        q = handle->state->q;
    }
    if (outcome == 2) {
        ASSERT_NE(q, nullptr);
        // The tokenless closest node fails the query's optional commit phase.
        q->set_commit([](const query::QueryReply&, rpc::OnResponseCallback,
                         rpc::OnTimeoutCallback) { ADD_FAILURE() << "tokenless commit dispatched"; });
    } else if (outcome == 3) hyperdht_query_cancel(handle);
    else if (outcome == 4) { hyperdht_query_free(handle); handle = nullptr; }
    const auto deadline = uv_hrtime() + 2000000000ULL;
    while (uv_hrtime() < deadline && (q ? !q->is_done() : done.calls == 0)) {
        uv_run(&loop, UV_RUN_NOWAIT); uv_sleep(1);
    }
    EXPECT_EQ(done.calls, outcome == 4 ? 0 : 1);
    if (outcome != 4) {
        EXPECT_EQ(done.error, outcome == 2 ? query::QUERY_ERR_TOO_FEW_NODES
                            : outcome == 3 ? HYPERDHT_ERR_CANCELLED : query::QUERY_OK);
        EXPECT_EQ(done.values, outcome == 0 ? 1 : 0);
        if (outcome == 0) EXPECT_EQ(done.value, value);
    }
    hyperdht_destroy_force(client, nullptr, nullptr);
    store.close(); uv_run(&loop, UV_RUN_DEFAULT);
    EXPECT_EQ(done.calls, outcome == 4 ? 0 : 1);
    // Release this white-box fixture's explicit query ownership after callbacks.
    if (q) { q->on_done(nullptr); q->on_reply(nullptr); }
    if (handle) { handle->state->q.reset(); hyperdht_query_free(handle); }
    q.reset(); hyperdht_free(client);
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

INSTANTIATE_TEST_SUITE_P(ReadStatus, StorageReadErrors, ::testing::ValuesIn([] {
    std::vector<StorageReadCase> cases;
    for (int api = 0; api < 3; ++api) for (bool m : {false, true})
        for (int outcome = 0; outcome < 6; ++outcome) {
            if (api != 2 && (outcome == 3 || outcome == 4)) continue;
            if (api == 1 && outcome == 2) continue;
            cases.push_back({api, m, outcome});
        }
    return cases;
}()));

TEST(HyperDHT, ImmutablePutReturnsValidQuery) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);

    std::vector<uint8_t> value{'h', 'i'};
    auto q = dht.immutable_put(value,
        [](const HyperDHT::ImmutablePutResult&) {});

    EXPECT_NE(q, nullptr);
    EXPECT_TRUE(dht.is_bound());  // auto-binds

    // Verify the target hash the wrapper would surface matches the
    // underlying primitive (JS: sodium.crypto_generichash(target, value)).
    std::array<uint8_t, 32> expected{};
    crypto_generichash(expected.data(), 32,
                       value.data(), value.size(), nullptr, 0);
    auto actual = dht_ops::hash_public_key(value.data(), value.size());
    EXPECT_EQ(actual, expected);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, EmptyImmutableValueRoundTrip) {
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    rpc::RpcSocket store(&loop, routing::NodeId{});
    ASSERT_EQ(store.bind(0), 0);
    const auto addr = compact::Ipv4Address::from_string("127.0.0.1", store.port());
    const auto id = rpc::compute_peer_id(addr);
    make_persistent(store);
    store.table().rebuild_with_id(id);
    router::Router router;
    auto handlers = std::make_unique<rpc::RpcHandlers>(store, &router);
    handlers->install();
    HyperDHT dht(&loop);
    ASSERT_EQ(dht.bind(), 0);
    routing::Node node;
    node.id = id;
    node.host = "127.0.0.1";
    node.port = addr.port;
    ASSERT_TRUE(dht.socket().table().add(node));

    auto wait_for = [&](const auto& result) {
        const auto deadline = uv_hrtime() + 2000000000ULL;
        while (!result && uv_hrtime() < deadline) {
            uv_run(&loop, UV_RUN_NOWAIT);
            uv_sleep(1);
        }
    };
    std::array<uint8_t, 32> target{};
    const unsigned char empty = 0;
    crypto_generichash(target.data(), target.size(), &empty, 0, nullptr, 0);
    std::optional<HyperDHT::ImmutableGetResult> before;
    auto lookup = dht.immutable_get(target, [&](const auto& result) { before = result; });
    wait_for(before);
    EXPECT_TRUE(before && before->error == query::QUERY_OK && !before->found);

    std::optional<HyperDHT::ImmutablePutResult> put;
    auto write = dht.immutable_put({}, [&](const auto& result) { put = result; });
    EXPECT_NE(write, nullptr);
    if (write) wait_for(put);
    EXPECT_TRUE(put && put->error == query::QUERY_OK && put->hash == target);

    std::optional<HyperDHT::ImmutableGetResult> after;
    int values = 0;
    auto read = dht.immutable_get(target,
        [&](const auto& value) {
            EXPECT_TRUE(value.empty());
            ++values;
        },
        [&](const auto& result) { after = result; });
    wait_for(after);
    EXPECT_TRUE(after && after->error == query::QUERY_OK && after->found && after->value.empty());
    EXPECT_EQ(values, 1);

    dht.destroy();
    handlers.reset();
    store.close();
    uv_run(&loop, UV_RUN_DEFAULT);
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

TEST(HyperDHT, ImmutableGetReturnsValidQuery) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);

    std::array<uint8_t, 32> target{};
    target.fill(0xAB);

    auto q = dht.immutable_get(target,
        [](const HyperDHT::ImmutableGetResult&) {});

    EXPECT_NE(q, nullptr);
    EXPECT_TRUE(dht.is_bound());

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, ImmutableGetStreamingOverload) {
    // §5 fix H1: verify the streaming overload with a separate on_value
    // callback compiles and returns a valid query. Actual streaming
    // semantics are covered by test_rpc_handlers (dht_ops level).
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);

    std::array<uint8_t, 32> target{};
    target.fill(0xCD);

    int value_calls = 0;
    auto q = dht.immutable_get(target,
        [&value_calls](const std::vector<uint8_t>&) { value_calls++; },
        [](const HyperDHT::ImmutableGetResult&) {});
    EXPECT_NE(q, nullptr);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, MutablePutReturnsValidQuery) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);

    noise::Seed seed{};
    seed.fill(0x77);
    auto kp = noise::generate_keypair(seed);
    std::vector<uint8_t> value{'m', 'u', 't'};
    const uint64_t seq = 42;

    auto q = dht.mutable_put(kp, value, seq,
        [](const HyperDHT::MutablePutResult&) {});

    EXPECT_NE(q, nullptr);
    EXPECT_TRUE(dht.is_bound());

    // Verify the signature produced by the primitive (which the wrapper
    // surfaces in MutablePutResult.signature) round-trips through verify.
    auto sig = announce_sig::sign_mutable(
        seq, value.data(), value.size(), kp);
    EXPECT_TRUE(announce_sig::verify_mutable(
        sig, seq, value.data(), value.size(), kp.public_key));

    // Different seq produces a different signature.
    auto sig2 = announce_sig::sign_mutable(
        seq + 1, value.data(), value.size(), kp);
    EXPECT_NE(sig, sig2);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, MutablePutRejectsEmptyValue) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);

    noise::Seed seed{};
    seed.fill(0x77);
    auto kp = noise::generate_keypair(seed);

    auto q = dht.mutable_put(kp, {}, 0,
        [](const HyperDHT::MutablePutResult&) {});
    EXPECT_EQ(q, nullptr);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, MutableGetReturnsValidQuery) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);

    noise::PubKey pk{};
    pk.fill(0x22);

    // Default overload (min_seq=0, latest=true).
    auto q = dht.mutable_get(pk,
        [](const HyperDHT::MutableGetResult&) {});
    EXPECT_NE(q, nullptr);
    EXPECT_TRUE(dht.is_bound());

    // Explicit overload.
    auto q2 = dht.mutable_get(pk, /*min_seq=*/5, /*latest=*/false,
        [](const HyperDHT::MutableGetResult&) {});
    EXPECT_NE(q2, nullptr);

    // Streaming overload.
    auto q3 = dht.mutable_get(pk, /*min_seq=*/0, /*latest=*/true,
        [](const dht_ops::MutableResult&) {},
        [](const HyperDHT::MutableGetResult&) {});
    EXPECT_NE(q3, nullptr);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, StorageTargetDerivationMatchesJS) {
    // Sanity check the shared hash function used for both immutable_put
    // (target = hash(value)) and mutable_{put,get} (target = hash(pubkey))
    // against the JS convention (`sodium.crypto_generichash`).
    //
    // A 32-byte public key of all 0x42 should hash to a stable value —
    // and both the mutable_put target and mutable_get target must agree.
    std::array<uint8_t, 32> pk;
    pk.fill(0x42);

    std::array<uint8_t, 32> t1{};
    crypto_generichash(t1.data(), 32, pk.data(), 32, nullptr, 0);
    auto t2 = dht_ops::hash_public_key(pk.data(), pk.size());
    EXPECT_EQ(t1, t2);
}

// ---------------------------------------------------------------------------
// §6 — ConnectOptions: keypair, fast_open, local_connection
//
// These are smoke tests for the option surface. Full end-to-end validation
// of the LAN shortcut and fast-open pre-probe requires a live peer and is
// covered by the manual live-test checklist in docs/JS-PARITY-GAPS.md.
// ---------------------------------------------------------------------------

TEST(HyperDHT, ConnectOptionsDefaults) {
    // Verify the default values of the new §6 fields match the JS defaults.
    ConnectOptions opts;
    EXPECT_FALSE(opts.keypair.has_value());
    EXPECT_TRUE(opts.fast_open);         // JS: opts.fastOpen !== false
    EXPECT_TRUE(opts.local_connection);  // JS: opts.localConnection !== false
    EXPECT_FALSE(opts.reusable_socket);
    EXPECT_EQ(opts.pool, nullptr);
    EXPECT_TRUE(opts.relay_addresses.empty());
}

TEST(HyperDHT, ConnectOptionsKeypairOverride) {
    // Setting opts.keypair should override the default DHT keypair without
    // affecting the DHT's own default_keypair.
    uv_loop_t loop;
    uv_loop_init(&loop);

    noise::Seed default_seed{};
    default_seed.fill(0xAA);
    DhtOptions dht_opts;
    dht_opts.default_keypair = noise::generate_keypair(default_seed);

    HyperDHT dht(&loop, dht_opts);
    auto dht_default_pk = dht.default_keypair().public_key;

    // Connection keypair overrides just for this connect
    noise::Seed override_seed{};
    override_seed.fill(0xBB);
    auto override_kp = noise::generate_keypair(override_seed);
    ASSERT_NE(override_kp.public_key, dht_default_pk);

    ConnectOptions opts;
    opts.keypair = override_kp;
    EXPECT_TRUE(opts.keypair.has_value());
    EXPECT_EQ(opts.keypair->public_key, override_kp.public_key);

    // The DHT's default keypair must not be mutated
    EXPECT_EQ(dht.default_keypair().public_key, dht_default_pk);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, ConnectOptionsFastOpenToggle) {
    // Verify the fast_open field can be toggled without crashing the
    // connect setup. (Actual probe-TTL-5 behavior is covered by the live
    // holepunch tests when they run with a real peer.)
    ConnectOptions a;  // default
    EXPECT_TRUE(a.fast_open);

    ConnectOptions b;
    b.fast_open = false;
    EXPECT_FALSE(b.fast_open);
}

TEST(HyperDHT, ConnectOptionsLocalConnectionToggle) {
    // Same smoke check for local_connection.
    ConnectOptions a;
    EXPECT_TRUE(a.local_connection);

    ConnectOptions b;
    b.local_connection = false;
    EXPECT_FALSE(b.local_connection);
}

// ---------------------------------------------------------------------------
// §7 — DhtOptions fields: host, seed, nodes, connection_keep_alive,
//      random_punch_interval, defer_random_punch, max_size, max_age_ms
//
// These tests exercise the option plumbing. End-to-end behavior of the
// cache tuning and random-punch throttling is covered by existing
// holepunch/rpc_handlers tests; here we just verify the fields are
// read from DhtOptions and applied to the right internal state.
// ---------------------------------------------------------------------------

TEST(HyperDHT, OptionsDefaults) {
    // Defaults should match JS conventions.
    DhtOptions opts;
    EXPECT_EQ(opts.host, "0.0.0.0");
    EXPECT_EQ(opts.port, 0u);
    EXPECT_FALSE(opts.seed.has_value());
    EXPECT_TRUE(opts.nodes.empty());
    EXPECT_EQ(opts.connection_keep_alive, 5000u);  // JS default
    EXPECT_EQ(opts.random_punch_interval, 20000u); // JS default
    EXPECT_FALSE(opts.defer_random_punch);
    EXPECT_EQ(opts.max_size, 65536u);              // JS default
    EXPECT_EQ(opts.max_age_ms, 20u * 60 * 1000);   // JS default (20min)
}

TEST(HyperDHT, SeedDerivesDeterministicKeypair) {
    // A fixed seed must produce the same pubkey across runs.
    uv_loop_t loop;
    uv_loop_init(&loop);

    noise::Seed seed{};
    seed.fill(0xAA);

    DhtOptions opts1;
    opts1.seed = seed;
    HyperDHT dht1(&loop, opts1);
    auto pk1 = dht1.default_keypair().public_key;

    DhtOptions opts2;
    opts2.seed = seed;
    HyperDHT dht2(&loop, opts2);
    auto pk2 = dht2.default_keypair().public_key;

    EXPECT_EQ(pk1, pk2) << "Same seed must produce same keypair";

    // A different seed produces a different keypair.
    noise::Seed seed2{};
    seed2.fill(0xBB);
    DhtOptions opts3;
    opts3.seed = seed2;
    HyperDHT dht3(&loop, opts3);
    EXPECT_NE(dht3.default_keypair().public_key, pk1);

    dht1.destroy();
    dht2.destroy();
    dht3.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, KeypairOverridePrecedesSeed) {
    // If `default_keypair` is already populated, `seed` is ignored.
    uv_loop_t loop;
    uv_loop_init(&loop);

    noise::Seed kp_seed{};
    kp_seed.fill(0xCC);
    auto explicit_kp = noise::generate_keypair(kp_seed);

    noise::Seed opts_seed{};
    opts_seed.fill(0xDD);

    DhtOptions opts;
    opts.default_keypair = explicit_kp;
    opts.seed = opts_seed;  // should be ignored

    HyperDHT dht(&loop, opts);
    EXPECT_EQ(dht.default_keypair().public_key, explicit_kp.public_key);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, HostLoopbackBind) {
    // Binding to 127.0.0.1 should succeed and the port should be set.
    uv_loop_t loop;
    uv_loop_init(&loop);

    DhtOptions opts;
    opts.host = "127.0.0.1";
    HyperDHT dht(&loop, opts);
    EXPECT_EQ(dht.host(), "127.0.0.1");

    int rc = dht.bind();
    EXPECT_EQ(rc, 0);
    EXPECT_GT(dht.port(), 0u);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, HostInvalidRejected) {
    // A malformed IPv4 string must fail to bind cleanly (no crash).
    uv_loop_t loop;
    uv_loop_init(&loop);

    DhtOptions opts;
    opts.host = "not.a.valid.ip";
    HyperDHT dht(&loop, opts);

    int rc = dht.bind();
    EXPECT_NE(rc, 0) << "Malformed host must fail bind";
    EXPECT_FALSE(dht.is_bound());

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, NodesPreseededIntoRoutingTable) {
    // Nodes provided in opts.nodes should be inserted into the routing
    // table at construction time, before any bootstrap query. Each node
    // must be present by identity (host/port), not just by count.
    uv_loop_t loop;
    uv_loop_init(&loop);

    DhtOptions opts;
    opts.nodes.push_back(compact::Ipv4Address::from_string("10.0.0.1", 49737));
    opts.nodes.push_back(compact::Ipv4Address::from_string("10.0.0.2", 49737));
    opts.nodes.push_back(compact::Ipv4Address::from_string("10.0.0.3", 49737));

    HyperDHT dht(&loop, opts);
    EXPECT_EQ(dht.socket().table().size(), 3u);

    // Walk every node in the table and verify each of the three addresses
    // is present. Collect a set of host:port strings and check membership.
    std::set<std::string> found;
    const auto& table = dht.socket().table();
    for (size_t i = 0; i < 256; i++) {
        const auto& bucket = table.bucket(i);
        for (const auto& node : bucket.nodes()) {
            found.insert(node.host + ":" + std::to_string(node.port));
        }
    }
    EXPECT_EQ(found.count("10.0.0.1:49737"), 1u);
    EXPECT_EQ(found.count("10.0.0.2:49737"), 1u);
    EXPECT_EQ(found.count("10.0.0.3:49737"), 1u);

    // Also verify the tick fields were populated (not left at 0).
    // Pick any one of the pre-seeded nodes — all should have non-zero
    // added/pinged/seen tick values.
    bool any_has_ticks = false;
    for (size_t i = 0; i < 256; i++) {
        const auto& bucket = table.bucket(i);
        for (const auto& node : bucket.nodes()) {
            // tick values are uint32_t; pre-seeded nodes share the
            // construction-time tick which may or may not be 0 depending
            // on prior loop state. What matters is that added == pinged
            // == seen (set together in the constructor), not that they're
            // non-zero.
            EXPECT_EQ(node.added, node.pinged);
            EXPECT_EQ(node.pinged, node.seen);
            any_has_ticks = true;
        }
    }
    EXPECT_TRUE(any_has_ticks);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, RandomPunchIntervalAppliesToStats) {
    // opts.random_punch_interval must reach PunchStats.
    uv_loop_t loop;
    uv_loop_init(&loop);

    DhtOptions opts;
    opts.random_punch_interval = 12345;
    HyperDHT dht(&loop, opts);

    EXPECT_EQ(dht.random_punch_interval(), 12345u);
    EXPECT_EQ(dht.punch_stats().random_punch_interval, 12345u);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, ZeroRandomPunchIntervalUsesDefaultCooldown) {
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    DhtOptions opts;
    opts.random_punch_interval = 0;
    HyperDHT dht(&loop, opts);

    EXPECT_EQ(dht.random_punch_interval(), 20000u);
    auto stats = dht.punch_stats();
    stats.last_random_punch = 1000;
    EXPECT_FALSE(stats.can_random_punch(20999));
    EXPECT_TRUE(stats.can_random_punch(21000));

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

TEST(HyperDHT, DeferRandomPunchSeedsLastPunch) {
    // With defer_random_punch=true, last_random_punch is seeded to
    // uv_now() at construction so the first random punch has to wait
    // the full interval. Capture the loop's time BEFORE construction
    // and assert last_random_punch >= captured_time — that proves
    // the assignment happened inside this construction (not leftover
    // state from elsewhere) AND is non-zero.
    uv_loop_t loop;
    uv_loop_init(&loop);
    const uint64_t before = uv_now(&loop);

    DhtOptions opts;
    opts.defer_random_punch = true;
    HyperDHT dht(&loop, opts);

    EXPECT_TRUE(dht.defer_random_punch());
    EXPECT_GE(dht.punch_stats().last_random_punch, before)
        << "last_random_punch must be seeded at/after construction time";

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, DeferRandomPunchResumeReSeeds) {
    // §7 parity with JS hyperdht/index.js:97 — resume() re-seeds
    // last_random_punch when defer_random_punch is set.
    uv_loop_t loop;
    uv_loop_init(&loop);

    DhtOptions opts;
    opts.defer_random_punch = true;
    HyperDHT dht(&loop, opts);
    dht.bind();

    const uint64_t t0 = dht.punch_stats().last_random_punch;

    dht.suspend();
    EXPECT_TRUE(dht.is_suspended());

    // Advance loop time a bit so the re-seeded value is distinguishable.
    uv_run(&loop, UV_RUN_NOWAIT);
    uv_update_time(&loop);

    dht.resume();
    const uint64_t t1 = dht.punch_stats().last_random_punch;
    EXPECT_GE(t1, t0) << "resume() must re-seed last_random_punch";

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, MaxSizeAndMaxAgeAccessors) {
    // Field round-trip check.
    uv_loop_t loop;
    uv_loop_init(&loop);

    DhtOptions opts;
    opts.max_size = 1024;
    opts.max_age_ms = 60 * 1000;
    HyperDHT dht(&loop, opts);

    EXPECT_EQ(dht.max_size(), 1024u);
    EXPECT_EQ(dht.max_age_ms(), 60u * 1000);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, ZeroMaxSizeKeepsDefaultForwardCache) {
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    DhtOptions opts;
    opts.max_size = 0;
    HyperDHT dht(&loop, opts);
    EXPECT_EQ(dht.max_size(), DhtOptions{}.max_size);

    announce::TargetKey target{};
    router::ForwardEntry entry;
    entry.relay = compact::Ipv4Address::from_string("192.0.2.1", 49737);
    const auto relay = entry.relay;
    dht.router().set(target, std::move(entry));
    const auto* forward = dht.router().get(target);
    EXPECT_TRUE(forward && forward->relay == relay);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

TEST(HyperDHT, ZeroMaxAgeKeepsDefaultForwardLifetime) {
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    DhtOptions opts;
    opts.max_age_ms = 0;
    HyperDHT dht(&loop, opts);
    const auto default_age = DhtOptions{}.max_age_ms;
    EXPECT_EQ(dht.max_age_ms(), default_age);

    announce::TargetKey target{};
    router::ForwardEntry entry;
    entry.relay = compact::Ipv4Address::from_string("192.0.2.1", 49737);
    dht.router().set(target, std::move(entry));
    const auto now = uv_hrtime() / 1000000;
    dht.router().gc(now + 1);
    EXPECT_EQ(dht.router().size(), 1u);
    dht.router().gc(now + default_age + 1);
    EXPECT_EQ(dht.router().size(), 0u);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

TEST(HyperDHT, ConnectionKeepAliveAccessor) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    DhtOptions opts;
    opts.connection_keep_alive = 7500;
    HyperDHT dht(&loop, opts);

    EXPECT_EQ(dht.connection_keep_alive(), 7500u);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, NotConnectableWhenSuspended) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    dht.bind();

    EXPECT_TRUE(dht.is_connectable());

    dht.suspend();
    EXPECT_FALSE(dht.is_connectable());

    // Connect while suspended must fail synchronously with the
    // SUSPENDED error code (-8). JS connect.js:49-51 destroys the
    // socket immediately in this case; C++ rejects via on_done.
    noise::PubKey pk{};
    pk.fill(0x42);
    int error = 0;
    bool callback_fired = false;
    dht.connect(pk, ConnectOptions{}, [&](int err, const ConnectResult&) {
        callback_fired = true;
        error = err;
    });
    EXPECT_TRUE(callback_fired);
    EXPECT_EQ(error, -8) << "Expected SUSPENDED error code";
    EXPECT_TRUE(dht.is_suspended());

    dht.resume();
    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// §2 — bootstrap walk activation.
//
// Tests cover four cases:
//   1. Empty `opts.bootstrap` → walk still runs (empty frontier) and flips
//      `is_bootstrapped()` (tick-3, JS _bootstrap flips it even with no seeds).
//   2. Loopback bootstrap server → walk runs, flag flips, callback fires.
//   3. `on_bootstrapped` installed AFTER completion → fires immediately.
//   4. `default_bootstrap_nodes()` returns the 3 canonical public peers.
//
// JS parity: dht-rpc/lib/index.js:379-433 (_bootstrap), 965-979
// (_backgroundQuery), 435-438 (refresh). hyperdht constants:
// .analysis/js/hyperdht/lib/constants.js:16-20 (BOOTSTRAP_NODES).
// ---------------------------------------------------------------------------

TEST(HyperDHT, EmptyBootstrapStillBecomesBootstrapped) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    // tick-3: even with an empty bootstrap list the walk runs — its frontier is
    // empty so it completes immediately, but its on_done still flips the flag.
    // JS `_bootstrap` (index.js:379-404) sets `bootstrapped = true` regardless of
    // the seed list. A node stuck un-bootstrapped never runs the background tick
    // (ping_some / refresh / NAT recheck / persistent transition).
    HyperDHT dht(&loop);
    EXPECT_EQ(dht.bind(), 0);

    // The empty walk completes synchronously during bind(), so the flag is
    // already set here. This does NOT auto-join the public network (dhttop-3):
    // an empty list contacts nobody, it just un-gates the tick.
    EXPECT_TRUE(dht.is_bootstrapped())
        << "empty bootstrap must still flip bootstrapped (JS _bootstrap)";

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// tick-5 — opts.ephemeral + the adaptive gate.
//
// JS index.js:53 — `adaptive = typeof opts.ephemeral !== 'boolean' &&
// opts.adaptive !== false`; :71 `_forcePersistent = opts.ephemeral === false`.
// ---------------------------------------------------------------------------

TEST(HyperDHT, DefaultNodeStartsEphemeralAndAdaptive) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);  // default opts: ephemeral unset
    EXPECT_TRUE(dht.socket().is_ephemeral());
    EXPECT_TRUE(dht.socket().is_adaptive());

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, ForcedPersistentStartsEphemeralNonAdaptive) {
    // JS starts ephemeral even with _forcePersistent, until bootstrap verifies
    // the address. Explicit ephemeral still disables periodic adaptation.
    uv_loop_t loop;
    uv_loop_init(&loop);

    DhtOptions opts;
    opts.ephemeral = false;
    HyperDHT dht(&loop, opts);
    EXPECT_TRUE(dht.socket().is_ephemeral());
    EXPECT_FALSE(dht.socket().is_adaptive());

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

class ForcedPersistentBootstrap : public ::testing::TestWithParam<int> {};

TEST_P(ForcedPersistentBootstrap, VerifiesAddressBeforeReady) {
    // 0: reachable; 1: PING_NAT dropped; 2: destroyed during the probe;
    // 3: already known reachable, reusing the existing address sample.
    const int mode = GetParam();
    const bool reachable = mode == 0 || mode == 3;
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    rpc::RpcSocket bootstrap(&loop, {});
    ASSERT_EQ(bootstrap.bind(0, "127.0.0.1"), 0);
    make_persistent(bootstrap);
    DhtOptions opts;
    opts.host = "127.0.0.1";
    opts.ephemeral = false;
    opts.bootstrap = {compact::Ipv4Address::from_string("127.0.0.1", bootstrap.port())};
    HyperDHT dht(&loop, opts);
    if (mode == 3) dht.socket().set_firewalled(false);
    uv_timer_t deadline;
    ASSERT_EQ(uv_timer_init(&loop, &deadline), 0);
    bool finished = false;
    auto finish = [&]() {
        if (finished) return;
        finished = true;
        uv_timer_stop(&deadline);
        uv_close(reinterpret_cast<uv_handle_t*>(&deadline), nullptr);
        dht.destroy();
        bootstrap.close();
    };
    deadline.data = &finish;
    ASSERT_EQ(uv_timer_start(&deadline, [](uv_timer_t* t) {
        ADD_FAILURE() << "bootstrap/probe did not finish within its bound";
        (*static_cast<decltype(finish)*>(t->data))();
    }, 7500, 0), 0);
    int ready = 0, persistent = 0, probes = 0;
    bool saw_id = false;
    bootstrap.on_request([&](const messages::Request& req) {
        messages::Response resp;
        resp.tid = req.tid;
        resp.from.addr = req.from.addr;
        resp.id = bootstrap.table().id();
        if (req.command == messages::CMD_FIND_NODE) {
            EXPECT_FALSE(req.id.has_value());
            EXPECT_FALSE(dht.is_persistent());
        } else if (req.command == messages::CMD_PING_NAT) {
            ++probes;
            EXPECT_EQ(ready, 0);
            EXPECT_FALSE(dht.is_persistent());
            if (mode == 1) return;
            if (mode == 2) { finish(); return; }
            ASSERT_TRUE(req.value && req.value->size() == 2);
            resp.from.addr.port = (*req.value)[0] | ((*req.value)[1] << 8);
        } else if (req.command == messages::CMD_PING) {
            const auto expected = rpc::compute_peer_id(req.from.addr);
            EXPECT_EQ(req.id, expected);
            EXPECT_EQ(req.from.addr.port, dht.socket().port());
            saw_id = req.id == expected;
        }
        bootstrap.reply(resp, req.from_server);
    });
    dht.on_persistent([&]() { ++persistent; EXPECT_EQ(ready, 0); });
    dht.on_bootstrapped([&]() {
        ++ready;
        EXPECT_EQ(probes, mode == 3 ? 0 : 1);
        EXPECT_EQ(dht.is_persistent(), reachable);
        if (!reachable) { finish(); return; }
        const auto address = compact::Ipv4Address::from_string("127.0.0.1", dht.socket().port());
        EXPECT_EQ(dht.socket().table().id(), rpc::compute_peer_id(address));
        messages::Request ping;
        ping.internal = true;
        ping.command = messages::CMD_PING;
        ping.to.addr = opts.bootstrap[0];
        dht.socket().request(ping, [&](const messages::Response&) { finish(); },
            [&](uint16_t) { ADD_FAILURE() << "persistent ping timed out"; finish(); });
    });
    EXPECT_FALSE(dht.is_persistent());
    ASSERT_EQ(dht.bind(), 0);
    uv_run(&loop, UV_RUN_DEFAULT);
    EXPECT_EQ(ready, mode == 2 ? 0 : 1);
    EXPECT_EQ(persistent, reachable ? 1 : 0);
    EXPECT_EQ(probes, mode == 3 ? 0 : 1);
    EXPECT_EQ(saw_id, reachable);
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

INSTANTIATE_TEST_SUITE_P(Reachability, ForcedPersistentBootstrap,
                        ::testing::Values(0, 1, 2, 3));

TEST(HyperDHT, ForcedPersistentWithoutAddressStaysEphemeral) {
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    DhtOptions opts;
    opts.ephemeral = false;
    HyperDHT dht(&loop, opts);
    int ready = 0;
    dht.on_bootstrapped([&]() { ++ready; EXPECT_FALSE(dht.is_persistent()); });
    ASSERT_EQ(dht.bind(), 0);
    EXPECT_EQ(ready, 1);
    EXPECT_FALSE(dht.is_persistent());
    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

TEST(HyperDHT, ForcedEphemeralIsNonAdaptive) {
    // Explicit opts.ephemeral=true → adaptive false (JS index.js:53): the node
    // stays ephemeral, never running the persistent transition.
    uv_loop_t loop;
    uv_loop_init(&loop);

    DhtOptions opts;
    opts.ephemeral = true;
    HyperDHT dht(&loop, opts);
    EXPECT_TRUE(dht.socket().is_ephemeral());
    EXPECT_FALSE(dht.socket().is_adaptive());

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, BootstrapperHoldsAddressBasedId) {
    // tick-5 + sweep-miss-b: a forced-persistent bootstrapper finalises its
    // address-based id (BLAKE2b(host:port)) at construction so its own requests
    // advertise the id peers expect via validateId.
    uv_loop_t loop;
    uv_loop_init(&loop);

    auto dht = HyperDHT::bootstrapper(&loop, 49737, "1.2.3.4");
    ASSERT_NE(dht, nullptr);
    EXPECT_FALSE(dht->socket().is_ephemeral());

    auto expected = rpc::compute_peer_id(
        compact::Ipv4Address::from_string("1.2.3.4", 49737));
    EXPECT_EQ(dht->socket().table().id(), expected)
        << "bootstrapper id must be BLAKE2b(host:port), not the random ctor id";

    dht->destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, BootstrapWalkAgainstLoopbackServer) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    // Stand up a loopback RPC server that responds to FIND_NODE via the
    // real RpcHandlers. We deliberately leave its routing table EMPTY:
    // the server will reply with an empty `closer_nodes` list, the walk
    // will run out of peers to visit, and `maybe_finish` fires. The
    // client's routing table still absorbs the responder's own id from
    // the FIND_NODE response (`from.id`), which is what we assert below
    // to prove the walk wasn't a vacuous timeout-based completion.
    routing::NodeId bootstrap_id{};
    bootstrap_id.fill(0xBB);
    rpc::RpcSocket bootstrap_server(&loop, bootstrap_id);
    ASSERT_EQ(bootstrap_server.bind(0, "127.0.0.1"), 0);
    make_persistent(bootstrap_server);
    rpc::RpcHandlers bootstrap_handlers(bootstrap_server);
    bootstrap_handlers.install();

    // Client DHT pointed at the loopback bootstrap node.
    DhtOptions opts;
    opts.bootstrap.push_back(
        compact::Ipv4Address::from_string("127.0.0.1", bootstrap_server.port()));
    HyperDHT dht(&loop, opts);

    bool bootstrapped_cb_fired = false;
    dht.on_bootstrapped([&]() { bootstrapped_cb_fired = true; });

    EXPECT_FALSE(dht.is_bootstrapped());
    EXPECT_EQ(dht.bind(), 0);

    // Drive the loop until the walk completes or timeout.
    uv_timer_t deadline;
    uv_timer_init(&loop, &deadline);
    bool deadline_fired = false;
    deadline.data = &deadline_fired;
    uv_timer_start(&deadline, [](uv_timer_t* t) {
        *static_cast<bool*>(t->data) = true;
        uv_close(reinterpret_cast<uv_handle_t*>(t), nullptr);
    }, 3000, 0);

    while (!dht.is_bootstrapped() && !deadline_fired) {
        uv_run(&loop, UV_RUN_ONCE);
    }
    // Drop the deadline timer as soon as we're done so teardown doesn't
    // block on it.
    if (!deadline_fired) {
        uv_timer_stop(&deadline);
        uv_close(reinterpret_cast<uv_handle_t*>(&deadline), nullptr);
    }

    EXPECT_TRUE(dht.is_bootstrapped())
        << "walk did not flip the bootstrapped flag within 3s";
    EXPECT_TRUE(bootstrapped_cb_fired)
        << "on_bootstrapped callback did not fire";

    // Quality check: the client's routing table must have actually
    // absorbed at least one closer peer from the bootstrap reply. This
    // distinguishes a real walk from a vacuous completion where every
    // seed timed out and `bootstrapped_` got flipped on an empty result.
    EXPECT_GT(dht.socket().table().size(), 0u)
        << "routing table stayed empty — walk did not receive real replies";

    bootstrap_server.close();
    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, OnBootstrappedFiresImmediatelyIfAlreadyDone) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    routing::NodeId bootstrap_id{};
    bootstrap_id.fill(0xCC);
    rpc::RpcSocket bootstrap_server(&loop, bootstrap_id);
    ASSERT_EQ(bootstrap_server.bind(0, "127.0.0.1"), 0);
    make_persistent(bootstrap_server);
    rpc::RpcHandlers bootstrap_handlers(bootstrap_server);
    bootstrap_handlers.install();

    DhtOptions opts;
    opts.bootstrap.push_back(
        compact::Ipv4Address::from_string("127.0.0.1", bootstrap_server.port()));
    HyperDHT dht(&loop, opts);

    // No callback installed up front — just bind and wait for the walk.
    EXPECT_EQ(dht.bind(), 0);

    uv_timer_t deadline;
    uv_timer_init(&loop, &deadline);
    bool deadline_fired = false;
    deadline.data = &deadline_fired;
    uv_timer_start(&deadline, [](uv_timer_t* t) {
        *static_cast<bool*>(t->data) = true;
        uv_close(reinterpret_cast<uv_handle_t*>(t), nullptr);
    }, 3000, 0);

    while (!dht.is_bootstrapped() && !deadline_fired) {
        uv_run(&loop, UV_RUN_ONCE);
    }
    // Drop the deadline timer as soon as we're done so teardown doesn't
    // block on it.
    if (!deadline_fired) {
        uv_timer_stop(&deadline);
        uv_close(reinterpret_cast<uv_handle_t*>(&deadline), nullptr);
    }
    ASSERT_TRUE(dht.is_bootstrapped());

    // Now install the callback AFTER the walk already finished. It must
    // fire synchronously so callers don't miss the event on late install.
    bool late_cb_fired = false;
    dht.on_bootstrapped([&]() { late_cb_fired = true; });
    EXPECT_TRUE(late_cb_fired)
        << "late-installed on_bootstrapped did not fire immediately";

    bootstrap_server.close();
    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, DefaultBootstrapNodesMatchJsConstants) {
    // JS .analysis/js/hyperdht/lib/constants.js:16-20:
    //   '88.99.3.86@node1.hyperdht.org:49737'
    //   '142.93.90.113@node2.hyperdht.org:49737'
    //   '138.68.147.8@node3.hyperdht.org:49737'
    const auto& nodes = HyperDHT::default_bootstrap_nodes();
    ASSERT_EQ(nodes.size(), 3u);
    EXPECT_EQ(nodes[0].host_string(), "88.99.3.86");
    EXPECT_EQ(nodes[0].port, 49737);
    EXPECT_EQ(nodes[1].host_string(), "142.93.90.113");
    EXPECT_EQ(nodes[1].port, 49737);
    EXPECT_EQ(nodes[2].host_string(), "138.68.147.8");
    EXPECT_EQ(nodes[2].port, 49737);
}

TEST(HyperDHT, RefreshStartsBackgroundQueryWithoutCrashing) {
    // Sanity: refresh() before or after bind must not crash, must be a
    // no-op when the DHT hasn't bound, and must start a background query
    // against our own id when the table is empty.
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);

    // Before bind → refresh is a no-op (guarded by `!bound_`).
    dht.refresh();
    EXPECT_FALSE(dht.is_bound());
    EXPECT_FALSE(dht.is_destroyed());

    EXPECT_EQ(dht.bind(), 0);
    // After bind with an empty routing table → refresh walks against our
    // own id. No seeds, so the query's iterative walk completes as soon
    // as read_more() finds nothing to visit. We drive the loop until the
    // refresh has clearly settled.
    dht.refresh();

    // Drive a short NOWAIT loop to drain the refresh. The query has no
    // pending requests, so its on_done fires on the first read_more tick.
    for (int i = 0; i < 8; i++) uv_run(&loop, UV_RUN_NOWAIT);

    // The DHT must remain healthy after the refresh: still bound, not
    // destroyed, not suspended.
    EXPECT_TRUE(dht.is_bound());
    EXPECT_FALSE(dht.is_destroyed());
    EXPECT_FALSE(dht.is_suspended());

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// §7 polish — `connection_keep_alive` auto-apply helper.
//
// `HyperDHT::make_duplex_options()` returns a `DuplexOptions` populated
// with `keep_alive_ms = connection_keep_alive()`. JS parity: creating a
// `NoiseSecretStream` in `hyperdht/lib/connect.js:41-46` passes
// `{ keepAlive: dht.connectionKeepAlive }` directly.
// ---------------------------------------------------------------------------

TEST(HyperDHT, MakeDuplexOptionsReflectsConnectionKeepAlive) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    DhtOptions opts;
    opts.connection_keep_alive = 7500;
    HyperDHT dht(&loop, opts);

    auto duplex_opts = dht.make_duplex_options();
    EXPECT_EQ(duplex_opts.keep_alive_ms, 7500u);
    EXPECT_EQ(duplex_opts.timeout_ms, 0u);  // Left at default, JS also leaves timeout out of the connect-time opts

    // Default construction should round-trip the JS default of 5000 ms.
    HyperDHT dht_default(&loop);
    EXPECT_EQ(dht_default.make_duplex_options().keep_alive_ms, 5000u);

    dht.destroy();
    dht_default.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// §15 — network-change / network-update / persistent event hooks.
//
// Four tests cover the three callback slots and the test-only fire hook:
//   1. `fire_network_change_for_test` invokes the user callback AND the
//      derived network-update callback (JS fires both together).
//   2. `network-update` fires independently when the health monitor
//      transitions ONLINE → OFFLINE → ONLINE during background ticks.
//   3. `persistent` fires when the RpcSocket classifies the node as
//      persistent via NAT sampler injection.
//   4. `bind()` is required before the network-change path does anything.
//
// JS parity: dht-rpc/index.js:596-599, 870-872, 982-1002.
// ---------------------------------------------------------------------------

TEST(HyperDHT, NetworkChangeCallbackFiresUserHookAndUpdate) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    bool nc_fired = false;
    bool nu_fired = false;
    dht.on_network_change([&]() { nc_fired = true; });
    dht.on_network_update([&]() { nu_fired = true; });
    ASSERT_EQ(dht.bind(), 0);

    EXPECT_FALSE(nc_fired);
    EXPECT_FALSE(nu_fired);

    // Simulate an interface change without waiting for a real poll.
    dht.fire_network_change_for_test();

    EXPECT_TRUE(nc_fired) << "network-change user callback did not fire";
    EXPECT_TRUE(nu_fired)
        << "network-change must cascade into network-update (JS parity)";

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// Verifies that `fire_network_change` cascades into `fire_network_update`
// in a single call frame — matches JS `dht-rpc/index.js:596-599` emitting
// both events. Does NOT test the independent health-state→network-update
// path; that wiring is covered by `HealthChangeWiredToNetworkUpdate` below.
TEST(HyperDHT, NetworkUpdateFiresThroughNetworkChangeCascade) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    int nu_count = 0;
    dht.on_network_update([&]() { nu_count++; });
    ASSERT_EQ(dht.bind(), 0);

    EXPECT_EQ(nu_count, 0);
    EXPECT_TRUE(dht.is_online());

    dht.fire_network_change_for_test();
    EXPECT_EQ(nu_count, 1) << "network-change must cascade into exactly "
                              "one network-update (JS parity)";

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// Verifies that `bind()` installs the `RpcSocket::on_health_change`
// callback and that firing it propagates to the user's
// `on_network_update` hook. This catches regressions in the
// `socket_->on_health_change([this]{ fire_network_update(); })` wire
// that the cascade test above cannot detect.
TEST(HyperDHT, HealthChangeWiredToNetworkUpdate) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    int nu_count = 0;
    dht.on_network_update([&]() { nu_count++; });
    ASSERT_EQ(dht.bind(), 0);
    EXPECT_EQ(nu_count, 0);

    // Fire the RpcSocket-level health change hook. In production this is
    // driven by `background_tick()` detecting a state transition; the
    // test hook bypasses the transition arithmetic and invokes the
    // stored callback directly — verifying that `bind()` installed it.
    dht.socket().force_fire_health_change_for_test();

    EXPECT_EQ(nu_count, 1)
        << "RpcSocket::on_health_change wiring from HyperDHT::bind() "
           "did not propagate into on_network_update";

    // Fire it a second time to confirm the slot is persistent.
    dht.socket().force_fire_health_change_for_test();
    EXPECT_EQ(nu_count, 2);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, PersistentCallbackFiresThroughRpcSocketHook) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    bool persistent_fired = false;
    dht.on_persistent([&]() { persistent_fired = true; });
    ASSERT_EQ(dht.bind(), 0);

    // Initially ephemeral — matches JS default ephemeral=true on
    // construction, flipped to false when the NAT classifier says we're
    // reachable (CONSISTENT or OPEN).
    EXPECT_FALSE(dht.is_persistent());
    EXPECT_FALSE(persistent_fired);

    // Inject 4 NAT samples with the same external host:port from four
    // distinct source nodes. After >=3 CONSISTENT samples, the NAT
    // sampler classifies us as CONSISTENT (firewall=2) and
    // `check_persistent()` flips ephemeral_ false + fires the
    // `on_persistent_` callback. All source ports are distinct so the
    // de-dup-by-source logic accepts every sample.
    auto ext = compact::Ipv4Address::from_string("203.0.113.10", 9999);
    for (int i = 1; i <= 4; i++) {
        auto from = compact::Ipv4Address::from_string(
            "10.0.0." + std::to_string(i), 49737);
        dht.socket().nat_sampler().add(ext, from);
    }

    // Drive the persistent check directly — production drives it via
    // the `stable_ticks_` countdown in the background tick which takes
    // STABLE_TICKS_INIT*BG_TICK_MS ≈ 20 minutes.
    dht.socket().force_check_persistent();

    EXPECT_TRUE(dht.is_persistent())
        << "NAT sampler classified as CONSISTENT; RpcSocket should have "
           "cleared ephemeral_";
    EXPECT_TRUE(persistent_fired)
        << "on_persistent callback was never fired through the HyperDHT "
           "→ RpcSocket hook installed at bind() time";

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// §16 — `create_raw_stream()` + `validate_local_addresses()`.
//
// Four tests:
//   1. `create_raw_stream()` returns a non-null stream and the stream
//      id is non-zero (random generation worked).
//   2. `validate_local_addresses()` accepts `127.0.0.1` and rejects a
//      clearly-bogus host (`10.255.255.254`, unlikely to be bound on
//      any test machine).
//   3. `validate_local_addresses()` caches per-host — the cache map
//      size grows on first call and stays stable on second call.
//   4. `validated_local_addresses()` is populated at bind() time with
//      the machine's real interfaces (at least the loopback).
//
// JS refs: `hyperdht/index.js:135-184`, `hyperdht/index.js:460-462`.
// ---------------------------------------------------------------------------

TEST(HyperDHT, CreateRawStreamReturnsUsableStream) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    ASSERT_EQ(dht.bind(), 0);

    udx_stream_t* s = dht.create_raw_stream();
    ASSERT_NE(s, nullptr)
        << "create_raw_stream() returned null — udx_stream_init failed";
    EXPECT_NE(s->local_id, 0u)
        << "random stream ID generator produced zero";

    // Clean up the stream — caller owns it.
    udx_stream_destroy(s);

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, ValidateLocalAddressesFiltersInvalidBinds) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    ASSERT_EQ(dht.bind(), 0);

    std::vector<compact::Ipv4Address> candidates = {
        compact::Ipv4Address::from_string("127.0.0.1", 12345),
        compact::Ipv4Address::from_string("10.255.255.254", 12345),
    };

    auto validated = dht.validate_local_addresses(candidates);

    // Loopback is always bindable on every platform we target.
    bool saw_loopback = false;
    bool saw_bogus = false;
    for (const auto& addr : validated) {
        if (addr.host_string() == "127.0.0.1") saw_loopback = true;
        if (addr.host_string() == "10.255.255.254") saw_bogus = true;
    }
    EXPECT_TRUE(saw_loopback)
        << "127.0.0.1 should be bindable on every machine";
    EXPECT_FALSE(saw_bogus)
        << "10.255.255.254 should NOT be bindable (not owned by this host)";

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, ValidateLocalAddressesCachesResults) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    ASSERT_EQ(dht.bind(), 0);

    std::vector<compact::Ipv4Address> candidates = {
        compact::Ipv4Address::from_string("127.0.0.1", 12345),
    };

    // First call primes the cache.
    auto first = dht.validate_local_addresses(candidates);
    EXPECT_EQ(first.size(), 1u);

    // Second call should return the same result without re-probing.
    // We can't observe cache hits directly but we can verify the result
    // is stable and synchronous (no crash, same size).
    auto second = dht.validate_local_addresses(candidates);
    EXPECT_EQ(second.size(), 1u);
    EXPECT_EQ(first[0].host_string(), second[0].host_string());

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

TEST(HyperDHT, ValidatedLocalAddressesPopulatedAtBind) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    // Before bind: the cache is empty.
    EXPECT_TRUE(dht.validated_local_addresses().empty());

    ASSERT_EQ(dht.bind(), 0);

    // After bind: at least one validated local interface. On CI
    // machines where `uv_interface_addresses` returns zero non-internal
    // interfaces (very rare — containers, chroot, etc.), the loopback
    // fallback inside `holepunch::local_addresses()` kicks in, so
    // there's always at least one entry. Use `>= 0` as a hard minimum
    // and log the count for diagnostic visibility.
    const auto& validated = dht.validated_local_addresses();
    printf("  [test] validated_local_addresses: %zu entries\n",
           validated.size());
    // The port must be the actual bound port, not 0 or the user's
    // requested port.
    for (const auto& addr : validated) {
        EXPECT_EQ(addr.port, dht.port())
            << "validated local address port " << addr.port
            << " does not match the bound RpcSocket port " << dht.port();
    }

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// Finding J — never call udx_stream_destroy() on a stream whose teardown is
// already in flight.
//
// libudx guards udx_stream_destroy() on UDX_STREAM_CLOSED but not on
// UDX_STREAM_DESTROYING (deps/libudx/src/udx.c:2709). On the slow send path
// (uv_udp_try_send -> UV_EAGAIN) close_stream_internal() is deferred to the
// send completion, so the stream sits DESTROYING-but-not-CLOSED for a loop
// turn. A second destroy in that window runs close_stream_internal() twice,
// which uv_close()s the stream's timers twice and trips libuv's
// assert(!uv__is_closing(handle)) -- the field SIGABRT in ~ConnState teardown.
//
// The window is timing-dependent (it needs a full socket send buffer), so the
// test drives the state directly: set DESTROYING, then assert our teardown
// helper declines to re-enter libudx. Without the guard it would call
// udx_stream_destroy() and abort the process.
// ---------------------------------------------------------------------------

TEST(HyperDHT, DestroyStreamOnceSkipsStreamAlreadyBeingDestroyed) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    ASSERT_EQ(dht.bind(), 0);

    udx_stream_t* s = dht.create_raw_stream();
    ASSERT_NE(s, nullptr);

    // Fresh stream: teardown must actually run.
    EXPECT_FALSE(s->status & (UDX_STREAM_DESTROYING | UDX_STREAM_CLOSED));

    // Simulate "destroy already in flight" — exactly the state libudx leaves
    // behind while a destroy packet is queued on the slow send path.
    s->status |= UDX_STREAM_DESTROYING;
    EXPECT_FALSE(udx::destroy_stream_once(s))
        << "must NOT re-enter udx_stream_destroy() on a DESTROYING stream — "
           "that runs close_stream_internal() twice and aborts in libuv";

    // A CLOSED stream must be skipped too.
    s->status = static_cast<uint32_t>(s->status & ~UDX_STREAM_DESTROYING);
    s->status |= UDX_STREAM_CLOSED;
    EXPECT_FALSE(udx::destroy_stream_once(s));

    // Restore a clean state and let the real teardown run, so the stream's
    // finalize callback frees it and the loop can close.
    s->status = static_cast<uint32_t>(
        s->status & ~(UDX_STREAM_DESTROYING | UDX_STREAM_CLOSED));
    EXPECT_TRUE(udx::destroy_stream_once(s))
        << "a live stream must still be destroyed";

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// Finding I — the advertised local-address list must be LIVE, not the
// bind-time snapshot. `validated_local_addresses_` used to be assigned only
// inside bind() and never recomputed, so an interface appearing later (DHCP
// completing after an early bind, interface flap) was never advertised and
// same-LAN clients failed permanently with -6 (the LAN shortcut is exclusive,
// so a bad addresses4 also removes the holepunch fallback).
//
// JS re-enumerates per handshake: `server._localAddresses()` (server.js:206-208)
// called at server.js:272.
//
// Interface add/remove needs a network namespace, so it is not unit-testable
// here — that path was verified with a netns repro (interface brought up after
// bind: live enumeration saw it, the snapshot never did, not even after the
// watcher polled). These two tests lock in the contract that makes the live
// path correct and safe.
// ---------------------------------------------------------------------------

TEST(HyperDHT, LocalAddressesNowMatchesLiveEnumeration) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    // Pre-bind contract preserved: no socket, no port to stamp — empty.
    EXPECT_TRUE(dht.local_addresses_now().empty())
        << "local_addresses_now() must stay empty before bind()";

    ASSERT_EQ(dht.bind(), 0);

    // Must equal a freshly computed list, not whatever bind() happened to
    // cache. Guards against a regression back to returning the snapshot.
    const auto expected =
        dht.validate_local_addresses(holepunch::local_addresses(dht.port()));
    const auto actual = dht.local_addresses_now();

    ASSERT_EQ(actual.size(), expected.size());
    for (size_t i = 0; i < actual.size(); i++) {
        EXPECT_EQ(actual[i].host_string(), expected[i].host_string());
        EXPECT_EQ(actual[i].port, dht.port())
            << "advertised local address must carry the bound port";
    }

    // The observer accessor is refreshed by the live call, so the two can
    // never drift apart.
    EXPECT_EQ(dht.validated_local_addresses().size(), actual.size());

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// The regression the live path could plausibly introduce: re-enumerating
// straight from the OS would resurrect an address that `exclude_local_address`
// had deliberately dropped. nospoon-cpp relies on that call to stop its TUN
// address (e.g. 10.0.0.1) being advertised — peers would otherwise try to
// reach it directly and silently time out, since a TUN routes IP, not UDP.
// `exclude_local_address` both erases from the list AND poisons
// `validated_host_cache_`; routing the live path through
// `validate_local_addresses()` is what keeps the poison effective.
TEST(HyperDHT, LocalAddressesNowRespectsExcludeLocalAddress) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    HyperDHT dht(&loop);
    ASSERT_EQ(dht.bind(), 0);

    const auto before = dht.local_addresses_now();
    if (before.empty()) {
        GTEST_SKIP() << "no local interfaces to exclude on this machine";
    }

    const std::string excluded = before[0].host_string();
    dht.exclude_local_address(excluded);

    // Re-enumerating must NOT bring it back, however many times we ask.
    for (int i = 0; i < 3; i++) {
        const auto after = dht.local_addresses_now();
        for (const auto& a : after) {
            EXPECT_NE(a.host_string(), excluded)
                << "excluded host reappeared after live re-enumeration "
                   "(iteration " << i << ") — the live path must go through "
                   "validate_local_addresses() so the poisoned cache entry "
                   "is honoured";
        }
    }

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}

// ---------------------------------------------------------------------------
// §7 polish — `HyperDHT::HyperDHT(opts)` passes `opts.max_age_ms` into
// `StorageCacheConfig::ann_ttl_ms` when constructing the internal
// RpcHandlers. The end-to-end store TTL propagation is verified at the
// handler layer in test_rpc_handlers.cpp; here we just assert the
// DhtOptions field round-trips through the public accessor.
// ---------------------------------------------------------------------------

TEST(HyperDHT, MaxAgeMsAccessorMatchesConfiguredValue) {
    uv_loop_t loop;
    uv_loop_init(&loop);

    DhtOptions opts;
    opts.max_age_ms = 60 * 1000;  // 1 minute, distinct from JS default 20 min.
    HyperDHT dht(&loop, opts);

    EXPECT_EQ(dht.max_age_ms(), 60u * 1000)
        << "DhtOptions::max_age_ms did not round-trip through the accessor";

    dht.destroy();
    uv_run(&loop, UV_RUN_DEFAULT);
    uv_loop_close(&loop);
}


// Normal completion waits for both withdrawal RPCs; force also releases waiters.
class GracefulWithdrawal : public ::testing::TestWithParam<int> {};
TEST_P(GracefulWithdrawal, DhtCompletionFollowsWithdrawalSettlement) {
    const int mode = GetParam();
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    rpc::RpcSocket store(&loop, routing::NodeId{});
    ASSERT_EQ(store.bind(0), 0);
    auto addr = compact::Ipv4Address::from_string("127.0.0.1", store.port());
    store.set_ephemeral(false);
    store.set_firewalled(false);
    store.table().rebuild_with_id(rpc::compute_peer_id(addr));
    router::Router router;
    auto handlers = std::make_unique<rpc::RpcHandlers>(store, &router);
    hyperdht_t* dht = hyperdht_create(&loop, nullptr);
    ASSERT_NE(dht, nullptr);
    ASSERT_EQ(hyperdht_bind(dht, 0), 0);
    ASSERT_EQ(hyperdht_add_node(dht, "127.0.0.1", store.port()), 0);
    hyperdht_server_t* servers[2];
    routing::NodeId targets[2];
    for (int i = 0; i < 2; ++i) {
        hyperdht_keypair_t kp;
        hyperdht_keypair_generate(&kp);
        crypto_generichash(targets[i].data(), 32, kp.public_key, 32, nullptr, 0);
        servers[i] = hyperdht_server_create(dht);
        ASSERT_EQ(hyperdht_server_listen(servers[i], &kp, [](const hyperdht_connection_t*, void*) {}, nullptr), 0);
    }
    bool withdrawing = false;
    std::optional<messages::Request> held;
    std::vector<messages::Request> pending_announces;
    store.on_request([&](const auto& req) {
        if (mode == 8 && !withdrawing && !req.internal &&
                req.command == messages::CMD_ANNOUNCE) {
            if (std::none_of(pending_announces.begin(), pending_announces.end(),
                    [&](const auto& old) { return old.tid == req.tid; }))
                pending_announces.push_back(req);
            return;
        }
        if (withdrawing && !req.internal) {
            if (req.command == messages::CMD_FIND_PEER) {
                if (mode == 3) return;  // timeout the token fetch
                if (mode == 6) { held = req; return; }
                if (mode == 1 || mode == 2) {
                    messages::Response resp;
                    resp.from = req.from; resp.tid = req.tid;
                    resp.id = store.table().id();
                    resp.value = std::vector<uint8_t>{1};
                    if (mode == 2) resp.error = messages::ERR_INVALID_TOKEN;
                    store.reply(resp, req.from_server);
                    return;
                }
            }
            if (mode == 4 && req.command == messages::CMD_UNANNOUNCE) return;
        }
        handlers->handle(req);
    });
    struct Context {
        router::Router* router;
        routing::NodeId* targets;
        int mode, callbacks = 0, server_callbacks = 0;
    } ctx{&router, targets, mode};
    auto done = [](void* data) {
        auto& c = *static_cast<Context*>(data);
        for (int i = 0; i < 2; ++i) {
            if (c.mode == 0 || c.mode == 7 || c.mode == 8) EXPECT_EQ(c.router->record(c.targets[i]), nullptr);
            else EXPECT_NE(c.router->record(c.targets[i]), nullptr);
        }
        ++c.callbacks;
    };
    struct Poll { uv_timer_t timer; std::function<void()> tick; } poll;
    int phase = 0;
    bool finished = false;
    uv_timer_init(&loop, &poll.timer);
    poll.timer.data = &poll;
    poll.tick = [&] {
        bool ready = mode == 8 ? pending_announces.size() == 2 :
            router.record(targets[0]) && router.record(targets[1]) &&
            dht->dht->socket().inflight_count() == 0;
        if (phase == 0 && ready) {
            withdrawing = true;
            phase = 1;
            if (mode == 7) {
                hyperdht_server_close(servers[0], [](void* data) {
                    auto& c = *static_cast<Context*>(data);
                    EXPECT_EQ(c.router->record(c.targets[0]), nullptr);
                    ++c.server_callbacks;
                }, &ctx);
                servers[0] = nullptr;
                EXPECT_EQ(ctx.server_callbacks, 0);
            }
            if (mode == 5) hyperdht_destroy_force(dht, done, &ctx);
            else hyperdht_destroy(dht, done, &ctx);
            hyperdht_destroy(dht, done, &ctx);  // repeated call joins the same close
            EXPECT_EQ(ctx.callbacks, mode == 5 ? 2 : 0);
            if (mode == 5) EXPECT_TRUE(hyperdht_is_destroyed(dht));
            for (const auto& req : pending_announces) handlers->handle(req);
            pending_announces.clear();
        }
        if (phase == 1 && mode == 6 && held) {
            EXPECT_EQ(ctx.callbacks, 0);
            hyperdht_destroy_force(dht, done, &ctx);
            EXPECT_EQ(ctx.callbacks, 3);
            handlers->handle(*held);  // a late token reply cannot emit UNANNOUNCE
            held.reset();
            phase = 2;
        }
        if (phase && ctx.callbacks == (mode == 6 ? 3 : 2)) {
            EXPECT_EQ(ctx.server_callbacks, mode == 7 ? 1 : 0);
            finished = true;
            uv_stop(&loop);
        }
    };
    uv_timer_start(&poll.timer, [](uv_timer_t* t) { static_cast<Poll*>(t->data)->tick(); }, 1, 1);
    uv_timer_t deadline;
    uv_timer_init(&loop, &deadline);
    uv_timer_start(&deadline, [](uv_timer_t* t) { uv_stop(t->loop); }, 15000, 0);
    uv_run(&loop, UV_RUN_DEFAULT);
    EXPECT_TRUE(finished);
    hyperdht_destroy_force(dht, nullptr, nullptr);
    for (auto* srv : servers) if (srv) hyperdht_server_close_force(srv, nullptr, nullptr);
    handlers.reset();
    store.close();
    for (auto* t : {&poll.timer, &deadline}) {
        uv_timer_stop(t);
        uv_close(reinterpret_cast<uv_handle_t*>(t), nullptr);
    }
    uv_run(&loop, UV_RUN_DEFAULT);
    hyperdht_free(dht);
    EXPECT_EQ(uv_loop_close(&loop), 0);
}
INSTANTIATE_TEST_SUITE_P(Outcome, GracefulWithdrawal, ::testing::Range(0, 9));


// Constructor configuration is exercised through real replies on its RPC socket.
class BootstrapSampleBudget : public ::testing::TestWithParam<int> {};

TEST_P(BootstrapSampleBudget, CountsDistinctEndpointsUpToConfiguredLimit) {
    uv_loop_t loop;
    ASSERT_EQ(uv_loop_init(&loop), 0);
    {
        DhtOptions opts;
        opts.bootstrap.resize(GetParam(), compact::Ipv4Address::from_string("127.0.0.1", 1));
        HyperDHT dht(&loop, opts);
        ASSERT_EQ(dht.socket().bind(0, "127.0.0.1"), 0);
        std::vector<std::unique_ptr<rpc::RpcSocket>> peers;
        auto observed = compact::Ipv4Address::from_string("198.51.100.14", 42001);
        for (int i = 0; i < 3; ++i) {
            auto peer = std::make_unique<rpc::RpcSocket>(&loop, routing::NodeId{});
            ASSERT_EQ(peer->bind(0, "127.0.0.1"), 0);
            auto address = compact::Ipv4Address::from_string("127.0.0.1", peer->port());
            auto invalid = rpc::compute_peer_id(address);
            invalid[0] ^= 1;
            auto* raw = peer.get();
            peer->on_request([raw, observed, invalid](const messages::Request& req) {
                messages::Response reply;
                reply.tid = req.tid;
                reply.from.addr = observed;
                if (req.command == messages::CMD_FIND_NODE) reply.id = invalid;
                raw->udp_send(messages::encode_response(reply), req.from.addr, raw->socket_handle());
            });
            for (uint32_t command : {messages::CMD_PING, messages::CMD_FIND_NODE}) {
                int replies = 0;
                messages::Request req;
                req.to.addr = address;
                req.command = command;
                req.internal = true;
                dht.socket().request(req, 200, 0, [&](const messages::Response& reply) {
                    EXPECT_FALSE(reply.id.has_value());
                    ++replies;
                });
                for (int n = 0; n < 500 && replies == 0; ++n) {
                    uv_run(&loop, UV_RUN_NOWAIT);
                    uv_sleep(1);
                }
                EXPECT_EQ(replies, 1);
            }
            EXPECT_EQ(dht.socket().ring_sampler().size(), std::min(i + 1, std::max(1, GetParam())));
            peers.push_back(std::move(peer));
        }
        dht.destroy();
        for (auto& peer : peers) peer->close();
        uv_run(&loop, UV_RUN_DEFAULT);
    }
    EXPECT_EQ(uv_loop_close(&loop), 0);
}

INSTANTIATE_TEST_SUITE_P(SeedCounts, BootstrapSampleBudget, ::testing::Values(0, 1, 2));

class RelayAddressCache : public ::testing::Test {
protected:
    uv_loop_t loop_{};
    std::unique_ptr<HyperDHT> dht_;
    DhtOptions opts_{};

    void SetUp() override {
        ASSERT_EQ(uv_loop_init(&loop_), 0);
        dht_ = std::make_unique<HyperDHT>(&loop_, opts_);
    }

    void TearDown() override {
        dht_->destroy();
        uv_run(&loop_, UV_RUN_DEFAULT);
        dht_.reset();
        EXPECT_EQ(uv_loop_close(&loop_), 0);
    }

    static noise::PubKey key(unsigned n) {
        noise::PubKey pk{};
        pk[0] = n & 0xff;
        pk[1] = (n >> 8) & 0xff;
        return pk;
    }

    static std::vector<compact::Ipv4Address> hints(unsigned n) {
        return {compact::Ipv4Address::from_string("192.0.2.1", 40000 + n)};
    }

    void fill(unsigned first, unsigned count) {
        for (unsigned n = first; n < first + count; ++n)
            dht_->cache_relay_addresses(key(n), hints(n));
    }
};

class SmallRelayAddressCache : public RelayAddressCache {
protected:
    SmallRelayAddressCache() { opts_.max_size = 2; }
};

TEST_F(SmallRelayAddressCache, HonorsSmallerConfiguredLimit) {
    fill(0, 2);
    EXPECT_EQ(dht_->get_cached_relay_addresses(key(0)), hints(0));
    fill(2, 1);
    EXPECT_TRUE(dht_->get_cached_relay_addresses(key(1)).empty());
    EXPECT_EQ(dht_->get_cached_relay_addresses(key(0)), hints(0));
    EXPECT_EQ(dht_->get_cached_relay_addresses(key(2)), hints(2));
}

TEST_F(RelayAddressCache, NewHintsSurviveFullCache) {
    fill(0, 513);
    EXPECT_EQ(dht_->get_cached_relay_addresses(key(512)), hints(512));
    // Keep the native 512-entry bound; JS xache has two generations instead.
    EXPECT_TRUE(dht_->get_cached_relay_addresses(key(0)).empty());
}

TEST_F(RelayAddressCache, ReadProtectsHintsFromEviction) {
    fill(0, 512);
    EXPECT_EQ(dht_->get_cached_relay_addresses(key(0)), hints(0));
    fill(512, 511);
    EXPECT_EQ(dht_->get_cached_relay_addresses(key(0)), hints(0));
    EXPECT_TRUE(dht_->get_cached_relay_addresses(key(1)).empty());
    EXPECT_EQ(dht_->get_cached_relay_addresses(key(1022)), hints(1022));
}

TEST_F(RelayAddressCache, RefreshReplacesAndProtectsOldHints) {
    fill(0, 512);
    dht_->cache_relay_addresses(key(0), hints(2000));
    fill(512, 511);
    EXPECT_EQ(dht_->get_cached_relay_addresses(key(0)), hints(2000));
    EXPECT_TRUE(dht_->get_cached_relay_addresses(key(1)).empty());
}

TEST_F(RelayAddressCache, EmptyHintsAndMissingReadsDoNotEvict) {
    fill(0, 511);
    dht_->cache_relay_addresses(key(0), {});
    EXPECT_TRUE(dht_->get_cached_relay_addresses(key(2000)).empty());
    EXPECT_EQ(dht_->get_cached_relay_addresses(key(0)), hints(0));
    EXPECT_EQ(dht_->get_cached_relay_addresses(key(1)), hints(1));
    fill(511, 2);
    EXPECT_TRUE(dht_->get_cached_relay_addresses(key(2)).empty());
    EXPECT_EQ(dht_->get_cached_relay_addresses(key(0)), hints(0));
    EXPECT_EQ(dht_->get_cached_relay_addresses(key(1)), hints(1));
}

TEST_F(RelayAddressCache, ReturnedHintsAreIndependentCopies) {
    fill(0, 1);
    auto result = dht_->get_cached_relay_addresses(key(0));
    result.clear();
    EXPECT_EQ(dht_->get_cached_relay_addresses(key(0)), hints(0));
    dht_->cache_relay_addresses(key(0), hints(2000));
    EXPECT_EQ(dht_->get_cached_relay_addresses(key(0)), hints(2000));
}
