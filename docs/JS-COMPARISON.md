# API Comparison: C++ vs JavaScript HyperDHT

This document maps between the JS HyperDHT API and our C/C++ equivalents.

## Creating an Instance

**JavaScript:**
```js
const dht = new HyperDHT()
await dht.ready()
```

**C++:**
```cpp
hyperdht::DhtOptions opts;
opts.bootstrap = hyperdht::HyperDHT::default_bootstrap_nodes();
hyperdht::HyperDHT dht(&loop, opts);
dht.bind();
```

**C:**
```c
hyperdht_opts_t opts;
hyperdht_opts_default(&opts);
opts.use_public_bootstrap = 1;
hyperdht_t* dht = hyperdht_create(&loop, &opts);
hyperdht_bind(dht, 0);
```

## Connecting to a Peer

**JavaScript:**
```js
const socket = dht.connect(remotePublicKey)
socket.on('open', () => {
    socket.write('hello')
})
```

**C++:**
```cpp
dht.connect(remote_pk, [](int err, const ConnectResult& result) {
    // result.tx_key, result.rx_key for encrypted stream
});
```

**C:**
```c
hyperdht_connect(dht, remote_pk, on_connect, userdata);
```

## Creating a Server

**JavaScript:**
```js
const server = dht.createServer()
server.on('connection', (socket) => {
    socket.on('data', (buf) => console.log(buf))
})
await server.listen(keyPair)
```

**C++:**
```cpp
auto* srv = dht.create_server();
srv->listen(keypair, [](const server::ConnectionInfo& info) {
    // info.remote_public_key, info.tx_key, etc.
});
```

**C:**
```c
hyperdht_server_t* srv = hyperdht_server_create(dht);
hyperdht_server_listen(srv, &kp, on_connection, userdata);
```

## Firewall

**JavaScript:**
```js
const server = dht.createServer({
    firewall(remotePublicKey, remoteHandshakePayload) {
        return false  // false = accept
    }
})
```

**C++:**
```cpp
srv->set_firewall([](const auto& pk, const auto& payload, const auto& addr) {
    return false;  // false = accept, true = reject
});
```

**C:**
```c
int my_firewall(const uint8_t pk[32], const char* host, uint16_t port, void* ud) {
    return 0;  // 0 = accept, non-zero = reject
}
hyperdht_server_set_firewall(srv, my_firewall, userdata);
```

## Immutable Storage

**JavaScript:**
```js
// Put
const { hash } = await dht.immutablePut(Buffer.from('hello'))

// Get
const result = await dht.immutableGet(hash)
console.log(result.value.toString())  // 'hello'
```

**C++:**
```cpp
// Put
dht_ops::immutable_put(socket, value, [](const auto&) { /* done */ });

// Get
dht_ops::immutable_get(socket, hash,
    [](const std::vector<uint8_t>& val) { /* got it */ },
    [](const auto&) { /* done */ });
```

**C:**
```c
// Put
hyperdht_immutable_put(dht, value, len, on_done, userdata);

// Get
hyperdht_immutable_get(dht, hash, on_value, on_done, userdata);
```

## Mutable Storage

**JavaScript:**
```js
// Put
const keyPair = HyperDHT.keyPair()
await dht.mutablePut(keyPair, Buffer.from('hello'), { seq: 1 })

// Get
const result = await dht.mutableGet(keyPair.publicKey)
console.log(result.value.toString(), result.seq)
```

**C++:**
```cpp
// Put
dht_ops::mutable_put(socket, keypair, value, seq, [](const auto&) {});

// Get
dht_ops::mutable_get(socket, public_key, min_seq,
    [](const dht_ops::MutableResult& r) { /* r.value, r.seq */ },
    [](const auto&) {});
```

**C:**
```c
// Put
hyperdht_mutable_put(dht, &kp, value, len, seq, on_done, userdata);

// Get
hyperdht_mutable_get(dht, public_key, min_seq, on_mutable, on_done, userdata);
```

## Keypair Generation

**JavaScript:**
```js
const keyPair = HyperDHT.keyPair()           // random
const keyPair = HyperDHT.keyPair(seed)       // from 32-byte seed
```

**C++:**
```cpp
auto kp = noise::generate_keypair();          // random
auto kp = noise::generate_keypair(seed);      // from seed
```

**C:**
```c
hyperdht_keypair_t kp;
hyperdht_keypair_generate(&kp);              // random
hyperdht_keypair_from_seed(&kp, seed);       // from seed
```

## Cleanup / Destroy

**JavaScript:**
```js
await dht.destroy()
```

**C++:**
```cpp
dht.destroy();
uv_run(&loop, UV_RUN_DEFAULT);  // drain callbacks
```

**C:**
```c
hyperdht_destroy(dht, NULL, NULL);
uv_run(&loop, UV_RUN_DEFAULT);
hyperdht_free(dht);
```

## Key Differences

| Aspect | JavaScript | C/C++ |
|--------|-----------|-------|
| Async model | `async/await` + event emitters | Callbacks + `uv_run()` event loop |
| Memory | Garbage collected | Destroy and drain the loop before releasing C++ ownership or freeing the C handle |
| Streams | `socket.write()` / `socket.on('data')` | Encrypted stream classes in C++ and opaque encrypted stream handles in C |
| Error handling | Exceptions + error events | Return codes (0 = success, negative = error) |
| Thread safety | Single-threaded (Node.js) | Single-threaded (libuv) — same model |
| Protomux | Built-in channel multiplexing | Available but separate (`protomux.hpp`) |

## Stream and query API differences

- C++ connect and listen can return transport information for constructing a
  `SecretStreamDuplex`. C offers `hyperdht_stream_open` and
  `hyperdht_connect_and_open_stream`. Both surfaces use callbacks.
  See the [C++ API](CPP-API.md) and [C API](C-API.md).
- JS lookup and findPeer return async iterators. Native queries use reply and
  completion callbacks. Destroying a C++ query stops iteration through replies.
