# hyperdht-cpp

A C++ implementation of [HyperDHT](https://github.com/holepunchto/hyperdht) -- wire-compatible with the JavaScript reference. Connect any device to the [Hyperswarm](https://docs.holepunch.to) P2P network without a Node.js runtime.

## What it does

Two devices on different networks, behind NATs, find each other by public key and establish an encrypted channel. No servers, no port forwarding, no configuration.

- **DHT peer discovery** -- Kademlia routing table, iterative lookups, announcements
- **NAT traversal** -- UDP holepunching with 4 strategies (consistent, random, birthday paradox, blind relay)
- **End-to-end encryption** -- Noise IK handshake (Ed25519) + SecretStream (XChaCha20-Poly1305)
- **Mutable/immutable storage** -- signed key-value records on the DHT
- **C FFI** -- 90-function `extern "C"` API for Python, Go, Rust, Swift, Kotlin
- **Wrappers included** -- Python (`from hyperdht import HyperDHT, KeyPair`), Rust (`hyperdht` + `hyperdht-sys` crates), Kotlin/JNI for Android

## Why C++

The JS HyperDHT requires Node.js (~30MB runtime). This implementation is a single shared library (~1-2MB stripped) that embeds anywhere: mobile apps, embedded devices, system daemons, game engines, or any language with C FFI.

## Status

Wire-compatible with JS `hyperdht@6.29.1`. Live-tested in both directions on the public network.

| | |
|---|---|
| **Tests** | Native unit and live tests, JS interoperability fixtures, and fuzz harnesses |
| **Parity** | Targets JS `hyperdht@6.29.1`. See the [current worklist](docs/TODO.md) for known differences and verification limits. |
| **Languages** | C++ / C / Python / Rust / Kotlin (Swift, Go via the C API) |
| **Platforms** | Linux, macOS, Windows, Android, ESP32 |

## Build

```
nix develop && mkdir -p build && cd build && cmake .. -G Ninja && ninja && ctest -L unit
```

Without Nix, build the pinned libuv **1.51.0** and libsodium **1.0.22**
submodules first, then configure CMake with their `pkg-config` path. Cloning the
submodules alone does not select them automatically. See
[BUILDING.md](docs/BUILDING.md) for Linux/macOS commands, Windows' locked vcpkg
recipe, Docker, linking, and troubleshooting. Docker builds the pinned sources too.

> **libuv 1.51.x required:** libuv 1.52.0/1.52.1 has a UDP regression that can
> stall established libudx connections. The flake and native CI pin 1.51.0
> independently of the system's libuv. Background and re-check checklist:
> [docs/LIBUV-VERSION.md](docs/LIBUV-VERSION.md).

## Documentation

| | |
|---|---|
| [Build instructions](docs/BUILDING.md) | Linux, macOS, Windows, Docker, Nix — deps, compile, link, troubleshoot |
| [C API reference](docs/C-API.md) | Opaque handles and callback-based async |
| [C++ API reference](docs/CPP-API.md) | RAII wrappers, error codes, single-threaded event loop |
| [Rust wrapper](docs/BUILDING-RUST.md) | `hyperdht-sys` (bindgen) + safe `hyperdht` crate, async/await API |
| [Python examples](examples/python/) | Server, client, 22 wrapper tests |
| [ESP32 guide](examples/esp32/) | Build, flash, run HyperDHT on ESP32-S3 (echo server + client) |
| [Android example](examples/android/) | Kotlin/JNI wrapper with echo test app |
| [Wire protocol spec](PROTOCOL.md) | Reverse-engineered from JS, 12 sections |
| [JS name mapping](docs/JS-MAPPING.md) | Side-by-side: `createServer` -> `create_server` -> `hyperdht_server_create` |
| [Worklist](docs/TODO.md) | Open parity and hardening work, with links to earlier audits |

## Bootstrap nodes

The public HyperDHT endpoints match JS 6.29.1. The native library stores
their IPv4 addresses in [`default_bootstrap_nodes()`](src/dht.cpp).

```
node1.hyperdht.org:49737
node2.hyperdht.org:49737
node3.hyperdht.org:49737
```

Opt in to public seeds at bind time with
`opts.bootstrap = HyperDHT::default_bootstrap_nodes()` in C++
or `use_public_bootstrap = 1` in C. An empty bind-time seed list still
allows some later queries and sparse NAT sampling to use public fallbacks.

## Contributing

[docs/TODO.md](docs/TODO.md) is the single source of truth for outstanding work — open JS-parity findings, hardening tasks and field diagnoses, each with the JS `file:line` it diverges from. Every network-behaviour change must be live-tested against a JS peer before landing.

## License

[LGPL-3.0](LICENSE) -- library changes must be shared; downstream apps can use any license.
