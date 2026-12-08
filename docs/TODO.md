# HyperDHT worklist

Reviewed 2026-12-08 against `main` at `899756f`. The reference for the
comparisons below is JavaScript HyperDHT 6.29.1. The
[previous worklist](https://github.com/jjacke13/hyperdht-cpp/blob/899756f1deddba72328ceaf072b3bf7c52c3659b/docs/TODO.md)
keeps the original finding IDs, field logs, and decisions.

## Open parity work

- **Connection readiness and backpressure.** Native SecretStream connection
  readiness waits for both the remote header and the local header write
  acknowledgement. Review the first-write timing against JS. C and C++
  expose explicit read pause/resume. Automatic read backpressure and
  Protomux's overflow policy are separate work.
- **NAT and relay timing.** Compare the full JS two-pass bootstrap and
  `testNat` sequence, the announcer's 100-round update cadence, and remaining
  pool sampling selection across campaigns. The current Round 1 path waits
  for sampling, four observations, or a bounded timeout. Historical Finding K
  needs a fresh trace if the provisional classification still causes trouble.
- **Holepunch cleanup and recovery.** Review fresh-socket recovery after a
  NAT mapping change, early cancellation of obsolete round requests, and
  the abort and session-retention differences on the wire. The local veto,
  bounded round retry, and relay fallback already exist.
- **Server LAN selection.** Recheck the JS server-side same-host address
  selection separately from the native client's LAN shortcut and the server's
  support for returning the direct socket to callers.
- **Cache semantics.** Native relay hints use bounded LRU. JS uses two
  eviction generations. Reusable routes already support the cached socket
  paths and linger. Review remaining retry and socket busy/idle semantics
  separately from ordinary reconnect compatibility.
- **Bootstrap input.** Public endpoints are pre-resolved IPv4 addresses.
  The native endpoint options do not implement JS's DNS or `IP@hostname`
  parsing. Bind-time public seeding is opt-in. Some queries on an empty
  routing table and sparse NAT sampling can still use public fallbacks.
- **Lifecycle and API coverage.** Compare suspend/resume rebind and
  receive behavior, health behavior outside the covered transitions,
  and transport lifetime contracts against JS. Review remaining query
  option exposure in the C API and wrappers as needed by callers. The
  public C++ mutable-get convenience API returns the first verified
  result with `latest=false`, but waits for the full walk to finish.
  Mutable puts use the built-in signer. A custom signer is a separate
  API extension.

## Hardening and verification

- Recheck cancellation and forced shutdown under leak detection. The older
  worklist records TD1 (cancelled query allocations) and TD3 (connect/stream
  allocations during forced shutdown). Reproduce on current code before
  attributing either result to a specific path. The earlier UDX drain
  and watcher teardown repair (TD2) shipped in `c18c7a1`.
- Expand fuzz coverage from standalone decoders to request dispatch and
  state transitions. The [August fuzz results](https://github.com/jjacke13/hyperdht-cpp/blob/899756f1deddba72328ceaf072b3bf7c52c3659b/docs/TODO.md#e-hardening--verification-tasks)
  are historical. Run a fresh sanitizer and fuzz pass before drawing
  conclusions about the current revision.
- Continue reviewing native and FFI callback lifetimes and error contracts.
  Include repeated initialization and shutdown and exercise supported
  wrapper build lanes when changing the C API.
- `UdxSocket` still has explicit close semantics. A destructor diagnostic
  for an unclosed socket is a maintenance idea. The bounded RPC RTT cache
  still evicts an arbitrary entry at capacity, which is an eviction-policy
  follow-up.
- Validate sustained load and long-lived streams. Field coverage still to
  extend includes distinct NATs, mobile network changes, relay interruption
  and recovery, and cross-platform and IPv6 roles. Earlier lab runs verified
  migration in specific public and NAT server placements. That leaves
  birthday-punch coverage and migration under other NAT and outage
  conditions. A payload echo alone does not establish which route carried it.
- Track dependency follow-ups in [LIBUV-VERSION.md](LIBUV-VERSION.md) and
  preserve the reviewed pins when validating these paths.

## Accepted or deferred

- Keep bounded native resource policies, including pending handshakes,
  forward entries, and decoder limits. Compare their impact under load
  before changing them for JS parity.
- Keep the current NAT classification behavior as a separate field-hardening
  question. Host diversity, aging stale observations, and persistence
  recovery after a long-term change in NAT behavior need evidence before
  changing policy. The earlier field investigations are in the
  [prior worklist](https://github.com/jjacke13/hyperdht-cpp/blob/899756f1deddba72328ceaf072b3bf7c52c3659b/docs/TODO.md).
- Treat callbacks and explicit lifetime management as native API choices.
  The C destroy callback still precedes completion of the libuv drain.
  See the [C API lifecycle contract](C-API.md).
- Leave the legacy periodic NAT remap investigation parked. The prior
  worklist records smaller maintenance ideas for the pool-socket reply
  helper, DOWN_HINT test timing, and `ServerConnection` ownership.

## Resolved findings that recur in older audits

| Finding | Current source or commit |
|---|---|
| Forward cache lacked TTL/cap, pending handshakes lacked bounds, and network replies needed stricter validation | Security hardening `ea4b222`; see [router](../src/router.cpp), [server](../src/server.cpp), and [RPC](../src/rpc.cpp). |
| Announcements keyed by sender endpoint | `a0fb11c` keys them by verified public key. |
| Server had no `neverPunch` option | `51fd2bd` added native opt-out; the C API and wrappers expose it where documented. |
| Direct connects did not report their socket | `2d9eecd` added socket propagation for the covered direct paths. |
| No wake detection after a sleeping interval | The [RPC background tick](../src/rpc.cpp) compares the clock gap; `53c9bb5` corrected health-event ordering on wake. |
| No relay-to-direct upgrade, or blind relay pairing could not carry data | [Relay upgrade](RELAY-UPGRADE-PORT.md) is implemented; later fixes include `cdfa577` and `899756f`. Isolated interoperability and field path coverage are separate. |
| Missing stream read controls, relay cache, or storage commit errors | `a08cade` adds read pause/resume, `66b078c` updates relay hint recency, and `6bc02b1` propagates storage commit errors. |

## Historical reviews

- [April JS parity inventory at `899756f`](https://github.com/jjacke13/hyperdht-cpp/blob/899756f1deddba72328ceaf072b3bf7c52c3659b/docs/archive/JS-PARITY-GAPS.md)
- [July 8 parity audit at `899756f`](https://github.com/jjacke13/hyperdht-cpp/blob/899756f1deddba72328ceaf072b3bf7c52c3659b/docs/PARITY-AUDIT-2026-07-08.md)
- [July 9 parity sweep and findings at `899756f`](https://github.com/jjacke13/hyperdht-cpp/blob/899756f1deddba72328ceaf072b3bf7c52c3659b/docs/PARITY-SWEEP-2026-07-09.md)
- [July field diagnosis](FIELD-DIAGNOSIS-2026-07-22.md)

The dated reviews preserve what was observed at the time. This worklist is
a source and history review, without fresh security or field validation.
