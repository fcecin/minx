# Architecture Decision Records (ADRs)

## ADR-001: Keep vendored `include/cppsiphash/siphash.hpp` unmodified (WONTFIX)

- **Status:** Accepted
- **Context:** Static audits flag `include/cppsiphash/siphash.hpp` for theoretical C++ strict-aliasing (union `k_char`/`k_uint64` type-punning) and unaligned `uint64_t*` dereferences on arbitrary input pointers.
- **Decision:** Keep the vendored third-party `siphash.hpp` untouched (WONTFIX).
- **Rationale:**
  - `minx` assumes little-endian x86-64 / ARM64 hosts throughout.
  - `siphash.hpp` is battle-tested vendored crypto/hash code with zero observed miscompilations or failures on supported targets.
  - Rewriting vendored hash code solely for compiler-lawyer UB introduces divergence and regression risk for no practical benefit.

## ADR-002: `Minx::updatePoWSpendCache` resets on backward clock steps (WONTFIX)

- **Status:** Accepted
- **Context:** In `src/minx.cpp`, `Minx::updatePoWSpendCacheInternal()` clears `spend_` and resets `spendBaseTime_` when `target_base_time < spendBaseTime_` (i.e. if wall-clock time steps backward across a `spendSlotSize` boundary, default 1 hour). A backward step of at least one slot would drop recently recorded spent PoWs, allowing replay of those solutions within that slot.
- **Decision:** Keep the reset behavior rather than refusing to move `spendBaseTime_` backward (WONTFIX).
- **Rationale:**
  - Clamping `spendBaseTime_` so it never moves backward introduces a much worse production failure mode: if a host boots with a misconfigured future RTC clock and NTP later corrects it back to real time, refusing to move `spendBaseTime_` backward permanently rejects all valid PoW solutions until wall clock catches up to the bogus future timestamp.
  - Normal NTP operation slews clock frequency smoothly rather than jumping backward across a full `spendSlotSize` (1 hour).
  - Test suites (`tests/pow_cache.cpp`) construct `Minx` (which initializes from real wall clock) and then drive `updatePoWSpendCache(epochSecs)` with synthetic small timestamps to test sliding windows and crash-replay scenarios.
  - Preserving overlapping slots on small backward jumps while still resetting on large jumps adds state-machine complexity for a rare operational anomaly.

## ADR-003: Keep `Minx` password tickets unbound from sender address/prefix (WONTFIX)

- **Status:** Accepted
- **Context:** `Minx::passwords_` is a `BucketCache<uint64_t, void>` rather than binding each `spassword` ticket to the requester's `IPAddr` or `/24`/`/56` prefix. A client holding any valid ticket (or an on-path MitM who sniffed one) can spoof a victim's source IP on a malformed `PROVE_WORK`, triggering a failed RandomX verification and an `ipFilter_.reportIP()` ban on the victim's prefix.
- **Decision:** Keep `passwords_` unbound from source addresses and prefixes (WONTFIX).
- **Rationale:**
  - Binding password tickets to source addresses was tried earlier in `minx` and explicitly removed in commit `bd87bb4` (*"Unbind password tickets from address"*): address/prefix binding caused worse real-world breakage (NAT rebinding, roaming/dual-stack clients, proxy/relay topologies) and added state overhead in the hot ticket cache.
  - `minx` is an unencrypted UDP protocol; an on-path MitM capable of stealing plaintext tickets can already disrupt the flow regardless of address binding, and a peer who wants to force-ban an unrelated prefix still has to first obtain a valid server ticket.
  - Established peers bypass `ipFilter_` via `MinxListener::isConnected()` (both in `onReceivePacket()` and `verifyPoWs()`), bounding collateral impact on active sessions.

## ADR-004: Keep RUDP's bounded 2×1024 `PendingOpen` cache instead of stateless crypto cookies (WONTFIX)

- **Status:** Accepted
- **Context:** RUDP's unified 3-way handshake stores half-open `HS_OPEN` handshakes in two flipping 1024-entry buckets (`pendingOpensCur_` / `pendingOpensPrev_`, 2,048 max entries, 5 s TTL). A volumetric spoofed `HS_OPEN` flood exceeding 2,048 packets within one peer RTT can rotate both buckets and evict a legitimate peer's `PendingOpen` before its Leg 3 `CHANNEL` packet arrives.
- **Decision:** Keep the bounded 2×1024 flipping `PendingOpen` cache rather than adding stateless cryptographic Retry cookies or encrypted handshakes (WONTFIX).
- **Rationale:**
  - RUDP's threat model is deliberately scoped to preventing unbounded memory allocation, CPU exhaustion, reflection/amplification (zero `peers_`/`ChannelState` allocation, zero `onAccept()`, and zero IW10 data before Leg 3 proves return-routability), and trivial single-packet hijacks/self-bans on live channels.
  - Defending against sustained volumetric IP-spoofing floods at the handshake layer requires cryptographic stateless tokens, key rotation, and authenticated/encrypted transport headers — the exact problem space QUIC already solves. Reinventing QUIC's cryptographic machinery inside a minimal unencrypted UDP transport adds large complexity for marginal gain.
  - The 2×1024 double-bucket cache caps half-open memory tightly, never permanently rejects new legitimate opens (unlike a hard-full table that locks out new clients until TTL expiry), and recovers immediately once a burst subsides.
