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
