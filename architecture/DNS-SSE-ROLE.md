# DNS-SSE Repository Role Contract

**Architecture:** KALKI / INFINITY CORE / UTOPIA3000 — Deterministic Neuro-Symbolic State-Space Engine (DNS-SSE)

**Repository role:** Authorized cyber telemetry and policy proposal adapter

## Responsibilities

Own authorized security telemetry, normalized event envelopes, bounded detection, and policy proposals. Z3 runs in the control plane against explicit transition models; it must not execute inside the XDP/eBPF packet fast path. A future fixed eBPF program should consume only versioned, bounded maps emitted by a verified policy compiler, with expiry, rollback, management-plane allowlisting, and deny-by-default behavior. No autonomous kernel policy change without an enrolled signer and pre-authorized approval gate. Existing scanners remain subject to their documented target authorization controls.

## Shared invariants

- Provider-neutral local control plane; external model APIs are optional adapters, never a boot dependency.
- Signed, versioned, canonical task and policy envelopes; verify identity, expiry, nonce, digest, and capability before dispatch.
- SMT proof obligations are explicit and bounded. Permit only when the negated counterexample query is UNSAT; SAT, UNKNOWN, timeout, missing verifier, or mismatch means deny.
- Solver output is policy evidence, not executable kernel code. eBPF/XDP fast path consumes only fixed verifier-accepted programs and bounded versioned maps.
- Signatures are not ZK proofs; ZK proofs prove only the circuit statement; first-valid response is not BFT consensus.
- Local failure and mesh partition never widen authority. Privileged operations require pre-authorized policy and auditable approval.
- Report implemented, tested, deployed, and hardware-verified separately.

## Integration dependencies

Canonical technical contract: [KALKI APEX DNS-SSE architecture](https://github.com/kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE/blob/pchs/proof-carrying-hot-swap-v0/digital-megaknowledge/docs/DNS_SSE_MULTINODE_ARCHITECTURE.md).

APEX currently provides bounded reference primitives for signed peer hello/replay fencing and Q15 diagonal state-space recurrence. It does not yet provide encrypted P2P transport, durable replay persistence, ZK prover/verifier, BFT consensus, production eBPF enforcement, or a full quantized neural inference engine.

## Acceptance gates

1. Contract/schema compatibility tests against the shared envelope version.
2. Negative tests for forged signatures, replay, stale policy, malformed lengths, expiry, and unknown verifier results.
3. Integration tests for offline operation, mesh partition, revocation, and rollback.
4. Resource benchmarks on named target hardware before claiming real-time or low-RAM performance.
5. CI green plus security review before production enablement.

This file defines repository ownership and integration requirements; it does not claim the responsibilities above are already implemented.


## PCEK / hyperbolic mesh integration update (2026-12-22)

Security policy proposals must be normalized into a typed, reviewable invariant AST before Z3. Only UNSAT of the negated bounded postcondition is admissible; this does not prove program semantics or authorize kernel changes by itself. Signer policy, expiry, operator approval and a separate fixed eBPF/BPF-LSM rollout gate remain mandatory.

Shared APEX reference status: [PCEK and Hyperbolic Mesh Engineering](https://github.com/kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE/blob/pchs/proof-carrying-hot-swap-v0/digital-megaknowledge/docs/PCEK_HYPERBOLIC_MESH_ENGINEERING.md). Exact-head CI for APEX PR #30 is pending/in progress at this sync; these contracts do not assert that the adapters are connected or production-ready.
