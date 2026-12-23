# DNS-SSE Repository Role Contract

**Architecture:** KALKI / INFINITY CORE / UTOPIA3000 — Deterministic Neuro-Symbolic State-Space Engine (DNS-SSE)

**Repository role:** Authorized security telemetry, policy governance, and trust-administration adapter

## Responsibilities

Own authorized security telemetry, normalized event envelopes, bounded detection, capability and signer policy, append-only signed governance events, and policy proposals. Z3 runs in the control plane against explicit transition models; it must not execute inside the XDP/eBPF packet fast path. A future fixed eBPF program should consume only versioned, bounded maps emitted by a verified policy compiler, with expiry, rollback, management-plane allowlisting, and deny-by-default behavior. No autonomous kernel policy change without an enrolled signer and pre-authorized approval gate. Existing scanners remain subject to their documented target authorization controls.

The UQOS plugin is the policy/governance authority adapter; it is not the peer transport or Datalog execution engine. It must not silently become a source of trust for APEX peers: key enrollment, revocation and policy-to-peer mapping require an explicit reviewed contract.

## Shared invariants

- Provider-neutral local control plane; external model APIs are optional adapters, never a boot dependency.
- Signed, versioned, canonical task and policy envelopes; verify identity, expiry, nonce, digest, and capability before dispatch.
- SMT proof obligations are explicit and bounded. Permit only when the negated counterexample query is UNSAT; SAT, UNKNOWN, timeout, missing verifier, or mismatch means deny.
- Solver output is policy evidence, not executable kernel code. eBPF/XDP fast path consumes only fixed verifier-accepted programs and bounded versioned maps.
- Signatures are not ZK proofs; ZK proofs prove only the circuit statement; first-valid response is not BFT consensus.
- Local failure and mesh partition never widen authority. Privileged operations require pre-authorized policy and auditable approval.
- Report implemented, tested, deployed, and hardware-verified separately.

## Integration ownership

- UQOS Security Plugin: security telemetry, policy proposals, capability admission, signed governance events, signer enrollment and operator-controlled trust policy.
- KALKI APEX: Ed25519 application peer identity, signed QUIC frame codec, certificate-to-key binding, monotonic replay/HLC checks, CRC32C ingress WAL, signed snapshots/compaction, Datalog provenance verification and per-peer durable proof streams.
- Aethelgard Mesh: peer discovery, topology, connection supervision, operational routing, CLIOM telemetry and remote audit replication; consumes APEX's authenticated application protocol through a tested bridge.
- Infinity Core OS: local orchestration and model/tool routing; no privileged action bypasses APEX admission or UQOS policy.
- Infinity Memory: provenance-labelled project records and verified evidence pointers; never store secrets or treat reported claims as verified.

Canonical technical contract: [KALKI APEX DNS-SSE architecture](https://github.com/kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE/blob/pchs/proof-carrying-hot-swap-v0/digital-megaknowledge/docs/DNS_SSE_MULTINODE_ARCHITECTURE.md).

## APEX authenticated knowledge runtime integration status (2026-12-23)

APEX PR #66, branch feat/01101983-wire-anti-entropy-apex, is implementing the reusable application protocol and proof-ingestion library. The current implementation includes:
- Quinn/rustls mutual TLS 1.3 with explicitly configured CA roots and a signed Ed25519 CertificateBinding for each TLS leaf certificate.
- Length-prefixed bounded signed frames, per-session replication budgets, peer epochs, monotonic nonce and predecessor-digest replay checks.
- CRC32C-framed file ingress WAL, crash-tail truncation, durable old-key-authorized epoch rotation, signed snapshots and compaction recovery.
- Typed Datalog facts, signed EDB roots, bounded semi-naive evaluation, independent positive-proof DAG verification, and local-only stratified-negation witnesses.
- A per-peer redb actor ledger with BLAKE3 predecessor chains, plus deterministic partition/replay/duplicate/loss tests.

This is an implementation-in-progress reference, not a production deployment. Exact-head CI for APEX PR #66 must be green before this contract marks the runtime validated. The UQOS plugin has not yet integrated its governance board or signer registry with APEX's PeerKeyring/source-authority configuration. No automatic trust synchronization, certificate issuance/revocation, ZK prover/verifier, BFT consensus, production eBPF enforcement, or full quantized neural inference engine is claimed.

## Acceptance gates

1. Contract/schema compatibility tests against the shared envelope version.
2. Negative tests for forged signatures, replay, stale policy, malformed lengths, expiry, and unknown verifier results.
3. Integration tests for offline operation, mesh partition, revocation, rollback, and policy-to-peer trust synchronization.
4. Resource benchmarks on named target hardware before claiming real-time or low-RAM performance.
5. CI green plus security review before production enablement.

This file defines repository ownership and integration requirements; it does not claim the responsibilities above are already fully integrated or production-ready.

## PCEK / hyperbolic mesh integration update (2026-12-22)

Security policy proposals must be normalized into a typed, reviewable invariant AST before Z3. Only UNSAT of the negated bounded postcondition is admissible; this does not prove program semantics or authorize kernel changes by itself. Signer policy, expiry, operator approval and a separate fixed eBPF/BPF-LSM rollout gate remain mandatory.

Shared APEX reference status: [PCEK and Hyperbolic Mesh Engineering](https://github.com/kalkinfts/KALKI-APEX-NEUROSYMBOLIC-ENGINE/blob/pchs/proof-carrying-hot-swap-v0/digital-megaknowledge/docs/PCEK_HYPERBOLIC_MESH_ENGINEERING.md). Exact-head CI for APEX PR #66 is pending at this sync; these contracts do not assert that adapters are connected or production-ready.
