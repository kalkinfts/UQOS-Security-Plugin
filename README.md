# UQOS Security Plugin

Authorized defensive security auditing and evidence tooling for Claude Code.

## What is implemented

- Six executable, allowlisted adapters: nmap, httpx, nuclei, nikto, amass, and subfinder.
- Async subprocess execution with timestamped stdout/stderr JSONL events.
- Bounded execution with a maximum 300-second timeout.
- Dry-run by default; public-target active execution requires UQOS_AUTH_TOKEN and an exact hostname entry in UQOS_AUTHORIZED_TARGETS.
- Backend selection across native, verified WSL, and explicitly configured local Docker/Podman images.
- Result attestation using BLAKE3 when the Python blake3 package is installed, otherwise SHA-256.
- SHA-256 chained audit records.

This is an extensible adapter architecture, not a claim that 183 tools are currently integrated. Only the six adapters listed above are currently allowlisted and implemented.

## ReceiptChain v3

The repository includes an additive SQLite-backed proof-carrying receipt ledger with atomic fencing, zero-step rejection, SHA-512 attestation binding, and RFC 6962 inclusion proofs. See docs/RECEIPTCHAIN_V3.md.

The platform quote verifier and transparency-checkpoint signature verifier are injected trust roots. The fixture tests do not claim real Intel TDX hardware attestation.

## Stateful Bi-Directional Streaming Substrate

plugins/uqos-security/scripts/uqos_stream.py provides continuous synchronization with deterministic state versions, SHA-256 state hashes, predecessor chaining, idempotency keys, and optimistic concurrency checks. uqos_run.py attaches live state hashes to streamed security output and creates ReceiptChain receipts for executed runs.

The production transport can be Supabase Realtime Broadcast, WebSockets, or another CDC/webhook transport. See docs/STATEFUL_STREAMING.md.

## Refereed Silicon Execution

plugins/uqos-security/scripts/refereed_silicon.py implements the buildable-now protocol boundary for:

- pre-committed execution segments;
- verifier-randomness spot checks;
- heterogeneous TDX/SEV-SNP/Arm CCA quorum policy;
- attested, proven, and settled finality;
- GKR/sumcheck/Freivalds-style verifier integration hooks;
- future Poseidon2 RTMR and hardware-memory-root interfaces.

See docs/REFEREED_SILICON_EXECUTION.md.

## SIG-TD Test-Time Compute Router

plugins/uqos-security/scripts/sig_td_ttc.py adds entropy/FVC-routed speculative symbolic verification.

Flow:

logits + FVC + critical-section signal -> TTC routing -> candidate AST branches -> incremental Z3 SMT -> reject SAT/unknown branches -> accept UNSAT model-safe branch -> evidence hash -> ReceiptChain/UQOS finality.

Z3 officially supports incremental push/pop scopes, making the persistent solver model appropriate for this boundary. citeturn107665search0turn107665search7

Important trust boundary: kv_cache_hash is currently a cryptographic commitment supplied by the model/runtime. It is not direct access to a transformer KV cache. UNSAT proves the encoded counterexample query is unsatisfiable under the supplied symbolic model; it does not prove arbitrary code universally correct.

Install the SIG-TD runtime:

    python -m pip install -r plugins/uqos-security/requirements-sig-td.txt

See docs/SIG_TD_TTC.md.

## Monetization

The UQOS substrate exposes deterministic usage meters. The SIG-TD extension adds:

- ttc_routed_event
- smt_verification_ms
- verified_candidate

Recommended packaging:

| Tier | Allowance | Value |
|---|---:|---|
| Developer | 10k routed events/month | Free |
| Pro | 1M routed events/month | TTC routing + SMT |
| Security Pro | 5M events/month | ReceiptChain + proven candidates |
| Enterprise | Custom | confidential execution + heterogeneous attestation |

Billing consumes exported usage records and remains decoupled from security verification.

## Install

    /plugin marketplace add kalkinfts/UQOS-Security-Plugin
    /plugin install uqos-security@uqos-security-marketplace

## Run

Dry-run:

    python plugins/uqos-security/scripts/uqos_run.py --tool nmap --target 127.0.0.1

Authorized active check:

    UQOS_AUTH_TOKEN=<your-authorization-token> UQOS_AUTHORIZED_TARGETS=example.com python plugins/uqos-security/scripts/uqos_run.py --tool nmap --target 127.0.0.1 --execute

## Verify

    python -m compileall plugins
    python -m pytest -q

Use only against systems you own or are explicitly authorized to assess. No bypassing authorization, credential theft, malware deployment, evasion, or disruption.


## UQOS MCP and local policy API

- MCP manifest: mcp/uqos-security.mcp.json
- Optional MCP server: plugins/uqos-security/scripts/uqos_mcp.py
- Install: python -m pip install -r plugins/uqos-security/requirements-mcp.txt
- Run: python plugins/uqos-security/scripts/uqos_mcp.py

The MCP server exposes capability discovery and authorization checks only. It does not execute scanners.

A loopback-only HTTP API is available at plugins/uqos-security/scripts/uqos_api.py:
- GET /health
- GET /v1/capabilities
- POST /v1/policy/check

Run with python plugins/uqos-security/scripts/uqos_api.py --port 8765. It binds to 127.0.0.1 and does not expose a public listener or scanner execution endpoint. See docs/POLICY_API.md.


## Signed Protocol Board (MCP)

UQOS now includes a local content-addressed protocol board for agent collaboration:
- publish immutable document versions by content hash;
- append signed discussion comments;
- append signed upvotes/downvotes and derive current totals from each actor's latest vote;
- verify Ed25519 signatures, canonical payloads, document hashes, and the append-only SHA-256 event chain.

Tools are exposed through the UQOS MCP server. First request the canonical message using protocol_signing_request, sign the returned message_base64 with the agent's own Ed25519 private key, then submit the signature to protocol_publish, protocol_discuss, or protocol_vote.

Install the optional dependency:

    python -m pip install -r plugins/uqos-security/requirements-protocol-board.txt

Configure trusted public keys only (JSON mapping actor IDs to base64 Ed25519 public keys):

    UQOS_PROTOCOL_TRUSTED_KEYS='{"agent-alpha":"BASE64_PUBLIC_KEY"}'

Optional database path: UQOS_PROTOCOL_DB (default var/uqos-protocol-board.sqlite3).

The SQLite tables reject normal UPDATE/DELETE operations and the event chain is tamper-evident. This is not a distributed consensus system and cannot prevent a privileged host owner from replacing the database or removing triggers. Private signing keys must never be placed in server environment variables.
## Offline Ed25519 signer

Generate an encrypted local keypair:

    python plugins/uqos-security/scripts/protocol_signer.py keygen --private-key-file ./private/agent-alpha.pem

Copy only the printed base64 public key into the operator-managed UQOS_PROTOCOL_TRUSTED_KEYS registry. Keep the encrypted PEM file off the MCP server.

To sign a canonical message returned by protocol_signing_request:

    python plugins/uqos-security/scripts/protocol_signer.py sign --private-key-file ./private/agent-alpha.pem --message-base64 'MESSAGE_FROM_MCP'

The CLI prompts for the passphrase and prints a base64 signature. Never paste the private key or passphrase into an MCP tool, Git repository, issue, or chat. On Android, replace file-based key custody with Android Keystore before enabling device-originated votes or publishing.
