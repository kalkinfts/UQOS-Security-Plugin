# 01101983 Security Verification Contract

UQOS is the security-policy and verification interface for the KALKI fabric. It must not become an unrestricted remote execution surface.

## Required checks

- Verify Ed25519 signatures using explicitly trusted public keys and epoch policy.
- Validate protocol domain, canonical encoding profile, payload limits, actor sequence and predecessor digest.
- Distinguish authentication (who signed) from authorization (what that identity may do) and derivation validity (whether a conclusion follows from trusted facts and rules).
- Verify Datalog proof DAGs independently against a pinned rule-set digest and trusted EDB roots.
- Return structured evidence: decision, reason code, peer/key ID, epoch, sequence, input digest, rule digest and verifier version.
- Deny or quarantine invalid, stale, replayed, oversized or unverifiable inputs; never silently repair signatures or proofs.

## Key policy

Trusted public keys are configuration, not discovered by gossip. Rotation must be authorized by the previous trusted key or an explicitly governed recovery policy. Revocation must prevent stale keys from reintroducing old facts. Private keys remain in a client-side keystore/HSM and are never returned by plugin tools.

## Interface constraints

Policy endpoints remain loopback-only unless separately authenticated and reviewed. No tool may launch arbitrary shell commands from untrusted fact payloads. Verification is read-only unless a separately scoped and audited action is explicitly requested.

## Explicit limitations

A local signature ledger is not BFT consensus. A hash chain is not a global transparency log. UQOS must not claim ML-KEM, ML-DSA, threshold signatures, hardware attestation or automatic PKI lifecycle until the corresponding implementation and tests exist.
