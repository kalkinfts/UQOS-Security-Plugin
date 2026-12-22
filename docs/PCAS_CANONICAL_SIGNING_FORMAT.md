# PCAS canonical signing format

The UQOS MCP verifier and Infinity-APK2 Kotlin verifier use the same deterministic
binary encoding. Ed25519 signs the encoded payload bytes exactly; there is no
additional external prefix. The first length-prefixed field is the domain tag.

## Primitive encoding

- Unsigned 32-bit integers: big-endian.
- Signed memory budget: signed 32-bit big-endian.
- Strings: unsigned 32-bit UTF-8 byte length, followed by UTF-8 bytes.
- String sets: unsigned 32-bit item count, then each string in ascending
  Unicode/code-point order using the string encoding above.
- Boolean: one byte, `0x00` for false or `0x01` for true.
- SHA-256 digests: lowercase 64-character hexadecimal strings.

## Capability manifest field order

1. `KALKI-CAPABILITY-MANIFEST-V1`
2. `module_id`
3. `version`
4. sorted `allowed_syscalls` set
5. sorted `egress_hosts` set
6. `max_memory_mb` signed 32-bit integer
7. lowercase `artifact_sha256`
8. `signer_id`

## Proof certificate field order

1. `KALKI-PROOF-CERTIFICATE-V1`
2. `invariant_id`
3. lowercase `trace_sha256`
4. `verifier_id`
5. `has_counterexample` boolean
6. lowercase artifact SHA-256

The proof payload binds the exact artifact digest, so a valid proof signature
cannot be transplanted to another binary. Manifest and proof keys are separate
trust domains, provisioned via `UQOS_PCAS_MANIFEST_KEYS` and
`UQOS_PCAS_PROOF_KEYS`. Private keys remain client-side.

## Security boundary

Verification is a preflight/admission decision only. It does not execute code,
create a sandbox, enforce syscalls, police network egress, or prove arbitrary
source semantics. The runtime must independently enforce capability policy
at its Wasm/microVM boundary and bind runtime evidence to the same artifact and
policy digests.
