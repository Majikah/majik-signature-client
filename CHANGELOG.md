# Changelog

## 2.1.0 - Unreleased

### Core SDK 2.3.0 integration

- Upgrade `@majikah/majik-signature` to `^2.3.0` and align the lockfile with the version-aware root API.
- Delegate V1/V2 JSON and Base64 record parsing to the core SDK instead of maintaining a second schema-version dispatcher.
- Add client-level CBOR signature deserialization and a protocol-version inspection helper.
- Add CBOR round-trip tests for V1 and V2 records, including verification after decoding.
- Add detached ODT integration regressions for exact original-byte preservation and historical canonicalized-ZIP compatibility.
- Document the core SDK's commitment/digest verification methods and immutable signature-profile presets.


### Majik File 2.0.0 integration

- Upgrade the encrypted reusable stamp integration to `@majikah/majik-file@^2.0.0`; new stamps use MJKB V4 by default.
- Preserve restoration and decryption of existing MJKB V1–V3 stamp binaries without forcing bulk migration.
- Add explicit compatibility typing for legacy stamp metadata records that predate `schema_version`.
- Widen stamp decryption inputs to the current Majik File decrypt identity contract, including unlocked `MajikKey` instances.
- Add regressions for V4 stamp creation, V3 stamp restoration without `schema_version`, plaintext hydration, and secure locking.

## 2.0.0 - 2026-12-12

### Core SDK 2.2.0 integration

- Upgrade the core signing dependency to `@majikah/majik-signature@^2.2.0`.
- Add V2 embedded and detached signing-order verification through the core SDK, including algorithm-indexed expected signers, strict signer-set checks, trusted-TSA inputs, and V2 integrity/timestamp-trust result fields.
- Add V2 archive-assisted revision verification for embedded and detached envelopes, hashing and verifying the actual bytes of every supplied historical revision.
- Extend the client MJKSMAP order wrapper to verify V2 map entries through the core detached-order API while preserving explicit V1 map-order compatibility.
- Preserve V1 order and revision operations. Declared V2 inputs are never retried through V1 after parsing or verification fails.
- Add regressions for valid/reversed V2 order, detached order, complete and tampered embedded revision sets, detached revision sets, and V2 MJKSMAP order verification.


### Breaking changes

- Make Majik Signature V2 the default for new content signatures, embedded file signatures, detached file signatures, and client-level file batches.
- Make `verify()`, `verifyWithAccount()`, `verifyWithContact()`, and the content/file verification helpers asynchronous where V2 verification is involved. Callers must await verification results.
- Return versioned V1/V2 signature-record unions from signing, parsing, and extraction APIs. The V2 record class is `MajikSignatureRecordV2`; the V1 record class is `MajikSignatureRecordV1`. The root `MajikSignature` export is the V2-first static facade, not a record instance.
- Make `MajikSignatureClient.expectedSignerFromKey()` return an algorithm-indexed V2 signer descriptor. Use `expectedSignerV1FromKey()` for the fixed-field V1 descriptor.
- Preserve V1 creation only through `protocolVersion: 1`; V1 records continue to parse and verify by their declared schema version.

### Added

- Add protocol-aware signature parsing and serialization dispatch without retrying a failed V2 verification as V1.
- Add V2 trusted-signer construction from local `MajikKey` accounts and generic algorithm-indexed Majik Contact V2 keys, while preserving the V1 contact verification path.
- Add V2 embedded/detached file signing and verification, algorithm/hash selection, signer-policy support, envelope inspection, and full policy/version-chain/seal integrity results.
- Add V2-native allowlist/signatory readers that preserve arbitrary key IDs.
- Add V2 file-chain integrity dispatch through `verifyFileChain()`.
- Add V2 SignRoom `signSessionFile()` / `verifySessionFile()` wrappers.
- Add V2 TSA token issuance, attachment, and verification wrappers.
- Move image-stamp inspection onto `@majikah/majik-signature/experimental/stamp`.
- Preserve V2 tagged content hashes and their algorithms in sign/verify results and serialized history operations. Existing V1 history operations remain unchanged.
- Align `@majikah/majik-key` to `^1.4.0`, `@majikah/majik-key-client` to `^1.1.0`, and `@majikah/majik-contact` to `^1.0.0`.
- Upgrade `@majikah/majik-signature` to `^2.2.0` and use the V2 batch/map APIs.
- Make buffered/streaming MJKSMAP signing and verification V2-default, preserving V1 via `protocolVersion: 1`.
- Normalize imported V1 and V2 contact cards through Majik Contact 1.0.0; emit V2 contact cards for JSON/compressed exports and V2 indexed records for persistence and backups.
- Migrate persisted V1 contacts to V2 during hydration while preserving identity and all known/future indexed public keys.
- Resolve trusted V2 contact signers from only the algorithms declared by a signature or the registered signature algorithms present on the contact; never use KEM, key-agreement, or wallet keys for signature verification.
- Add an integration test for the desktop MajikBytes PNG invite path using `test/fixtures/sample-contact-card.png`, including V1 import, V2 conversion, compressed re-import, and backup restoration.
- Import legacy V1 MJKSMAP manifests into the V2 runtime and serialize new maps in the V2 CBOR container.
- Add V2 map co-signing orchestration using core detached-signing and immutable envelope/map APIs.
- Add V2 embedded-envelope stripping through `MajikSignatureEmbedV2.getUnsignedFileBytes()`.
- Require Node.js `>=22.12.0`, matching the core signature SDK's published engine requirement.
- Add a dedicated V2-first `API_REFERENCE.md` and publish the relevant client types from the package root.

### Compatibility and current core-SDK boundaries

- Keep V1 envelope and MJKSMAP batch/stream/order operations available through explicit compatibility paths. V2 batch, map, and embedded/detached signing-order wrappers use core SDK 2.2.0.
- Add V2 embedded and detached archive-assisted prior-revision verification through core SDK 2.2.0; preserve the V1 revision verifier for legacy chains.
- Delegate V2 `stripSignature()` to the core SDK's format-aware unsigned-byte extraction API.
- Preserve V1 contacts and signatures through Contact V1-to-V2 normalization and the legacy Ed25519 + ML-DSA-87 V1 verification path. Generic V2 contact verification selects only registered signature algorithms and excludes ML-KEM, key-agreement, and wallet keys.

## 1.6.0 - 2026-11-28

- Align the client package version with the TypeScript and Rust Majik Signature 1.6.0 core releases.
- Upgrade `@majikah/majik-signature` to `^1.6.0`.
- Add `signBatchDetachedStream()` for sequential, bounded-memory detached signing of byte streams into MJKSMAP or separate MJKSIG outputs.
- Add `verifyMjksMapStream()` for sequential streaming manifest verification using a trusted signer key/contact/address.
- Preserve buffered batch APIs and self-reported-key verification behavior for compatibility.
- Add client-level history recording for successful streaming detached batch outputs.
- Add preflight bounds for batch counts, normalized manifest paths, MIME metadata, byte-source descriptors, declared lengths, and per-file streaming limits.
- Add adversarial tests for oversized batches, path traversal/control characters, normalized duplicate paths, malformed sources, oversized metadata, and invalid declared lengths.
- Expand API documentation, correct README trust-boundary wording, and add the repository security policy.
- Add tests for streaming map signing, trusted-key verification, relocation, progress, separate outputs, and trusted-key requirements.
