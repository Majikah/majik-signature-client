# Majik Signature Client 2.0 Migration

> **Implementation status — 2026-12-13**  
> The client migration branch targets `@majikah/majik-signature@2.2.0` and `@majikah/majik-contact@1.0.0`. The V2 protocol, file, batch/map, and generic algorithm-indexed Contact V2 integration are implemented.  
>  
> **Validation:** Node 22 and Node 24 CI both pass typecheck, lint, build, and all 120 tests. The PNG contact-card regression mirrors the desktop MajikBytes invite extraction flow and verifies V1-to-V2 import, compressed export/re-import, and backup restoration.  
>  
> **Core-SDK blockers resolved:** Signature 2.2.0 now exposes V2 embedded/detached signing-order verification and archive-assisted verification of supplied revision bytes. The client wrappers and regression tests are included in this PR.

## Goal

Adapt `@majikah/majik-signature-client` to `@majikah/majik-signature` 2.2.0 and `@majikah/majik-contact` 1.0.0. Make V2 the default for new signing operations while retaining explicit V1 compatibility for existing signatures, contact cards, and stored data.

This migration must preserve the client's role as a high-level application client. It should not duplicate protocol parsing, canonicalization, hashing, envelope validation, or cryptographic verification already owned by the core SDK.

## Migration rules

1. New signatures and newly created file envelopes use V2 by default.
2. Existing V1 records, envelopes, manifests, backups, and persisted history remain readable and verifiable through explicit V1 paths.
3. A failed V2 verification must never trigger a V1 retry.
4. Protocol-specific differences belong in a focused adapter/compatibility layer, not scattered throughout `MajikSignatureClient`.
5. Hash algorithm identifiers must be preserved. Never infer an algorithm from digest length or silently convert a V2 hash to an untagged string.
6. Trusted verification must use caller-resolved keys. Keys embedded in a signature are not, by themselves, a trusted identity.
7. Read both V1 and V2 contact data, but write the algorithm-indexed V2 schema. Never use KEM, key-agreement, or wallet material as signature verification keys.
8. Do not implement V2 MJKSMAP/batch cryptography inside the client. Wait for the corresponding V2-native operations in the core SDK and then wrap them.

## Dependency boundaries

### Work that can proceed independently of the contact migration

- V1/V2 record parsing, serialization, and protocol selection.
- V2 raw-content signing and verification using a local `MajikKey`.
- V2 expected-signer construction from a `MajikKey`.
- V2 file signing, detached signing, verification, envelope policy, sealing, revisions, and TSA workflows.
- Algorithm-aware hashes and history records.
- V2 SignRoom session wrappers and experimental image-stamp export updates.
- Tests for direct-key V2 workflows and V1 regression compatibility.

### Contact V2 integration

The Contact V2 integration is implemented:

- Persist algorithm-indexed public keys and preserve V1/V2 records in storage adapter contracts.
- Hydrate both V1 and V2 contact records through `MajikContact.fromJSON()`; rewrite V1 persisted records as V2 after successful hydration.
- Emit V2 cards from JSON and compressed exports, and accept both V1 and V2 cards on import.
- Resolve V2 contact signer keys using the signature's declared algorithms, or only present algorithms registered as signature handlers.
- Preserve V1 signing-key compatibility and explicitly exclude KEM, key-agreement, and wallet identifiers from signature verification.
- Verify contact records with and without X25519/KEM material and preserve the full indexed key set through backups.
- Test the desktop MajikBytes PNG invite flow with `test/fixtures/sample-contact-card.png`: recover the embedded invite string, import the legacy card, and assert V2 serialization, compressed re-import, and backup restoration.

### Work that depends on V2-native core SDK capabilities

- V2 batch detached signing and V2 streaming batch signing.
- V2 MJKSMAP trusted verification and streaming verification.
- V2 map co-signing and signing-order verification.
- Client wrappers for these functions must use the V2 record, envelope, map, hash, and trusted-signer types from the core SDK. Until those core operations exist, preserve existing map/batch functionality explicitly as V1; do not claim it is V2-compatible.

---

## Phase 0 — Baseline and compatibility audit

- [x] Inspect the client 1.6.0 package, source tree, tests, and public exports.
- [x] Inspect the core SDK 2.2.0 facade, V1/V2 exports, migration guide, hash model, envelope, and map models.
- [x] Identify API assumptions that no longer hold: instantiable `MajikSignature`, synchronous V1 verification, fixed signer-key shape, string hashes, V1 envelope/map types, and root-level legacy helpers.
- [x] Identify contact and V2 batch dependencies that can be isolated.
- [x] Confirm the published 2.2.0 package metadata, v2.2.0 source exports, changelog, and V2 compatibility matrix before dependency lock.
- [ ] Record the baseline build and test results before source migration.

## Phase 1 — Protocol foundation

**Independent of the contact schema.**

- [x] Upgrade the client to Majik Signature 2.2.0, Majik Contact 1.0.0, and align direct Majik Key dependencies.
- [x] Introduce a protocol-aware internal adapter for parsing, serializing, and dispatching V1/V2 records.
- [x] Add explicit protocol-version options; default new writes to V2.
- [x] Use the V1 record class explicitly for V1 compatibility.
- [x] Introduce client-level V1/V2 record and JSON unions without treating the facade as a record instance.
- [x] Ensure the adapter never retries a failed V2 verification as V1.
- [x] Verify public package exports and generated declaration files after the 2.2.0 build and package-root smoke test.

## Phase 2 — Raw-content signing and verification

**Independent of the contact schema; use local MajikKey instances first.**

- [x] Migrate `sign`, `signToJSON`, `signAndSerialize`, and related helpers to V2 by default.
- [x] Support V1 creation only through explicit protocol selection.
- [x] Make V2 verification asynchronous and update dependent client methods and events.
- [x] Add V2 expected-signer construction from a local `MajikKey`.
- [x] Migrate account-based trusted verification to `ExpectedSignerV2`.
- [x] Preserve legacy V1 verification and V1 public-key extraction.
- [x] Add and update regression tests for V1/V2 records, async verification, and the default V2 path. CI must confirm the complete suite.

## Phase 3 — File and envelope workflows

**Independent of the contact schema.**

- [x] Migrate embedded file signing to V2 by default.
- [x] Migrate detached file signing and detached envelope serialization.
- [x] Migrate embedded and detached file verification to the V2 result model.
- [x] Preserve the complete V2 result: per-signature results, key source, policy integrity, version-chain integrity, and seal integrity.
- [x] Expose V2 algorithm and hash-algorithm selection.
- [x] Expose unified V2 envelope policies; retain legacy `expectedSigners` only as a documented compatibility alias where supported.
- [x] Migrate sealing and seal verification without discarding integrity metadata.
- [x] Preserve V2 revision-chain commitments and test the `priorSignedFile` workflow. Add client wrappers for embedded and detached archive-assisted V2 revision verification, including actual-byte hashing for every supplied revision.
- [x] Add V2 TSA issuance, attachment, and verification wrappers while retaining V1 compatibility.
- [x] Add embedded, detached, multi-signer, policy, seal, revision-chain, and TSA regression tests.

## Phase 4 — Hash-aware history and persistence

**Mostly independent of the contact schema.**

- [x] Introduce algorithm-tagged V2 digest types in client results and serialized history operations.
- [x] Preserve hash algorithm identifiers through history creation and serialization. Query/restore round-trip tests remain in the quality gate.
- [x] Preserve historical V1 string digests without guessing their encoding or algorithm.
- [x] Keep the history schema additive: optional V2 hash fields preserve old JSON without rewriting V1 records.
- [x] Keep storage adapters protocol-agnostic; tagged hash metadata is additive in the existing history operation model.
- [x] Test V1 history compatibility and V2 tagged-digest serialization/rehydration.

## Phase 5 — Additional V2 capabilities

**Independent of the contact schema except where participant/contact lookup is required.**

- [x] Add client wrappers for V2 SignRoom session signing and verification.
- [x] Resolve session participant keys through explicit trusted-key inputs; generic contact resolution is now implemented in Phase 6.
- [x] Preserve trusted TSA verification and session-context binding results.
- [x] Update image-stamp calls to the SDK's experimental exports.
- [x] Keep the client's encrypted reusable stamp system (`MajikFile` / ML-KEM) separate from experimental image-steganography APIs.
- [x] Add tests for session-context mismatch, participant verification, and TSA trust; experimental image-stamp API compatibility is covered by the separate experimental adapter.

## Phase 6 — Contact signing-key integration

**Implemented against Majik Contact 1.0.0.**

- [x] Integrate the contact model's generic algorithm-indexed signing-key collection.
- [x] Replace the interim legacy-field-to-`ExpectedSignerV2` adapter with generic indexed contact key resolution.
- [x] Preserve compatibility with existing `edPublicKeyBase64` and `mlDsaPublicKeyBase64` fields for V1 cards and signatures.
- [x] Update contact JSON/compressed import/export, contact directory hydration, and contact/app backup/restore.
- [x] Keep ML-KEM, key-agreement, and wallet keys distinct from signature verification keys.
- [x] Test V1 card import, indexed V2 contacts, partial key sets, non-X25519 contacts, KEM exclusion, persisted V1-to-V2 hydration, compressed round-trips, and backup round-trips.
- [x] Decode `sample-contact-card.png` using the desktop MajikBytes PNG payload format, parse the embedded invite string, import the V1 contact card, and verify automatic V2 normalization.

## Phase 7 — V2 MJKSMAP, batch, and streaming

**Core batch/map prerequisites are available in Majik Signature 2.2.0.**

- [x] Confirm that core SDK 2.2.0 exposes V2-native buffered/streaming detached batch signing, signing-order verification, and archive-assisted revision verification.
- [x] Confirm that the core SDK exposes V2-native trusted map verification and streaming verification.
- [x] Add client-side V2 map co-signing using core detached signing and immutable envelope/map APIs.
- [x] Add V2 embedded and detached signing-order verification using the core SDK 2.2.0 API, with caller-resolved signer keys and trusted-TSA options. V1 order verification remains available explicitly.
- [x] Migrate client map input/result types to `MajikSignatureMapV2` and V2 manifest entries.
- [x] Preserve sequential bounded-memory processing, progress, cancellation, size limits, declared stream lengths, and per-file failures.
- [x] Preserve path-first tamper detection, relocation reporting, missing-file accounting, and trusted-key requirements.
- [x] Preserve V1 map import by normalizing legacy V1 manifests into the V2 runtime; retain explicit V1 output/verification.
- [x] Add tests for V1 map import, V2 CBOR round-trips, tampering, relocation, trusted verification, streaming progress, and batch input limits.
- [x] Add explicit multi-hash manifest verification and interrupted-stream integration coverage at the client layer.

## Phase 8 — Documentation, quality gates, and release

- [x] Update README examples to show V2 as the default and V1 as an explicit compatibility path.
- [x] Document protocol selection, trusted signer requirements, hash representation, algorithm selection, policies, sessions, V2 batch/map behavior, and migration behavior.
- [x] Add the V2 API reference and JSDoc for the new batch/map methods; review remaining public method comments in the quality gate.
- [x] Run typecheck, lint, build, full tests (126 passed), and package/export smoke tests against core SDK 2.2.0 on Node 22 and Node 24.
- [x] Verify no runtime import depends on removed root-level V1 helpers against SDK 2.2.0 (typecheck and build passed).
- [x] Verify compatibility paths for existing contacts, stamps, backups, logs, V1 signatures/envelopes, and V1 MJKSMAP imports through the regression suite.
- [x] Add the 2.0.0 changelog entry. Release readiness remains subject to CI and package smoke tests.
- [ ] Release the client as 2.0.0 only after all required release gates pass.

## Core SDK 2.2.0 capabilities integrated

The two upstream blockers that previously constrained this migration are now resolved:

- **Signing order:** The client wraps V2 embedded and detached order verification, supplies algorithm-indexed trusted signer descriptors resolved from local Majik Keys or contacts, and surfaces the V2 integrity and timestamp-trust fields. MJKSMAP order verification now delegates each V2 entry to the core detached-order API.
- **Prior revision bytes:** The client wraps embedded and detached archive-assisted revision verification. Every supplied historical file is hashed using its tagged digest algorithm and matched to the corresponding revision/signature; tampered, missing, chain-broken, and signature-invalid revisions remain distinguishable.

The client does not duplicate hashing, signature verification, revision matching, or ordering semantics. Those remain owned by the core SDK. V1 behavior stays available through explicit compatibility paths.

## Release acceptance criteria

- V2 is the default for all new signature and file-signature writes.
- V1 signatures remain explicitly readable and verifiable.
- A V2 failure cannot fall back to V1.
- All V2 verification paths use caller-selected trusted keys when trust is required.
- Algorithm-tagged hashes survive client results and persistence.
- Existing account, contact, storage, stamp, backup, and logging capabilities are preserved.
- V2 batch/map, embedded/detached order, and archive-assisted revision verification delegate to core SDK 2.2.0; V1 equivalents remain available through explicit compatibility paths.
- The public TypeScript API, generated declarations, README, and tests agree on the final behavior.
