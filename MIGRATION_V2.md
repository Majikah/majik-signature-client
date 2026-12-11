# Majik Signature Client 2.0 Migration

> **Implementation status — 2026-12-11**  
> The independent V2 migration work has been implemented on `feat/client-v2-migration`. This branch updates package code, dependencies, history serialization, tests, and docs. Typecheck/build/full test status is **not yet confirmed**; see Phase 8 before treating the branch as release-ready.  
>  
> **Known core-SDK gaps:** V2 MJKSMAP/batch/stream/co-sign/order operations; V2 prior-revision file-byte verification; and V2 signature stripping. These are not contact-schema dependencies. Contact schema/key registry integration remains separately deferred to Phase 6.

## Goal

Adapt `@majikah/majik-signature-client` to `@majikah/majik-signature` 2.0.2 and make V2 the default for new signing operations while retaining explicit V1 compatibility for existing signatures and stored data.

This migration must preserve the client's role as a high-level application client. It should not duplicate protocol parsing, canonicalization, hashing, envelope validation, or cryptographic verification already owned by the core SDK.

## Migration rules

1. New signatures and newly created file envelopes use V2 by default.
2. Existing V1 records, envelopes, manifests, backups, and persisted history remain readable and verifiable through explicit V1 paths.
3. A failed V2 verification must never trigger a V1 retry.
4. Protocol-specific differences belong in a focused adapter/compatibility layer, not scattered throughout `MajikSignatureClient`.
5. Hash algorithm identifiers must be preserved. Never infer an algorithm from digest length or silently convert a V2 hash to an untagged string.
6. Trusted verification must use caller-resolved keys. Keys embedded in a signature are not, by themselves, a trusted identity.
7. Keep the existing contact schema working during this migration. Contact-specific generic signing-key support is a separate integration dependency and must not block independent V2 work.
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

### Work that depends on the contact migration

- Persisting arbitrary registered signing algorithms on contacts.
- Replacing the temporary legacy-contact-to-`ExpectedSignerV2` adapter with generic contact key resolution.
- Contact import/export and contact/app backup migration for the new key collection.
- Multi-algorithm contact verification where the algorithm is not one of the currently persisted legacy key fields.

### Work that depends on V2-native core SDK capabilities

- V2 batch detached signing and V2 streaming batch signing.
- V2 MJKSMAP trusted verification and streaming verification.
- V2 map co-signing and signing-order verification.
- Client wrappers for these functions must use the V2 record, envelope, map, hash, and trusted-signer types from the core SDK. Until those core operations exist, preserve existing map/batch functionality explicitly as V1; do not claim it is V2-compatible.

---

## Phase 0 — Baseline and compatibility audit

- [x] Inspect the client 1.6.0 package, source tree, tests, and public exports.
- [x] Inspect the core SDK 2.0.2 facade, V1/V2 exports, migration guide, hash model, envelope, and map models.
- [x] Identify API assumptions that no longer hold: instantiable `MajikSignature`, synchronous V1 verification, fixed signer-key shape, string hashes, V1 envelope/map types, and root-level legacy helpers.
- [x] Identify contact and V2 batch dependencies that can be isolated.
- [ ] Confirm the published 2.0.2 package contents and patch-level release behavior before final dependency lock.
- [ ] Record the baseline build and test results before source migration.

## Phase 1 — Protocol foundation

**Independent of the contact schema.**

- [x] Upgrade the client to the Majik Signature 2.0.2 API and align the direct Majik Key dependencies.
- [x] Introduce a protocol-aware internal adapter for parsing, serializing, and dispatching V1/V2 records.
- [x] Add explicit protocol-version options; default new writes to V2.
- [x] Use the V1 record class explicitly for V1 compatibility.
- [x] Introduce client-level V1/V2 record and JSON unions without treating the facade as a record instance.
- [x] Ensure the adapter never retries a failed V2 verification as V1.
- [ ] Verify public package exports and generated declaration files.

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
- [x] Preserve V2 revision-chain commitments and test the `priorSignedFile` workflow. Verification of every supplied historical file's bytes remains a core-SDK gap.
- [x] Add V2 TSA issuance, attachment, and verification wrappers while retaining V1 compatibility.
- [ ] Add embedded, detached, multi-signer, policy, seal, revision, and TSA regression tests.

## Phase 4 — Hash-aware history and persistence

**Mostly independent of the contact schema.**

- [x] Introduce algorithm-tagged V2 digest types in client results and serialized history operations.
- [x] Preserve hash algorithm identifiers through history creation and serialization. Query/restore round-trip tests remain in the quality gate.
- [x] Preserve historical V1 string digests without guessing their encoding or algorithm.
- [x] Keep the history schema additive: optional V2 hash fields preserve old JSON without rewriting V1 records.
- [ ] Keep storage adapters protocol-agnostic where possible.
- [ ] Test old history records, new V2 records, and mixed V1/V2 storage round-trips.

## Phase 5 — Additional V2 capabilities

**Independent of the contact schema except where participant/contact lookup is required.**

- [x] Add client wrappers for V2 SignRoom session signing and verification.
- [x] Resolve session participant keys through explicit trusted-key inputs. Generic contact resolution remains in Phase 6.
- [x] Preserve trusted TSA verification and session-context binding results.
- [x] Update image-stamp calls to the SDK's experimental exports.
- [x] Keep the client's encrypted reusable stamp system (`MajikFile` / ML-KEM) separate from experimental image-steganography APIs.
- [ ] Add tests for session-context mismatch, participant verification, TSA trust, and experimental stamp API compatibility.

## Phase 6 — Contact signing-key integration

**Blocked on the in-progress `majik-contact` migration.**

- [ ] Integrate the contact model's generic algorithm-indexed signing-key collection.
- [ ] Replace the temporary legacy-field-to-`ExpectedSignerV2` adapter with generic contact key resolution.
- [ ] Preserve compatibility with existing `edPublicKeyBase64` and `mlDsaPublicKeyBase64` fields.
- [ ] Update contact import/export, contact directory hydration, and contact/app backup/restore.
- [ ] Keep ML-KEM encryption keys distinct from signature verification keys.
- [ ] Test legacy contacts, new generic contacts, partial key sets, unsupported algorithms, malformed keys, and backup round-trips.

## Phase 7 — V2 MJKSMAP, batch, and streaming

**Blocked on V2-native batch and map operations in the core SDK.**

- [ ] Confirm that the core SDK exposes V2-native buffered and streaming detached batch signing.
- [ ] Confirm that the core SDK exposes V2-native trusted map verification and streaming verification.
- [ ] Confirm V2 co-signing and order-verification capabilities.
- [ ] Migrate the client map input/result types to `MajikSignatureMapV2` and V2 manifest entries.
- [ ] Preserve sequential bounded-memory processing, progress, cancellation, size limits, declared stream lengths, and per-file failures.
- [ ] Preserve path-first tamper detection, relocation reporting, missing-file accounting, and trusted-key requirements.
- [ ] Preserve V1 map import and explicitly versioned legacy operations.
- [ ] Test V1 map import, V2 CBOR round-trips, malformed manifests, hash-algorithm preservation, tampering, relocation, streaming interruption, and batch limits.

## Phase 8 — Documentation, quality gates, and release

- [x] Update README examples to show V2 as the default and V1 as an explicit compatibility path.
- [ ] Document protocol selection, trusted signer requirements, hash representation, algorithm selection, policies, sessions, and migration behavior.
- [ ] Update API reference and JSDoc for all changed public methods and types.
- [ ] Run typecheck, build, full tests, and package/export smoke tests.
- [ ] Verify no runtime import depends on removed root-level V1 helpers.
- [ ] Verify old persisted contacts, stamps, backups, logs, V1 signatures, envelopes, and maps remain readable.
- [x] Add the 2.0.0 changelog entry. Release readiness remains subject to CI and package smoke tests.
- [ ] Release the client as 2.0.0 only after all required release gates pass.

## Current upstream limitations

The following client features are deliberately not represented as completed V2 functionality because the current core SDK 2.0.2 API does not provide the underlying operation:

- **MJKSMAP:** V2 buffered/streaming batch signing, trusted map verification, map co-signing, and map-order verification. Existing map and streaming wrappers remain V1.
- **Prior revision bytes:** V2 file verification validates the revision-chain commitment and latest signed file. It cannot yet verify the supplied bytes for every historical revision.
- **Signature removal:** V2-aware `stripSignature()` is not available; the client rejects V2 input rather than attempting a V1 parser/strip path.

These are upstream core-SDK dependencies, separate from the in-progress contact migration.

## Release acceptance criteria

- V2 is the default for all new signature and file-signature writes.
- V1 signatures remain explicitly readable and verifiable.
- A V2 failure cannot fall back to V1.
- All V2 verification paths use caller-selected trusted keys when trust is required.
- Algorithm-tagged hashes survive client results and persistence.
- Existing account, contact, storage, stamp, backup, and logging capabilities are preserved.
- V2 batch/map functionality is exposed only when implemented by the core SDK.
- The public TypeScript API, generated declarations, README, and tests agree on the final behavior.
