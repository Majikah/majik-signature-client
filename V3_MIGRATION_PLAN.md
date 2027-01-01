# Majik Signature Client 3.0.0 — V3-first migration plan

**Status:** Phases A–E implemented and CI previously passed; native Node ESM root-import verification remains an upstream follow-up  
**Target:** `master`  
**Release target:** `3.0.0`  
**Upstream:** `@majikah/majik-signature@3.0.1`, `@majikah/majik-key-client@1.6.0`

## Objective

Bring `@majikah/majik-signature-client` into parity with the V3-first core SDK and make the client a V3-native high-level API. New signing and sealing operations should use V3 through the ordinary, unsuffixed client methods. Historical V1 and V2 artifacts must remain readable and verifiable, with explicit legacy creation methods retained for callers that intentionally need those formats.

This is a major-version migration. It must update the public TypeScript contracts, wrapper implementation, dependency graph, tests, documentation, and package metadata together.

## Protocol invariants

1. **V3 is the default for creation.** Ordinary methods such as `sign`, `signFile`, `signFileDetached`, `seal`, batch signing, session signing, and TSA signing use V3 by default. Callers do not need to pass `protocolVersion: 3`.
2. **Readers and verifiers dispatch from the artifact.** Parsing, deserialization, map reading, and verification select V1, V2, or V3 using the artifact's declared version and the corresponding core SDK parser/verifier.
3. **Never downgrade on failure.** A parse, verification, trust, or policy failure for one declared protocol must not trigger a retry under another protocol.
4. **Do not rewrite history.** Reading, verifying, restoring, or backing up a V1/V2 artifact must not silently upgrade, normalize, or re-serialize it as V3.
5. **Keep explicit legacy creation.** Provide clearly named V1/V2 methods for workflows that intentionally create historical formats. Preserve supported legacy option-based selection where needed for source compatibility, but make V3 the default.
6. **Keep crypto validity and trust distinct.** Expose cryptographic validity, signer/sealer/TSA trust, policy integrity/evaluation, timestamp trust, and seal integrity without collapsing them into one ambiguous boolean.
7. **Keep protocol ownership in core.** The client adapts core SDK contracts and adds orchestration/integration; it must not duplicate cryptographic parsing, verification, hashing, or protocol validation.

## Implementation plan

### Phase 0 — Contract inventory and migration boundary

- Inventory every public client method, exported type, result shape, internal helper, and test that assumes only V1/V2.
- Map each wrapper call to the exact V3 root API or explicit V1/V2 API in the upstream core package.
- Identify every V2 call currently routed through an unsuffixed core method whose meaning changed to V3.
- Record the intended default, artifact-dispatch behavior, and legacy method name for each workflow before changing implementation.
- Confirm the upstream package's runtime/exported type surface and compatible versions of `majik-key`, `majik-key-client`, `majik-contact`, and `majik-file`.

### Phase 1 — Dependencies, protocol types, and public API

- Upgrade `@majikah/majik-signature` to `^3.0.0`.
- Align the direct `@majikah/majik-key` dependency with the minimum version required by the V3 core release (currently expected to be `^1.6.0`); verify the remaining package combination before locking versions.
- Update `package-lock.json` through a clean install and verify there is one coherent dependency graph.
- Introduce V3 record, JSON, envelope, map, batch, session, and related public types alongside retained V1/V2 types.
- Expand protocol unions, parsed-input types, version guards, and protocol-version return types to include `3`.
- Update hash metadata handling so V3 and V2 algorithm-tagged hashes are represented correctly while V1's historical string digest remains supported.
- Make unsuffixed expected-signer helpers return V3 descriptors; expose explicit V2 helpers for V2-shaped descriptors.
- Update root exports so every supported public V3 contract is deliberately exported and documented.
- Keep strict TypeScript settings, avoid inferred `any`, and handle exact optional properties correctly.

### Phase 2 — V3-first workflow integration

- Route ordinary raw-content signing and sign-and-serialize helpers to the core V3 defaults.
- Route embedded and detached file signing to V3; retain explicit V1/V2 signing paths.
- Route ordinary sealing to V3 and pass the actual `MajikKey` object required by the V3 API, not a fingerprint in its place.
- Keep V1/V2 seal creation on their explicit legacy core APIs.
- Make verification and file verification dispatch from the record/envelope version.
- Preserve V2-specific envelope extraction and helper behavior by calling explicit V2 core methods; do not call an unsuffixed V3 method from a V2 branch.
- Integrate V3 MJKSMAP/batch and streaming workflows, preserving legacy V2 map/batch reads and any explicitly supported V2 creation methods.
- Integrate V3 SignRoom/session flows and request-bound TSA flows, with explicit historical V2 helpers where supported.
- Ensure backup, restore, history, contact, stamp, and account orchestration paths preserve the exact underlying signature/map protocol and metadata.

### Phase 3 — V3 trust, policy, and advanced evidence

- Expose V3 expected signer, expected sealer, and expected TSA descriptors through the client.
- Add a contact-to-V3-signer adapter using indexed public-key metadata; include only supported signature public keys and exclude KEM/key-agreement or unrelated wallet keys.
- Pass through V3 trust-provider and algorithm-policy-provider integration without weakening core validation.
- Surface signer trust evaluations and key sources, timestamp trust/count/age checks, policy integrity/evaluation, seal integrity, and related verification evidence.
- Support required signers, quorum, trusted signer/sealer requirements, expected signer/sealer/TSA constraints, and configured time/skew policies.
- Integrate revision-chain verification, signing-order attestations, and chain-anchor workflows where the upstream V3 API exposes them.
- Keep missing trust configuration distinguishable from failed cryptographic verification. Embedded keys alone must not be described as proof of real-world identity.

### Phase 4 — Explicit V1/V2 compatibility

- [x] Retain V1/V2 record models and exact parsing/serialization behavior.
- [x] Provide protocol-pinned V1/V2 helpers for raw signing, record creation, JSON/transport serialization, embedded/detached files, sealing, independent file fan-out, detached batch/map, and streaming batch wherever core supports those workflows.
- [x] Expose the supported legacy V1 detached SignRoom and TSA issuance/verification methods; V2 session/TSA methods remain explicitly versioned.
- [x] Keep unsuffixed readers/verifiers dispatching from the artifact's declared version.
- [x] Tighten detached V2 MJKSIG parsing so a malformed V2 container is not retried through the V1 parser.
- [x] Preserve the existing V1/V2 result models and document the V3 default and explicit legacy APIs.
- [x] Retain V1/V2 read/verify support without automatic migration or schema rewriting.

### Phase 5 — Security, adversarial tests, and interoperability

- [x] Add/retain regressions for V1/V2/V3 record and CBOR dispatch, embedded and detached signatures, V1/V2/V3 MJKSMAP schemas, seals, SignRoom, and TSA evidence.
- [x] Test declared-version dispatch for JSON, CBOR, detached transport containers, malformed/unsupported versions, and explicit legacy APIs.
- [x] Test tampering, truncation, altered protocol labels, wrong trusted signer keys, revision-descriptor substitution, and chain-anchor evidence mismatch.
- [x] Test that malformed V2 detached MJKSIG input does not fall through to the V1 parser.
- [x] Retain oversized-stream and unsafe-manifest-path preflight tests; validate streaming inputs before consuming sources.
- [x] Cover V3 policy integrity versus signer trust, timestamp request binding and freshness, indexed contact-to-signer resolution, and SignRoom challenge substitution.
- [x] Add a public V3 signing-order round-trip test using the core SDK 3.0.1 `MajikSignatureOrderV3` factory/parser; re-export the class and JSON/verification contracts from the client root and exercise the client verification adapter.
- [x] Assert V1/V2 history digest metadata survives history hydration unchanged. The `AppDataSnapshot` backup contract contains contacts, groups, stamps, and preferences; it does not carry signature artifacts or history logs, so there is no signature-artifact restore migration path.
- [x] Run Type Check, Lint, tests, build, and packed npm artifact-integrity checks on Node 22 and 24 (146 tests passed on each runtime).
- [ ] Run a full native Node ESM root-import smoke test after `@majikah/majik-key-client` publishes an entry point with resolvable `.js` relative specifiers. Version 1.6.0's source entry still re-exports `./majik-key-client` without an extension; the packed client smoke continues to validate only this package's own relative ESM graph and declarations.

### Phase 6 — Documentation and 3.0.0 release preparation

- Rewrite README examples and descriptions to present V3 as the default.
- Update API reference for the V3-first methods, explicit V1/V2 helpers, result semantics, trust configuration, and protocol dispatch.
- Add a migration section explaining the major-version behavior change and how to intentionally create V1/V2 artifacts.
- Update security documentation to distinguish cryptographic validity, embedded-key self-consistency, and externally established trust.
- Update changelog and package metadata to `3.0.0`; verify package description, keywords, exports, files, Node engine, and published contents.
- Review the CI/publish workflow only for changes required by the 3.0.0 release; avoid unrelated workflow redesign.
- Verify the package can be built and consumed from its packed tarball before release.

## Completion checklist

### Public contracts and dependencies

- [x] Confirm and document the upstream V3 API/type surface used by this client.
- [x] Upgrade `@majikah/majik-signature` to `^3.0.0`.
- [x] Align `@majikah/majik-key` and validate all related dependency versions.
- [x] Regenerate and validate `package-lock.json`.
- [x] Add V3 record, JSON, envelope, map, batch, session, and result types.
- [x] Expand all protocol unions, guards, parsers, and version metadata to V1/V2/V3.
- [x] Update public exports and JSDoc for every changed or new public API.


### V3-first behavior

- [x] Make unsuffixed raw signing and serialization V3 by default.
- [x] Make unsuffixed embedded and detached file signing V3 by default.
- [x] Make unsuffixed sealing V3 and pass the required `MajikKey`.
- [x] Make unsuffixed batch, streaming, session, and TSA creation V3 by default.
- [x] Make unsuffixed expected-signer helpers return V3-compatible descriptors.
- [x] Fix hash metadata for V3 without regressing V1/V2 history metadata.
- [x] Route every V2-specific code path to the corresponding explicit V2 core API.
- [x] Make readers and verifiers dispatch from the declared artifact version.
- [x] Confirm there is no cross-version fallback and no implicit artifact migration.


### Trust and advanced V3 capabilities

- [x] Add contact-to-V3 expected-signer conversion using indexed signature keys only.
- [x] Expose V3 signer, sealer, and TSA expectations.
- [x] Expose trust-provider and algorithm-policy-provider options.
- [x] Preserve separate crypto-validity, trust, policy, timestamp, and seal evidence.
- [x] Support signer requirements/quorum and configured timestamp age/skew policies.
- [x] Integrate revision-chain, signing-order verification/construction and chain-anchor adapters using the public core 3.0.1 factory/export.


### Compatibility and assurance

- [x] Preserve V1/V2 parsing, serialization, verification, and explicit legacy creation methods.
- [x] Add V1/V2/V3 record/file/map/session/TSA fixtures and mixed-version verification regressions.
- [x] Add malformed, tamper, truncation, protocol-label substitution, and downgrade/fallback adversarial tests; retain oversized streaming-input/path tests.
- [x] Add trust, policy, timestamp, indexed contact-key-selection, batch, session, and advanced-evidence tests.
- [x] Run `npm run typecheck`.
- [x] Run `npm run build`.
- [x] Run `npm test` (146 tests pass on Node 22 and 24).
- [x] Run packed npm artifact-integrity smoke tests on Node 22 and 24.
- [ ] Complete full native Node ESM root-import smoke after the upstream `@majikah/majik-key-client` ESM entry point uses resolvable relative specifiers (the 1.6.0 source entry still has an extensionless re-export).
- [x] Verify V1/V2 history digest metadata remains unchanged through hydration; signature artifacts and history logs are outside the app-data backup/restore contract.


### Release readiness

- [x] Update README, API reference, SECURITY, and CHANGELOG for 3.0.0.
- [x] Document V3 defaults and explicit V1/V2 usage with examples.
- [x] Verify package metadata, lockfile, exports, and packed files.
- [x] Review publish workflow changes; no unrelated publish-workflow changes were needed.
- [x] Confirm CI typecheck, lint, tests, build, and packed-artifact checks pass on Node 22 and 24.
- [ ] Perform final API, compatibility, security, and release review before marking the PR ready.
