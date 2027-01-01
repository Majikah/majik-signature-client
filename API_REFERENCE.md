# API Reference

This reference covers the V3-first public surface of `@majikah/majik-signature-client@3.0.1`. The package root is `@majikah/majik-signature-client`; the current upstream integration uses `@majikah/majik-signature@^3.0.1` and `@majikah/majik-key-client@^1.6.1`.

## Runtime requirement

Node.js **22.12.0 or newer** is required by the underlying SDKs. The client currently targets `@majikah/majik-signature@^3.0.1`, `@majikah/majik-key@^1.6.0`, and `@majikah/majik-key-client@^1.6.0`.

The client package's own emitted ESM modules use explicit relative `.js` specifiers. The key-client 1.6.0 source entry still re-exports `./majik-key-client` without a `.js` extension. Since that package builds as native ESM, strict Node resolution may still fail when importing the client root. The dependency upgrade does not establish that this limitation is fixed; keep a full native Node ESM smoke test outstanding until the published 1.6.0 artifact is checked.

## 3.0.1 protocol contract

- Unsuffixed creation methods use V3: raw content, embedded/detached files, authenticated seals, MJKSMAP batches, SignRoom sessions, and TSA issuance.
- Reading and verification dispatch according to the declared V1/V2/V3 record or manifest version. A failure is never retried under another protocol.
- Historical V1/V2 data is not silently rewritten. `readMjksMap()` returns the map schema it actually parsed.
- Use `protocolVersion: 1 | 2` or explicit `...V1` / `...V2` methods only when deliberately creating a legacy artifact.
- Cryptographic validity, external trust, policy evaluation, timestamp trust, and seal integrity are distinct results.


## Public types

The package root exports these client-level types:

- `ClientSignatureRecord`: union of `MajikSignatureRecordV1`, `MajikSignatureRecordV2`, and `MajikSignatureRecordV3`.
- `ClientSignatureJSON`: union of the corresponding V1, V2, and V3 JSON record shapes.
- `ClientSignatureInput`: accepted V1/V2/V3 record, JSON, or Base64/raw-JSON string input.
- `ClientSignOptions`: client signing options with `protocolVersion?: 1 | 2 | 3`; defaults to V3.
- `SignResult`: signature record, protocol version, signer ID, timestamp, content type, and digest metadata.
- `VerifyResult`: verification status, signer ID, content type, timestamp, digest metadata, used algorithms, and `keySource`.

V3/V2 protocol types such as `ExpectedSignerV3`, `ExpectedSignerV2`, `HashAlgorithmId`, `MajikHashJSON`, V3/V2 envelope policies, session contracts, trust providers, algorithm-policy providers, and TSA types are exported by `@majikah/majik-signature`. Import core-owned protocol types from the core SDK.

## Protocol selection

### New V3 signatures (default)

```typescript
const signed = await client.sign("Content to approve");

signed.protocolVersion;        // 3
signed.contentHash;             // compatibility digest string
signed.contentHashAlgorithm;    // selected hash algorithm
signed.contentHashEntry;        // { alg, hash }
```

### Explicit V1/V2 compatibility

```typescript
const legacy = await client.sign("Legacy content", {
  protocolVersion: 1,
});

const result = await client.verify("Legacy content", legacy.signature);
```

The parser uses the record's declared version. A failed V1, V2, or V3 parse/verification is never retried under another version.

## Trusted signer construction

`MajikSignatureClient.expectedSignerFromKey(key, algorithms?)` returns the V3 algorithm-indexed signer descriptor for a local `MajikKey`.

`MajikSignatureClient.expectedSignerV1FromKey(key)` returns the legacy fixed-field V1 signer object.

`MajikSignatureClient.expectedSignerV2FromKey(key, algorithms?)` and `client.getExpectedSignerV2(accountId?, algorithms?)` provide explicit V2 descriptors.

`client.buildExpectedSigners(refs)` builds V3 descriptors from local keys and contacts. `client.buildExpectedSignersV2(refs)` retains explicit V2 compatibility. For contacts, it selects only present algorithms registered as signature handlers; KEM, key-agreement, and wallet keys are excluded.

## Content signatures

| Method | Behavior |
| --- | --- |
| `sign(content, options?, accountId?, source?)` | Sign content; V3 by default, V1/V2 when `protocolVersion: 1` or `2`. |
| `signContent(content, options?)` | Convenience wrapper returning a versioned signature record. |
| `signToJSON(content, options?, accountId?)` | Sign and return the declared V1/V2/V3 JSON record. |
| `signAndSerialize(content, options?, accountId?)` | Sign and return the serialized V1/V2/V3 transport string. |
| `verify(content, signature, trustedKeys?, source?, now?)` | Asynchronous version-aware verification. |
| `verifyWithAccount(content, signature, accountId, source?, now?)` | Verify using a local account's public keys. |
| `verifyWithContact(content, signature, contactId, source?, now?)` | Verify V2/V3 records against only the indexed signature keys declared by the signature; preserve the legacy V1 path for V1 records. |
| `verifyBatch(content, signatures, trustedKeys?, source?, now?)` | Verify a list of records and preserve input order. |
| `deserializeSignature(serialized)` | Parse a V1, V2, or V3 record using its declared version. |
| `deserializeSignatureCBOR(bytes)` | Decode a CBOR V1/V2/V3 record using the core version dispatcher. |
| `getSignatureProtocolVersion(signature)` | Return the declared protocol version of a parsed record or supported JSON/Base64 input. |
| `getSignatureMetadata(serialized)` | Read record version, signer, timestamp, content type, and tagged digest metadata. |

V2/V3 verification is asynchronous. Callers must await all verification methods.

### Core record-level verification

The client delegates cryptographic parsing and protocol dispatch to `@majikah/majik-signature@3.0.1`. Applications that need commitment-only operations can use the core facade directly:

- `MajikSignature.verifyCommitment()` verifies a V1, V2, or V3 signature commitment without the original content bytes.
- `MajikSignature.verifyDigest()` checks a V1 Base64 SHA-256 digest or V2/V3 algorithm-tagged digest against the signature commitment.
- `MajikSignature.verifyWithKey()` verifies a record directly using the public signing keys from a `MajikKey`.
- `MajikSignature.deserialize()` and `MajikSignature.fromCBOR()` parse records using the declared wire version.
- `MajikSignature.getProtocolVersion()` inspects an already parsed record or JSON record.

V2/V3 commitment/digest checks require independently trusted, algorithm-indexed signer keys. Digest-only verification also assumes the supplied digest was established independently; it does not recompute the digest from source content.

## Immutable signature profiles

Import the immutable algorithm presets from the core SDK:

```typescript
import {
  SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS,
  SIGNATURE_PROFILE_HYBRID_LIGHT_ALGORITHMS,
  SIGNATURE_PROFILE_PQ_HYBRID_COMPACT_ALGORITHMS,
  SIGNATURE_PROFILE_MAXIMUM_PQ_ALGORITHMS,
} from "@majikah/majik-signature";
```

Pass a preset through the client's V3 `algorithms` option. Hybrid Standard remains the default; selecting a preset does not change the protocol version.

## Embedded and detached files

| Method | Behavior |
| --- | --- |
| `signFile(file, options?, source?)` | Create an embedded signature; V3 by default. |
| `signFileDetached(file, options?, source?)` | Create a detached `.mjksig` envelope; V3 by default. |
| `resignFile(file, options?)` | Strip the prior signature and create a fresh V3 envelope, retaining signer/algorithm policy constraints unless replaced. It does not continue the prior signature sequence. |
| `verifyFile(file, options?, source?)` | Verify an embedded V1/V2/V3 file and return protocol-specific cryptographic, trust, policy, timestamp, and seal evidence. |
| `verifyFileDetached(file, envelope, options?, source?)` | Verify file bytes against a detached V1, V2, or V3 envelope. |
| `extractSignature(file, options?)` | Extract versioned signatures from an embedded file. |
| `isFileSigned(file, options?)` | Detect whether an embedded signature exists. |
| `getV2Envelope(file, options?)` | Return a V2 envelope, or `null` when no V2 envelope is present. |
| `getV2EnvelopeInfo(file, options?)` | Read V2 policy, algorithms, signer records, version history, and integrity status. |
| `verifyFileChain(file, options?)` | Verify legacy V1/V2 version-chain integrity. V3 authenticated revision commitments use `verifyRevisionChain()`. |

Detached Office/ODF verification delegates byte handling to the core SDK. New detached signatures preserve exact original ODT bytes when no Majik-owned metadata entry exists; verification also retains compatibility with earlier canonicalized-ZIP detached signatures. Embedded Office signing keeps its existing canonical representation.

### File verification result

For V2 files, `VerifyResult.fileVerification` preserves the underlying `FileVerificationV2` response, including:

- Per-signature results and each signer’s `keySource`.
- Policy integrity and version-chain integrity.
- Seal integrity.
- The parsed V2 envelope, handler, and detected MIME type.

When `expectedSignerId` selects one signer, that signer is checked against caller-supplied trusted keys. By default, V3 verification requires trusted descriptors for every participant; applications may explicitly pass `allowEmbeddedSigners: true` to check unmatched participants with embedded keys (reported as `keySource: "embedded"`). For full-envelope trusted verification, supply every trusted participant in `expectedSigners`.

### Policies and algorithms

V3 file-signing options support:

- `algorithms`: signature key IDs to use.
- `hashAlgorithm`: registered V2 hash algorithm identifier.
- `policy`: authenticated V3 signer and algorithm policy commitment.
- `expectedSigners`: compatibility input used by the core SDK to build signer admission policy.
- `existingEnvelope` / `fileVersion`: continue an explicit V3 envelope and its authenticated revision-chain commitment.

Use the V2 envelope-specific accessors for crypto-agile key sets. Legacy-shaped helpers such as `getAllowlist()` may project only Ed25519 + ML-DSA-87 signers; they reject a V2 key set that cannot be represented losslessly.

## Sealing and timestamps

- `seal(file, options?, source?)`: create an authenticated V3 seal by default. Use explicit legacy selection for V1/V2.
- `verifySeal(file, options?)`: verify the seal through the matching protocol.
- `getSealInfo(file, options?)`: return normalized seal hash, timestamp, and sealer identity.
- `isSealed(file, options?)`: detect the sealed state.
- `signTSA(request, tsa, options?)`: issue a nonce/request-bound V3 TSA token using the selected local account; `signTSAV2()` is the explicit V2 compatibility method.
- `attachTSA(signature, timestamp, trustedTsaSigner?)`: attach the matching V3/V2 TSA token to a versioned record.
- `verifyTSA(signature, trustedTsaSigner?)`: verify V3 token consistency and optional external TSA trust; `verifyTSAV2()` handles V2.

## SignRoom

- `signSessionFile(file, options, source?)`: create a V3 detached file signature bound to an authenticated session context. `signSessionFileV2()` retains V2 compatibility.
- `verifySessionFile(file, envelope, options, source?)`: validate the session-context commitments, participant signatures, envelope integrity, and TSA policy. Expected session contexts and trusted participant keys are caller-supplied.

## Envelope and signer inspection

- `getV2Allowlist(file, options?)`: return the V2 algorithm-indexed allowlist.
- `getV2Signatories(file, options?)`: return V2 allowlisted participants with signed/pending status.
- `getV2EnvelopeInfo(file, options?)`: return V2 signer algorithms and tagged hashes, policy, file versions, and integrity checks.
- `getAllowlist()`, `getSignatories()`, `getAllSignatories()`, `getIssuer()`, and `getEnvelopeInfo()` remain legacy-shaped compatibility helpers.

## Encrypted reusable stamps

The client stores reusable image, audio, video, and text stamp assets as encrypted MJKB containers through `MajikSignatureStampManager`.

New stamps are created through `MajikFile.create()` and therefore use MJKB V4 with `@majikah/majik-file@2.0.0`:

~~~ts
const stamp = await client.createStamp(
  imageBytes,
  "image",
  "Primary Signature",
  { mimeType: "image/png" },
);

const plaintext = await client.decryptStampContent(stamp.id);
~~~

- `createStamp()` and `replaceStampContent()` write new MJKB V4 containers.
- `decryptStampContent()` decrypts an existing stamp using the selected account's local ML-KEM key.
- `hydrateStampsForActiveAccount()` restores account-scoped stamps and caches plaintext for the current unlocked session.
- `lockStamps()` zeroizes and clears cached decrypted stamp bytes.
- Stamp persistence stores the encrypted binary separately from the `MajikFileJSON` metadata. Private identity material is not serialized.
- Existing MJKB V1–V3 stamp binaries remain readable. Legacy stamp records without `schema_version` are accepted at the Majik File restoration boundary; the client does not automatically re-encrypt all persisted stamps during hydration.

Keep stamp storage adapters private to the application. Treat decrypted stamp bytes as sensitive and call `lockStamps()` when the session should release cached plaintext.

## Hash-aware history

`SignResult` and `VerifyResult` expose:

- `contentHash`: compatibility string containing the raw digest value.
- `contentHashAlgorithm`: V2/V3 algorithm identifier.
- `contentHashEntry`: full `{ alg, hash }` value.

For V2/V3 history, `SignatureOperation.digest` stores the raw digest and the optional `digestAlgorithm` and `digestEntry` fields preserve the hash namespace. Existing V1 records continue to use the historical untagged digest representation.

## MJKSMAP batch and streaming

The client defaults batch/map creation to the authenticated V3 API in core SDK 3.0.1:

| Method | Behavior |
| --- | --- |
| `readMjksMap(input)` | Parse and return the declared V1/V2/V3 manifest schema without upgrading older maps. |
| `signBatchDetached(files, options?)` | Create an authenticated V3 MJKSMAP by default. |
| `signBatchDetachedStream(files, options?)` | Sign exact one-shot sources sequentially with bounded-memory hashing, progress, and declared-length checks. |
| `verifyMjksMap(map, files, options?)` | Verify V1/V2/V3 maps through schema-specific dispatch, including V3 manifest authentication, tamper detection, and relocation. |
| `verifyMjksMapStream(map, files, options?)` | Verify exact one-shot sources using one pass per file and all registered manifest/signature hash algorithms. |
| `cosignMjksMap(map, files, options?)` | Extend the selected schema's entries while preserving its V1/V2/V3 manifest version. |
| `summarizeV2BatchVerification(results)` | Return aggregate counts for V2 verification outcomes. |

Pass `protocolVersion: 1` or `2` for legacy batch creation. Map parsing and verification preserve the source manifest schema and do not rewrite it.

V3 batch verification accepts `key`, `contactId`, `address`, algorithm-indexed `expectedSigners`, or a `trustProvider`. The verifier returns manifest integrity and per-file signer trust evidence. V2 retains its explicit legacy verification policy and V1 remains available for historical artifacts.

## V1 compatibility operations

Legacy V1/V2 signing-order and revision-set verification remains available. V3 uses signed order attestations and authenticated revision-chain commitments:

- `verifyFileOrder()` and `verifyFileDetachedOrder()` detect V2 inputs and call the core V2 order verifier with caller-resolved signer keys.
- `verifyMjksMapOrder()` verifies each V2 MJKSMAP entry through the core detached-order API; pass `protocolVersion: 2` when the manifest is expected to contain V2 entries.
- `verifyFileRevisions()` and `verifyFileRevisionsDetached()` verify the actual bytes of every supplied V2 revision, in addition to policy, version-chain, and seal integrity.
- V1 order, map-order, and revision verification remain available through explicit `protocolVersion: 1` compatibility paths. V1/V2 inputs remain on their declared protocol path. V3 signing-order attestations are checked with `verifySigningOrder()`; V3 revision evidence is checked with `verifyRevisionChain()`.

The client root re-exports `MajikSignatureOrderV3`, `SigningOrderV3JSON`, and `SigningOrderVerificationV3` from core SDK 3.0.1. Use the core class to create or parse attestations, then use `verifySigningOrder()` for the client-level verification adapter:

```ts
import {
  MajikSignatureClient,
  MajikSignatureOrderV3,
} from "@majikah/majik-signature-client";

const order = await MajikSignatureOrderV3.create(
  completedEnvelope,
  [issuerKey.fingerprint, reviewerKey.fingerprint],
  issuerKey,
  { id: "approval-order-001" },
);

const result = await client.verifySigningOrder({
  order: MajikSignatureOrderV3.fromJSON(order.toJSON()),
  envelope: completedEnvelope,
  expectedIssuer: MajikSignatureClient.expectedSignerFromKey(issuerKey),
  options: {
    content: originalContent,
    expectedSigners: [
      MajikSignatureClient.expectedSignerFromKey(reviewerKey),
    ],
  },
});
```

A valid result requires the original content bytes and caller-trusted descriptors for the issuer and every participant. JSON and deterministic-CBOR round trips are supported. The client does not infer authenticated order from signature-array position. Revision-chain commitments continue through `verifyRevisionChain()`.

V2 embedded signature removal is supported by `stripSignature()`, which delegates to the core SDK's format-aware `MajikSignatureEmbedV2.getUnsignedFileBytes()` operation.

The client-level `batchSignFiles()` helper fans out independent file-signing calls and defaults to V3; it is not an MJKSMAP batch format.

Contact JSON and compressed-card imports accept V1 and V2 formats and normalize both to V2. Contact storage hydration upgrades legacy V1 records; new writes, exports, and backups use the indexed V2 schema. The desktop MajikBytes PNG import remains an application/UI concern: decode the PNG to its invite string, then pass that string to `importContactFromString()`.


## Explicit V1/V2 compatibility methods

The regular creation methods default to V3. The following helpers pin a historical format internally, so callers do not need to pass `protocolVersion` and cannot accidentally override the helper's version selection.

| Workflow | V1 helper | V2 helper |
| --- | --- | --- |
| Raw signing with `SignResult` | `signV1()` | `signV2()` |
| Raw record creation | `signContentV1()` | `signContentV2()` |
| JSON serialization | `signToJSONV1()` | `signToJSONV2()` |
| Transport serialization | `signAndSerializeV1()` | `signAndSerializeV2()` |
| Embedded file signing | `signFileV1()` | `signFileV2()` |
| Detached file signing | `signFileDetachedV1()` | `signFileDetachedV2()` |
| File sealing | `sealV1()` | `sealV2()` |
| Independent embedded-file fan-out | `batchSignFilesV1()` | `batchSignFilesV2()` |
| Detached map/sidecar batch | `signBatchDetachedV1()` | `signBatchDetachedV2()` |
| Detached streaming batch | `signBatchDetachedStreamV1()` | `signBatchDetachedStreamV2()` |

Example:

```typescript
const v1Record = await client.signContentV1("Historical V1 content");
const v2Record = await client.signContentV2("Historical V2 content");

const v1Embedded = await client.signFileV1(file);
const v2Detached = await client.signFileDetachedV2(file);

const v1Batch = await client.signBatchDetachedV1(files);
const v2Stream = await client.signBatchDetachedStreamV2(streamInputs);
```

### V1 SignRoom and TSA

V1 SignRoom is supported by the core SDK as a detached workflow only:

- `signSessionFileV1(file, options, source?)` signs with a V1 session-context commitment.
- `verifySessionFileV1(file, envelope, options, source?)` requires authoritative session contexts and trusted public keys keyed by each participant's signer fingerprint.
- `signTSAV1(request, tsa, options?)` issues a legacy V1 timestamp token with the selected local account. The supplied `tsa.signerFingerprint` must match that account.
- `verifyTSAV1(signature, trustedTsaPublicKeys?)` verifies the attached V1 token, optionally pinned to trusted TSA keys.

These methods preserve V1 interoperability; they do not generate V3 artifacts. Session challenge issuance/consumption remains the session service's responsibility.

V2 session and TSA helpers are `signSessionFileV2()`, `verifySessionFileV2()`, `signTSAV2()`, and `verifyTSAV2()`. V3 uses the unsuffixed SignRoom and TSA methods.

## Security and compatibility regressions

The client test suite exercises declared-version parsing and serialization, V1/V2 compatibility, V3 content/file verification, detached sidecar tampering, malformed and truncated artifacts, manifest truncation, trusted-signer mismatch, session-context binding, V3 revision-chain tampering, and seal-bound chain-anchor evidence. The CI workflow runs TypeScript type checking, linting, tests, build, and a packed-tarball consumer smoke test on Node.js 22 and 24.

The V3 signing-order adapter delegates verification to the core capability registry. Core SDK 3.0.1 publicly exports `MajikSignatureOrderV3`; the client package root re-exports that class and its JSON/verification types. The client does not duplicate signing-order serialization, hashing, or cryptographic verification.

## Related documentation

- [README](README.md)
- [Migration tracker](MIGRATION_V2.md)
- [Changelog](CHANGELOG.md)
- [Security policy](SECURITY.md)

## V3 advanced evidence methods

- `buildRevisionChainHash(input)`: build a canonical V3 revision-chain commitment for inclusion in a signature.
- `verifyRevisionChain(input)`: verify revision entries and trusted signer commitments.
- `verifySigningOrder(input)`: verify a separate V3 signed order attestation.
- `createChainAnchorRequest(input)`: prepare a request bound to an authenticated envelope seal; no transaction is submitted.
- `verifyChainAnchor(input)`: validate supplied chain-anchor evidence using the explicit provider supplied in the request.

The client delegates all cryptographic checks to the V3 core capability registry. It does not infer signer trust from embedded keys or provide a built-in chain RPC provider.
