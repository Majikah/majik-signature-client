# API Reference

This reference covers the V3-first public surface of `@majikah/majik-signature-client@3.0.0`. The package root is `@majikah/majik-signature-client`.

## Runtime requirement

Node.js **22.12.0 or newer** is required by the underlying `@majikah/majik-signature@3.0.0` SDK.

## 3.0.0 protocol contract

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
| `signToJSON(content, options?, accountId?)` | Sign and return the V1/V2 JSON record. |
| `signAndSerialize(content, options?, accountId?)` | Sign and return the record plus its serialized transport string. |
| `verify(content, signature, trustedKeys?, source?, now?)` | Asynchronous version-aware verification. |
| `verifyWithAccount(content, signature, accountId, source?, now?)` | Verify using a local account's public keys. |
| `verifyWithContact(content, signature, contactId, source?, now?)` | Verify V2 records against the contact's indexed keys for the algorithms declared by the signature; preserve the legacy V1 signing-key path for V1 records. |
| `verifyBatch(content, signatures, trustedKeys?, source?, now?)` | Verify a list of records and preserve input order. |
| `deserializeSignature(serialized)` | Parse a V1 or V2 record using its declared version. |
| `deserializeSignatureCBOR(bytes)` | Decode a CBOR V1/V2 record using the core version dispatcher. |
| `getSignatureProtocolVersion(signature)` | Return the declared protocol version of a parsed record or supported JSON/Base64 input. |
| `getSignatureMetadata(serialized)` | Read record version, signer, timestamp, content type, and tagged digest metadata. |

Verification is asynchronous in the V2 path. Callers must await all verification methods.

### Core record-level verification

The client delegates cryptographic parsing and protocol dispatch to `@majikah/majik-signature@3.0.0`. Applications that need commitment-only operations can use the core facade directly:

- `MajikSignature.verifyCommitment()` verifies a V1 or V2 signature commitment without the original content bytes.
- `MajikSignature.verifyDigest()` checks a V1 Base64 SHA-256 digest or V2 algorithm-tagged digest against the signature commitment.
- `MajikSignature.verifyWithKey()` verifies a record directly using the public signing keys from a `MajikKey`.
- `MajikSignature.deserialize()` and `MajikSignature.fromCBOR()` parse records using the declared wire version.
- `MajikSignature.getProtocolVersion()` inspects an already parsed record or JSON record.

V2 commitment/digest checks require independently trusted, algorithm-indexed signer keys. Digest-only verification also assumes the supplied digest was established independently; it does not recompute the digest from source content.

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
| `signFile(file, options?, source?)` | Create an embedded signature; V2 by default. |
| `signFileDetached(file, options?, source?)` | Create a detached `.mjksig` envelope; V2 by default. |
| `resignFile(file, options?)` | Re-sign a V2 file as a new version while preserving its envelope policy and version history. |
| `verifyFile(file, options?, source?)` | Verify an embedded file and return normalized plus complete V2 integrity results. |
| `verifyFileDetached(file, envelope, options?, source?)` | Verify file bytes against a detached V1 or V2 envelope. |
| `extractSignature(file, options?)` | Extract versioned signatures from an embedded file. |
| `isFileSigned(file, options?)` | Detect whether an embedded signature exists. |
| `getV2Envelope(file, options?)` | Return a V2-payload envelope, or `null` for V1-only/unsigned files. |
| `getV2EnvelopeInfo(file, options?)` | Read V2 policy, algorithms, signer records, version history, and integrity status. |
| `verifyFileChain(file, options?)` | Verify V2 version-chain commitments and latest-file integrity, or use the legacy V1 chain verifier. |

Detached Office/ODF verification delegates byte handling to the core SDK. New detached signatures preserve exact original ODT bytes when no Majik-owned metadata entry exists; verification also retains compatibility with earlier canonicalized-ZIP detached signatures. Embedded Office signing keeps its existing canonical representation.

### File verification result

For V2 files, `VerifyResult.fileVerification` preserves the underlying `FileVerificationV2` response, including:

- Per-signature results and each signer’s `keySource`.
- Policy integrity and version-chain integrity.
- Seal integrity.
- The parsed V2 envelope, handler, and detected MIME type.

When `expectedSignerId` selects one signer, that signer is checked against caller-supplied trusted keys. Other signatures are still checked for cryptographic consistency using embedded keys and report `keySource: "embedded"`. For full-envelope trusted verification, supply every trusted participant in `expectedSigners`.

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
- `contentHashAlgorithm`: V2 algorithm identifier.
- `contentHashEntry`: full `{ alg, hash }` value.

For V2 history, `SignatureOperation.digest` stores the raw digest and the optional `digestAlgorithm` and `digestEntry` fields preserve the hash namespace. Existing V1 records continue to use the historical untagged digest representation.

## MJKSMAP batch and streaming

The client defaults its batch/map workflows to the V2-native API in core SDK 2.3.0:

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

V2 batch verification accepts `key`, `contactId`, `address`, or algorithm-indexed `expectedSigners`. Full-envelope trusted verification requires a trusted key set for every signer. Selecting `expectedSignerId` verifies that signer against caller keys and may leave other co-signers checked against embedded keys; inspect nested `keySource` values. V2 streaming requires trusted signers unless `allowEmbeddedSigners: true` is explicitly selected.

## V1 compatibility operations

The client now delegates V2 signing-order and archive-assisted revision verification to core SDK 2.3.0:

- `verifyFileOrder()` and `verifyFileDetachedOrder()` detect V2 inputs and call the core V2 order verifier with caller-resolved signer keys.
- `verifyMjksMapOrder()` verifies each V2 MJKSMAP entry through the core detached-order API; pass `protocolVersion: 2` when the manifest is expected to contain V2 entries.
- `verifyFileRevisions()` and `verifyFileRevisionsDetached()` verify the actual bytes of every supplied V2 revision, in addition to policy, version-chain, and seal integrity.
- V1 order, map-order, and revision verification remain available through explicit `protocolVersion: 1` compatibility paths. V1/V2 inputs remain on their declared protocol path. V3 signing-order attestations are checked with `verifySigningOrder()`; V3 revision evidence is checked with `verifyRevisionChain()`.

The V2 order results expose integrity and timestamp-trust details such as `integrityValid`, `fileContentValid`, `envelopeSignaturesValid`, `latestKeySource`, `usesUnattestedTimestamp`, and `untrustedTsaSigners`. Review these fields before presenting an order result as trusted evidence.

V2 embedded signature removal is supported by `stripSignature()`, which delegates to the core SDK's format-aware `MajikSignatureEmbedV2.getUnsignedFileBytes()` operation.

The client-level `batchSignFiles()` helper fans out independent file-signing calls and defaults to V3; it is not an MJKSMAP batch format.

Contact JSON and compressed-card imports accept V1 and V2 formats and normalize both to V2. Contact storage hydration upgrades legacy V1 records; new writes, exports, and backups use the indexed V2 schema. The desktop MajikBytes PNG import remains an application/UI concern: decode the PNG to its invite string, then pass that string to `importContactFromString()`.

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
