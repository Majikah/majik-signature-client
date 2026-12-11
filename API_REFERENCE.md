# API Reference

This reference covers the V2-first public surface of `@majikah/majik-signature-client@2.0.0`. The package root is `@majikah/majik-signature-client`.

## Runtime requirement

Node.js **22.12.0 or newer** is required by the underlying Majik Signature 2.0.2 SDK.

## Public types

The package root exports these client-level types:

- `ClientSignatureRecord`: union of `MajikSignatureRecordV1` and `MajikSignatureRecordV2`.
- `ClientSignatureJSON`: union of the corresponding V1 and V2 JSON record shapes.
- `ClientSignOptions`: client signing options with `protocolVersion?: 1 | 2`; defaults to V2.
- `SignResult`: signature record, protocol version, signer ID, timestamp, content type, and digest metadata.
- `VerifyResult`: verification status, signer ID, content type, timestamp, digest metadata, used algorithms, and `keySource`.

V2 protocol types such as `ExpectedSignerV2`, `HashAlgorithmId`, `MajikHashJSON`, `EnvelopePolicyOptionsV2`, `SessionFileSignOptionsV2`, and V2 TSA types are exported by `@majikah/majik-signature`. Import those types from the core SDK.

## Protocol selection

### New V2 signatures (default)

```typescript
const signed = await client.sign("Content to approve");

signed.protocolVersion;        // 2
signed.contentHash;             // compatibility digest string
signed.contentHashAlgorithm;    // selected hash algorithm
signed.contentHashEntry;        // { alg, hash }
```

### Explicit V1 compatibility

```typescript
const legacy = await client.sign("Legacy content", {
  protocolVersion: 1,
});

const result = await client.verify("Legacy content", legacy.signature);
```

The parser uses the record's declared version. A failed V2 verification is not retried as V1.

## Trusted signer construction

`MajikSignatureClient.expectedSignerFromKey(key, algorithms?)` returns the V2 algorithm-indexed signer descriptor for a local `MajikKey`.

`MajikSignatureClient.expectedSignerV1FromKey(key)` returns the legacy fixed-field V1 signer object.

`client.getExpectedSignerV2(accountId?, algorithms?)` resolves a local stored account to an `ExpectedSignerV2`.

`client.buildExpectedSignersV2(refs)` resolves local keys and the currently persisted contact key fields. Contact resolution is temporarily limited to Ed25519 and ML-DSA-87 until the separate contact-schema migration is integrated.

## Content signatures

| Method | Behavior |
| --- | --- |
| `sign(content, options?, accountId?, source?)` | Sign content; V2 by default, V1 when `protocolVersion: 1`. |
| `signContent(content, options?)` | Convenience wrapper returning a versioned signature record. |
| `signToJSON(content, options?, accountId?)` | Sign and return the V1/V2 JSON record. |
| `signAndSerialize(content, options?, accountId?)` | Sign and return the record plus its serialized transport string. |
| `verify(content, signature, trustedKeys?, source?, now?)` | Asynchronous version-aware verification. |
| `verifyWithAccount(content, signature, accountId, source?, now?)` | Verify using a local account's public keys. |
| `verifyWithContact(content, signature, contactId, source?, now?)` | Verify against the contact's currently stored signing keys. |
| `verifyBatch(content, signatures, trustedKeys?, source?, now?)` | Verify a list of records and preserve input order. |
| `deserializeSignature(serialized)` | Parse a V1 or V2 record using its declared version. |
| `getSignatureMetadata(serialized)` | Read record version, signer, timestamp, content type, and tagged digest metadata. |

Verification is asynchronous in the V2 path. Callers must await all verification methods.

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

### File verification result

For V2 files, `VerifyResult.fileVerification` preserves the underlying `FileVerificationV2` response, including:

- Per-signature results and each signer’s `keySource`.
- Policy integrity and version-chain integrity.
- Seal integrity.
- The parsed V2 envelope, handler, and detected MIME type.

When `expectedSignerId` selects one signer, that signer is checked against caller-supplied trusted keys. Other signatures are still checked for cryptographic consistency using embedded keys and report `keySource: "embedded"`. For full-envelope trusted verification, supply every trusted participant in `expectedSigners`.

### Policies and algorithms

V2 file-signing options support:

- `algorithms`: signature key IDs to use.
- `hashAlgorithm`: registered V2 hash algorithm identifier.
- `policy`: unified V2 signer and algorithm admission policy.
- `expectedSigners`: compatibility input used by the core SDK to build signer admission policy.
- `existingEnvelope` / `fileVersion`: continue an explicit V2 envelope and its revision chain.

Use the V2 envelope-specific accessors for crypto-agile key sets. Legacy-shaped helpers such as `getAllowlist()` may project only Ed25519 + ML-DSA-87 signers; they reject a V2 key set that cannot be represented losslessly.

## Sealing and timestamps

- `seal(file, options?, source?)`: create a V2 seal by default. V1 is selected with `protocolVersion: 1`.
- `verifySeal(file, options?)`: verify the seal through the matching protocol.
- `getSealInfo(file, options?)`: return normalized seal hash, timestamp, and sealer identity.
- `isSealed(file, options?)`: detect the sealed state.
- `signTSA(request, tsa, options?)`: issue a V2 digest-bound TSA token using the selected local account.
- `attachTSA(signature, timestamp, trustedTsaSigner?)`: attach a V2 TSA token to a V2 record.
- `verifyTSA(signature, trustedTsaSigner?)`: verify token consistency and optionally the trusted TSA signer.

## SignRoom

- `signSessionFile(file, options, source?)`: create a V2 detached file signature bound to session context.
- `verifySessionFile(file, envelope, options, source?)`: validate the session-context commitments, participant signatures, envelope integrity, and TSA policy. Expected session contexts and trusted participant keys are caller-supplied.

## Envelope and signer inspection

- `getV2Allowlist(file, options?)`: return the V2 algorithm-indexed allowlist.
- `getV2Signatories(file, options?)`: return V2 allowlisted participants with signed/pending status.
- `getV2EnvelopeInfo(file, options?)`: return V2 signer algorithms and tagged hashes, policy, file versions, and integrity checks.
- `getAllowlist()`, `getSignatories()`, `getAllSignatories()`, `getIssuer()`, and `getEnvelopeInfo()` remain legacy-shaped compatibility helpers.

## Hash-aware history

`SignResult` and `VerifyResult` expose:

- `contentHash`: compatibility string containing the raw digest value.
- `contentHashAlgorithm`: V2 algorithm identifier.
- `contentHashEntry`: full `{ alg, hash }` value.

For V2 history, `SignatureOperation.digest` stores the raw digest and the optional `digestAlgorithm` and `digestEntry` fields preserve the hash namespace. Existing V1 records continue to use the historical untagged digest representation.

## Legacy-only operations and upstream gaps

The following APIs remain V1 compatibility operations until the core SDK provides corresponding V2 implementations:

- `signBatchDetached()`, `signBatchDetachedStream()`, `verifyMjksMap()`, `verifyMjksMapStream()`, map co-signing, and map-order verification.
- `verifyFileRevisions()` and `verifyFileRevisionsDetached()` for checking the bytes of every supplied historical revision. V2 `verifyFileChain()` checks the envelope's version-chain commitment and latest signed file.
- `stripSignature()`. The client rejects V2 files rather than passing them to the V1 stripping path.

The client-level `batchSignFiles()` helper fans out independent file-signing calls and defaults to V2. It is not an MJKSMAP batch format.

Generic algorithm-indexed contact-key persistence, backup migration, and contact key resolution are deferred until the separate `majik-contact` migration is complete.

## Related documentation

- [README](README.md)
- [Migration tracker](MIGRATION_V2.md)
- [Changelog](CHANGELOG.md)
- [Security policy](SECURITY.md)
