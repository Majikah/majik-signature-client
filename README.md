# Majik Signature Client

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

![npm](https://img.shields.io/npm/v/@majikah/majik-signature-client) ![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-signature-client) [![Socket Badge](https://badge.socket.dev/npm/package/@majikah/majik-signature-client)](https://badge.socket.dev/npm/package/@majikah/majik-signature-client) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)

[![IANA MJKSIG](https://img.shields.io/badge/IANA-vnd.majikah.mjksig-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksig) [![IANA MJKSMAP](https://img.shields.io/badge/IANA-vnd.majikah.mjksmap-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksmap)

**Majik Signature Client** is the high-level TypeScript client for the Majikah signing stack. It extends `MajikKeyClient` with signature workflows, contact and group management, history, backups, and encrypted reusable stamp assets.

Version 2.0 uses **Majik Signature V2 by default** for new content and file signatures. V1 records remain readable and verifiable, and V1 creation is available through an explicit protocol option.

The 2.1 release upgrades encrypted reusable signature stamps to `@majikah/majik-file@2.0.0`. New stamps use **MJKB V4** by default. Existing V1–V3 stamp binaries remain restorable and decryptable, including legacy stamp metadata records that predate `schema_version`; hydration does not force a bulk re-encryption of stored stamps.

[![Click here for the full API reference](https://img.shields.io/badge/Click_here_for_the_full_API_reference-EA7F05?style=for-the-badge)](./API_REFERENCE.md)

[![Majik Signature](https://github.com/user-attachments/assets/8b5df018-b42a-465c-919a-c72e3663a11f)](https://majikah.solutions/products/majik-signature)



---

## Installation

Requires Node.js **22.12.0 or newer**, matching the runtime requirement of Majik Signature 2.3.0.

```bash
npm install @majikah/majik-signature-client
```

## Initialize

```typescript
import { MajikSignatureClient } from "@majikah/majik-signature-client";

const client = await MajikSignatureClient.create({
  adapters: {
    contacts: myContactsAdapter,
    stamps: myStampsAdapter,
  },
});
```

## V2 signing and verification

### Sign content

New signatures are V2 unless `protocolVersion: 1` is requested.

```typescript
const { signature, serialized, contentHash, contentHashAlgorithm } =
  await client.signAndSerialize("Approve release 2.0");

console.log(signature.version); // 2
console.log(contentHashAlgorithm); // e.g. SHA-256
```

The client exposes the full algorithm-tagged digest as `contentHashEntry` on `SignResult` and `VerifyResult`. The compatibility `contentHash` string remains available for existing integrations.

### Signature record serialization

The client uses the core SDK's version-aware record parser. Base64 JSON and raw JSON records are dispatched by their declared schema version; CBOR records can be decoded with the same V1/V2 dispatch:

```typescript
const record = client.deserializeSignature(serializedBase64);
const binaryRecord = client.deserializeSignatureCBOR(signatureCbor);

console.log(client.getSignatureProtocolVersion(record)); // 1 or 2
```

Malformed and unsupported versions are rejected. A failed V2 parse or verification is never retried through V1.


### Verify content

Verification is asynchronous because V2 verification may involve multiple signature algorithms.

```typescript
const trustedSigner = MajikSignatureClient.expectedSignerFromKey(trustedMajikKey);
const result = await client.verify(
  "Approve release 2.0",
  serialized,
  trustedSigner,
);

if (result.valid) {
  console.log("Verified with:", result.algorithms);
  console.log("Trust source:", result.keySource); // "caller" or "embedded"
}
```

For V2, provide an `ExpectedSignerV2` built from a trusted key source. When no trusted public key is supplied, verification can use the record's embedded keys; the result reports `keySource: "embedded"`. Embedded keys establish self-consistency, not a real-world identity.

### File signing

Embedded and detached file signing also default to V2.

```typescript
const signed = await client.signFile(file, {
  contentType: "application/pdf",
  hashAlgorithm: "hash:sha-256",
  // algorithms: ["classic:ed25519", "pq:ml-dsa-87"],
});

The core SDK also exports immutable recommended algorithm presets from `@majikah/majik-signature`. For example:

```typescript
import {
  SIGNATURE_PROFILE_PQ_HYBRID_COMPACT_ALGORITHMS,
} from "@majikah/majik-signature";

const pqCompact = await client.signFile(file, {
  algorithms: SIGNATURE_PROFILE_PQ_HYBRID_COMPACT_ALGORITHMS,
});
```

The default remains Hybrid Standard (Ed25519 + ML-DSA-87). The presets are convenience selections, not separate protocol versions.


const verified = await client.verifyFile(signed.blob, {
  key: trustedMajikKey,
});

if (verified.valid) {
  console.log(verified.fileVerification?.policyIntegrity);
  console.log(verified.fileVerification?.versionChainIntegrity);
  console.log(verified.fileVerification?.sealIntegrity);
}
```

For full-envelope trust verification, pass all trusted participants through `expectedSigners`. When a specific `expectedSignerId` is selected, that signer is checked against caller-supplied trusted keys while the remaining signatures are checked against their embedded keys for cryptographic and envelope integrity; their individual results retain `keySource: "embedded"`. Without a selected signer, every signer must be in the trusted set unless `allowEmbeddedSigners: true` is explicitly enabled.

```typescript
const trustedSigners = [
  MajikSignatureClient.expectedSignerFromKey(issuerKey),
  MajikSignatureClient.expectedSignerFromKey(approverKey),
];

const verified = await client.verifyFile(signed.blob, {
  expectedSigners: trustedSigners,
});
```

Detached signing returns the clean file bytes and a separate `.mjksig` sidecar:

```typescript
const detached = await client.signFileDetached(file);
await saveFile("document.mjksig", detached.mjksig);
```

### V2 envelope and signer information

The V2-specific accessors keep arbitrary key IDs and tagged hashes intact:

- `getV2Envelope()` and `getV2EnvelopeInfo()`
- `getV2Allowlist()` and `getV2Signatories()`
- `expectedSignerFromKey()` and `buildExpectedSignersV2()`

The existing `getAllowlist()`, `getSignatories()`, and related V1-shaped helpers remain available as compatibility projections. They only represent a V2 signer when its key set can be losslessly projected to the legacy Ed25519 + ML-DSA-87 shape. Use the V2 accessors for other algorithms.

### File versions, policies, and seals

V2 file envelopes support algorithm-tagged content hashes, unified signer/algorithm policies, and file-version chain commitments.

- `verifyFile()` returns the full V2 result, including per-signer results, key source, policy integrity, version-chain integrity, and seal integrity.
- `verifyFileChain()` exposes those V2 integrity checks and latest-file signature results.
- `seal()`, `verifySeal()`, `getSealInfo()`, and `isSealed()` dispatch across V1 and V2.
- `verifyFileRevisions()` and `verifyFileRevisionsDetached()` remain V1 historical-payload verifiers. The current core SDK does not yet expose a V2 operation that checks each supplied prior-revision file's bytes; for V2 use `verifyFileChain()` to validate the envelope's version-chain commitment and the latest signed file.

`stripSignature()` supports both protocols. For V2 files the client delegates format-aware unsigned-byte extraction to `MajikSignatureEmbedV2.getUnsignedFileBytes()`.

### V2 TSA and SignRoom

The client wraps V2 TSA issuance, attachment, and verification:

- `signTSA()` issues a token using a local TSA signing account.
- `attachTSA()` attaches a V2 token to a V2 signature record.
- `verifyTSA()` validates token consistency and, when supplied, the trusted TSA key.

V2 SignRoom support is available through `signSessionFile()` and `verifySessionFile()`. Verification requires caller-supplied session contexts and trusted participant keys. Session-context and TSA trust results are retained in the SDK response.

Experimental image-stamp inspection uses the SDK's `@majikah/majik-signature/experimental/stamp` export. The client's encrypted reusable stamp manager remains a separate ML-KEM-backed storage feature.

## V1 compatibility

The client continues to parse, serialize, and verify V1 signature records. V1 writing is opt-in:

```typescript
const legacySignature = await client.signContent("Legacy payload", {
  protocolVersion: 1,
});

const trustedLegacyKeys =
  MajikSignatureClient.expectedSignerV1FromKey(trustedMajikKey);

const result = await client.verify(
  "Legacy payload",
  legacySignature,
  trustedLegacyKeys,
);
```

The default `expectedSignerFromKey()` now returns the V2 algorithm-indexed key descriptor. Use `expectedSignerV1FromKey()` only when working with legacy V1 APIs.

For record-level operations that do not require the original content bytes, the core facade exposes version-aware `verifyCommitment()` and `verifyDigest()`. These require independently trusted signer keys (and an independently established digest for digest-only verification); an embedded key alone proves self-consistency, not identity.


V1 envelope/map and revision-order helpers remain available for existing data. The current `@majikah/majik-signature@2.3.0` release provides the V2-native MJKSMAP batch workflows and V2 signing-order verification:

- `signBatchDetached()` and `signBatchDetachedStream()` create schema-v2 manifests or separate MJKSIG sidecars by default.
- `verifyMjksMap()` and `verifyMjksMapStream()` perform V2 verification, including tagged multi-hash matching, path-first tamper detection, relocation, and full envelope policy/version/seal integrity.
- `cosignMjksMap()` extends each matching V2 entry using core detached-signature APIs.
- `readMjksMap()` imports legacy schema-v1 JSON maps and normalizes them to the V2 model by default.
- Set `protocolVersion: 1` to retain legacy V1 batch output and verification.

V2 streaming verification requires caller-trusted signer keys unless `allowEmbeddedSigners: true` is explicitly selected. The core SDK 2.3.0 also provides V2 embedded and detached signing-order verification, while this client wraps those APIs for files and MJKSMAP entries. Use `protocolVersion: 1` explicitly for legacy V1 order checks.

The client-level `batchSignFiles()` helper fans out independent file-signing calls and defaults to V2. It is not a replacement for the core SDK's MJKSMAP batch protocol.

## V2 streaming MJKSMAP

V2 streaming batch operations consume each canonical unsigned byte source once, sequentially. The core SDK handles the streaming hash pipeline while the client validates file count, manifest paths, MIME metadata, declared lengths, and configured byte bounds before consuming any source.

```typescript
const result = await client.signBatchDetachedStream(
  selectedFiles.map((file) => ({
    path: file.relativePath,
    source: file.blob.stream(),
    totalBytes: file.blob.size,
    mimeType: file.blob.type,
  })),
  {
    mode: "map",
    onProgress(progress) {
      console.log(progress.path, progress.bytesProcessed, progress.totalBytes);
    },
  },
);

if (result.mode === "map") {
  await saveFile("batch.mjksmap", result.mapBlob);
}
```

For legacy V1 stream output, pass `protocolVersion: 1`. Both protocols preserve one-shot source semantics; the streaming APIs operate on exact canonical unsigned bytes and do not rewrite inputs.
## Contacts and trusted signers

The client supports the algorithm-indexed contact model from `@majikah/majik-contact@1.0.0`. Contact import accepts both legacy V1 and V2 cards, normalizes them to the V2 runtime, and writes V2 contact records to storage and backups. Hydration also reads persisted V1 records and upgrades them to V2 without changing the contact ID, fingerprint, or key material.

V2 contact verification selects the algorithms declared by the signature from the contact's indexed keys. `buildExpectedSignersV2()` selects only locally registered signature algorithms present on the contact. KEM, key-agreement, and wallet keys are not used as signature verification keys. V1 signature verification retains the legacy Ed25519 + ML-DSA-87 compatibility path.

The desktop PNG invite flow uses `MajikBytes.fromPNG(file)` to recover the embedded UTF-8 invite string, then passes that string to `importContactFromString()`. The client receives the invite string, decompresses its V1 or V2 contact card, and normalizes it through Majik Contact.

## Existing capabilities

The client continues to provide:

- MajikKey account creation, import/export, lock/unlock, and active-account handling.
- Contact and group CRUD, favorites, and blocked lists.
- Encrypted reusable stamp storage and decryption.
- History records, backup/restore, and storage-adapter integration.
- Buffered file operations and the existing V1 streaming MJKSMAP compatibility flows.

### V1 streaming MJKSMAP behavior

The 1.6.0 streaming batch wrappers remain supported for V1 MJKSMAP operations. Pass one-shot byte sources and the known source length:

```typescript
const signed = await client.signBatchDetachedStream(
  selectedFiles.map((file) => ({
    path: file.relativePath,
    source: file.blob.stream(),
    totalBytes: file.blob.size,
    mimeType: file.blob.type,
  })),
  {
    protocolVersion: 1,
    mode: "map",
    continueOnError: true,
    onProgress(progress) {
      console.log(progress.path, progress.bytesProcessed, progress.totalBytes);
    },
  },
);

if (signed.mode === "map") {
  await saveFile("batch.mjksmap", signed.mapBlob);
}
```

Legacy V1 streaming MJKSMAP verification requires `protocolVersion: 1` and a trusted key, contact, or address. Files are consumed sequentially, and these detached batch APIs operate on the exact canonical bytes supplied; they do not strip embedded signatures or rewrite files.

The client applies preflight limits before consuming a stream: up to 10,000 files, manifest paths up to 4,096 UTF-16 code units, MIME metadata up to 1,024 code units, and non-negative safe-integer byte limits. The core SDK remains responsible for MJKSMAP/MJKSIG parsing, envelope validation, cryptographic checks, and stream hashing.

## Security

Verification against an embedded key set is not equivalent to identity authentication. Resolve keys through trusted channels, and inspect `keySource` in file-verification results before making authorization decisions. When verifying multi-signer envelopes, provide the full trusted signer set unless embedded-key verification is explicitly acceptable.

Do not treat signed files as safe to open, render, extract, or execute. Apply application-level file-type, size, and authorization policy before processing. Keep private keys and recovery phrases secret, and avoid logging source contents or key material.

See [API_REFERENCE.md](API_REFERENCE.md) for the public API surface, [MIGRATION_V2.md](MIGRATION_V2.md) for migration status, [SECURITY.md](SECURITY.md) for vulnerability reporting, and [CHANGELOG.md](CHANGELOG.md) for release notes.

[![Majik Signature](https://github.com/user-attachments/assets/b52e1732-d5a5-41ce-bcc7-a74555899b90)](https://majikah.solutions/products/majik-signature/download)

## Contributing

If you want to contribute or help extend support to more platforms or file formats, reach out via email. All contributions are welcome!

---

## License

[Apache-2.0](LICENSE) — free for personal and commercial use.

---

## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

**Developer**: [Josef Elijah Fabian](https://github.com/jedlsf)
**GitHub**: [https://github.com/Majikah](https://github.com/Majikah)
**Project Repository**: [https://github.com/Majikah/majik-signature-client](https://github.com/Majikah/majik-signature-client)

---

## Contact

- **Business Email**: [business@majikah.solutions](mailto:business@majikah.solutions)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)
- **Majikah Ecosystem**: [https://majikah.solutions](https://majikah.solutions)
