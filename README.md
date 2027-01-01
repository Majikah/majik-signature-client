# Majik Signature Client

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

![npm](https://img.shields.io/npm/v/@majikah/majik-signature-client) ![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-signature-client) [![Socket Badge](https://badge.socket.dev/npm/package/@majikah/majik-signature-client)](https://badge.socket.dev/npm/package/@majikah/majik-signature-client) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)

[![IANA MJKSIG](https://img.shields.io/badge/IANA-vnd.majikah.mjksig-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksig) [![IANA MJKSMAP](https://img.shields.io/badge/IANA-vnd.majikah.mjksmap-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksmap)

**Majik Signature Client** is the high-level TypeScript client for the Majikah signing stack. It extends `MajikKeyClient` with signature workflows, contact and group management, history, backups, and encrypted reusable stamp assets.

Version 3.0 makes **Majik Signature V3 the default** for new content signatures, embedded and detached file signatures, authenticated seals, batch manifests, SignRoom sessions, and TSA workflows. V1 and V2 records remain readable and verifiable; legacy creation remains available through explicit versioned helpers or `protocolVersion: 1 | 2`.

The 2.1 release upgrades encrypted reusable signature stamps to `@majikah/majik-file@2.0.0`. New stamps use **MJKB V4** by default. Existing V1–V3 stamp binaries remain restorable and decryptable, including legacy stamp metadata records that predate `schema_version`; hydration does not force a bulk re-encryption of stored stamps.

[![Click here for the full API reference](https://img.shields.io/badge/Click_here_for_the_full_API_reference-EA7F05?style=for-the-badge)](./API_REFERENCE.md)

[![Majik Signature](https://github.com/user-attachments/assets/8b5df018-b42a-465c-919a-c72e3663a11f)](https://majikah.solutions/products/majik-signature)



---

## Installation

The package is intended for browser applications and front-end bundlers, not direct Node.js runtime or CLI use. Node.js **22.12.0 or newer** is required for repository tooling and the consumer-bundle checks. It uses `@majikah/majik-signature@^3.0.1`, `@majikah/majik-key@^1.6.0`, and `@majikah/majik-key-client@^1.6.0`.

```bash
npm install @majikah/majik-signature-client
```

**Front-end bundler target:** the packed-artifact smoke test installs the npm tarball into a clean consumer and builds a small application with Vite. The bundle check exercises the package root and its transitive dependencies using the bundler-based module resolution intended for browser applications. Direct Node.js runtime imports and CLI use are outside this package's support target.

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

## V3 signing and verification

### Sign content

New signatures use V3 by default. Use `protocolVersion: 1` or `protocolVersion: 2` only when deliberately creating a historical wire format.

```typescript
const { signature, serialized, contentHash, contentHashAlgorithm } =
  await client.signAndSerialize("Approve release 2.0");

console.log(signature.version); // 3
console.log(contentHashAlgorithm); // e.g. SHA-256
```

The client exposes the full algorithm-tagged digest as `contentHashEntry` on `SignResult` and `VerifyResult`. The compatibility `contentHash` string remains available for existing integrations.

### Signature record serialization

The client uses the core SDK's version-aware record parser. Base64 JSON and raw JSON records are dispatched by their declared schema version; CBOR records use the same V1/V2/V3 dispatch:

```typescript
const record = client.deserializeSignature(serializedBase64);
const binaryRecord = client.deserializeSignatureCBOR(signatureCbor);

console.log(client.getSignatureProtocolVersion(record)); // 1, 2, or 3
```

Malformed and unsupported versions are rejected. A failed parse, verification, trust check, or policy check is never retried under another protocol version.


### Verify content

Verification is asynchronous. V3 results distinguish cryptographic validity from trust, policy, timestamp, and seal evidence.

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

For V3, provide an `ExpectedSignerV3` built from a trusted key source or configure a `trustProvider`. Embedded keys can support cryptographic self-consistency, but do not establish a real-world identity. Inspect `cryptographicallyValid`, `trusted`, per-signer trust evaluations, and policy evidence separately.

### File signing

Embedded and detached file signing default to V3.

```typescript
const signed = await client.signFile(file, {
  contentType: "application/pdf",
  hashAlgorithm: "hash:sha-256",
});

const verified = await client.verifyFile(signed.blob, {
  key: trustedMajikKey,
});

if (verified.valid) {
  console.log(verified.fileVerification?.policyIntegrity);
  console.log(verified.fileVerification?.policyEvaluation);
  console.log(verified.fileVerification?.sealIntegrity);
}
```

For V3, external trust and policy are explicit. Supply trusted participants through `expectedSigners`, or use a `trustProvider` to resolve signer identity. Configure `requireTrustedSigners`, `expectedSealer`, `expectedTsa`, `requiredSigners`, `quorum`, and timestamp age/skew limits according to your application policy. Embedded keys alone establish only cryptographic self-consistency, not real-world identity.

```typescript
const trustedSigners = [
  MajikSignatureClient.expectedSignerFromKey(issuerKey),
  MajikSignatureClient.expectedSignerFromKey(approverKey),
];

const verified = await client.verifyFile(signed.blob, {
  expectedSigners: trustedSigners,
});
```

### Immutable signature profiles

The core SDK exports immutable algorithm presets from `@majikah/majik-signature`. Pass one through the client's V3 `algorithms` option:

```typescript
import {
  SIGNATURE_PROFILE_PQ_HYBRID_COMPACT_ALGORITHMS,
} from "@majikah/majik-signature";

const pqCompact = await client.signFile(file, {
  algorithms: SIGNATURE_PROFILE_PQ_HYBRID_COMPACT_ALGORITHMS,
});
```

Hybrid Standard (Ed25519 + ML-DSA-87) remains the default. The presets are immutable convenience selections, not separate protocol versions.

Detached signing returns the clean file bytes and a separate `.mjksig` sidecar:

```typescript
const detached = await client.signFileDetached(file);
await saveFile("document.mjksig", detached.mjksig);
```

### V2 compatibility accessors

The V2-specific accessors keep arbitrary key IDs and tagged hashes intact:

- `getV2Envelope()` and `getV2EnvelopeInfo()`
- `getV2Allowlist()` and `getV2Signatories()`
- `expectedSignerV2FromKey()` and `buildExpectedSignersV2()`

The unsuffixed `getAllowlist()`, `getSignatories()`, `getAllSignatories()`, `getIssuer()`, and `getEnvelopeInfo()` return V3-native algorithm-indexed signer data for V3 envelopes, and legacy shapes for V1/V2 artifacts. Use `getV3Allowlist()`, `getV3Signatories()`, and `getV3EnvelopeInfo()` when the caller needs explicit V3 contracts. The `getV2*` accessors remain V2-only.

### File versions, policies, and seals

V3 file envelopes authenticate signer and algorithm policy commitments, signer trust, timestamps, and issuer-bound seal snapshots.

- `verifyFile()` returns V3 cryptographic validity, signer/sealer/TSA trust, policy evaluation, timestamp trust, seal integrity, and per-signer evidence.
- `verifyFileChain()` and the legacy revision-set methods remain for V1/V2; V3 revision continuity is verified through `verifyRevisionChain()` using authenticated `versionChainHash` commitments.
- `seal()` creates an authenticated V3 seal using the selected `MajikKey`; `verifySeal()`, `getSealInfo()`, and `isSealed()` dispatch across V1/V2/V3.

`stripSignature()` dispatches across V1/V2/V3 and delegates format-aware unsigned-byte extraction to the matching core implementation.

### V3 TSA and SignRoom

The unsuffixed TSA methods use V3 request-bound tokens:

- `signTSA()` issues a V3 token using a local TSA signing account.
- `attachTSA()` and `verifyTSA()` handle V3 token attachment and trust verification.
- `signTSAV2()` / `verifyTSAV2()` preserve V2 timestamp compatibility.
- `signTSAV1()` / `verifyTSAV1()` preserve historical V1 timestamp issuance and verification.

V3 SignRoom support is available through `signSessionFile()`, `signSessionFileEmbedded()`, `verifySessionFile()`, and `verifySessionFileEmbedded()`. V2 compatibility uses `signSessionFileV2()` and `verifySessionFileV2()`. The legacy V1 SignRoom API is detached-only and is available through `signSessionFileV1()` and `verifySessionFileV1()`. Verification requires caller-supplied authoritative session contexts and trusted participant keys; this client does not issue or consume one-time session challenges.

Experimental image-stamp inspection uses the SDK's `@majikah/majik-signature/experimental/stamp` export. The client's encrypted reusable stamp manager remains a separate ML-KEM-backed storage feature.

## V1 compatibility

The client continues to parse, serialize, and verify V1 signature records. V1/V2 writing remains opt-in. For direct, version-pinned creation, use the explicit helpers rather than repeatedly passing a protocol number:

```typescript
const legacyV1 = await client.signContentV1("Legacy V1 payload");
const legacyV2 = await client.signContentV2("Legacy V2 payload");

const v1Json = await client.signToJSONV1("Legacy V1 JSON");
const v2Serialized = await client.signAndSerializeV2("Legacy V2 transport");

const v1File = await client.signFileV1(file);
const v2Detached = await client.signFileDetachedV2(file);

const v1Map = await client.signBatchDetachedV1(batchFiles);
const v2Stream = await client.signBatchDetachedStreamV2(streamInputs);
```

Equivalent explicit methods are available for V1/V2 raw signing (`signV1()`, `signV2()`), content records, embedded and detached files, sealing, per-file fan-out batches, detached MJKSMAP/sidecar batches, and streaming batches. V1 SignRoom and TSA compatibility use `signSessionFileV1()` / `verifySessionFileV1()` and `signTSAV1()` / `verifyTSAV1()`; V2 SignRoom and TSA compatibility remain separately named V2 methods.

These helpers pin their protocol internally and do not allow an option to override the requested version. The unsuffixed methods remain V3-first. The default `expectedSignerFromKey()` returns a V3 algorithm-indexed key descriptor. Use `expectedSignerV2FromKey()` or `expectedSignerV1FromKey()` only for the corresponding historical protocol.

For record-level operations that do not require the original content bytes, the core facade exposes version-aware `verifyCommitment()` and `verifyDigest()`. These require independently trusted signer keys (and an independently established digest for digest-only verification); an embedded key alone proves self-consistency, not identity.


V1/V2 envelope, map, and legacy ordering helpers remain available for existing data. V3 uses authenticated order attestations and authenticated MJKSMAP manifests:

- `signBatchDetached()` and `signBatchDetachedStream()` create authenticated V3 manifests by default.
- `verifyMjksMap()` and `verifyMjksMapStream()` dispatch using the declared V1/V2/V3 schema and preserve the original manifest model.
- `cosignMjksMap()` extends V3 manifests without changing their schema; V1/V2 forms remain supported.
- `readMjksMap()` returns the declared V1/V2/V3 model and does not normalize historical manifests.
- Use `protocolVersion: 1` or `2` to intentionally create legacy batch output.

V3 signing-order attestations are now available directly from the client package root through the core SDK 3.0.1 `MajikSignatureOrderV3` export. Create an issuer-signed attestation for a completed, authenticated V3 envelope, serialize it as JSON or deterministic CBOR, and verify it through the client's `verifySigningOrder()` adapter. Verification must receive the original content bytes and caller-trusted descriptors for every participant; signature-array position alone is not proof.

```typescript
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

const verifiedOrder = await client.verifySigningOrder({
  order: MajikSignatureOrderV3.fromCBOR(order.toCBOR()),
  envelope: completedEnvelope,
  expectedIssuer: MajikSignatureClient.expectedSignerFromKey(issuerKey),
  options: {
    content: originalContent,
    expectedSigners: [
      MajikSignatureClient.expectedSignerFromKey(reviewerKey),
    ],
  },
});

if (!verifiedOrder.valid) {
  throw new Error(verifiedOrder.reason ?? "Signing order verification failed");
}
```

Legacy V1/V2 order checks remain available through their compatibility APIs.

The client-level `batchSignFiles()` helper fans out independent embedded file-signing calls and defaults to V3. It is not a replacement for the core SDK's MJKSMAP batch protocol.

## V3 streaming MJKSMAP

V3 streaming batch operations consume each canonical unsigned byte source once, sequentially, and produce an authenticated manifest. The core SDK handles the streaming hash pipeline while the client validates file count, manifest paths, MIME metadata, declared lengths, and configured byte bounds before consuming any source.

```typescript
const result = await client.signBatchDetachedStream(
  selectedFiles.map((file) => ({
    path: file.relativePath,
    source: file.blob.stream(),
    totalBytes: file.blob.size,
    mimeType: file.blob.type,
  })),
  {
    
    onProgress(progress) {
      console.log(progress.path, progress.bytesProcessed, progress.totalBytes);
    },
  },
);

await saveFile("batch.mjksmap", result.manifest.toMJKSMAP());
```

For legacy V1/V2 streaming output, pass `protocolVersion: 1` or `2`. All protocols preserve one-shot source semantics; streaming APIs operate on exact canonical unsigned bytes and do not rewrite inputs.
## V3 trust and advanced evidence

V3 verification can apply caller-supplied signer, sealer, and TSA expectations, a trust provider, and an algorithm lifecycle policy provider. It preserves the difference between cryptographic validity and whether the supplied trust and policy requirements were satisfied.

The client exposes thin adapters over core V3 evidence capabilities:

- `buildRevisionChainHash()` and `verifyRevisionChain()` for authenticated revision-chain commitments.
- `verifySigningOrder()` for signed signing-order attestations; do not infer an authenticated order from signature-array position.
- `createChainAnchorRequest()` to prepare a seal-bound external anchor request.
- `verifyChainAnchor()` to validate anchor evidence through an explicit provider. Request creation does not broadcast a transaction or perform implicit RPC calls.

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
- Buffered and streaming V3 MJKSMAP operations, plus V1/V2 compatibility flows.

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

See [API_REFERENCE.md](API_REFERENCE.md) for the public API surface, [V3_MIGRATION_PLAN.md](V3_MIGRATION_PLAN.md) for the 3.0.1 release scope, [SECURITY.md](SECURITY.md) for vulnerability reporting, and [CHANGELOG.md](CHANGELOG.md) for release notes.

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
