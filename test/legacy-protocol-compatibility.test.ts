import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { KeyId, type MajikKey } from "@majikah/majik-key";
import { MajikContact } from "@majikah/majik-contact";
import {
  HASH_ALGORITHM_ID,
  MajikHash,
  MajikSignature,
  MajikSignatureEnvelope,
  MajikSignatureRecordV1,
  MajikSignatureRecordV2,
  MajikSignatureRecordV3,
} from "@majikah/majik-signature";

import { MajikSignatureClient } from "../src/majik-signature-client.js";
import { arrayToBase64 } from "../src/core/utils/utilities.js";
import { getTestKey } from "./helpers/crypto.js";

const STAMP = "2026-12-31T12:00:00.000Z";
const SESSION_POLICY_HASH = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

const nodeGlobal = globalThis as typeof globalThis & {
  window?: typeof globalThis;
};
if (!("window" in nodeGlobal)) {
  Object.defineProperty(nodeGlobal, "window", {
    configurable: true,
    value: nodeGlobal,
  });
}

function blobFromText(text: string, type = "text/plain"): Blob {
  return new Blob([text], { type });
}

async function createClient(key: MajikKey): Promise<MajikSignatureClient> {
  const client = await MajikSignatureClient.create({});
  await client.keyManager.save(key);
  const expected = MajikSignatureRecordV1.expectedSignerFromKey(key);
  const contact = MajikContact.create(
    key.id,
    key.publicKey,
    arrayToBase64(key.mlKemPublicKey),
    key.fingerprint,
    { label: "Compatibility signer", notes: "", blocked: false },
    expected.edPublicKey,
    expected.mlDsaPublicKey,
  );
  client.addOwnAccount(contact);
  await client.setActiveAccount(key.id, true);
  return client;
}

describe("Phase D: explicit V1/V2 compatibility entry points", () => {
  let key: MajikKey;
  let secondKey: MajikKey;
  let client: MajikSignatureClient;

  beforeAll(async () => {
    [key, secondKey] = await Promise.all([getTestKey(), getTestKey()]);
  }, 120000);

  beforeEach(async () => {
    client = await createClient(key);
    await client.keyManager.save(secondKey);
    const expected = MajikSignatureRecordV1.expectedSignerFromKey(secondKey);
    client.addOwnAccount(MajikContact.create(
      secondKey.id,
      secondKey.publicKey,
      arrayToBase64(secondKey.mlKemPublicKey),
      secondKey.fingerprint,
      { label: "Second signer", notes: "", blocked: false },
      expected.edPublicKey,
      expected.mlDsaPublicKey,
    ));
  });

  it("pins raw, record, JSON, and serialized creation helpers to the requested version", async () => {
    const rawV1 = await client.signV1("legacy V1 raw content");
    const rawV2 = await client.signV2("algorithm-agile V2 raw content");
    expect(rawV1.signature).toBeInstanceOf(MajikSignatureRecordV1);
    expect(rawV2.signature).toBeInstanceOf(MajikSignatureRecordV2);

    const recordV1 = await client.signContentV1("legacy V1 record");
    const recordV2 = await client.signContentV2("algorithm-agile V2 record");
    expect(recordV1).toBeInstanceOf(MajikSignatureRecordV1);
    expect(recordV2).toBeInstanceOf(MajikSignatureRecordV2);

    const jsonV1 = await client.signToJSONV1("V1 JSON");
    const jsonV2 = await client.signToJSONV2("V2 JSON");
    expect(jsonV1.version).toBe(1);
    expect(jsonV2.version).toBe(2);

    const serializedV1 = await client.signAndSerializeV1("V1 serialization");
    const serializedV2 = await client.signAndSerializeV2("V2 serialization");
    expect(client.deserializeSignature(serializedV1)).toBeInstanceOf(MajikSignatureRecordV1);
    expect(client.deserializeSignature(serializedV2)).toBeInstanceOf(MajikSignatureRecordV2);

    expect((await client.verify("legacy V1 raw content", rawV1.signature)).valid).toBe(true);
    expect((await client.verify("algorithm-agile V2 raw content", rawV2.signature)).valid).toBe(true);
  });

  it("creates version-preserving embedded, detached, and per-file batch signatures", async () => {
    const file = blobFromText("legacy file bytes");
    const embeddedV1 = await client.signFileV1(file, { contentType: "text/plain" });
    const embeddedV2 = await client.signFileV2(file, { contentType: "text/plain" });
    expect(embeddedV1.signature.version).toBe(1);
    expect(embeddedV2.signature.version).toBe(2);
    expect((await client.verifyFile(embeddedV1.blob, { key })).valid).toBe(true);
    expect((await client.verifyFile(embeddedV2.blob, { key })).valid).toBe(true);

    const detachedV1 = await client.signFileDetachedV1(file);
    const detachedV2 = await client.signFileDetachedV2(file);
    expect(detachedV1.signature.version).toBe(1);
    expect(detachedV2.signature.version).toBe(2);
    expect((await client.verifyFileDetached(file, detachedV1.envelope, { key })).valid).toBe(true);
    expect((await client.verifyFileDetached(file, detachedV2.envelope, { key })).valid).toBe(true);

    const fanoutV1 = await client.batchSignFilesV1([{ file }]);
    const fanoutV2 = await client.batchSignFilesV2([{ file }]);
    expect(fanoutV1[0]?.signature?.version).toBe(1);
    expect(fanoutV2[0]?.signature?.version).toBe(2);
  });

  it("keeps V1/V2 detached map and streaming batch output schemas explicit", async () => {
    const file = blobFromText("batch member");
    const files = [{ path: "docs/member.txt", blob: file }];

    const v1 = await client.signBatchDetachedV1(files);
    expect(v1.mode).toBe("map");
    if (v1.mode !== "map") throw new Error("Expected a V1 map result");
    expect((await client.readMjksMap(v1.mapBlob)).toJSON().version).toBe(1);

    const v2 = await client.signBatchDetachedV2(files);
    expect(v2.mode).toBe("map");
    if (v2.mode !== "map") throw new Error("Expected a V2 map result");
    expect((await client.readMjksMap(v2.mapBlob)).toJSON().version).toBe(2);

    const streamInput = () => [{
      path: "docs/member.txt",
      source: file.stream(),
      totalBytes: file.size,
      mimeType: file.type,
    }];
    const streamedV1 = await client.signBatchDetachedStreamV1(streamInput(), { mode: "map" });
    expect(streamedV1.mode).toBe("map");
    if (streamedV1.mode !== "map") throw new Error("Expected a streamed V1 map result");
    expect((await client.readMjksMap(streamedV1.mapBlob)).toJSON().version).toBe(1);

    const streamedV2 = await client.signBatchDetachedStreamV2(streamInput(), { mode: "map" });
    expect(streamedV2.mode).toBe("map");
    if (streamedV2.mode !== "map") throw new Error("Expected a streamed V2 map result");
    expect((await client.readMjksMap(streamedV2.mapBlob)).toJSON().version).toBe(2);
  });

  it("seals legacy V1 and V2 file envelopes through their version-specific paths", async () => {
    const file = blobFromText("seal legacy files");
    const v1 = await client.signFileV1(file, {
      expectedSigners: [MajikSignatureRecordV1.expectedSignerFromKey(key)],
    });
    const sealedV1 = await client.sealV1(v1.blob);
    expect(await client.isSealed(sealedV1.blob, { protocolVersion: 1 })).toBe(true);
    expect((await client.verifySeal(sealedV1.blob, { protocolVersion: 1 })).valid).toBe(true);

    const v2 = await client.signFileV2(file);
    const sealedV2 = await client.sealV2(v2.blob);
    expect(await client.isSealed(sealedV2.blob, { protocolVersion: 2 })).toBe(true);
    expect((await client.verifySeal(sealedV2.blob, { protocolVersion: 2 })).valid).toBe(true);
  });

  it("retains supported V1 SignRoom and TSA issuance alongside V2/V3 APIs", async () => {
    const file = blobFromText("legacy SignRoom participant file");
    const sessionContext = {
      sessionId: "compat-session",
      challengeId: "compat-challenge",
      policyHash: SESSION_POLICY_HASH,
    };
    const signedSession = await client.signSessionFileV1(file, {
      sessionContext,
      timestamp: STAMP,
    });
    const publicKeys = MajikSignature.publicKeysFromMajikKey(key);
    const sessionVerification = await client.verifySessionFileV1(
      file,
      signedSession.envelope,
      {
        expectedSessionContexts: { [key.fingerprint]: sessionContext },
        expectedSignerPublicKeys: { [key.fingerprint]: publicKeys },
        now: new Date(STAMP),
      },
    );
    expect(signedSession.signature.toJSON().sessionContextHash).toBeDefined();
    expect(sessionVerification.valid).toBe(true);

    const wrongChallenge = await client.verifySessionFileV1(
      file,
      signedSession.envelope,
      {
        expectedSessionContexts: {
          [key.fingerprint]: {
            ...sessionContext,
            challengeId: "different-one-time-challenge",
          },
        },
        expectedSignerPublicKeys: { [key.fingerprint]: publicKeys },
        now: new Date(STAMP),
      },
    );
    expect(wrongChallenge.valid).toBe(false);

    const record = await client.signContentV1("V1 timestamp target");
    const tsaToken = await client.signTSAV1(
      record.buildTSARequestPayload(),
      { id: "compatibility-tsa", signerFingerprint: key.fingerprint },
      { timestamp: STAMP },
    );
    record.addTSA(tsaToken, publicKeys);
    expect(tsaToken.version).toBe(1);
    expect(client.verifyTSAV1(record, publicKeys).valid).toBe(true);
  });
});

describe("Phase E: adversarial and cross-version regressions", () => {
  let key: MajikKey;
  let wrongKey: MajikKey;
  let client: MajikSignatureClient;

  beforeAll(async () => {
    [key, wrongKey] = await Promise.all([getTestKey(), getTestKey()]);
  }, 120000);

  beforeEach(async () => {
    client = await createClient(key);
  });

  it("keeps V3 policy integrity separate from caller trust and enforces signer requirements", async () => {
    const file = blobFromText("V3 trust and policy evidence");
    const expected = MajikSignatureClient.expectedSignerFromKey(key);
    const signed = await client.signFile(file, {
      timestamp: STAMP,
      policy: {
        signers: { mode: "allowlist", allowedSigners: [expected] },
        algorithms: { mode: "issuer" },
        requiredSigners: [key.fingerprint],
        quorum: { minimumSigners: 1 },
      },
    });

    const accepted = await client.verifyFile(signed.blob, {
      expectedSigners: [expected],
      requireTrustedSigners: true,
      requiredSigners: [key.fingerprint],
      quorum: { minimumSigners: 1 },
      now: new Date(STAMP),
    });
    expect(accepted.valid).toBe(true);
    expect(accepted.fileVerification?.policyIntegrity.valid).toBe(true);
    expect(accepted.fileVerification?.policyEvaluation.satisfied).toBe(true);
    expect(accepted.fileVerification?.trusted).toBe(true);

    const wrongIdentity = MajikSignatureClient.expectedSignerFromKey(wrongKey);
    const rejected = await client.verifyFile(signed.blob, {
      expectedSigners: [wrongIdentity],
      requireTrustedSigners: true,
      now: new Date(STAMP),
    });
    expect(rejected.valid).toBe(false);
    expect(rejected.fileVerification?.policyIntegrity.valid).toBe(true);
    expect(rejected.fileVerification?.trusted).toBe(false);
  });

  it("enforces V3 TSA request binding, trusted identity, and freshness", async () => {
    await client.keyManager.save(wrongKey);
    const signature = await client.signContent("V3 timestamp subject", {
      timestamp: STAMP,
    });
    if (!(signature instanceof MajikSignatureRecordV3)) {
      throw new Error("Expected the unsuffixed signing method to produce V3");
    }

    const request = signature.buildTSARequestPayload();
    const tsaSigner = MajikSignatureClient.expectedSignerFromKey(wrongKey);
    const token = await client.signTSA(
      request,
      {
        id: "compatibility-v3-tsa",
        signerFingerprint: wrongKey.fingerprint,
      },
      {
        accountId: wrongKey.id,
        timestamp: STAMP,
      },
    );
    const stamped = await client.attachTSA(signature, token, tsaSigner, {
      expectedRequest: request,
      now: new Date(STAMP),
    });

    const valid = await client.verifyTSA(stamped, tsaSigner, {
      expectedRequest: request,
      now: new Date(STAMP),
    });
    expect(valid.valid).toBe(true);
    expect(valid.cryptographicallyValid).toBe(true);
    expect(valid.trusted).toBe(true);
    expect(valid.requestMatched).toBe(true);
    expect(valid.fresh).toBe(true);

    const stale = await client.verifyTSA(stamped, tsaSigner, {
      expectedRequest: request,
      now: new Date("2026-12-31T12:00:05.000Z"),
      maxAgeMs: 1,
    });
    expect(stale.valid).toBe(false);
    expect(stale.fresh).toBe(false);
  });

  it("rejects a truncated V2 sidecar without invoking the V1 envelope parser", async () => {
    const file = blobFromText("strict detached parser");
    const signed = await client.signFileDetachedV2(file);
    const bytes = new Uint8Array(await signed.mjksig.arrayBuffer());
    const truncated = new Blob([bytes.subarray(0, 7)]);
    const legacyParser = vi.spyOn(MajikSignatureEnvelope, "from");

    try {
      await expect(
        client.verifyFileDetached(file, truncated, { key }),
      ).rejects.toThrow();
      expect(legacyParser).not.toHaveBeenCalled();
    } finally {
      legacyParser.mockRestore();
    }
  });

  it("fails closed for a protocol-label substitution and truncated V3 maps", async () => {
    const v2 = await client.signContentV2("label substitution source");
    const mislabeled = { ...v2.toJSON(), version: 3 };
    expect(() => client.deserializeSignature(JSON.stringify(mislabeled))).toThrow();

    const batch = await client.signBatchDetached([
      { path: "docs/one.txt", blob: blobFromText("map member") },
    ]);
    const packed = await batch.manifest.toMJKSMAP();
    const packedBytes = new Uint8Array(await packed.arrayBuffer());
    await expect(
      client.readMjksMap(packedBytes.subarray(0, packedBytes.length - 1)),
    ).rejects.toThrow();
  });

  it("does not accept an embedded self-reported key when the caller supplies a different signer key", async () => {
    const file = blobFromText("trusted signer mismatch");
    const signed = await client.signFileDetached(file);
    const verification = await client.verifyFileDetached(
      file,
      signed.envelope,
      { key: wrongKey, requireTrustedSigners: true },
    );
    expect(verification.valid).toBe(false);
    expect(verification.cryptographicallyValid).toBe(true);
    expect(verification.trusted).toBe(false);
  });

  it("verifies V3 revision-chain commitments and detects a modified revision descriptor", async () => {
    const bytes = new TextEncoder().encode("revision one");
    const descriptor = {
      version: 3 as const,
      fileId: "compat-document",
      revision: 1,
      contentHash: MajikHash.digest(bytes, HASH_ALGORITHM_ID.SHA3_256).toJSON(),
      signerId: key.fingerprint,
      signedAt: STAMP,
    };
    const revisionHash = client.buildRevisionChainHash(descriptor);
    const signature = await MajikSignatureRecordV3.sign(bytes, key, {
      algorithms: [KeyId.ED25519, KeyId.ML_DSA_87],
      hashAlgorithm: HASH_ALGORITHM_ID.SHA3_256,
      policyHash: MajikHash.digest("compatibility revision policy"),
      versionChainHash: revisionHash,
      timestamp: STAMP,
    });
    const entry = {
      descriptor,
      revisionHash: revisionHash.toJSON(),
      signature: signature.toJSON(),
    };
    const verified = await client.verifyRevisionChain({
      entries: [entry],
      expectedSigners: [MajikSignatureClient.expectedSignerFromKey(key)],
      options: { now: new Date(STAMP) },
    });
    expect(verified.valid).toBe(true);

    const tampered = {
      ...entry,
      descriptor: { ...descriptor, revision: 2 },
    };
    const rejected = await client.verifyRevisionChain({
      entries: [tampered],
      expectedSigners: [MajikSignatureClient.expectedSignerFromKey(key)],
      options: { now: new Date(STAMP) },
    });
    expect(rejected.valid).toBe(false);
    expect(rejected.chainIntegrity).toBe(false);
  });

  it("binds V3 chain-anchor evidence to the exact sealed envelope and provider result", async () => {
    const envelope = await MajikSignature.v3.createEnvelope("anchored legacy client test", key, {
      signers: { mode: "open" },
      algorithms: { mode: "issuer" },
      timestamp: STAMP,
    });
    const sealed = await envelope.withSeal(key, { timestamp: STAMP });
    const request = client.createChainAnchorRequest({
      envelope: sealed,
      chain: "compat-chain",
      network: "testnet",
      options: { anchorId: "compat-anchor", createdAt: STAMP },
    });
    const evidence = {
      version: 3 as const,
      anchorId: request.anchorId,
      chain: request.chain,
      network: request.network,
      sealHash: request.sealHash,
      requestHash: request.requestHash,
      transactionId: "tx-compat-001",
      status: "finalized" as const,
      blockHeight: 100,
      blockTime: STAMP,
      confirmations: 24,
      observedAt: STAMP,
    };
    const provider = {
      verifyEvidence: async () => ({
        valid: true,
        status: "finalized" as const,
        confirmations: 24,
        finalized: true,
        sourceId: "compat-test-provider",
      }),
    };
    const verified = await client.verifyChainAnchor({
      envelope: sealed,
      request,
      evidence,
      provider,
      options: { minimumConfirmations: 12, requireFinalized: true },
    });
    expect(verified.valid).toBe(true);
    expect(verified.sealMatched).toBe(true);
    expect(verified.requestMatched).toBe(true);
    expect(verified.externallyVerified).toBe(true);

    const mismatched = await client.verifyChainAnchor({
      envelope: sealed,
      request,
      evidence: { ...evidence, sealHash: MajikHash.digest("different seal").toJSON() },
      provider,
    });
    expect(mismatched.valid).toBe(false);
    expect(mismatched.requestMatched).toBe(false);
  });
});
