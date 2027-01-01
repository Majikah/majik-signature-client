import { describe, expect, it } from "vitest";
import {
  MajikSignature,
  MajikSignatureOrderV3,
} from "@majikah/majik-signature";
import { MajikSignatureClient } from "../src/majik-signature-client";
import { getTestKey } from "./helpers/crypto";

const STAMP = "2026-12-31T12:00:00.000Z";

// MajikKeyClient persists account ordering through window timers. In Node tests,
// expose the real global timer APIs through window without mocking them.
const nodeGlobal = globalThis as typeof globalThis & {
  window?: typeof globalThis;
};
if (!("window" in nodeGlobal)) {
  Object.defineProperty(nodeGlobal, "window", {
    configurable: true,
    value: nodeGlobal,
  });
}

describe("V3 signing-order integration with core SDK 3.0.1", () => {
  it("creates, JSON/CBOR round-trips, and verifies an issuer-authenticated order", async () => {
    const [issuerKey, reviewerKey] = await Promise.all([
      getTestKey(),
      getTestKey(),
    ]);
    const client = await MajikSignatureClient.create({});
    const originalContent = "Client signing-order compatibility";
    const expectedIssuer =
      MajikSignatureClient.expectedSignerFromKey(issuerKey);
    const expectedReviewer =
      MajikSignatureClient.expectedSignerFromKey(reviewerKey);

    const initialEnvelope = await MajikSignature.v3.createEnvelope(
      originalContent,
      issuerKey,
      {
        signers: {
          mode: "allowlist",
          allowedSigners: [expectedIssuer, expectedReviewer],
        },
        algorithms: { mode: "issuer" },
        timestamp: STAMP,
      },
    );
    const completedEnvelope = await MajikSignature.v3.coSign(
      originalContent,
      initialEnvelope,
      reviewerKey,
      { timestamp: STAMP },
    );

    const created = await MajikSignatureOrderV3.create(
      completedEnvelope,
      [issuerKey.fingerprint, reviewerKey.fingerprint],
      issuerKey,
      { id: "client-order-roundtrip", createdAt: STAMP },
    );
    const jsonRoundTrip = MajikSignatureOrderV3.fromJSON(created.toJSON());
    const cborRoundTrip = MajikSignatureOrderV3.fromCBOR(created.toCBOR());

    expect(jsonRoundTrip.toJSON()).toEqual(created.toJSON());
    expect(cborRoundTrip.toJSON()).toEqual(created.toJSON());

    const verified = await client.verifySigningOrder({
      order: cborRoundTrip,
      envelope: completedEnvelope,
      expectedIssuer,
      options: {
        content: originalContent,
        expectedSigners: [expectedReviewer],
        now: new Date(STAMP),
      },
    });

    expect(verified.valid).toBe(true);
    expect(verified.sequenceAuthenticated).toBe(true);
    expect(verified.identityTrusted).toBe(true);
    expect(verified.contentVerified).toBe(true);

    const tamperedOrder = MajikSignatureOrderV3.fromJSON({
      ...created.toJSON(),
      orderedSignerIds: [reviewerKey.fingerprint, issuerKey.fingerprint],
    });
    const rejected = await client.verifySigningOrder({
      order: tamperedOrder,
      envelope: completedEnvelope,
      expectedIssuer,
      options: {
        content: originalContent,
        expectedSigners: [expectedReviewer],
        now: new Date(STAMP),
      },
    });

    expect(rejected.valid).toBe(false);
    expect(rejected.orderMatches).toBe(false);
  }, 120_000);
});
