import { describe, expect, it } from "vitest";
import {
  MajikSignatureClient,
  isV1SignatureRecord,
  isV2SignatureRecord,
  isV3SignatureRecord,
  parseSignatureRecord,
  parseSignatureRecordCBOR,
  getSignatureProtocolVersion,
  buildRevisionChainHashV3,
  verifyRevisionChainV3,
  verifySigningOrderV3,
  createChainAnchorRequestV3,
  verifyChainAnchorV3,
} from "../src";

describe("package root exports", () => {
  it("exports the V3-first client and version-specific signer helpers", () => {
    expect(MajikSignatureClient).toBeTypeOf("function");
    expect(MajikSignatureClient.expectedSignerFromKey).toBeTypeOf("function");
    expect(MajikSignatureClient.expectedSignerV2FromKey).toBeTypeOf("function");
    expect(MajikSignatureClient.expectedSignerV1FromKey).toBeTypeOf("function");
    expect(MajikSignatureClient.inspectStamp).toBeTypeOf("function");
    expect(MajikSignatureClient.isStamped).toBeTypeOf("function");
  });

  it("exports V1/V2/V3 protocol-dispatch helpers", () => {
    expect(isV1SignatureRecord).toBeTypeOf("function");
    expect(isV2SignatureRecord).toBeTypeOf("function");
    expect(isV3SignatureRecord).toBeTypeOf("function");
    expect(parseSignatureRecord).toBeTypeOf("function");
    expect(parseSignatureRecordCBOR).toBeTypeOf("function");
    expect(getSignatureProtocolVersion).toBeTypeOf("function");
    expect(MajikSignatureClient.prototype.deserializeSignature).toBeTypeOf("function");
    expect(MajikSignatureClient.prototype.deserializeSignatureCBOR).toBeTypeOf("function");
    expect(MajikSignatureClient.prototype.getSignatureProtocolVersion).toBeTypeOf("function");
  });

  it("exports the V3 advanced evidence adapters", () => {
    expect(buildRevisionChainHashV3).toBeTypeOf("function");
    expect(verifyRevisionChainV3).toBeTypeOf("function");
    expect(verifySigningOrderV3).toBeTypeOf("function");
    expect(createChainAnchorRequestV3).toBeTypeOf("function");
    expect(verifyChainAnchorV3).toBeTypeOf("function");
    expect(MajikSignatureClient.prototype.verifyRevisionChain).toBeTypeOf("function");
    expect(MajikSignatureClient.prototype.verifySigningOrder).toBeTypeOf("function");
    expect(MajikSignatureClient.prototype.createChainAnchorRequest).toBeTypeOf("function");
    expect(MajikSignatureClient.prototype.verifyChainAnchor).toBeTypeOf("function");
  });
});
