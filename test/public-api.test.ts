import { describe, expect, it } from "vitest";
import { MajikSignatureClient } from "../src";

describe("package root exports", () => {
  it("exports the V2-first client and signer helpers", () => {
    expect(MajikSignatureClient).toBeTypeOf("function");
    expect(MajikSignatureClient.expectedSignerFromKey).toBeTypeOf("function");
    expect(MajikSignatureClient.expectedSignerV1FromKey).toBeTypeOf("function");
    expect(MajikSignatureClient.inspectStamp).toBeTypeOf("function");
    expect(MajikSignatureClient.isStamped).toBeTypeOf("function");
  });
});
