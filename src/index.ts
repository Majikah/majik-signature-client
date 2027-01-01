/**
 * Public package entry point.
 *
 * Re-exports the high-level signature client, its public types and managers,
 * storage adapters, backup helpers, and the underlying Majik Key primitives.
 * Prefer this entry point unless an application intentionally depends on a
 * narrower module path.
 */
export * from "./majik-signature-client";
export {
  MajikSignature as MajikSignatureCore,
  MajikSignatureRecordV1,
  MajikSignatureRecordV2,
  MajikSignatureRecordV3,
  MajikSignatureEnvelope,
  MajikSignatureEnvelopeV2,
  MajikSignatureEnvelopeV3,
  MajikSignatureMap,
  MajikSignatureMapV2,
  MajikSignatureMapV3,
  MajikSignatureEmbedV2,
  MajikSignatureEmbedV3,
  MajikSignatureProtocolImplementations,
} from "@majikah/majik-signature";
export type {
  ExpectedSigner,
  ExpectedSignerV2,
  ExpectedSignerV3,
  MajikSignatureJSON,
  MajikSignatureV2JSON,
  MajikSignatureV3JSON,
  VerificationResult,
  VerificationResultV2,
  VerificationResultV3,
  VerifyOptionsV3,
  MajikSignatureSignOptionsV3,
  SignFileV3Options,
  SignFileV3Result,
  SignFileDetachedV3Result,
  FileVerificationV2,
  FileVerificationV3,
  TrustProvider,
  SignatureAlgorithmPolicyProvider,
  MajikTSARequestV3,
  MajikTimestampV3,
  SignTSAOptionsV3,
  TSAVerificationOptionsV3,
  EnvelopeInputV3,
  BatchFileInputV3,
  SignBatchMapV3Options,
  SignBatchMapV3Result,
  BatchVerifyFileInputV3,
  BatchVerifyOptionsV3,
  BatchMapVerificationV3,
  BatchVerifySummaryV3,
  BatchStreamingOptionsV3,
  BatchStreamingVerifyOptionsV3,
} from "@majikah/majik-signature";


export {
  isV1SignatureRecord,
  isV2SignatureRecord,
  isV3SignatureRecord,
  parseSignatureRecord,
  parseSignatureRecordCBOR,
  getSignatureProtocolVersion,
  signatureHashMetadata,
  historyDigestMetadata,
} from "./core/signature/protocol";
export type {
  ClientSignatureRecord,
  ClientSignatureJSON,
  ClientSignatureInput,
} from "./core/signature/protocol";
export type * from "./core/types";
export * from "./core/contacts/majik-contact-manager";
export * from "./core/contacts/majik-contact-directory";
export * from "./core/contacts/majik-contact-groups";

export * from "./core/crypto/keystore-manager";

export * from "./core/storage";

export * from "./core/stamp/majik-signature-stamp";

export * from "@majikah/majik-key";

export * from "./core/log";

export { DEFAULT_USER_APP_PREFERENCES } from "./core/client-state-manager";

export * from "./core/utils/utilities";

export * from "./core/backup/constants";

export * from "./core/signature/v3-capabilities";
