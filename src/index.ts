/**
 * Public package entry point.
 *
 * Re-exports the high-level signature client, its public types and managers,
 * storage adapters, backup helpers, and the underlying Majik Key primitives.
 * Prefer this entry point unless an application intentionally depends on a
 * narrower module path.
 */
export * from "./majik-signature-client.js";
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
  MajikSignatureOrderV3,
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
  SigningOrderV3JSON,
  SigningOrderVerificationV3,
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
} from "./core/signature/protocol.js";
export type {
  ClientSignatureRecord,
  ClientSignatureJSON,
  ClientSignatureInput,
} from "./core/signature/protocol.js";
export type * from "./core/types.js";
export * from "./core/contacts/majik-contact-manager.js";
export * from "./core/contacts/majik-contact-directory.js";
export * from "./core/contacts/majik-contact-groups.js";

export * from "./core/crypto/keystore-manager.js";

export * from "./core/storage/index.js";

export * from "./core/stamp/majik-signature-stamp.js";

export * from "@majikah/majik-key";

export * from "./core/log/index.js";

export { DEFAULT_USER_APP_PREFERENCES } from "./core/client-state-manager.js";

export * from "./core/utils/utilities.js";

export * from "./core/backup/constants.js";

export * from "./core/signature/v3-capabilities.js";
