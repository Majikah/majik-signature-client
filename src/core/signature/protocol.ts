/**
 * Version-aware signature record helpers for the high-level client.
 *
 * Parsing, schema validation, serialization, and verification are owned by
 * `@majikah/majik-signature`. This module preserves protocol-specific types
 * while exposing one client-facing V1/V2/V3 union.
 */
import {
  MajikSignature as MajikSignatureCore,
  MajikSignatureRecordV1,
  MajikSignatureRecordV2,
  MajikSignatureRecordV3,
} from "@majikah/majik-signature";
import type {
  MajikSignatureJSON,
  MajikSignatureV2JSON,
  MajikSignatureV3JSON,
  SignatureInput,
  MajikHashJSON,
  HashAlgorithmId,
} from "@majikah/majik-signature";

/** Any parsed signature record supported by the client. */
export type ClientSignatureRecord =
  | MajikSignatureRecordV1
  | MajikSignatureRecordV2
  | MajikSignatureRecordV3;

/** Accepted record inputs plus the client's Base64/raw-JSON string convenience. */
export type ClientSignatureInput = SignatureInput | string;

/** JSON wire contracts supported by the client. */
export type ClientSignatureJSON =
  | MajikSignatureJSON
  | MajikSignatureV2JSON
  | MajikSignatureV3JSON;

/** Return whether a parsed record is a legacy V1 record. */
export function isV1SignatureRecord(
  value: ClientSignatureRecord,
): value is MajikSignatureRecordV1 {
  return value.version === 1;
}

/** Return whether a parsed record is a V2 record. */
export function isV2SignatureRecord(
  value: ClientSignatureRecord,
): value is MajikSignatureRecordV2 {
  return value.version === 2;
}

/** Return whether a parsed record is a V3 record. */
export function isV3SignatureRecord(
  value: ClientSignatureRecord,
): value is MajikSignatureRecordV3 {
  return value.version === 3;
}

/**
 * Parse a record instance, JSON object, JSON string, or the Base64 transport
 * string produced by `record.serialize()`.
 *
 * The declared schema version selects exactly one parser. Parser failures are
 * surfaced and are never retried against another protocol version.
 */
export function parseSignatureRecord(
  input: ClientSignatureInput,
): ClientSignatureRecord {
  if (MajikSignatureRecordV1.isRecordInstance(input)) return input;
  if (MajikSignatureRecordV2.isRecordInstance(input)) return input;
  if (MajikSignatureRecordV3.isRecordInstance(input)) return input;

  if (typeof input === "string") {
    const trimmed = input.trim();
    if (!trimmed) throw new TypeError("Signature input must not be empty");

    // Preserve raw JSON string convenience while leaving version checks and
    // schema validation to the core SDK's version-dispatching parser.
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      return MajikSignatureCore.fromJSON(JSON.parse(trimmed) as unknown);
    }

    return MajikSignatureCore.deserialize(trimmed);
  }

  return MajikSignatureCore.fromJSON(input);
}

/** Parse CBOR and dispatch using the record's declared wire version. */
export function parseSignatureRecordCBOR(
  input: Uint8Array | ArrayBuffer,
): ClientSignatureRecord {
  return MajikSignatureCore.fromCBOR(input);
}

/** Return the declared V1, V2, or V3 version of a record or JSON value. */
export function getSignatureProtocolVersion(
  input: ClientSignatureRecord | ClientSignatureJSON,
): 1 | 2 | 3 {
  return MajikSignatureCore.getProtocolVersion(input);
}

/**
 * Normalize the content digest without discarding the algorithm tag used by
 * V2 and V3. V1 keeps its historical untagged string digest.
 */
export function signatureHashMetadata(signature: ClientSignatureRecord): {
  contentHash: string;
  contentHashAlgorithm?: HashAlgorithmId;
  contentHashEntry?: MajikHashJSON;
  historyReference: string;
  historyOperation: {
    digest: string;
    digestAlgorithm?: HashAlgorithmId;
    digestEntry?: MajikHashJSON;
  };
} {
  if (signature.version === 2 || signature.version === 3) {
    const hash = signature.contentHash.toJSON();
    return {
      contentHash: hash.hash,
      contentHashAlgorithm: hash.alg,
      contentHashEntry: hash,
      historyReference: `${hash.alg}:${hash.hash}`,
      historyOperation: {
        digest: hash.hash,
        digestAlgorithm: hash.alg,
        digestEntry: hash,
      },
    };
  }

  return {
    contentHash: signature.contentHash,
    historyReference: signature.contentHash,
    historyOperation: { digest: signature.contentHash },
  };
}

/** Normalize an algorithm-tagged digest history reference. */
export function parseHashHistoryReference(
  reference: string,
): { algorithm: string; hash: string } | null {
  const separator = reference.indexOf(":");
  if (separator <= 0 || separator === reference.length - 1) return null;
  return {
    algorithm: reference.slice(0, separator),
    hash: reference.slice(separator + 1),
  };
}

/**
 * Build backwards-compatible history digest fields from a tagged V2/V3 hash.
 * V1 records retain their historical plain digest string.
 */
export function historyDigestMetadata(
  entry: MajikHashJSON | undefined,
  fallbackDigest: string,
): {
  digest: string;
  digestAlgorithm?: HashAlgorithmId;
  digestEntry?: MajikHashJSON;
} {
  return entry
    ? {
        digest: entry.hash,
        digestAlgorithm: entry.alg,
        digestEntry: entry,
      }
    : { digest: fallbackDigest };
}
