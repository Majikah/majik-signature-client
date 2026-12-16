/**
 * Protocol-aware signature record helpers for the client.
 *
 * Cryptographic parsing and verification remain in @majikah/majik-signature.
 * The core SDK owns schema validation and version dispatch; this module adds
 * client-facing input types and normalized metadata without losing V2 hashes.
 */
import {
  MajikSignature as MajikSignatureCore,
  MajikSignatureRecordV1,
  MajikSignatureRecordV2,
} from "@majikah/majik-signature";
import type {
  MajikSignatureJSON,
  MajikSignatureV2JSON,
  SignatureInput,
  MajikHashJSON,
  HashAlgorithmId,
} from "@majikah/majik-signature";

export type ClientSignatureRecord =
  | MajikSignatureRecordV1
  | MajikSignatureRecordV2;

export type ClientSignatureInput = SignatureInput | string;

export type ClientSignatureJSON =
  | MajikSignatureJSON
  | MajikSignatureV2JSON;

export function isV2SignatureRecord(
  value: ClientSignatureRecord,
): value is MajikSignatureRecordV2 {
  return value.version === 2;
}

/**
 * Parse a record from a runtime instance, JSON object, JSON string, or the
 * Base64 transport string produced by record.serialize().
 *
 * The declared schema version selects exactly one parser. Parser failures are
 * surfaced and are never retried against another protocol version.
 */
export function parseSignatureRecord(
  input: ClientSignatureInput,
): ClientSignatureRecord {
  if (MajikSignatureRecordV1.isRecordInstance(input)) return input;
  if (MajikSignatureRecordV2.isRecordInstance(input)) return input;

  if (typeof input === "string") {
    const trimmed = input.trim();
    if (!trimmed) throw new TypeError("Signature input must not be empty");

    // Retain the client's existing raw-JSON string convenience while
    // delegating all schema validation and protocol dispatch to the core SDK.
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      return MajikSignatureCore.fromJSON(JSON.parse(trimmed) as unknown);
    }

    return MajikSignatureCore.deserialize(trimmed);
  }

  return MajikSignatureCore.fromJSON(input);
}

/** Parse a CBOR-encoded V1 or V2 record through the core version dispatcher. */
export function parseSignatureRecordCBOR(
  input: Uint8Array | ArrayBuffer,
): ClientSignatureRecord {
  return MajikSignatureCore.fromCBOR(input);
}

/** Return the declared version of an already parsed V1 or V2 record. */
export function getSignatureProtocolVersion(
  input: ClientSignatureRecord | ClientSignatureJSON,
): 1 | 2 {
  return MajikSignatureCore.getProtocolVersion(input);
}

/** Keep the legacy string digest field while adding an algorithm-tagged V2 hash. */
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
  if (isV2SignatureRecord(signature)) {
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

/** Normalize one V2 digest reference back into its explicit algorithm/hash parts. */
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
 * Build backward-compatible history digest fields from a tagged V2 hash.
 * Legacy records keep the historical plain digest string.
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
