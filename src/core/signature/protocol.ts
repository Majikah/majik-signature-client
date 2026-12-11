/**
 * Protocol-aware signature record helpers for the client.
 *
 * Cryptographic parsing and verification remain in @majikah/majik-signature.
 * This module only dispatches by the declared schema version and normalizes
 * the client-facing representation without discarding V2 hash algorithms.
 */
import {
  MajikSignatureRecordV1,
  MajikSignatureRecordV2,
} from "@majikah/majik-signature";
import type {
  MajikSignatureJSON,
  MajikSignatureV2JSON,
  MajikHashJSON,
  HashAlgorithmId,
} from "@majikah/majik-signature";

export type ClientSignatureRecord =
  | MajikSignatureRecordV1
  | MajikSignatureRecordV2;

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
  input: ClientSignatureRecord | ClientSignatureJSON | string,
): ClientSignatureRecord {
  if (MajikSignatureRecordV1.isRecordInstance(input)) return input;
  if (MajikSignatureRecordV2.isRecordInstance(input)) return input;

  let value: unknown = input;
  if (typeof input === "string") {
    const trimmed = input.trim();
    if (!trimmed) throw new TypeError("Signature input must not be empty");
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      value = JSON.parse(trimmed) as unknown;
    } else {
      const binary = atob(trimmed);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
      }
      value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown;
    }
  }

  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    !("version" in value)
  ) {
    throw new TypeError("Signature must declare a supported version");
  }

  const version = (value as { version?: unknown }).version;
  if (version === 1) {
    return MajikSignatureRecordV1.fromJSON(value as MajikSignatureJSON);
  }
  if (version === 2) {
    return MajikSignatureRecordV2.fromJSON(value);
  }
  throw new TypeError(`Unsupported signature version: ${String(version)}`);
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
