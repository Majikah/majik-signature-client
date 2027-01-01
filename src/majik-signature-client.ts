/**
 * MajikSignatureClient.ts
 *
 * High-level wrapper client for MajikSignature.
 *
 * Extends MajikKeyClient, which owns all MajikKey account management
 * (create/import/replace, lock/unlock, passphrase, active-account tracking,
 * account ordering, and base events). This class adds everything specific
 * to Majik Signature: the contact directory, stamps, signing, verification,
 * seal/multi-sig, and backup/restore.
 *
 * Designed to be used alongside MajikSignature in the same webapp.
 * Accounts are automatically shared via the base class's keyManager.
 * Contacts are shared by passing the same MajikContactManager instance
 * to both MajikSignature and MajikSignatureClient at construction time.
 */

import { KeyId, MajikKey, MajikKeyAddress } from "@majikah/majik-key";
import { decode as decodeCbor } from "cbor-x";

import {
  BatchFileInput,
  BatchSignOptions,
  BatchVerifyInput,
  MajikSignature as MajikSignatureCore,
  MajikSignatureRecordV1 as MajikSignature,
  MajikSignatureRecordV2,
  MajikSignatureRecordV3,
  MajikSignatureEnvelope,
  MajikSignatureEnvelopeV2,
  MajikSignatureEnvelopeV3,
  MajikSignatureMap,
  MajikSignatureMapV2,
  MajikSignatureMapV3,
  MajikSignatureProtocolImplementations,
  MajikSignatureEmbedV2,
  MajikSignatureEmbedV3,
  MajikSignatureSessionV2,
  MajikHash,
  knownSignatureAlgorithms,
  DEFAULT_SIGNATURE_ALGORITHMS,
  normalizeToBytes,
  normalizeToBlob,
} from "@majikah/majik-signature";

import type {
  BatchVerifyOptions,
  BatchStreamingOptions,
  BatchStreamingVerifyOptions,
  StreamingBatchFileInput,
  StreamingBatchVerifyInput,
  EnvelopeInfo,
  EnvelopeInput,
  EnvelopeInputV2,
  EnvelopeInputV3,
  ExpectedSigner,
  ExpectedSignerV2,
  ExpectedSignerV3,
  FileLike,
  FileVerifyResult,
  FileVerificationV2,
  FileVerificationV3,
  FileSignatureVerificationV2,
  MajikSignatureJSON,
  MajikSignatureV2JSON,
  MajikSignatureV3JSON,
  MajikSignerPublicKeys,
  MajikTimestamp,
  MajikTimestampV2,
  MjksMapResolveStatus,
  MjksMapResolveStatusV2,
  SealInfo,
  SealVerificationResult,
  SignatoriesFilter,
  SignatoriesResult,
  SignatoryInfo,
  SignatureOrderResult,
  SignatureOrderResultV2,
  RevisionSetVerificationV2,
  ResolveExpectedSignerV2,
  SignOptions,
  SignOptionsV2,
  VerificationResult,
  VerificationResultV2,
  VerificationResultV3,
  VerifyOptionsV3,
  MajikSignatureSignOptionsV3,
  HashAlgorithmId,
  MajikHashJSON,
  SignFileV2Options,
  SignFileV2Result,
  SignFileDetachedV2Result,
  SignFileV3Options,
  SignFileV3Result,
  SignFileDetachedV3Result,
  VerifyFileV3Options,
  SessionFileSignOptionsV2,
  SessionFileVerifyOptionsV2,
  SessionFileVerificationResultV2,
  SessionFileVerificationResultV3,
  SignRoomSignFileV3Options,
  SignRoomVerifyFileV3Options,
  MajikTSARequestV2,
  MajikTSARequestV3,
  MajikTimestampV3,
  SignTSAOptionsV2,
  SignTSAOptionsV3,
  TSAVerificationOptionsV3,
  EnvelopePolicyOptionsV2,
  EnvelopePolicyOptionsV3,
  FileVersionV2Input,
  BatchFileInputV2,
  BatchSignOptionsV2,
  BatchSignResultV2,
  BatchVerifyInputV2,
  BatchVerifyOptionsV2,
  BatchStreamingOptionsV2,
  StreamingBatchFileInputV2,
  StreamingBatchVerifyInputV2,
  BatchStreamingVerifyOptionsV2,
  FileVerifyResultV2,
  BatchVerifySummaryV2,
  BatchFileInputV3,
  SignBatchMapV3Options,
  SignBatchMapV3Result,
  StreamingBatchFileInputV3,
  BatchStreamingOptionsV3,
  BatchVerifyFileInputV3,
  BatchVerifyOptionsV3,
  BatchMapVerificationV3,
  StreamingBatchVerifyInputV3,
  BatchStreamingVerifyOptionsV3,
  BatchVerifySummaryV3,
  TrustProvider,
  SignatureAlgorithmPolicyProvider,
  MjksMapV2JSON,
  MjksMapV3JSON,
  MjksMapEntryV2,
  MjksMapJSON,
} from "@majikah/majik-signature";
import { MajikImageSignature } from "@majikah/majik-signature/experimental/stamp";
import {
  buildRevisionChainHashV3,
  verifyRevisionChainV3,
  verifySigningOrderV3,
  createChainAnchorRequestV3,
  verifyChainAnchorV3,
} from "./core/signature/v3-capabilities.js";
import type {
  ClientRevisionChainBuildInputV3,
  ClientRevisionChainVerifyInputV3,
  ClientRevisionChainVerificationV3,
  ClientSigningOrderVerifyInputV3,
  ClientSigningOrderVerificationV3,
  ClientChainAnchorCreateInputV3,
  ClientChainAnchorRequestV3,
  ClientChainAnchorVerifyInputV3,
  ClientChainAnchorVerificationV3,
} from "./core/signature/v3-capabilities.js";
import { arrayToBase64, base64ToUint8Array } from "./core/utils/utilities.js";
import {
  isV2SignatureRecord,
  isV3SignatureRecord,
  parseSignatureRecord,
  signatureHashMetadata,
  historyDigestMetadata,
  parseSignatureRecordCBOR,
  getSignatureProtocolVersion as getSignatureProtocolVersionFromRecord,
} from "./core/signature/protocol.js";
import type {
  ClientSignatureRecord,
  ClientSignatureJSON,
} from "./core/signature/protocol.js";

import { AppBackUpData, MAJIK_API_RESPONSE } from "./core/types.js";

import {
  MajikContactManager,
  MajikContactManagerAdapters,
} from "./core/contacts/majik-contact-manager.js";
import { MajikContactManagerJSON } from "./core/contacts/types.js";
import {
  MajikContact,
  MajikContactGroup,
  MajikContactGroupMeta,
  MajikContactMeta,
  SerializedMajikContactV1,
  SerializedMajikContactV2,
} from "@majikah/majik-contact";
import { ClientStateManager } from "./core/client-state-manager.js";
import {
  ClientStateStorageAdapter,
  InMemoryClientStateAdapter,
  InMemoryStampstoreAdapter,
  MajikSignatureStampStorageAdapter,
  UserAppPreferences,
} from "./core/storage/index.js";
import { MajikCompressedJSON } from "@majikah/majik-cjson";
import { prependMagic, readBackupBlob } from "./core/backup/utils.js";
import {
  MAJIK_SIGNATURE_BACKUP_MAGIC,
  MAJIK_SIGNATURE_BACKUP_MAGIC_SIZE,
} from "./core/backup/constants.js";
import { AppDataSnapshot, ContactManagerSnapshot } from "./core/backup/types.js";
import { MajikSignatureStampManager } from "./core/stamp/majik-signature-stamp-manager.js";
import { MajikFileIdentity } from "@majikah/majik-file";
import {
  MajikSignatureStamp,
  MajikSignatureStampJSON,
  StampAssetKind,
} from "./core/stamp/majik-signature-stamp.js";
import {
  MajikKeyClient,
  MajikKeyClientBaseEvents,
  MajikKeyClientConfig,
} from "@majikah/majik-key-client";
import { HistoryLogManager } from "./core/log/history-log-manager.js";
import { UserActivityLogManager } from "./core/log/user-activity-log-manager.js";
import { HistoryLogStorageAdapter } from "./core/storage/logs/history/_types.js";
import { UserActivityLogStorageAdapter } from "./core/storage/logs/user-activity/_types.js";
import {
  CreateHistoryLogOptions,
  HistoryLog,
} from "./core/log/core/history-log.js";
import {
  CreateUserActivityLogOptions,
  UserActivityLog,
} from "./core/log/core/user-activity-log.js";
import {
  AuditActions,
  HistorySource,
  HistorySources,
  HistoryStatuses,
  HistoryTypes,
} from "./core/log/core/enums.js";

// ─── Types ────────────────────────────────────────────────────────────────────

export type MajikClientSignature = ClientSignatureRecord;
export type MajikClientSignatureJSON = ClientSignatureJSON;
export type ClientSignOptions = (SignOptions & SignOptionsV2 & MajikSignatureSignOptionsV3) & {
  /** Defaults to V3. Select V1 or V2 only for an explicit legacy wire format. */
  protocolVersion?: 1 | 2 | 3;
};


/**
 * Event names emitted by `MajikSignatureClient`.
 *
 * Includes all base `MajikKeyClient` lifecycle events plus Signature-specific events:
 *
 * - `sign` — emitted with a `SignResult`.
 * - `verify` — emitted with a `VerifyResult`.
 * - `new-stamp` / `removed-stamp` — emitted when a stored stamp is added or removed.
 * - `new-contact` / `removed-contact` — emitted when contacts are added or removed.
 * - `new-contact-group` / `removed-contact-group` / `contact-group-change` — emitted for group mutations.
 * - `history-log` — emitted with a newly recorded `HistoryLog`.
 * - `activity-log` — emitted with a newly recorded `UserActivityLog`.
 */
type MajikSignatureClientEvents =
  | MajikKeyClientBaseEvents
  | "sign"
  | "verify"
  | "new-stamp"
  | "removed-stamp"
  | "new-contact"
  | "new-contact-group"
  | "removed-contact"
  | "removed-contact-group"
  | "contact-group-change"
  | "history-log"
  | "activity-log";

/**
 * Configuration used to initialize `MajikSignatureClient`, including optional
 * manager instances and persistent storage adapters.
 *
 * @remarks
 * When both an explicit manager and its corresponding adapter are supplied,
 * the manager instance takes precedence for that domain.
 */
export interface MajikSignatureClientConfig extends MajikKeyClientConfig {
  /** Signature-specific client state manager. */
  clientStateManager?: ClientStateManager;
  /** Shared contact directory manager. */
  contactManager?: MajikContactManager;
  /** Encrypted signature stamp manager. */
  stampsManager?: MajikSignatureStampManager;
  /** History log manager used for persisted audit/history records. */
  historyManager?: HistoryLogManager;
  /** User activity log manager used for persisted activity records. */
  activityManager?: UserActivityLogManager;
  /** Storage adapters used when the corresponding manager is not injected. */
  adapters?: MajikKeyClientConfig["adapters"] & {
    /** Contact directory storage adapters. */
    contacts?: MajikContactManagerAdapters;
    /** Encrypted stamp storage adapter. */
    stamps?: MajikSignatureStampStorageAdapter;
    /** History log storage adapter. */
    historyLogs?: HistoryLogStorageAdapter;
    /** User activity log storage adapter. */
    userActivityLogs?: UserActivityLogStorageAdapter;
  };
}

/**
 * Result returned by a successful signing operation.
 */
export interface SignResult {
  /** Signature produced by the signing operation. */
  signature: ClientSignatureRecord;
  /** Wire protocol version of the signature. */
  protocolVersion: 1 | 2 | 3;
  /** Identifier of the signer associated with the signature. */
  signerId: string;
  /** Stable content digest protected by the signature. */
  contentHash: string;
  /** Digest algorithm for V2/V3 signatures. Undefined for legacy V1 records. */
  contentHashAlgorithm?: HashAlgorithmId;
  /** Algorithm-tagged V2/V3 digest. Undefined for legacy V1 records. */
  contentHashEntry?: MajikHashJSON;
  /** Timestamp associated with the signature. */
  timestamp: string;
  /** Optional content type associated with the signed payload. */
  contentType?: string;
}

/**
 * Verification result enriched with a human-readable signer label when the
 * signer can be resolved from the local contact directory.
 */
export interface VerifyResult extends VerificationResult {
  /** V2/V3 digest algorithm, retained separately from the compatibility string digest. */
  contentHashAlgorithm?: HashAlgorithmId;
  /** Full algorithm-tagged V2 digest. */
  contentHashEntry?: MajikHashJSON;
  /** Algorithms used by V2/V3 signature records. */
  algorithms?: readonly KeyId[];
  /** Whether verification used caller-resolved keys or keys embedded in the record. */
  keySource?: "caller" | "embedded";
  /** Optional human-readable signer label resolved from the contact directory. */
  signerLabel?: string;
  /** V3's cryptographic result, preserved separately from trust and policy evidence. */
  cryptographicallyValid?: boolean;
  /** Whether the caller's V3 trust requirements were satisfied. */
  trusted?: boolean;
  /** Whether original file content was checked rather than only signed commitments. */
  contentVerified?: boolean;
  /** V3 verification mode when file/envelope verification applies. */
  verificationMode?: "content" | "commitment";
  /** V3 policy commitment validation result. */
  policyIntegrity?: FileVerificationV3["policyIntegrity"];
  /** V3 required-signer and quorum evaluation. */
  policyEvaluation?: FileVerificationV3["policyEvaluation"];
  /** V3 authenticated seal verification result. */
  sealIntegrity?: FileVerificationV3["sealIntegrity"];
  /** Per-signer V3 trust, key-source, algorithm-policy, and timestamp evidence. */
  signerVerifications?: FileVerificationV3["results"];
  /** V3 timestamp trust aggregate. */
  timestampTrustSatisfied?: boolean;
  timestampCount?: number;
  trustedTimestampCount?: number;
  /** V3 algorithm lifecycle policy evaluation. */
  algorithmPolicy?: VerificationResultV3["algorithmPolicy"];
}

/**
 * Serializable Signature client state containing contacts and optional owned-account ordering.
 */
export interface MajikSignatureClientJSON {
  /** Client/application identifier represented by this serialized state. */
  id: string;
  /** Serialized contact-directory state. */
  contacts: MajikContactManagerJSON;
  /** Optional serialized own-account cache and ordering. */
  ownAccounts?: {
    /** Serialized owned-account contact records. */
    accounts: Array<SerializedMajikContactV1 | SerializedMajikContactV2>;
    /** Account identifiers in active-account priority order. */
    order: string[];
  };
}

/**
 * Anything the UI can hand to the client to identify a signer.
 * A reference may be an owned `MajikKey`, an `ExpectedSigner`, or a contact
 * identifier resolved through the local directory.
 */
export type SignerRef = MajikKey | ExpectedSigner | ExpectedSignerV2 | ExpectedSignerV3 | { contactId: string };

/**
 *  Accepted input forms for MJKS map operations.
 */
export type MjksMapInput =
  | MajikSignatureMap
  | MajikSignatureMapV2
  | MajikSignatureMapV3
  | MjksMapJSON
  | MjksMapV2JSON
  | MjksMapV3JSON
  | Blob
  | Uint8Array;

/** V1/V2/V3 selector for explicit map compatibility; unsuffixed operations default to V3. */
export type MjksMapProtocolVersion = 1 | 2 | 3;

/** Options for buffered map verification with protocol-aware trusted key resolution. */
export interface MjksMapVerifyOptions extends BatchVerifyOptions {
  protocolVersion?: MjksMapProtocolVersion;
  contactId?: string;
  address?: MajikKeyAddress;
  key?: MajikKey;
}

/** Options for V3 authenticated-map verification and caller-owned trust policy. */
export interface MjksMapVerifyOptionsV3 extends Omit<BatchVerifyOptionsV3, "expectedSigners"> {
  protocolVersion?: MjksMapProtocolVersion;
  expectedSigners?: readonly ExpectedSignerV3[];
  contactId?: string;
  address?: MajikKeyAddress;
  key?: MajikKey;
}

/** Options for streaming V3 authenticated-map verification. */
export interface MjksMapStreamingVerifyOptionsV3 extends Omit<BatchStreamingVerifyOptionsV3, "expectedSigners"> {
  protocolVersion?: MjksMapProtocolVersion;
  expectedSigners?: readonly ExpectedSignerV3[];
  contactId?: string;
  address?: MajikKeyAddress;
  key?: MajikKey;
}

/** Options for V2 map verification using one or more algorithm-indexed trusted signer sets. */
export interface MjksMapVerifyOptionsV2
  extends Omit<BatchVerifyOptionsV2, "expectedSigners"> {
  protocolVersion?: MjksMapProtocolVersion;
  expectedSigners?: readonly ExpectedSignerV2[];
  contactId?: string;
  address?: MajikKeyAddress;
  key?: MajikKey;
}

/** V1/V2 streaming map verification; V2 streaming requires trusted keys by default. */
export interface MjksMapStreamingVerifyOptions extends BatchStreamingVerifyOptions {
  protocolVersion?: MjksMapProtocolVersion;
  contactId?: string;
  address?: MajikKeyAddress;
  key?: MajikKey;
}

/** V2 streaming verification supports explicit algorithm-indexed trusted signers. */
export interface MjksMapStreamingVerifyOptionsV2
  extends Omit<BatchStreamingVerifyOptionsV2, "expectedSigners"> {
  protocolVersion?: MjksMapProtocolVersion;
  expectedSigners?: readonly ExpectedSignerV2[];
  contactId?: string;
  address?: MajikKeyAddress;
  key?: MajikKey;
}

/**
 * Read the logical schema version from a bounded MJKSMAP container. The
 * container byte identifies JSON vs CBOR encoding; the decoded payload's
 * version field identifies the actual V1/V2/V3 manifest schema.
 */
async function detectMjksMapProtocol(input: MjksMapInput): Promise<1 | 2 | 3> {
  if (input instanceof MajikSignatureMap) return 1;
  if (input instanceof MajikSignatureMapV2) return 2;
  if (input instanceof MajikSignatureMapV3) return 3;

  if (!(input instanceof Blob) && !(input instanceof Uint8Array)) {
    const version = (input as { version?: unknown }).version;
    if (version === 1 || version === 2 || version === 3) return version;
    throw new TypeError("MJKSMAP JSON must declare schema version 1, 2, or 3");
  }

  const raw = input instanceof Blob
    ? new Uint8Array(await input.arrayBuffer())
    : Uint8Array.from(input);
  const headerLength = 13;
  const maximumBytes = 16 * 1024 * 1024;
  const magic = [0x4d, 0x4a, 0x4b, 0x53, 0x4d, 0x41, 0x50];

  if (raw.byteLength < headerLength + 1 || raw.byteLength > maximumBytes + headerLength) {
    throw new TypeError("MJKSMAP container length is outside the supported range");
  }
  for (let i = 0; i < magic.length; i++) {
    if (raw[i] !== magic[i]) throw new TypeError("Malformed MJKSMAP magic");
  }
  if (raw[8] !== 0) throw new TypeError("Malformed MJKSMAP reserved header byte");

  const payloadLength = new DataView(raw.buffer, raw.byteOffset, raw.byteLength).getUint32(9, false);
  if (payloadLength === 0 || payloadLength > maximumBytes || headerLength + payloadLength !== raw.byteLength) {
    throw new TypeError("Malformed MJKSMAP payload length");
  }

  const payload = raw.subarray(headerLength);
  let decoded: unknown;
  if (raw[7] === 1) {
    try {
      decoded = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(payload)) as unknown;
    } catch (error) {
      throw new TypeError("MJKSMAP JSON payload is malformed", { cause: error });
    }
  } else if (raw[7] === 2) {
    try {
      decoded = decodeCbor(payload) as unknown;
    } catch (error) {
      throw new TypeError("MJKSMAP CBOR payload is malformed", { cause: error });
    }
  } else {
    throw new TypeError("Unsupported MJKSMAP container encoding");
  }

  if (!decoded || typeof decoded !== "object" || Array.isArray(decoded)) {
    throw new TypeError("MJKSMAP payload must be an object");
  }
  const version = (decoded as { version?: unknown }).version;
  if (version !== 1 && version !== 2 && version !== 3) {
    throw new TypeError("MJKSMAP payload must declare schema version 1, 2, or 3");
  }
  return version;
}

/** Structured verification summary for legacy V1 manifests. */
export interface MjksMapVerifyResult {
  results: FileVerifyResult[];
  summary: ReturnType<typeof MajikSignature.summarizeBatchVerification>;
  missingFromBatch: string[];
  trustedKeys: boolean;
}

/** Structured verification summary for V3 authenticated manifests. */
export interface MjksMapVerifyResultV3 {
  results: BatchMapVerificationV3["files"];
  summary: BatchVerifySummaryV3;
  missingFromBatch: string[];
  trustedKeys: boolean;
  verification: BatchMapVerificationV3;
}

/** Structured verification summary for algorithm-agile V2 manifests. */
export interface MjksMapVerifyResultV2 {
  results: FileVerifyResultV2[];
  summary: BatchVerifySummaryV2;
  missingFromBatch: string[];
  trustedKeys: boolean;
}

/** Client batch signing options. V3 is the default; V1/V2 require explicit selection. */
export interface ClientBatchSignOptions {
  protocolVersion?: MjksMapProtocolVersion;
  accountId?: string;
  mode?: "map" | "separate";
  continueOnError?: boolean;
  contentType?: string;
  mimeType?: string;
  timestamp?: string;
  validUntil?: string;
  message?: string;
  expectedSigners?: readonly (ExpectedSigner | ExpectedSignerV2 | ExpectedSignerV3)[];
  algorithms?: readonly KeyId[];
  hashAlgorithm?: HashAlgorithmId;
  policy?: EnvelopePolicyOptionsV2 | EnvelopePolicyOptionsV3;
}

/** Client streaming batch options shared by the legacy and V3 implementations. */
export interface ClientBatchStreamingOptions extends ClientBatchSignOptions {
  streaming?: BatchStreamingOptionsV2["streaming"];
  onProgress?: BatchStreamingOptionsV2["onProgress"];
}

/** V2 map co-signing result. */
export interface MjksMapCoSignResultV2 {
  map: MajikSignatureMapV2;
  mapBlob: Blob;
  failures: Array<{ path: string; error: string }>;
}

/**
 *  Per-file result returned by MJKS map signature-order verification.
 */
export interface MjksMapOrderFileResult {
  /** Normalized MJKS map path for the file. */
  path: string;
  /** Status describing how the expected signing order was resolved. */
  resolveStatus: MjksMapResolveStatus | MjksMapResolveStatusV2;
  /** Resolved signature order when available. V2 results expose additional integrity and timestamp-trust fields. */
  order?: SignatureOrderResult | SignatureOrderResultV2;
  /** Optional reason explaining a failed or unresolved order check. */
  reason?: string;
}

/** Client-side batch bound aligned with the core MJKSMAP entry limit. */
const MAX_STREAMING_BATCH_FILES = 10_000;
/** Maximum raw logical manifest path length, in UTF-16 code units (core contract). */
const MAX_STREAMING_BATCH_PATH_CHARS = 4_096;
/** Maximum MIME metadata length, in UTF-16 code units (core contract). */
const MAX_STREAMING_BATCH_MIME_TYPE_CHARS = 1_024;

/** Normalize a manifest path using the same aliases as the core MJKSMAP model. */
function normalizeStreamingManifestPath(path: string): string {
  return path
    .replace(/\\/g, "/")
    .trim()
    .replace(/^[a-zA-Z]:/, "")
    .replace(/^\/+/, "");
}

/**
 * Validate batch metadata before unlocking a signing key or consuming a byte
 * source. Envelope parsing and cryptographic validation remain in the core.
 */
function validateStreamingBatchInputs(
  files: unknown,
  operation: string,
): asserts files is Array<StreamingBatchFileInput | StreamingBatchVerifyInput> {
  const fail = (message: string): never => {
    throw new TypeError(`${operation}: ${message}`);
  };
  if (!Array.isArray(files)) {
    throw new TypeError(`${operation}: files must be an array`);
  }
  if (files.length === 0) {
    throw new TypeError(`${operation}: at least one file is required`);
  }
  if (files.length > MAX_STREAMING_BATCH_FILES) {
    throw new TypeError(
      `${operation}: batch exceeds the ${MAX_STREAMING_BATCH_FILES}-file client limit`,
    );
  }

  const batch: unknown[] = files;
  const seen = new Set<string>();
  for (let index = 0; index < batch.length; index++) {
    const candidate: unknown = batch[index];
    if (!candidate || typeof candidate !== "object") {
      fail(`files[${index}] must be an object`);
    }
    const file = candidate as Record<string, unknown>;
    const path = file.path;
    if (typeof path !== "string" || path.trim().length === 0) {
      fail(`files[${index}].path must be a non-empty string`);
    }
    const validatedPath = path as string;
    if (
      validatedPath.length > MAX_STREAMING_BATCH_PATH_CHARS ||
      /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/u.test(validatedPath)
    ) {
      fail(`files[${index}].path exceeds the supported length or contains unsafe control characters`);
    }
    const normalizedPath = normalizeStreamingManifestPath(validatedPath);
    if (
      !normalizedPath ||
      normalizedPath.split("/").some((segment) => segment === "..")
    ) {
      fail(`files[${index}].path must resolve to a non-traversing relative path`);
    }
    if (seen.has(normalizedPath)) {
      fail(`duplicate manifest path after normalization: ${normalizedPath}`);
    }
    seen.add(normalizedPath);

    const source = file.source;
    const sourceObject = source as {
      getReader?: unknown;
      [Symbol.asyncIterator]?: unknown;
    } | null;
    const isByteSource =
      source instanceof Uint8Array ||
      source instanceof ArrayBuffer ||
      (typeof Blob !== "undefined" && source instanceof Blob) ||
      (!!sourceObject && typeof sourceObject === "object" &&
        (typeof sourceObject.getReader === "function" ||
          typeof sourceObject[Symbol.asyncIterator] === "function"));
    if (!isByteSource) {
      fail(`files[${index}].source must be a byte source, readable stream, or async iterable`);
    }

    if (file.totalBytes !== undefined) {
      if (
        typeof file.totalBytes !== "number" ||
        !Number.isSafeInteger(file.totalBytes) ||
        file.totalBytes < 0
      ) {
        fail(`files[${index}].totalBytes must be a non-negative safe integer`);
      }
    }

    if (file.mimeType !== undefined) {
      if (
        typeof file.mimeType !== "string" ||
        file.mimeType.length > MAX_STREAMING_BATCH_MIME_TYPE_CHARS ||
        /[\u0000-\u001f\u007f]/u.test(file.mimeType)
      ) {
        fail(`files[${index}].mimeType exceeds the supported length or contains control characters`);
      }
    }
  }
}

/** Reject malformed runtime values before forwarding per-file hashing limits. */
function validateStreamingMaxBytes(maxBytes: unknown, operation: string): void {
  if (
    maxBytes !== undefined &&
    (typeof maxBytes !== "number" ||
      !Number.isSafeInteger(maxBytes) ||
      maxBytes < 0)
  ) {
    throw new TypeError(`${operation}: streaming.maxBytes must be a non-negative safe integer`);
  }
}
// ─── MajikSignatureClient ─────────────────────────────────────────────────────

/**
 * High-level Majik Signature application client built on top of `MajikKeyClient`.
 *
 * `MajikSignatureClient` composes inherited Majik Key account management with
 * Signature-specific domains: contact and group management, post-quantum signing
 * and verification, embedded and detached file signatures, multi-signature workflows,
 * envelope sealing, encrypted reusable stamps, MJKS map operations, and portable
 * application backups.
 *
 * @remarks
 * Managers and storage adapters can be injected through `MajikSignatureClientConfig`.
 * This allows applications to share existing manager instances or replace the default
 * in-memory adapters with persistent storage. The static `create()` helper constructs
 * and hydrates the client before returning it.
 *
 * @example
 * ```ts
 * const client = await MajikSignatureClient.create({
 *   adapters: {
 *     contacts: contactsAdapter,
 *     stamps: stampsAdapter,
 *   },
 * });
 *
 * const result = await client.signFile(file, {
 *   contentType: "application/pdf",
 * });
 * ```
 *
 * @see MajikKeyClient
 */
/**
 * V3-native participant metadata. Unlike the V1-compatible SignatoryInfo view,
 * this preserves every indexed signature key and selected algorithm.
 */
export interface V3SignatoryInfo {
  signerId: string;
  keys: readonly { id: KeyId; publicKey: string }[];
  algorithms: readonly KeyId[];
  hasSigned: boolean;
  signedAt?: string;
}

/** V3 expected/signed/pending participant breakdown for an allowlisted envelope. */
export interface V3SignatoriesResult {
  all: V3SignatoryInfo[];
  signed: V3SignatoryInfo[];
  pending: V3SignatoryInfo[];
}

/** V3 envelope status without projecting its policy or signer keys into V1/V2 fields. */
export interface V3EnvelopeInfo {
  version: 3;
  isMultiSig: boolean;
  hasMultipleSignatories: boolean;
  isSealed: boolean;
  sealInfo?: SealInfo;
  issuer: V3SignatoryInfo | null;
  signatories: V3SignatoriesResult | null;
  allowlist: ExpectedSignerV3[] | null;
  signatureCount: number;
  policy: ReturnType<MajikSignatureEnvelopeV3["toJSON"]>["policy"];
}

export class MajikSignatureClient extends MajikKeyClient<
  MajikContact,
  MajikContactMeta,
  MajikSignatureClientEvents,
  ClientStateManager
> {
  /** Shared contact directory manager used for signer resolution and contact/group persistence. */
  private _contacts: MajikContactManager;
  /** Encrypted signature stamp manager used for stamp persistence and key-bound content protection. */
  private _stamps: MajikSignatureStampManager;
  /** History log manager used for non-blocking audit/history records. */
  private _history: HistoryLogManager;
  /** User activity log manager used for non-blocking activity records. */
  private _activity: UserActivityLogManager;

  private _signingSessionDepth = 0;

  /**
   * Creates a Majik Signature client with the supplied managers and storage adapters.
   *
   * Use `create()` when the client should be hydrated before first use.
   *
   * @param config - Client configuration, including optional managers and storage adapters.
   */
  constructor(config: MajikSignatureClientConfig) {
    super(config);

    this._contacts =
      config.contactManager ??
      new MajikContactManager(undefined, undefined, config.adapters?.contacts);

    this._stamps =
      config.stampsManager ??
      new MajikSignatureStampManager(
        config.adapters?.stamps ?? new InMemoryStampstoreAdapter(),
      );

    this._history =
      config.historyManager ??
      new HistoryLogManager(config.adapters?.historyLogs);

    this._activity =
      config.activityManager ??
      new UserActivityLogManager(config.adapters?.userActivityLogs);

    this._registerEventNames([
      "sign",
      "verify",
      "new-stamp",
      "removed-stamp",
      "new-contact",
      "new-contact-group",
      "removed-contact",
      "removed-contact-group",
      "contact-group-change",
      "history-log",
      "activity-log",
    ]);
  }

  /**
   * Override — without this, MajikKeyClient's constructor falls back to
   * building a plain MajikKeyClientStateManager (ACCOUNT_ORDER only),
   * and every call to getUserAppPreferences() etc. throws at runtime.
   * @param adapter - Optional storage adapter used for persisted client state.
   * @returns The result of the create default state manager operation (`ClientStateManager`).
   */
  protected _createDefaultStateManager(
    adapter?: ClientStateStorageAdapter,
  ): ClientStateManager {
    return new ClientStateManager(adapter ?? new InMemoryClientStateAdapter());
  }

  /**
   * Returns the encrypted signature stamp manager used by this client.
   * @returns The configured `MajikSignatureStampManager` instance.
   */
  get stampManager(): MajikSignatureStampManager {
    return this._stamps;
  }

  /**
   * Returns the history log manager used by this client.
   * @returns The configured `HistoryLogManager` instance.
   */
  get historyManager(): HistoryLogManager {
    return this._history;
  }

  /**
   * Returns the user activity log manager used by this client.
   * @returns The configured `UserActivityLogManager` instance.
   */
  get activityManager(): UserActivityLogManager {
    return this._activity;
  }

  // ==========================================================================
  // ── MajikKeyClient HOOKS ──────────────────────────────────────────────────
  // ==========================================================================

  /**
   * Converts a MajikKey into the MajikContact representation used by this client.
   * @param key - MajikKey used as the cryptographic identity for the operation.
   * @param meta - Optional metadata associated with the contact, account, or group.
   * @returns The result of the build own account contact operation (`MajikContact`).
   */
  protected _buildOwnAccountContact(
    key: MajikKey,
    meta?: Partial<MajikContactMeta>,
  ): MajikContact {
    return key.toContact(meta);
  }

  /**
   * Synchronizes a newly registered own account into the shared contact directory.
   * @param contact - Majik contact record to add, export, or otherwise operate on.
   * @returns Completes when the operation has finished.
   */
  protected async _onAccountRegistered(contact: MajikContact): Promise<void> {
    if (!this._contacts.hasContact(contact.id)) {
      await this._contacts.addContact(contact);
    }
  }

  /**
   * Removes an own account from the shared contact directory.
   * @param id - Unique identifier of the target entity.
   * @returns Completes when the operation has finished.
   */
  protected async _onAccountRemoved(id: string): Promise<void> {
    await this._contacts.removeContact(id);
  }

  /**
   * Clears Signature-specific key-derived data while preserving audit history.
   * @returns Completes when the operation has finished.
   */
  protected async _onResetKeyData(): Promise<void> {
    await this._contacts.clear();
    await this._stamps.adapter.clear();
    this._stamps = new MajikSignatureStampManager(this._stamps.adapter);

    // Deliberately NOT clearing _history/_activity here — see class docblock
    // note above. Audit trail must survive a key-data reset; record the
    // reset itself instead of erasing what came before it.
    await this._recordActivity(undefined, {
      reference_id: "key-data-reset",
      action: AuditActions.KEY_DATA_RESET, // ⚠️ verify this member exists
      metadata: { at: new Date().toISOString() },
    });
  }

  // ── Hydration ─────────────────────────────────────────────────────────────

  /**
   * Load all domains from their adapters and restore client state.
   * Call once on startup.
   *
   * Order matters: contacts/stamps must be hydrated before own-account
   * hydration, since _onAccountRegistered() syncs derived accounts into
   * the contact directory.
   *
   * ```ts
   * const client = new MajikSignatureClient({ adapters: { keys: idbAdapter, ... } });
   * await client.hydrate();
   * ```
   * @returns Completes when the operation has finished.
   */
  async hydrate(): Promise<void> {
    await this._hydrateKeys();
    await this._contacts.hydrate();
    await this._stamps.hydrate();
    await this._history.hydrate();
    await this._activity.hydrate();
    await this._hydrateState();
    await this._hydrateOwnAccounts();
    await this._restoreAccountOrder();
  }

  /**
   * Constructs a client and immediately hydrates it.
   *
   * @typeParam T - Concrete `MajikSignatureClient` subtype returned by the constructor.
   * @param config - Client configuration, including optional managers and storage adapters.
   * @returns The result of the create operation (`Promise<T>`).
   */
  static async create<T extends MajikSignatureClient>(
    this: new (config: MajikSignatureClientConfig) => T,
    config: MajikSignatureClientConfig = {},
  ): Promise<T> {
    const client = new this(config);
    await client.hydrate();
    return client;
  }

  // ── Logging (private, non-throwing) ─────────────────────────────────────

  /**
   * Lists history log entries associated with the currently active account.
   * @returns The result of the list history for active account operation (`HistoryLog[]`).
   */
  listHistoryForActiveAccount(): HistoryLog[] {
    const key = this.getActiveAccountKey();
    if (!key) return [];
    return this._history.listByFingerprint(key.fingerprint);
  }

  /**
   * Lists user activity log entries associated with the currently active account.
   * @returns The result of the list activity for active account operation (`UserActivityLog[]`).
   */
  listActivityForActiveAccount(): UserActivityLog[] {
    const key = this.getActiveAccountKey();
    if (!key) return [];
    return this._activity.listByFingerprint(key.fingerprint);
  }

  /**
   * Builds a MajikFileIdentity directly from an already-resolved, in-scope key —
   * never re-looks-up "the active account." Returns undefined (not throw) when
   * the key can't support envelope encryption, since logging must never block
   * the operation it's attached to.
   * @param key - MajikKey used as the cryptographic identity for the operation.
   * @returns The result of the identity from key operation (`MajikFileIdentity | undefined`).
   */
  private _identityFromKey(key: MajikKey): MajikFileIdentity | undefined {
    if (key.isLocked) return undefined;
    const mlKemSecretKey = this._keys.getMlKemSecretKey(key.id);
    if (!mlKemSecretKey) return undefined;
    return {
      publicKey: key.publicKeyBase64,
      fingerprint: key.fingerprint,
      mlKemPublicKey: key.mlKemPublicKey,
      mlKemSecretKey,
    };
  }

  /**
   * Writes a HistoryLog entry. Never throws — a logging failure must not fail
   * the signing/verification/seal operation it's attached to. `fingerprint` is
   * the caller's responsibility: pass the fingerprint of whichever key actually
   * performed the operation, not whatever happens to be the active account.
   * @param fingerprint - Majik identity fingerprint used to identify the owning cryptographic account.
   * @param options - Optional operation-specific settings.
   * @returns The result of the record history operation (`Promise<HistoryLog | null>`).
   */
  protected async _recordHistory(
    fingerprint: string | undefined,
    options: Omit<CreateHistoryLogOptions, "id" | "timestamp" | "fingerprint">,
  ): Promise<HistoryLog | null> {
    try {
      // 1. Fetch user app preferences
      const prefs = await this.getUserAppPreferences();
      const historyPrefs = prefs.general?.history;

      // 2. Abort if the user disabled history logging
      if (historyPrefs?.enabled === false) {
        return null;
      }

      // 3. Create the new log entry
      const entry = await this._history.create({ ...options, fingerprint });
      this._emit("history-log", entry);

      // 4. Enforce the maxCount limit
      const maxCount = historyPrefs?.maxCount ?? 100;

      if (fingerprint && maxCount > 0) {
        // Fetch all logs for this specific fingerprint
        const userLogs = this._history.listByFingerprint(fingerprint);

        if (userLogs.length > maxCount) {
          // Sort logs chronologically (oldest first) based on the timestamp string
          userLogs.sort(
            (a, b) =>
              new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime(),
          );

          // Identify the oldest logs that exceed the maxCount threshold
          const excessCount = userLogs.length - maxCount;
          const logsToDelete = userLogs.slice(0, excessCount);
          const idsToDelete = logsToDelete.map((log) => log.id);

          // Batch delete the old logs from cache and storage adapter
          await this._history.bulkRemove(idsToDelete);
        }
      }

      return entry;
    } catch (err) {
      console.warn("MajikSignatureClient: failed to record history log", err);
      return null;
    }
  }

  /**
   * Protected compatibility hook that delegates activity persistence to the
   * client's non-blocking activity logger.
   *
   * @param fingerprint - Fingerprint of the account associated with the action,
   *   or `undefined` when the action is not account-scoped.
   * @param options - Activity fields excluding the generated identifier,
   *   timestamp, and fingerprint.
   * @returns The persisted activity record, or `null` when logging fails.
   */
  protected async recordActivity(
    fingerprint: string | undefined,
    options: Omit<
      CreateUserActivityLogOptions,
      "id" | "timestamp" | "fingerprint"
    >,
  ): Promise<UserActivityLog | null> {
    return this._recordActivity(fingerprint, options);
  }

  /**
   * Records a user activity entry without allowing logging failures to interrupt the calling operation.
   * @param fingerprint - Majik identity fingerprint used to identify the owning cryptographic account.
   * @param options - Optional operation-specific settings.
   * @returns The result of the record activity operation (`Promise<UserActivityLog | null>`).
   */
  protected async _recordActivity(
    fingerprint: string | undefined,
    options: Omit<
      CreateUserActivityLogOptions,
      "id" | "timestamp" | "fingerprint"
    >,
  ): Promise<UserActivityLog | null> {
    try {
      const entry = await this._activity.create({ ...options, fingerprint });
      this._emit("activity-log", entry);

      // Enforce the hardcoded 5000 log limit
      const MAX_ACTIVITY_LOGS = 5000;

      if (fingerprint) {
        const userLogs = this._activity.listByFingerprint(fingerprint);

        if (userLogs.length > MAX_ACTIVITY_LOGS) {
          // Sort logs chronologically (oldest first)
          userLogs.sort(
            (a, b) =>
              new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime(),
          );

          // Identify and bulk delete the oldest excess logs
          const excessCount = userLogs.length - MAX_ACTIVITY_LOGS;
          const logsToDelete = userLogs.slice(0, excessCount);
          const idsToDelete = logsToDelete.map((log) => log.id);

          await this._activity.bulkRemove(idsToDelete);
        }
      }

      return entry;
    } catch (err) {
      console.warn("MajikSignatureClient: failed to record activity log", err);
      return null;
    }
  }

  /**
   * Clears only the history logs for the active account.
   * @returns Completes when the operation has finished.
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async clearHistoryLogsForActiveAccount(): Promise<void> {
    const key = this.getActiveAccountKey();
    if (!key) {
      throw new Error("No active account — call setActiveAccount() first");
    }

    const fingerprint = key.fingerprint;
    const historyLogs = this._history.listByFingerprint(fingerprint);

    if (historyLogs.length > 0) {
      const historyIds = historyLogs.map((log) => log.id);
      await this._history.bulkRemove(historyIds);
    }
  }

  /**
   * Clears only the activity logs for the active account.
   * @returns Completes when the operation has finished.
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async clearActivityLogsForActiveAccount(): Promise<void> {
    const key = this.getActiveAccountKey();
    if (!key) {
      throw new Error("No active account — call setActiveAccount() first");
    }

    const fingerprint = key.fingerprint;
    const activityLogs = this._activity.listByFingerprint(fingerprint);

    if (activityLogs.length > 0) {
      const activityIds = activityLogs.map((log) => log.id);
      await this._activity.bulkRemove(activityIds);
    }
  }

  /**
   * Unified method: Clears both history and activity logs for the active account,
   * then seeds a new log acknowledging the reset.
   * @returns Completes when the operation has finished.
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async restartLogsForActiveAccount(): Promise<void> {
    const key = this.getActiveAccountKey();
    if (!key) {
      throw new Error("No active account — call setActiveAccount() first");
    }

    // Call the separated clear methods
    await this.clearHistoryLogsForActiveAccount();
    await this.clearActivityLogsForActiveAccount();

    // Record the restart action itself as the new initial log
    await this._recordActivity(key.fingerprint, {
      reference_id: "logs-restarted",
      action: AuditActions.KEY_DATA_RESET, // Adjust if you have a specific LOGS_CLEARED action
      metadata: {
        at: new Date().toISOString(),
        message: "History and activity logs restarted",
      },
    });
  }

  /**
   * Hydrate history + activity logs scoped to the active account's
   * fingerprint. Mirrors hydrateStampsForActiveAccount() — separate from
   * the general hydrate() above because it needs an unlocked active
   * account and is typically called after unlockAccount(), not at startup.
   * @returns Completes when the operation has finished.
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async hydrateLogsForActiveAccount(): Promise<void> {
    const key = this.getActiveAccountKey();
    if (!key)
      throw new Error("No active account — call setActiveAccount() first");
    await this._history.hydrateForFingerprint(key.fingerprint);
    await this._activity.hydrateForFingerprint(key.fingerprint);
  }

  // ==========================================================================
  // ── USER APP PREFERENCES ──────────────────────────────────────────────────────
  // ==========================================================================

  /**
   * Retrieve persisted user app prefernces, or `null` if none have been saved.
   * @returns The result of the get user app preferences operation (`Promise<UserAppPreferences>`).
   */
  async getUserAppPreferences(): Promise<UserAppPreferences> {
    return this.stateManager.getUserAppPreferences();
  }

  /**
   * Persist user app prefernces.
   * @param preferences - Application preferences to persist or restore.
   * @returns Completes when the operation has finished.
   */
  async setUserAppPreferences(preferences: UserAppPreferences): Promise<void> {
    await this.stateManager.setUserAppPreferences(preferences);
  }

  /**
   * Remove persisted user app prefernces.
   * @returns Completes when the operation has finished.
   */
  async removeUserAppPreferences(): Promise<void> {
    await this.stateManager.removeUserAppPreferences();
  }

  /**
   * Reset persisted user app prefernces to default settings.
   * @returns Completes when the operation has finished.
   */
  async resetUserAppPreferences(): Promise<void> {
    await this.stateManager.resetUserAppPreferences();
  }

  /**
   * Checks whether analytics sharing is enabled in the current application preferences.
   * @returns The result of the is analytics enabled operation (`Promise<boolean>`).
   */
  async isAnalyticsEnabled(): Promise<boolean> {
    const appPreferences = await this.stateManager.getUserAppPreferences();
    return appPreferences.privacy.shareAnalytics ?? false;
  }

  /**
   * Checks whether automatic sealing is enabled after signing.
   * @returns The result of the is auto seal enabled operation (`Promise<boolean>`).
   */
  async isAutoSealEnabled(): Promise<boolean> {
    const appPreferences = await this.stateManager.getUserAppPreferences();
    return appPreferences.signing.autoSeal ?? false;
  }

  /**
   * Checks whether timestamping with the configured TSA is enabled by default.
   * @returns The result of the is default to t s a enabled operation (`Promise<boolean>`).
   */
  async isDefaultToTSAEnabled(): Promise<boolean> {
    const appPreferences = await this.stateManager.getUserAppPreferences();
    return appPreferences.signing.defaultToTSA ?? false;
  }

  /**
   * Checks whether detached signing is enabled by default.
   * @returns The result of the is default to detached enabled operation (`Promise<boolean>`).
   */
  async isDefaultToDetachedEnabled(): Promise<boolean> {
    const appPreferences = await this.stateManager.getUserAppPreferences();
    return appPreferences.signing.defaultToDetached ?? false;
  }

  /**
   * Checks whether keys are automatically locked when the application is minimized.
   * @returns The result of the is auto lock on minimize enabled operation (`Promise<boolean>`).
   */
  async isAutoLockOnMinimizeEnabled(): Promise<boolean> {
    const appPreferences = await this.stateManager.getUserAppPreferences();
    return appPreferences.security?.key?.autoLockOnMinimize ?? false;
  }

  /**
   * Returns the configured automatic key-lock interval, when one is configured.
   * @returns The result of the auto lock interval operation (`Promise<number | undefined>`).
   */
  async autoLockInterval(): Promise<number | undefined> {
    const appPreferences = await this.stateManager.getUserAppPreferences();
    return appPreferences.security?.key?.autoLockInterval;
  }

  /**
   * Checks whether one-time unlock behavior is enabled.
   * @returns The result of the is onetime unlock enabled operation (`Promise<boolean>`).
   */
  async isOnetimeUnlockEnabled(): Promise<boolean> {
    const appPreferences = await this.stateManager.getUserAppPreferences();
    return appPreferences.security?.key?.onetimeUnlock ?? true;
  }

  /**
   * Checks whether signed output is automatically saved after signing.
   * @returns The result of the is auto save after sign enabled operation (`Promise<boolean>`).
   */
  async isAutoSaveAfterSignEnabled(): Promise<boolean> {
    const appPreferences = await this.stateManager.getUserAppPreferences();
    return appPreferences.signing?.autosave?.afterSign?.enabled ?? false;
  }

  /**
   * Checks whether output is automatically saved after sealing.
   * @returns The result of the is auto save after seal enabled operation (`Promise<boolean>`).
   */
  async isAutoSaveAfterSealEnabled(): Promise<boolean> {
    const appPreferences = await this.stateManager.getUserAppPreferences();
    return appPreferences.signing?.autosave?.afterSeal?.enabled ?? false;
  }

  /**
   * Checks whether output is automatically saved after notarization.
   * @returns The result of the is auto save after notarize enabled operation (`Promise<boolean>`).
   */
  async isAutoSaveAfterNotarizeEnabled(): Promise<boolean> {
    const appPreferences = await this.stateManager.getUserAppPreferences();
    return appPreferences.signing?.autosave?.afterNotary?.enabled ?? false;
  }

  // ==========================================================================
  // ── ACCOUNT MANAGEMENT (overrides / additions on top of MajikKeyClient) ──
  // ==========================================================================

  /**
   * Update the metadata (e.g., label) of an owned account.
   * This updates both the contact directory and the local ownAccounts cache.
   * @param id - Unique identifier of the target entity.
   * @param meta - Optional metadata associated with the contact, account, or group.
   * @returns Completes when the operation has finished.
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async updateOwnAccountMeta(
    id: string,
    meta: Partial<MajikContactMeta>,
  ): Promise<void> {
    if (!this._ownAccounts.has(id)) {
      throw new Error(`Account not found in own accounts: "${id}"`);
    }

    // 1. Update the contact record in the shared directory
    await this._contacts.updateContactMeta(id, meta);
    if (meta.label && meta.label.trim()) {
      await this.keyManager.updateLabel(id, meta.label);
    }

    // 2. Fetch the updated contact and sync the local _ownAccounts map
    const updatedContact = this._contacts.getContact(id);
    if (updatedContact) {
      this._ownAccounts.set(id, updatedContact);
    }
  }

  /**
   * Checks whether an identity with the supplied fingerprint exists in the key manager.
   * @param fingerprint - Majik identity fingerprint used to identify the owning cryptographic account.
   * @returns The result of the has own identity operation (`Promise<boolean>`).
   */
  async hasOwnIdentity(fingerprint: string): Promise<boolean> {
    return this.keyManager.has(fingerprint);
  }

  // ==========================================================================
  // ── CONTACT MANAGEMENT ────────────────────────────────────────────────────
  // ==========================================================================

  /**
   * Returns a contact by its unique identifier.
   * @param id - Unique identifier of the target entity.
   * @returns The result of the get contact by i d operation (`MajikContact | null`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  getContactByID(id: string): MajikContact | null {
    if (!id?.trim()) throw new Error("Invalid contact ID");
    return this._contacts.getContact(id) ?? null;
  }

  /**
   * Checks whether a contact with the supplied identifier exists.
   * @param id - Unique identifier of the target entity.
   * @returns The result of the has contact operation (`boolean`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  hasContact(id: string): boolean {
    if (!id?.trim()) throw new Error("Invalid contact ID");
    return this._contacts.hasContact(id);
  }

  /**
   * Checks whether a contact exists for the supplied public-key address.
   * @param publicKey - Public-key address or key material used to identify or resolve a signer.
   * @returns The result of the has contact by address operation (`Promise<boolean>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async hasContactByAddress(publicKey: MajikKeyAddress): Promise<boolean> {
    if (!publicKey?.trim())
      throw new Error("Invalid contact public key address");
    return await this._contacts.hasContactByAddress(publicKey);
  }

  /**
   * Returns a contact associated with the supplied public-key address.
   * @param address - Public-key address used to identify a contact or signer.
   * @returns The result of the get contact by address operation (`Promise<MajikContact | null>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async getContactByAddress(
    address: MajikKeyAddress,
  ): Promise<MajikContact | null> {
    if (!address?.trim()) throw new Error("Invalid public key address");
    return (await this._contacts.getContactByAddress(address)) ?? null;
  }

  /**
   * Returns contacts matching the supplied identifiers.
   * @param ids - Collection of entity identifiers to resolve.
   * @param strict - Whether missing or unmatched entities should be treated as an error instead of being skipped.
   * @returns The result of the get contacts by i d operation (`MajikContact[]`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  getContactsByID(ids: string[], strict = false): MajikContact[] {
    if (!ids?.length) throw new Error("At least 1 id is required");
    return this._contacts.getContactsByIds(ids, strict);
  }

  /**
   * Returns contacts matching the supplied public keys.
   * @param publicKeys - Collection of public keys used to resolve contacts or verify signatures.
   * @returns The result of the get contacts by public key operation (`Promise<MajikContact[]>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async getContactsByPublicKey(publicKeys: string[]): Promise<MajikContact[]> {
    if (!publicKeys?.length)
      throw new Error("At least 1 public key is required");
    return await this._contacts.getContactsByPublicKeys(publicKeys);
  }

  /**
   * Exports a contact as a JSON string suitable for storage or transport.
   * @param id - Unique identifier of the target entity.
   * @returns The result of the export contact as j s o n operation (`Promise<string | null>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async exportContactAsJSON(id: string): Promise<string | null> {
    if (!id?.trim()) throw new Error("Invalid contact ID");
    return this._contacts.exportContactAsJSON(id);
  }

  /**
   * Exports a contact using the contact manager string representation.
   * @param id - Unique identifier of the target entity.
   * @returns The result of the export contact as string operation (`Promise<string | null>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async exportContactAsString(id: string): Promise<string | null> {
    if (!id?.trim()) throw new Error("Invalid contact ID");
    return this._contacts.exportContactAsString(id);
  }

  /**
   * Imports a contact from its JSON representation.
   * @param jsonStr - Serialized contact JSON string.
   * @returns The result of the import contact from j s o n operation (`Promise<MAJIK_API_RESPONSE>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async importContactFromJSON(jsonStr: string): Promise<MAJIK_API_RESPONSE> {
    if (!jsonStr?.trim()) throw new Error("Invalid contact JSON");
    return this._contacts.importContactFromJSON(jsonStr);
  }

  /**
   * Imports a contact from the contact manager string representation.
   * @param base64Str - Base64-encoded serialized contact or backup value.
   * @returns The result of the import contact from string operation (`Promise<MAJIK_API_RESPONSE>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async importContactFromString(
    base64Str: string,
  ): Promise<MAJIK_API_RESPONSE> {
    if (!base64Str?.trim()) throw new Error("Invalid contact string");

    const response = await this._contacts.importContactFromString(base64Str);

    if (response.success) {
      this._emit("new-contact", response.data);
    } else {
      this._emit("error", response.message);
    }

    return response;
  }

  /**
   * Exports a contact as a compressed, portable base64 representation.
   * @param contact - Majik contact record to add, export, or otherwise operate on.
   * @returns The result of the export contact compressed operation (`Promise<string>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async exportContactCompressed(contact: MajikContact): Promise<string> {
    if (!contact?.id?.trim()) throw new Error("Invalid contact");
    return this._contacts.exportContactCompressed(contact);
  }

  /**
   * Imports a contact from a compressed base64 representation.
   * @param base64Str - Base64-encoded serialized contact or backup value.
   * @returns The result of the import contact compressed operation (`Promise<MajikContact>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async importContactCompressed(base64Str: string): Promise<MajikContact> {
    if (!base64Str?.trim()) throw new Error("Invalid contact string");
    return this._contacts.importContactCompressed(base64Str);
  }

  /**
   * Adds a contact to the shared contact directory and records the corresponding activity event.
   * @param contact - Majik contact record to add, export, or otherwise operate on.
   * @returns Completes when the operation has finished.
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async addContact(contact: MajikContact): Promise<void> {
    if (
      !contact?.id?.trim() ||
      !contact?.fingerprint?.trim() ||
      contact.getPublicKeys().length === 0
    ) {
      throw new Error("Invalid contact — missing required fields");
    }
    await this._contacts.addContact(contact);

    this._recordActivity(this.getActiveAccountKey()?.fingerprint, {
      reference_id: contact.id,
      action: AuditActions.CONTACT_ADDED, // ⚠️ verify member name
      metadata: { contactFingerprint: contact.fingerprint },
    });

    this._emit("new-contact", contact);
  }

  /**
   * Removes a contact from the shared contact directory.
   * @param id - Unique identifier of the target entity.
   * @returns Completes when the operation has finished.
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async removeContact(id: string): Promise<void> {
    const result = await this._contacts.removeContact(id);
    if (!result.success) throw new Error(result.message);

    this._recordActivity(this.getActiveAccountKey()?.fingerprint, {
      reference_id: id,
      action: AuditActions.CONTACT_DELETED, // ⚠️
    });

    this._emit("removed-contact", id);
  }

  /**
   * Lists contacts, optionally including the client’s own accounts and restricting results to Majikah contacts.
   * @param includeOwnAccounts - Whether the returned contact collection should include the client’s own accounts.
   * @param majikahOnly - Whether to restrict results to Majikah contacts.
   * @returns The result of the list contacts operation (`MajikContact[]`).
   */
  listContacts(
    includeOwnAccounts = false,
    majikahOnly: boolean = false,
  ): MajikContact[] {
    const contacts = this._contacts.listContacts(true, majikahOnly);
    if (includeOwnAccounts) return contacts;
    const ownIds = new Set(this.listOwnAccounts().map((a) => a.id));
    return contacts.filter((c) => !ownIds.has(c.id));
  }

  /**
   * Updates metadata for a contact in the shared directory.
   * @param id - Unique identifier of the target entity.
   * @param meta - Optional metadata associated with the contact, account, or group.
   * @returns Completes when the operation has finished.
   */
  async updateContactMeta(
    id: string,
    meta: Partial<MajikContactMeta>,
  ): Promise<void> {
    await this._contacts.updateContactMeta(id, meta);
  }

  /**
   * Creates a contact group and optionally populates it with initial members.
   * @param id - Unique identifier of the target entity.
   * @param name - Human-readable name for the new or existing asset.
   * @param meta - Optional metadata associated with the contact, account, or group.
   * @param initialMemberIds - Optional contact identifiers to add when the group is created.
   * @returns The result of the create group operation (`Promise<this>`).
   */
  async createGroup(
    id: string,
    name: string,
    meta?: Partial<Omit<MajikContactGroupMeta, "name">>,
    initialMemberIds?: string[],
  ): Promise<this> {
    const newGroup = await this._contacts.createGroup(
      id,
      name,
      meta,
      initialMemberIds,
    );
    this._emit("new-contact-group", newGroup);
    return this;
  }

  /**
   * Adds an existing contact group to the directory.
   * @param group - Value used by the add group operation.
   * @returns The result of the add group operation (`Promise<this>`).
   */
  async addGroup(group: MajikContactGroup): Promise<this> {
    await this._contacts.addGroup(group);
    this._emit("new-contact-group", group);
    return this;
  }

  /**
   * Removes a contact group from the directory.
   * @param id - Unique identifier of the target entity.
   * @returns The result of the remove group operation (`Promise<MAJIK_API_RESPONSE>`).
   */
  async removeGroup(id: string): Promise<MAJIK_API_RESPONSE> {
    const response = await this._contacts.removeGroup(id);
    this._emit("removed-contact-group", response.data as MajikContactGroup);
    return response;
  }

  /**
   * Returns a contact group by identifier, or undefined when it is not present.
   * @param id - Unique identifier of the target entity.
   * @returns The result of the get contact group operation (`MajikContactGroup | undefined`).
   */
  getContactGroup(id: string): MajikContactGroup | undefined {
    return this._contacts.getGroup(id);
  }

  /**
   * Returns a contact group by identifier and throws when it cannot be found.
   * @param id - Unique identifier of the target entity.
   * @returns The result of the get group or throw operation (`MajikContactGroup`).
   */
  getGroupOrThrow(id: string): MajikContactGroup {
    return this._contacts.getGroupOrThrow(id);
  }

  /**
   * Checks whether a contact group exists.
   * @param id - Unique identifier of the target entity.
   * @returns The result of the has group operation (`boolean`).
   */
  hasGroup(id: string): boolean {
    return this._contacts.hasGroup(id);
  }

  /**
   * Lists contact groups with optional inclusion of system groups and name sorting.
   * @param includeSystem - Whether system-managed groups should be included.
   * @param sortedByName - Whether groups should be sorted by display name.
   * @returns The result of the list contact groups operation (`MajikContactGroup[]`).
   */
  listContactGroups(
    includeSystem = true,
    sortedByName = false,
  ): MajikContactGroup[] {
    return this._contacts.listGroups(includeSystem, sortedByName);
  }

  /**
   * Lists user-created contact groups.
   * @param sortedByName - Whether groups should be sorted by display name.
   * @returns The result of the list user groups operation (`MajikContactGroup[]`).
   */
  listUserGroups(sortedByName = true): MajikContactGroup[] {
    return this._contacts.listGroups(false, sortedByName);
  }

  /**
   * Lists system-managed contact groups.
   * @returns The result of the list system groups operation (`MajikContactGroup[]`).
   */
  listSystemGroups(): MajikContactGroup[] {
    return this._contacts.listGroups(true).filter((g) => g.isSystem);
  }

  /**
   * Updates mutable metadata for a contact group.
   * @param id - Unique identifier of the target entity.
   * @param meta - Optional metadata associated with the contact, account, or group.
   * @returns The result of the update group meta operation (`Promise<this>`).
   */
  async updateGroupMeta(
    id: string,
    meta: Partial<
      Pick<MajikContactGroupMeta, "name" | "description" | "color">
    >,
  ): Promise<this> {
    const updatedGroup = await this._contacts.updateGroupMeta(id, meta);
    this._emit("contact-group-change", updatedGroup);
    return this;
  }

  /**
   * Adds one contact to a contact group.
   * @param groupID - Identifier of the target contact group.
   * @param contactID - Contact identifier used to resolve the member being updated.
   * @returns The result of the add contact to group operation (`Promise<this>`).
   */
  async addContactToGroup(groupID: string, contactID: string): Promise<this> {
    const updatedGroup = await this._contacts.addContactToGroup(
      groupID,
      contactID,
    );
    this._emit("contact-group-change", updatedGroup);
    return this;
  }

  /**
   * Adds multiple contacts to a contact group.
   * @param groupID - Identifier of the target contact group.
   * @param contactIds - Collection of contact identifiers to add to the group.
   * @returns The result of the add contacts to group operation (`Promise<this>`).
   */
  async addContactsToGroup(
    groupID: string,
    contactIds: string[],
  ): Promise<this> {
    const updatedGroup = await this._contacts.addContactsToGroup(
      groupID,
      contactIds,
    );
    this._emit("contact-group-change", updatedGroup);
    return this;
  }

  /**
   * Removes one contact from a contact group.
   * @param groupID - Identifier of the target contact group.
   * @param contactID - Contact identifier used to resolve the member being updated.
   * @returns The result of the remove contact from group operation (`Promise<this>`).
   */
  async removeContactFromGroup(
    groupID: string,
    contactID: string,
  ): Promise<this> {
    const updatedGroup = await this._contacts.removeContactFromGroup(
      groupID,
      contactID,
    );
    this._emit("contact-group-change", updatedGroup);
    return this;
  }

  /**
   * Moves a contact from one group to another.
   * @param contactID - Contact identifier used to resolve the member being updated.
   * @param fromGroupId - Identifier of the source contact group.
   * @param toGroupId - Identifier of the destination contact group.
   * @returns The result of the move contact between groups operation (`Promise<this>`).
   */
  async moveContactBetweenGroups(
    contactID: string,
    fromGroupId: string,
    toGroupId: string,
  ): Promise<this> {
    const updatedGroup = await this._contacts.moveContactBetweenGroups(
      contactID,
      fromGroupId,
      toGroupId,
    );
    this._emit("contact-group-change", updatedGroup);
    return this;
  }

  /**
   * Returns contacts belonging to a contact group.
   * @param groupID - Identifier of the target contact group.
   * @returns The result of the get contacts in group operation (`MajikContact[]`).
   */
  getContactsInGroup(groupID: string): MajikContact[] {
    return this._contacts.getContactsInGroup(groupID);
  }

  /**
   * Returns contacts belonging to a contact group in sorted order.
   * @param groupID - Identifier of the target contact group.
   * @returns The result of the get contacts in group sorted operation (`MajikContact[]`).
   */
  getContactsInGroupSorted(groupID: string): MajikContact[] {
    return this._contacts.getContactsInGroupSorted(groupID);
  }

  /**
   * Checks whether a contact belongs to a contact group.
   * @param groupID - Identifier of the target contact group.
   * @param contactID - Contact identifier used to resolve the member being updated.
   * @returns The result of the is contact in group operation (`boolean`).
   */
  isContactInGroup(groupID: string, contactID: string): boolean {
    return this._contacts.isContactInGroup(groupID, contactID);
  }

  /**
   * Returns all groups containing the specified contact.
   * @param contactID - Contact identifier used to resolve the member being updated.
   * @returns The result of the get groups for contact operation (`MajikContactGroup[]`).
   */
  getGroupsForContact(contactID: string): MajikContactGroup[] {
    return this._contacts.getGroupsForContact(contactID);
  }

  /**
   * Returns the identifiers of groups containing the specified contact.
   * @param contactID - Contact identifier used to resolve the member being updated.
   * @returns The result of the get group ids for contact operation (`string[]`).
   */
  getGroupIdsForContact(contactID: string): string[] {
    return this._contacts.getGroupIdsForContact(contactID);
  }

  /**
   * Adds a contact to the built-in favorites group.
   * @param contactID - Contact identifier used to resolve the member being updated.
   * @returns The result of the add contact to favorites operation (`Promise<this>`).
   */
  async addContactToFavorites(contactID: string): Promise<this> {
    const updatedGroup = await this._contacts.addToFavorites(contactID);
    this._emit("contact-group-change", updatedGroup);
    return this;
  }

  /**
   * Removes a contact from the built-in favorites group.
   * @param contactID - Contact identifier used to resolve the member being updated.
   * @returns The result of the remove contact from favorites operation (`Promise<this>`).
   */
  async removeContactFromFavorites(contactID: string): Promise<this> {
    const updatedGroup = await this._contacts.removeFromFavorites(contactID);
    this._emit("contact-group-change", updatedGroup);
    return this;
  }

  /**
   * Checks whether a contact is in the favorites group.
   * @param contactID - Contact identifier used to resolve the member being updated.
   * @returns The result of the is contact favorite operation (`boolean`).
   */
  isContactFavorite(contactID: string): boolean {
    return this._contacts.isFavorite(contactID);
  }
  /**
   * Checks whether a contact is in the blocked group.
   * @param contactID - Contact identifier used to resolve the member being updated.
   * @returns The result of the is contact blocked operation (`boolean`).
   */
  isContactBlocked(contactID: string): boolean {
    return this._contacts.isContactBlocked(contactID);
  }
  /**
   * Returns the built-in favorites group.
   * @returns The result of the get favorites group operation (`MajikContactGroup`).
   */
  getFavoritesGroup(): MajikContactGroup {
    return this._contacts.getFavoritesGroup();
  }
  /**
   * Returns the built-in blocked group.
   * @returns The result of the get blocked group operation (`MajikContactGroup`).
   */
  getBlockedGroup(): MajikContactGroup {
    return this._contacts.getBlockedGroup();
  }

  /**
   * Returns all contacts in the favorites group.
   * @returns The result of the get favorite contacts operation (`MajikContact[]`).
   */
  getFavoriteContacts(): MajikContact[] {
    return this._contacts.getContactsInGroup(
      this._contacts.getFavoritesGroup().id,
    );
  }

  /**
   * Returns all contacts in the blocked group.
   * @returns The result of the get blocked contacts operation (`MajikContact[]`).
   */
  getBlockedContacts(): MajikContact[] {
    return this._contacts.getContactsInGroup(
      this._contacts.getBlockedGroup().id,
    );
  }

  /**
   * Clears the shared contact directory and returns the client for chaining.
   * @returns The result of the clear directory operation (`Promise<this>`).
   */
  async clearDirectory(): Promise<this> {
    await this._contacts.clear();
    return this;
  }

  /**
   * Resolves a human-readable signer label from owned accounts or the contact directory.
   * @param signerId - Signer identifier whose display label should be resolved.
   * @returns The result of the resolve signer label operation (`string`).
   */
  resolveSignerLabel(signerId: string): string {
    const ownAccount = this._ownAccounts.get(signerId);
    if (ownAccount?.meta?.label) return ownAccount.meta.label;
    const contact = this._contacts.getContact(signerId);
    if (contact?.meta?.label) return contact.meta.label;
    return `${signerId.slice(0, 16)}…`;
  }

  // ── Signing ───────────────────────────────────────────────────────────────

  /**
   * Creates a cryptographic signature for text or raw bytes using a selected signing account. The selected account must have usable signing keys and be unlocked when the underlying operation requires private-key access.
   * @param content - Content to process, supplied as text or raw bytes.
   * @param options - Optional operation-specific settings.
   * @param accountId - Account identifier to use. When omitted, the currently active account is used where supported.
   * @param source - History source recorded for the operation.
   * @returns The result of the sign operation (`Promise<SignResult>`).
   */
  async sign(
    content: Uint8Array | string,
    options?: ClientSignOptions,
    accountId?: string,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<SignResult> {
    return this._withSigningKey(accountId, "sign", async (key) => {
      const { protocolVersion = 3, ...signOptions } = options ?? {};
      const signature =
        protocolVersion === 1
          ? await MajikSignature.sign(content, key, signOptions as SignOptions)
          : protocolVersion === 2
            ? await MajikSignatureCore.signV2(content, key, signOptions as SignOptionsV2)
            : await MajikSignatureCore.sign(content, key, signOptions as MajikSignatureSignOptionsV3);
      const hash = signatureHashMetadata(signature);

      const result: SignResult = {
        signature,
        protocolVersion,
        signerId: signature.signerId,
        contentHash: hash.contentHash,
        contentHashAlgorithm: hash.contentHashAlgorithm as HashAlgorithmId | undefined,
        contentHashEntry: hash.contentHashEntry,
        timestamp: signature.timestamp,
        contentType: signature.contentType,
      };

      this._recordHistory(key.fingerprint, {
        reference_id: hash.historyReference,
        historyType: HistoryTypes.SIGN,
        status: HistoryStatuses.SUCCESS,
        source,
        operation: {
          ...hash.historyOperation,
          detached: false,
          sealed: false,
          tsa: false,
        },
        signerCount: 1,
      }).catch((err) => console.warn(err));

      this._emit("sign", result);
      return result;
    });
  }

  /**
   * Sign content and immediately serialize to a base64 string.
   * Convenience wrapper around sign() + serialize().
   * @param content - Content to process, supplied as text or raw bytes.
   * @param options - Optional operation-specific settings.
   * @param accountId - Account identifier to use. When omitted, the currently active account is used where supported.
   * @returns The result of the sign and serialize operation (`Promise<string>`).
   */
  async signAndSerialize(
    content: Uint8Array | string,
    options?: ClientSignOptions,
    accountId?: string,
  ): Promise<string> {
    const { signature } = await this.sign(content, options, accountId);
    return signature.serialize();
  }

  /**
   * Sign content and return the full JSON envelope.
   * Convenience wrapper around sign() + toJSON().
   * @param content - Content to process, supplied as text or raw bytes.
   * @param options - Optional operation-specific settings.
   * @param accountId - Account identifier to use. When omitted, the currently active account is used where supported.
   * @returns The result of the sign to j s o n operation (`Promise<MajikSignatureJSON>`).
   */
  async signToJSON(
    content: Uint8Array | string,
    options?: ClientSignOptions,
    accountId?: string,
  ): Promise<ClientSignatureJSON> {
    const { signature } = await this.sign(content, options, accountId);
    return signature.toJSON();
  }

  /**
   * Sign multiple files with one account unlock. This client-level fan-out
   * defaults to V3 and returns one result per file; it does not create an
   * MJKSMAP manifest. Select protocolVersion: 1 or 2 only for legacy records.
   */
  async batchSignFiles(
    files: Array<{
      file: Blob;
      contentType?: string;
      timestamp?: string;
      mimeType?: string;
      validUntil?: string;
      priorSignedFile?: Blob;
    }>,
    options?: {
      accountId?: string;
      protocolVersion?: 1 | 2 | 3;
      expectedSigners?: Array<ExpectedSigner | ExpectedSignerV2 | ExpectedSignerV3>;
      algorithms?: readonly KeyId[];
      hashAlgorithm?: HashAlgorithmId;
      policy?: EnvelopePolicyOptionsV2 | EnvelopePolicyOptionsV3;
      message?: string;
    },
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<Array<{
    blob: Blob | null;
    signature: ClientSignatureRecord | null;
    serialized: string | null;
    handler: string | null;
    mimeType: string | null;
    error: Error | null;
  }>> {
    return this._withSigningKey(options?.accountId, "batchSignFiles", (key) =>
      Promise.all(files.map(async (entry) => {
        try {
          const protocolVersion = options?.protocolVersion ?? 3;
          let result:
            | SignFileV2Result
            | SignFileV3Result
            | Awaited<ReturnType<typeof MajikSignature.signFile>>;
          if (protocolVersion === 1) {
            result = await MajikSignature.signFile(entry.file, key, {
              contentType: entry.contentType,
              timestamp: entry.timestamp,
              mimeType: entry.mimeType,
              validUntil: entry.validUntil,
              priorSignedFile: entry.priorSignedFile,
              expectedSigners: (options?.expectedSigners ?? []).map((signer) =>
                this._asLegacyExpectedSigner(signer as ExpectedSigner | ExpectedSignerV2),
              ),
              message: options?.message,
            });
          } else if (protocolVersion === 2) {
            let existingEnvelope: EnvelopeInputV2 | undefined;
            if (entry.priorSignedFile) {
              const prior = await MajikSignatureCore.extractEnvelopeV2(
                entry.priorSignedFile,
                { mimeType: entry.mimeType },
              );
              if (!prior.envelope) {
                throw new Error("priorSignedFile must contain a V2 envelope; use protocolVersion: 1 for legacy revisions");
              }
              existingEnvelope = prior.envelope;
            }
            result = await MajikSignatureCore.signFileV2(entry.file, key, {
              contentType: entry.contentType,
              timestamp: entry.timestamp,
              mimeType: entry.mimeType,
              validUntil: entry.validUntil,
              existingEnvelope,
              expectedSigners: options?.expectedSigners?.map((signer) =>
                this._asExpectedSignerV2(signer),
              ),
              algorithms: options?.algorithms,
              hashAlgorithm: options?.hashAlgorithm,
              policy: options?.policy as EnvelopePolicyOptionsV2 | undefined,
              message: options?.message,
            });
          } else {
            let existingEnvelope: EnvelopeInputV3 | undefined;
            if (entry.priorSignedFile) {
              const prior = await MajikSignatureCore.extractEnvelope(entry.priorSignedFile, {
                mimeType: entry.mimeType,
              });
              if (!prior.envelope) {
                throw new Error("priorSignedFile must contain a V3 envelope");
              }
              existingEnvelope = prior.envelope;
            }
            result = await MajikSignatureCore.signFile(entry.file, key, {
              contentType: entry.contentType,
              timestamp: entry.timestamp,
              mimeType: entry.mimeType,
              validUntil: entry.validUntil,
              existingEnvelope,
              algorithms: options?.algorithms,
              hashAlgorithm: options?.hashAlgorithm,
              policy: this._buildV3PolicyOptions(
                options?.policy as EnvelopePolicyOptionsV3 | undefined,
                options?.expectedSigners,
              ),
            });
          }
          const hash = signatureHashMetadata(result.signature);
          this._recordHistory(key.fingerprint, {
            reference_id: hash.historyReference,
            historyType: HistoryTypes.SIGN,
            status: HistoryStatuses.SUCCESS,
            source,
            operation: {
              ...hash.historyOperation,
              detached: false,
              sealed: false,
              tsa: false,
            },
            signerCount: result.envelope.signatures.length,
            identity: this._identityFromKey(key),
          }).catch((err) => console.warn(err));
          return {
            blob: result.blob,
            signature: result.signature,
            serialized: result.signature.serialize(),
            handler: result.handler,
            mimeType: result.mimeType,
            error: null,
          };
        } catch (err) {
          this._emit("error", err, { context: "batchSignFiles" });
          return {
            blob: null,
            signature: null,
            serialized: null,
            handler: null,
            mimeType: null,
            error: err instanceof Error ? err : new Error(String(err)),
          };
        }
      })),
    );
  }

  // ── Verification ──────────────────────────────────────────────────────────

  /**
   * Verify a signature against content.
   *
   * Public keys can be supplied directly, extracted from the envelope itself,
   * or resolved from a known MajikKey account or contact in the directory.
   *
   * No private key is needed. Safe to call on locked accounts.
   *
   * @param content     - The original content that was signed
   * @param signature   - MajikSignature instance, JSON object, or base64 string
   * @param publicKeys  - Optional. If omitted, public keys are extracted from
   *                        the envelope (self-reported — cross-check signerId
   *                        against a trusted source for full security).
   * @param source - History source recorded for the operation.
   * @param now - Optional point-in-time used when evaluating temporal validity; defaults to the current time when omitted.
   * @returns The result of the verify operation (`VerifyResult`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async verify(
    content: Uint8Array | string,
    signature: ClientSignatureRecord | ClientSignatureJSON | string,
    publicKeys?: MajikSignerPublicKeys | ExpectedSignerV2 | ExpectedSignerV3,
    source: HistorySource = HistorySources.SYSTEM,
    now?: Date,
  ): Promise<VerifyResult> {
    try {
      const sig = parseSignatureRecord(signature);
      let verifyResult: VerifyResult;

      if (isV2SignatureRecord(sig)) {
        const extractedSigner = sig.extractPublicKeys();
        const expectedSigner: ExpectedSignerV2 =
          publicKeys && "keys" in publicKeys
            ? publicKeys
            : publicKeys
              ? this._legacyPublicKeysToExpectedSigner(publicKeys)
              : {
                  ...extractedSigner,
                  signerId: extractedSigner.signerId ?? sig.signerId ?? "",
                };
        const result: VerificationResultV2 = await MajikSignatureCore.verify(
          content,
          sig,
          expectedSigner,
          { now },
        );
        const digest = result.contentHash ?? sig.contentHash.toJSON();
        verifyResult = {
          valid: result.valid,
          signerId: result.signerId ?? sig.signerId ?? "",
          contentHash: digest.hash,
          contentHashAlgorithm: digest.alg,
          contentHashEntry: digest,
          algorithms: result.algorithms ?? sig.algorithms,
          keySource: publicKeys ? "caller" : "embedded",
          timestamp: result.timestamp,
          contentType: result.contentType ?? sig.contentType,
          expired: result.expired,
          reason: result.reason,
          signerLabel:
            (result.signerId ?? sig.signerId)?.trim()
              ? this.resolveSignerLabel(result.signerId ?? sig.signerId ?? "")
              : undefined,
        };
      } else if (isV3SignatureRecord(sig)) {
        const expectedSigner: ExpectedSignerV3 =
          publicKeys && "keys" in publicKeys
            ? publicKeys as ExpectedSignerV3
            : publicKeys
              ? this._legacyPublicKeysToExpectedSigner(publicKeys)
              : { signerId: sig.signerId, keys: sig.keys };
        const result: VerificationResultV3 = await MajikSignatureCore.verify(
          content,
          sig,
          expectedSigner,
          { now },
        );
        const digest = result.contentHash ?? sig.contentHash.toJSON();
        verifyResult = {
          valid: result.valid,
          cryptographicallyValid: result.valid,
          signerId: result.signerId ?? sig.signerId,
          contentHash: digest.hash,
          contentHashAlgorithm: digest.alg,
          contentHashEntry: digest,
          algorithms: result.algorithms ?? sig.signatures.map((entry) => entry.alg),
          keySource: publicKeys ? "caller" : "embedded",
          timestamp: result.timestamp,
          contentType: result.contentType ?? sig.contentType,
          expired: result.expired,
          reason: result.reason,
          algorithmPolicy: result.algorithmPolicy,
          signerLabel: (result.signerId ?? sig.signerId)?.trim()
            ? this.resolveSignerLabel(result.signerId ?? sig.signerId)
            : undefined,
        };
      } else {
        const keys: MajikSignerPublicKeys =
          publicKeys && "keys" in publicKeys
            ? this._expectedSignerV2ToLegacyPublicKeys(publicKeys as ExpectedSignerV2)
            : publicKeys as MajikSignerPublicKeys | undefined ?? sig.extractPublicKeys();
        const result = MajikSignature.verify(content, sig, keys, now);
        verifyResult = {
          ...result,
          keySource: publicKeys ? "caller" : "embedded",
          signerLabel: result.signerId?.trim()
            ? this.resolveSignerLabel(result.signerId)
            : undefined,
        };
      }

      const historyReference = verifyResult.contentHashEntry
        ? `${verifyResult.contentHashEntry.alg}:${verifyResult.contentHashEntry.hash}`
        : verifyResult.contentHash;
      if (historyReference) {
        this._recordHistory(this.getActiveAccountKey()?.fingerprint, {
          reference_id: historyReference,
          historyType: HistoryTypes.VERIFY,
          status: verifyResult.valid
            ? HistoryStatuses.SUCCESS
            : HistoryStatuses.FAILED,
          source,
          operation: {
            ...historyDigestMetadata(
              verifyResult.contentHashEntry,
              verifyResult.contentHash ?? historyReference,
            ),
            detached: false,
            sealed: false,
            tsa: false,
          },
          valid: verifyResult.valid,
        }).catch((err) => console.warn(err));
      }

      this._emit("verify", verifyResult);
      return verifyResult;
    } catch (err) {
      this._emit("error", err, { context: "verify" });
      throw err;
    }
  }

  /**
   * Verify against a specific known MajikKey account. The verification path
   * selects V1 or V2 from the record's declared schema and uses this account's
   * public keys as the trust input.
   */
  async verifyWithAccount(
    content: Uint8Array | string,
    signature: ClientSignatureRecord | ClientSignatureJSON | string,
    accountId: string,
    source: HistorySource = HistorySources.SYSTEM,
    now?: Date,
  ): Promise<VerifyResult> {
    const key = this._keys.get(accountId);
    if (!key) throw new Error(`Account not found: "${accountId}"`);
    if (!key.hasSigningKeys) {
      throw new Error(
        `Account "${accountId}" has no signing public keys. Re-import via importAccountFromMnemonicBackup() to enable verification.`,
      );
    }
    const parsed = parseSignatureRecord(signature);
    const trustedKeys = isV3SignatureRecord(parsed)
      ? MajikSignatureCore.expectedSignerFromKey(key)
      : isV2SignatureRecord(parsed)
        ? MajikSignatureCore.expectedSignerFromKeyV2(key)
        : MajikSignature.publicKeysFromMajikKey(key);
    return this.verify(content, parsed, trustedKeys, source, now);
  }

  /**
   * Verify against the trusted algorithm-indexed keys in a locally stored
   * contact. V2 records request only their declared signature algorithms;
   * V1 records retain the historical Ed25519 + ML-DSA-87 compatibility path.
   */
  async verifyWithContact(
    content: Uint8Array | string,
    signature: ClientSignatureRecord | ClientSignatureJSON | string,
    contactId: string,
    source: HistorySource = HistorySources.SYSTEM,
    now?: Date,
  ): Promise<VerifyResult> {
    const contact = this._contacts.getContact(contactId);
    if (!contact) throw new Error(`Contact not found: "${contactId}"`);
    const sig = parseSignatureRecord(signature);
    if (sig.signerId !== contact.fingerprint) {
      const hash = signatureHashMetadata(sig);
      const result: VerifyResult = {
        valid: false,
        signerId: sig.signerId,
        contentHash: hash.contentHash,
        ...(hash.contentHashEntry ? {
          contentHashAlgorithm: hash.contentHashEntry.alg as HashAlgorithmId,
          contentHashEntry: hash.contentHashEntry,
        } : {}),
        timestamp: sig.timestamp,
        signerLabel: this.resolveSignerLabel(sig.signerId),
        reason: "Signer does not match contact",
      };
      this._emit("verify", result);
      return result;
    }

    if (isV3SignatureRecord(sig)) {
      const algorithms = [...new Set(sig.signatures.map((entry) => entry.alg))];
      const expectedSigner = contact.toExpectedSignerV2(algorithms);
      return this.verify(content, sig, expectedSigner, source, now);
    }

    if (isV2SignatureRecord(sig)) {
      return this.verify(
        content,
        sig,
        this._expectedSignerV2FromContact(contact, sig.algorithms),
        source,
        now,
      );
    }

    const edPublicKey = contact.getPublicKeyBase64(KeyId.ED25519);
    const mlDsaPublicKey = contact.getPublicKeyBase64(KeyId.ML_DSA_87);
    if (!edPublicKey || !mlDsaPublicKey) {
      throw new Error(
        `Contact "${contactId}" does not contain the legacy V1 signing-key pair.`,
      );
    }

    const publicKeys: MajikSignerPublicKeys = {
      signerId: contact.fingerprint,
      edPublicKey: base64ToUint8Array(edPublicKey),
      mlDsaPublicKey: base64ToUint8Array(mlDsaPublicKey),
    };
    return this.verify(content, sig, publicKeys, source, now);
  }

  /**
   * Verify a group of records against the same content. The returned promise
   * resolves in input order; each record dispatches by its own wire version.
   */
  async verifyBatch(
    content: Uint8Array | string,
    signatures: Array<ClientSignatureRecord | ClientSignatureJSON | string>,
    publicKeys?: MajikSignerPublicKeys | ExpectedSignerV2 | ExpectedSignerV3,
    source: HistorySource = HistorySources.SYSTEM,
    now?: Date,
  ): Promise<VerifyResult[]> {
    return Promise.all(signatures.map(async (sig) => {
      try {
        return await this.verify(content, sig, publicKeys, source, now);
      } catch (err) {
        this._emit("error", err, { context: "verifyBatch" });
        return {
          valid: false,
          signerId: "",
          contentHash: "",
          timestamp: "",
          signerLabel: undefined,
          reason: err instanceof Error ? err.message : String(err),
        };
      }
    }));
  }

  // ── Text / Detached Signing ───────────────────────────────────────────────────

  /**
   * Convenience alias for signing a plain string.
   *
   * @example
   *     const sig = await majik.signText("Hello world", { contentType: "text/plain" });
   *     const b64 = sig.serialize(); // store alongside the text
   * @param text - Non-empty text content to process.
   * @param options - Optional operation-specific settings.
   * @returns The result of the sign text operation (`Promise<MajikSignature>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async signText(
    text: string,
    options?: ClientSignOptions & { accountId?: string },
  ): Promise<ClientSignatureRecord> {
    if (!text?.trim())
      throw new Error("signText: text must be a non-empty string");
    return this.signContent(text, options);
  }

  /**
   * Sign content and return both the MajikSignature instance and a portable
   * base64-serialized string in one call.
   *
   * @example — sign a document and store the detached signature
   *     const { serialized } = await majik.signAndDetach(docBytes, {
   *       contentType: "application/pdf",
   *     });
   *     await db.insert({ doc_id, signature: serialized });
   * @param content - Content to process, supplied as text or raw bytes.
   * @param options - Optional operation-specific settings.
   * @returns The result of the sign and detach operation (`Promise<{ signature: MajikSignature; serialized: string }>`).
   */
  async signAndDetach(
    content: Uint8Array | string,
    options?: {
      contentType?: string;
      timestamp?: string;
      accountId?: string;
      validUntil?: string;
      protocolVersion?: 1 | 2;
      algorithms?: readonly KeyId[];
      hashAlgorithm?: HashAlgorithmId;
    },
  ): Promise<{ signature: ClientSignatureRecord; serialized: string }> {
    const signature = await this.signContent(content, options);
    return { signature, serialized: signature.serialize() };
  }

  // ── Text / Detached Verification ──────────────────────────────────────────────

  /**
   * Verify a plain string against a MajikSignature.
   *
   * @example
   *     const result = await majik.verifyText("Hello world", sig, {
   *       contactId: "contact_abc",
   *     });
   *     if (result.valid) console.log("Authentic");
   * @param text - Non-empty text content to process.
   * @param signature - Signature value, supplied as a MajikSignature, JSON representation, or serialized string as supported by the method.
   * @param options - Optional operation-specific settings.
   * @returns The result of the verify text operation (`Promise<VerificationResult>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async verifyText(
    text: string,
    signature: ClientSignatureRecord | ClientSignatureJSON | string,
    options?: {
      contactId?: string;
      publicKeyBase64?: string;
      key?: MajikKey;
      expectedSignerId?: string;
      now?: Date;
    },
  ): Promise<VerifyResult> {
    if (!text?.trim())
      throw new Error("verifyText: text must be a non-empty string");

    const sig = parseSignatureRecord(signature);

    return this.verifyContent(text, sig, options);
  }

  /**
   * Verify content against a base64-serialized detached signature string.
   *
   * @example
   *     const row = await db.findOne({ doc_id });
   *     const result = await majik.verifyDetached(docBytes, row.signature, {
   *       contactId: row.signer_contact_id,
   *     });
   *     if (result.valid) console.log("Signed by", result.signerId);
   * @param content - Content to process, supplied as text or raw bytes.
   * @param serializedSignature - Detached serialized signature to parse and verify.
   * @param options - Optional operation-specific settings.
   * @param source - History source recorded for the operation.
   * @returns The result of the verify detached operation (`Promise<VerificationResult>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async verifyDetached(
    content: Uint8Array | string,
    serializedSignature: string,
    options?: {
      contactId?: string;
      publicKeyBase64?: string;
      key?: MajikKey;
      expectedSignerId?: string;
      now?: Date;
    },
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<VerifyResult> {
    if (!serializedSignature?.trim()) {
      throw new Error(
        "verifyDetached: serializedSignature must be a non-empty string",
      );
    }

    let sig: ClientSignatureRecord;
    try {
      sig = parseSignatureRecord(serializedSignature);
    } catch (err) {
      throw new Error(
        "verifyDetached: could not parse a versioned signature record",
        { cause: err },
      );
    }

    const verifyResult = await this.verifyContent(
      content,
      sig,
      options,
      source,
    );

    return verifyResult;
  }

  // ── Signature Serialization Helpers ──────────────────────────────────────────

  /**
   * Deserialize a base64 signature string into a MajikSignature client.
   *
   * @example
   *     const sig = majik.deserializeSignature(storedBase64);
   *     console.log(sig.signerId, sig.timestamp);
   * @param serialized - Serialized signature or data representation.
   * @returns The result of the deserialize signature operation (`MajikSignature`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  deserializeSignature(serialized: string): ClientSignatureRecord {
    if (!serialized?.trim()) {
      throw new Error("deserializeSignature: input must be a non-empty string");
    }
    return parseSignatureRecord(serialized);
  }

  /**
   * Deserialize a CBOR-encoded V1 or V2 signature record.
   *
   * Protocol selection and structural validation are delegated to the core
   * SDK's version-aware CBOR decoder.
   */
  deserializeSignatureCBOR(
    input: Uint8Array | ArrayBuffer,
  ): ClientSignatureRecord {
    return parseSignatureRecordCBOR(input);
  }

  /**
   * Return the explicitly declared protocol version for a parsed signature.
   * Serialized JSON/Base64 and CBOR values are parsed by their corresponding
   * deserialization methods before calling this helper.
   */
  getSignatureProtocolVersion(
    signature: ClientSignatureRecord | ClientSignatureJSON | string,
  ): 1 | 2 | 3 {
    return getSignatureProtocolVersionFromRecord(parseSignatureRecord(signature));
  }

  /**
   * Extract lightweight metadata from a base64 or JSON signature string
   * without performing cryptographic verification.
   *
   * @example
   *     const meta = majik.getSignatureMetadata(storedSig);
   *     if (meta) {
   *       const contact = majik.getContactByID(meta.signerId);
   *       console.log(`Signed by ${contact?.meta?.label ?? meta.signerId} at ${meta.timestamp}`);
   *     }
   * @param serialized - Serialized signature or data representation.
   * @returns The result of the get signature metadata operation (`{ signerId: string; timestamp: string; contentType: string | undefined; contentHash: string; version: number; } | null`).
   */
  getSignatureMetadata(serialized: string): {
    signerId: string;
    timestamp: string;
    contentType: string | undefined;
    contentHash: string;
    contentHashAlgorithm?: string;
    contentHashEntry?: MajikHashJSON;
    version: number;
  } | null {
    if (!serialized?.trim()) return null;
    try {
      const sig = parseSignatureRecord(serialized);
      const hash = signatureHashMetadata(sig);
      return {
        signerId: sig.signerId,
        timestamp: sig.timestamp,
        contentType: sig.contentType,
        contentHash: hash.contentHash,
        contentHashAlgorithm: hash.contentHashAlgorithm,
        contentHashEntry: hash.contentHashEntry,
        version: sig.version,
      };
    } catch {
      return null;
    }
  }

  // ── Content & File Signing ────────────────────────────────────────────────

  /**
   * Sign raw bytes or a string using the active account.
   *
   * @example
   *     const sig = await majik.signContent(documentBytes, { contentType: "application/pdf" });
   *     const b64 = sig.serialize(); // store alongside the document
   * @param content - Content to process, supplied as text or raw bytes.
   * @param options - Optional operation-specific settings.
   * @param source - History source recorded for the operation.
   * @returns The result of the sign content operation (`Promise<MajikSignature>`).
   */
  async signContent(
    content: Uint8Array | string,
    options?: ClientSignOptions & { accountId?: string },
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<ClientSignatureRecord> {
    const { signature } = await this.sign(
      content,
      {
        contentType: options?.contentType,
        timestamp: options?.timestamp,
        validUntil: options?.validUntil,
        protocolVersion: options?.protocolVersion,
        algorithms: options?.algorithms,
        hashAlgorithm: options?.hashAlgorithm,
      },
      options?.accountId,
      source,
    );
    return signature;
  }

  /**
   * Sign a file and embed the signature directly into it using the active account.
   *
   * @example
   *     const { blob: signedPdf } = await majik.signFile(pdfBlob);
   *
   * @example — non-active account
   *     const { blob } = await majik.signFile(wavBlob, { accountId: "acc_xyz" });
   * @param file - Input file or Blob-like value to sign, verify, inspect, or transform.
   * @param options - Optional operation-specific settings.
   * @param source - History source recorded for the operation.
   * @returns The result of the sign file operation (`Promise<Awaited<ReturnType<typeof MajikSignature.signFile>>>`).
   */

  async signFile(
    file: FileLike,
    options?: {
      protocolVersion?: 1 | 2 | 3;
      contentType?: string;
      timestamp?: string;
      mimeType?: string;
      accountId?: string;
      expectedSigners?: Array<ExpectedSigner | ExpectedSignerV2 | ExpectedSignerV3>;
      validUntil?: string;
      priorSignedFile?: Blob;
      existingEnvelope?: EnvelopeInputV2 | EnvelopeInputV3;
      fileVersion?: FileVersionV2Input;
      algorithms?: readonly KeyId[];
      hashAlgorithm?: HashAlgorithmId;
      policy?: EnvelopePolicyOptionsV2 | EnvelopePolicyOptionsV3;
      message?: string;
      saveHistory?: boolean;
    },
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<
    SignFileV2Result |
    SignFileV3Result |
    Awaited<ReturnType<typeof MajikSignature.signFile>>
  > {
    return this._withSigningKey(options?.accountId, "signFile", async (key) => {
      const protocolVersion = options?.protocolVersion ?? 3;
      let signedResponse:
        | SignFileV2Result
        | SignFileV3Result
        | Awaited<ReturnType<typeof MajikSignature.signFile>>;

      if (protocolVersion === 1) {
        signedResponse = await MajikSignature.signFile(file, key, {
          contentType: options?.contentType,
          timestamp: options?.timestamp,
          mimeType: options?.mimeType,
          expectedSigners: (options?.expectedSigners ?? []).map((signer) =>
            this._asLegacyExpectedSigner(signer as ExpectedSigner | ExpectedSignerV2),
          ),
          validUntil: options?.validUntil,
          priorSignedFile: options?.priorSignedFile,
          message: options?.message,
        });
      } else if (protocolVersion === 2) {
        let existingEnvelope = options?.existingEnvelope as EnvelopeInputV2 | undefined;
        if (options?.priorSignedFile) {
          const prior = await MajikSignatureCore.extractEnvelopeV2(
            options.priorSignedFile,
            { mimeType: options.mimeType },
          );
          if (!prior.envelope) {
            throw new Error("priorSignedFile must contain a V2 envelope; it cannot be continued as a V2 revision.");
          }
          existingEnvelope ??= prior.envelope;
        }
        signedResponse = await MajikSignatureCore.signFileV2(file, key, {
          contentType: options?.contentType,
          timestamp: options?.timestamp,
          mimeType: options?.mimeType,
          expectedSigners: options?.expectedSigners?.map((signer) =>
            this._asExpectedSignerV2(signer as ExpectedSigner | ExpectedSignerV2),
          ),
          validUntil: options?.validUntil,
          existingEnvelope,
          fileVersion: options?.fileVersion,
          algorithms: options?.algorithms,
          hashAlgorithm: options?.hashAlgorithm,
          policy: options?.policy as EnvelopePolicyOptionsV2 | undefined,
          message: options?.message,
        });
      } else {
        let existingEnvelope = options?.existingEnvelope as EnvelopeInputV3 | undefined;
        if (options?.priorSignedFile) {
          const prior = await MajikSignatureCore.extractEnvelope(
            options.priorSignedFile,
            { mimeType: options.mimeType },
          );
          if (!prior.envelope) {
            throw new Error("priorSignedFile must contain a V3 envelope; use protocolVersion: 1 or 2 for an explicit legacy revision workflow.");
          }
          existingEnvelope ??= prior.envelope;
        }
        signedResponse = await MajikSignatureCore.signFile(file, key, {
          contentType: options?.contentType,
          timestamp: options?.timestamp,
          mimeType: options?.mimeType,
          validUntil: options?.validUntil,
          existingEnvelope,
          algorithms: options?.algorithms,
          hashAlgorithm: options?.hashAlgorithm,
          policy: this._buildV3PolicyOptions(
            options?.policy as EnvelopePolicyOptionsV3 | undefined,
            options?.expectedSigners,
          ),
        });
      }

      const signedBytes = new Uint8Array(await signedResponse.blob.arrayBuffer());
      const recordHistory = options?.saveHistory ?? true;
      const hash = signatureHashMetadata(signedResponse.signature);

      this._recordHistory(key.fingerprint, {
        reference_id: hash.historyReference,
        historyType: HistoryTypes.SIGN,
        status: HistoryStatuses.SUCCESS,
        source,
        operation: {
          ...hash.historyOperation,
          detached: false,
          sealed: false,
          tsa: false,
        },
        signerCount: signedResponse.envelope.signatures.length,
        data: recordHistory ? signedBytes : undefined,
        identity: this._identityFromKey(key),
      }).catch((err) => console.warn(err));

      return signedResponse;
    });
  }

  async signFileDetached(
    file: FileLike,
    options?: {
      protocolVersion?: 1 | 2 | 3;
      contentType?: string;
      timestamp?: string;
      mimeType?: string;
      accountId?: string;
      expectedSigners?: Array<ExpectedSigner | ExpectedSignerV2 | ExpectedSignerV3>;
      validUntil?: string;
      existingEnvelope?: EnvelopeInput | EnvelopeInputV2 | EnvelopeInputV3;
      tsa?: MajikTimestamp | MajikTimestampV2 | MajikTimestampV3;
      trustedTsaSigner?: ExpectedSignerV2 | ExpectedSignerV3;
      priorFile?: FileLike;
      algorithms?: readonly KeyId[];
      hashAlgorithm?: HashAlgorithmId;
      policy?: EnvelopePolicyOptionsV2 | EnvelopePolicyOptionsV3;
      fileVersion?: FileVersionV2Input;
      message?: string;
    },
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<
    SignFileDetachedV2Result |
    SignFileDetachedV3Result |
    Awaited<ReturnType<typeof MajikSignature.signFileDetached>>
  > {
    return this._withSigningKey(options?.accountId, "signFileDetached", async (key) => {
      const protocolVersion = options?.protocolVersion ?? 3;
      let signedResponse:
        | SignFileDetachedV2Result
        | SignFileDetachedV3Result
        | Awaited<ReturnType<typeof MajikSignature.signFileDetached>>;

      if (protocolVersion === 1) {
        if (options?.tsa && "payloadVersion" in options.tsa) {
          throw new TypeError("V1 detached signing requires a V1 MajikTimestamp");
        }
        signedResponse = await MajikSignature.signFileDetached(file, key, {
          contentType: options?.contentType,
          timestamp: options?.timestamp,
          mimeType: options?.mimeType,
          expectedSigners: (options?.expectedSigners ?? []).map((signer) =>
            this._asLegacyExpectedSigner(signer as ExpectedSigner | ExpectedSignerV2),
          ),
          existingEnvelope: options?.existingEnvelope as EnvelopeInput | undefined,
          tsa: options?.tsa as MajikTimestamp | undefined,
          validUntil: options?.validUntil,
          priorFile: options?.priorFile,
          message: options?.message,
        });
      } else if (protocolVersion === 2) {
        let existingEnvelope = options?.existingEnvelope as EnvelopeInputV2 | undefined;
        if (options?.priorFile && !existingEnvelope) {
          const prior = await MajikSignatureCore.extractEnvelopeV2(
            options.priorFile,
            { mimeType: options.mimeType },
          );
          if (!prior.envelope) {
            throw new Error("priorFile must contain a V2 envelope; it cannot be continued as a V2 detached revision.");
          }
          existingEnvelope = prior.envelope;
        }
        let response = await MajikSignatureCore.signFileDetachedV2(file, key, {
          contentType: options?.contentType,
          timestamp: options?.timestamp,
          mimeType: options?.mimeType,
          expectedSigners: options?.expectedSigners?.map((signer) =>
            this._asExpectedSignerV2(signer as ExpectedSigner | ExpectedSignerV2),
          ),
          validUntil: options?.validUntil,
          existingEnvelope,
          algorithms: options?.algorithms,
          hashAlgorithm: options?.hashAlgorithm,
          policy: options?.policy as EnvelopePolicyOptionsV2 | undefined,
          fileVersion: options?.fileVersion,
          message: options?.message,
        });

        if (options?.tsa) {
          if (!("payloadVersion" in options.tsa) || options.tsa.version !== 2) {
            throw new TypeError("V2 detached signing requires a V2 timestamp token");
          }
          const signature = await response.signature.withTSA(
            options.tsa as MajikTimestampV2,
            options.trustedTsaSigner as ExpectedSignerV2 | undefined,
          );
          const envelope = response.envelope.withSignature(signature);
          response = { ...response, signature, envelope, mjksig: envelope.toMJKSIG() };
        }
        signedResponse = response;
      } else {
        let existingEnvelope = options?.existingEnvelope as EnvelopeInputV3 | undefined;
        if (options?.priorFile && !existingEnvelope) {
          const prior = await MajikSignatureCore.extractEnvelope(options.priorFile, {
            mimeType: options.mimeType,
          });
          if (!prior.envelope) {
            throw new Error("priorFile must contain a V3 envelope; use protocolVersion: 1 or 2 for a legacy detached revision.");
          }
          existingEnvelope = prior.envelope;
        }
        let response = await MajikSignatureCore.signFileDetached(file, key, {
          contentType: options?.contentType,
          timestamp: options?.timestamp,
          mimeType: options?.mimeType,
          validUntil: options?.validUntil,
          existingEnvelope,
          algorithms: options?.algorithms,
          hashAlgorithm: options?.hashAlgorithm,
          policy: this._buildV3PolicyOptions(
            options?.policy as EnvelopePolicyOptionsV3 | undefined,
            options?.expectedSigners,
          ),
        });

        if (options?.tsa) {
          if (!("payloadVersion" in options.tsa) || options.tsa.version !== 3) {
            throw new TypeError("V3 detached signing requires a V3 timestamp token");
          }
          const signature = await response.signature.withTSA(
            options.tsa as MajikTimestampV3,
            options.trustedTsaSigner
              ? { expectedTsa: options.trustedTsaSigner as ExpectedSignerV3 }
              : {},
          );
          const envelope = response.envelope.withSignature(signature);
          response = { ...response, signature, envelope, mjksig: envelope.toMJKSIG() };
        }
        signedResponse = response;
      }

      const hash = signatureHashMetadata(signedResponse.signature);
      const envelopeBytes =
        "mjksig" in signedResponse
          ? new Uint8Array(await signedResponse.mjksig.arrayBuffer())
          : signedResponse.envelope.toMJKSIGBytes();

      this._recordHistory(key.fingerprint, {
        reference_id: hash.historyReference,
        historyType: HistoryTypes.SIGN,
        status: HistoryStatuses.SUCCESS,
        source,
        operation: {
          ...hash.historyOperation,
          detached: true,
          sealed: false,
          tsa: !!options?.tsa,
        },
        signerCount: signedResponse.envelope.signatures.length,
        data: envelopeBytes,
        identity: this._identityFromKey(key),
      }).catch((err) => console.warn(err));

      return signedResponse;
    });
  }

  async verifyContent(
    content: Uint8Array | string,
    signature: ClientSignatureRecord | ClientSignatureJSON | string,
    options?: {
      contactId?: string;
      publicKeyBase64?: string;
      key?: MajikKey;
      expectedSignerId?: string;
      now?: Date;
    },
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<VerifyResult> {
    try {
      const parsed = parseSignatureRecord(signature);
      if (options?.key && isV3SignatureRecord(parsed)) {
        return this.verify(content, parsed, MajikSignatureCore.expectedSignerFromKey(options.key), source, options.now);
      }
      if (options?.key && isV2SignatureRecord(parsed)) {
        const trustedSigner = MajikSignatureCore.expectedSignerFromKeyV2(options.key);
        return this.verify(content, parsed, trustedSigner, source, options.now);
      }
      if (options?.contactId && isV3SignatureRecord(parsed)) {
        const contact = this._contacts.getContact(options.contactId);
        if (!contact) throw new Error(`No contact found for id "${options.contactId}"`);
        const algorithms = [...new Set(parsed.signatures.map((entry) => entry.alg))];
        return this.verify(content, parsed, contact.toExpectedSignerV2(algorithms), source, options.now);
      }
      if (options?.contactId && isV2SignatureRecord(parsed)) {
        const contact = this._contacts.getContact(options.contactId);
        if (!contact) throw new Error(`No contact found for id "${options.contactId}"`);
        return this.verify(
          content,
          parsed,
          this._expectedSignerV2FromContact(contact, parsed.algorithms),
          source,
          options.now,
        );
      }
      const publicKeys = await this._resolveSignerPublicKeys(options);
      return this.verify(
        content,
        parsed,
        publicKeys ?? undefined,
        source,
        options?.now,
      );
    } catch (err) {
      this._emit("error", err, { context: "verifyContent" });
      throw err;
    }
  }

  /**
   * Verify a file's embedded signature.
   *
   * @example — verify a signed PDF against a known contact
   *     const result = await majik.verifyFile(signedPdf, { contactId: "contact_abc" });
   *     if (result.valid) console.log("Verified:", result.signerId, result.timestamp);
   * @param file - Input file or Blob-like value to sign, verify, inspect, or transform.
   * @param options - Optional operation-specific settings.
   * @param source - History source recorded for the operation.
   * @returns The result of the verify file operation (`Promise<VerificationResult & { handler?: string; reason?: string }>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async verifyFile(
    file: FileLike,
    options?: {
      protocolVersion?: 1 | 2 | 3;
      contactId?: string;
      publicKeyBase64?: string;
      key?: MajikKey;
      expectedSignerId?: string;
      expectedSigners?: readonly (ExpectedSignerV2 | ExpectedSignerV3)[];
      trustProvider?: TrustProvider;
      expectedSealer?: ExpectedSignerV3;
      expectedTsa?: ExpectedSignerV3;
      requireTrustedTimestamps?: boolean;
      maxTimestampAgeMs?: number;
      maxTimestampFutureSkewMs?: number;
      algorithmPolicyProvider?: SignatureAlgorithmPolicyProvider;
      requireTrustedSigners?: boolean;
      requireTrustedSealer?: boolean;
      requiredSigners?: readonly string[];
      quorum?: { minimumSigners: number };
      allowEmbeddedSigners?: boolean;
      mimeType?: string;
      now?: Date;
    },
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<VerifyResult & {
    handler?: string;
    mimeType?: string;
    fileVerification?: FileVerificationV2 | FileVerificationV3;
    keySource?: "caller" | "embedded";
  }> {
    try {
      const protocolVersion = options?.protocolVersion;
      let publicKeys: MajikSignerPublicKeys | null =
        options?.contactId && !options?.key && protocolVersion !== 1
          ? null
          : await this._resolveSignerPublicKeys(options);

      // The core V3 extractor identifies V3 envelopes without attempting
      // V2 verification. Once a V3 envelope is found, every verification
      // outcome (including trust/policy failure) is final for that artifact.
      if (protocolVersion !== 1 && protocolVersion !== 2) {
        const v3Envelope = await this.getV3Envelope(file, {
          mimeType: options?.mimeType,
        });
        if (v3Envelope) {
          const signers = new Map<string, ExpectedSignerV3>(
            (options?.expectedSigners ?? []).map((signer) => [
              signer.signerId,
              signer as ExpectedSignerV3,
            ]),
          );

          if (options?.key) {
            const signer = MajikSignatureCore.expectedSignerFromKey(options.key);
            signers.set(signer.signerId, signer);
          } else if (options?.contactId) {
            const ownKey = this._keys.get(options.contactId);
            const contact = this._contacts.getContact(options.contactId);
            if (!ownKey?.hasSigningKeys && !contact) {
              throw new Error(`No contact found for id "${options.contactId}"`);
            }
            const signerId = ownKey?.fingerprint ?? contact!.fingerprint;
            const signature = v3Envelope.signatures.find(
              (entry) => entry.signerId === (options.expectedSignerId ?? signerId),
            );
            if (!signature) {
              throw new Error(`V3 envelope has no signature for trusted contact "${signerId}"`);
            }
            const algorithms = signature.toJSON().signatures.map((entry) => entry.alg);
            const signer = ownKey?.hasSigningKeys
              ? MajikSignatureCore.expectedSignerFromKey(ownKey, algorithms)
              : contact!.toExpectedSignerV2(algorithms);
            signers.set(signer.signerId, signer);
          } else if (publicKeys) {
            const signer = this._legacyPublicKeysToExpectedSigner(publicKeys);
            signers.set(signer.signerId, signer as ExpectedSignerV3);
          }

          const trustedSigners = [...signers.values()];
          const fileVerification: FileVerificationV3 = await MajikSignatureCore.verifyFile(file, {
            expectedSigners: trustedSigners.length ? trustedSigners : undefined,
            expectedSealer: options?.expectedSealer,
            expectedTsa: options?.expectedTsa,
            trustProvider: options?.trustProvider,
            requireTrustedTimestamps: options?.requireTrustedTimestamps,
            maxTimestampAgeMs: options?.maxTimestampAgeMs,
            maxTimestampFutureSkewMs: options?.maxTimestampFutureSkewMs,
            algorithmPolicyProvider: options?.algorithmPolicyProvider,
            requireTrustedSigners: options?.requireTrustedSigners,
            allowEmbeddedSigners: options?.allowEmbeddedSigners,
            requireTrustedSealer: options?.requireTrustedSealer,
            requiredSigners: options?.requiredSigners,
            quorum: options?.quorum,
            now: options?.now,
            mimeType: options?.mimeType,
          });

          const selected = options?.expectedSignerId
            ? fileVerification.results.find(
                (entry) => entry.verification.signerId === options.expectedSignerId,
              )
            : fileVerification.results[0];
          const firstSignature = v3Envelope.signatures.find(
            (entry) => !options?.expectedSignerId || entry.signerId === options.expectedSignerId,
          ) ?? v3Envelope.signatures[0];
          const signerMatched = !options?.expectedSignerId || selected !== undefined;
          const digest = firstSignature?.contentHash.toJSON();
          const result: VerifyResult & {
            handler?: string;
            mimeType?: string;
            fileVerification: FileVerificationV3;
            keySource?: "caller" | "embedded";
          } = {
            valid: fileVerification.valid && signerMatched,
            cryptographicallyValid: fileVerification.cryptographicallyValid,
            trusted: fileVerification.trusted,
            contentVerified: fileVerification.contentVerified,
            verificationMode: fileVerification.verificationMode,
            policyIntegrity: fileVerification.policyIntegrity,
            policyEvaluation: fileVerification.policyEvaluation,
            sealIntegrity: fileVerification.sealIntegrity,
            signerVerifications: fileVerification.results,
            timestampTrustSatisfied: fileVerification.timestampTrustSatisfied,
            timestampCount: fileVerification.timestampCount,
            trustedTimestampCount: fileVerification.trustedTimestampCount,
            signerId: selected?.verification.signerId ?? firstSignature?.signerId ?? "",
            contentHash: digest?.hash ?? "",
            contentHashAlgorithm: digest?.alg,
            contentHashEntry: digest,
            algorithms: selected?.verification.algorithms ?? firstSignature?.toJSON().signatures.map((entry) => entry.alg),
            timestamp: selected?.verification.timestamp ?? firstSignature?.timestamp ?? new Date().toISOString(),
            contentType: selected?.verification.contentType,
            reason: !signerMatched
              ? `No V3 signature was found for expected signer ${options?.expectedSignerId}`
              : fileVerification.reason ?? selected?.verification.reason,
            handler: fileVerification.handler,
            mimeType: fileVerification.mimeType,
            keySource: selected?.keySource,
            fileVerification,
            signerLabel: (selected?.verification.signerId ?? firstSignature?.signerId)
              ? this.resolveSignerLabel(selected?.verification.signerId ?? firstSignature!.signerId)
              : undefined,
          };

          if (digest) {
            const historyReference = `${digest.alg}:${digest.hash}`;
            this._recordHistory(this.getActiveAccountKey()?.fingerprint, {
              reference_id: historyReference,
              historyType: HistoryTypes.VERIFY,
              status: result.valid ? HistoryStatuses.SUCCESS : HistoryStatuses.FAILED,
              source,
              operation: {
                ...historyDigestMetadata(digest, digest.hash),
                detached: false,
                sealed: !!v3Envelope.seal,
                tsa: fileVerification.timestampCount > 0,
              },
              valid: result.valid,
            }).catch((err) => console.warn(err));
          }
          return result;
        }
        if (protocolVersion === 3) {
          throw new Error("No V3 signature envelope was found in the supplied file");
        }
      }

      // The V2 extractor is deliberately explicit. A V2 parsing error is
      // surfaced and is not reinterpreted as a V1 or V3 verification attempt.
      if (protocolVersion !== 1) {
        const extractedV2 = await MajikSignatureCore.extractEnvelopeV2(file, {
          mimeType: options?.mimeType,
        });
        const v2Envelope = this._hasV2PayloadSignature(extractedV2.envelope)
          ? extractedV2.envelope
          : null;

        if (v2Envelope) {
          const expectedSigners = new Map<string, ExpectedSignerV2>(
            (options?.expectedSigners ?? []).map((signer) => [
              signer.signerId,
              signer as ExpectedSignerV2,
            ]),
          );
          if (options?.key) {
            const signer = MajikSignatureCore.expectedSignerFromKeyV2(options.key);
            expectedSigners.set(signer.signerId, signer);
          } else if (options?.contactId) {
            const ownKey = this._keys.get(options.contactId);
            const contact = this._contacts.getContact(options.contactId);
            if (!ownKey?.hasSigningKeys && !contact) {
              throw new Error(`No contact found for id "${options.contactId}"`);
            }
            const contactSignerId = ownKey?.fingerprint ?? contact!.fingerprint;
            const contactSignature = v2Envelope.signatures.find(
              (entry) => entry.signerId === (options.expectedSignerId ?? contactSignerId),
            );
            if (!contactSignature) {
              throw new Error(`V2 envelope has no signature for trusted contact "${contactSignerId}"`);
            }
            const signer = ownKey?.hasSigningKeys
              ? MajikSignatureCore.expectedSignerFromKeyV2(ownKey, contactSignature.algorithms)
              : this._expectedSignerV2FromContact(contact!, contactSignature.algorithms);
            expectedSigners.set(signer.signerId, signer);
          } else if (publicKeys) {
            const signer = this._legacyPublicKeysToExpectedSigner(publicKeys);
            expectedSigners.set(signer.signerId, signer);
          }

          const trustedSigners = [...expectedSigners.values()];
          const fileVerification: FileVerificationV2 = await MajikSignatureCore.verifyFileV2(file, {
            expectedSigners: trustedSigners.length ? trustedSigners : undefined,
            allowEmbeddedSigners:
              options?.allowEmbeddedSigners ??
              (trustedSigners.length === 0 || !!options?.expectedSignerId),
            mimeType: options?.mimeType,
            now: options?.now,
          });

          const selected = options?.expectedSignerId
            ? fileVerification.results.find((entry) => entry.signerId === options.expectedSignerId)
            : fileVerification.results[0];
          const firstSignature = fileVerification.envelope?.signatures.find(
            (entry) => !options?.expectedSignerId || entry.signerId === options.expectedSignerId,
          ) ?? fileVerification.envelope?.signatures[0];
          const digest = selected?.contentHash ?? firstSignature?.contentHash.toJSON();
          const signerMatched = !options?.expectedSignerId || selected !== undefined;
          const result: VerifyResult & {
            handler?: string;
            mimeType?: string;
            fileVerification: FileVerificationV2;
            keySource?: "caller" | "embedded";
          } = {
            valid: (options?.expectedSignerId ? !!selected?.valid : fileVerification.valid) &&
              signerMatched &&
              fileVerification.policyIntegrity.valid &&
              fileVerification.versionChainIntegrity.valid &&
              fileVerification.sealIntegrity.valid,
            signerId: selected?.signerId ?? firstSignature?.signerId ?? "",
            contentHash: digest?.hash ?? "",
            contentHashAlgorithm: digest?.alg,
            contentHashEntry: digest,
            algorithms: selected?.algorithms ?? firstSignature?.algorithms,
            timestamp: selected?.timestamp ?? firstSignature?.timestamp ?? new Date().toISOString(),
            contentType: selected?.contentType ?? firstSignature?.contentType,
            reason: !signerMatched
              ? `No V2 signature was found for expected signer ${options?.expectedSignerId}`
              : options?.expectedSignerId
                ? selected?.reason
                : fileVerification.reason ?? selected?.reason,
            handler: fileVerification.handler,
            mimeType: fileVerification.mimeType,
            keySource: selected?.keySource,
            fileVerification,
            signerLabel: (selected?.signerId ?? firstSignature?.signerId)
              ? this.resolveSignerLabel(selected?.signerId ?? firstSignature!.signerId)
              : undefined,
          };

          if (digest) {
            const historyReference = `${digest.alg}:${digest.hash}`;
            this._recordHistory(this.getActiveAccountKey()?.fingerprint, {
              reference_id: historyReference,
              historyType: HistoryTypes.VERIFY,
              status: result.valid ? HistoryStatuses.SUCCESS : HistoryStatuses.FAILED,
              source,
              operation: {
                ...historyDigestMetadata(digest, digest.hash),
                detached: false,
                sealed: fileVerification.sealIntegrity.valid === false || !!fileVerification.envelope?.isSealed,
                tsa: !!fileVerification.envelope?.signatures.some((entry) => entry.hasTSA),
              },
              valid: result.valid,
            }).catch((err) => console.warn(err));
          }
          return result;
        }
        if (protocolVersion === 2) {
          throw new Error("No V2 signature envelope was found in the supplied file");
        }
      }

      if (!publicKeys && options?.contactId) {
        publicKeys = await this._resolveSignerPublicKeys(options);
      }

      const extractedV1 = await MajikSignature.extractFrom(file, {
        mimeType: options?.mimeType,
      });
      let result: VerifyResult;
      if (!extractedV1.length) {
        result = {
          valid: false,
          signerId: "",
          contentHash: "",
          timestamp: new Date().toISOString(),
          reason: "No embedded signature found",
        };
      } else {
        const targetSig = options?.expectedSignerId
          ? extractedV1.find((entry) => entry.signerId === options.expectedSignerId) ?? extractedV1[0]
          : extractedV1[0];
        const results = await MajikSignature.verifyFile(file, publicKeys ?? targetSig.extractPublicKeys(), {
          expectedSignerId: options?.expectedSignerId ?? targetSig.signerId,
          mimeType: options?.mimeType,
          now: options?.now,
        });
        result = {
          ...results[0],
          signerLabel: results[0]?.signerId
            ? this.resolveSignerLabel(results[0].signerId)
            : undefined,
        };
      }

      if (result.contentHash) {
        const isSealed = await MajikSignature.isSealed(file);
        const signatures = await MajikSignature.extractFrom(file);
        this._recordHistory(this.getActiveAccountKey()?.fingerprint, {
          reference_id: result.contentHash,
          historyType: HistoryTypes.VERIFY,
          status: result.valid ? HistoryStatuses.SUCCESS : HistoryStatuses.FAILED,
          source,
          operation: {
            digest: result.contentHash,
            detached: false,
            sealed: isSealed ?? false,
            tsa: !!signatures[0]?.hasTSA,
          },
          valid: result.valid,
        }).catch((err) => console.warn(err));
      }
      return result;
    } catch (err) {
      this._emit("error", err, { context: "verifyFile" });
      throw err;
    }
  }

  async verifyFileDetached(
    file: FileLike,
    envelope: EnvelopeInput | EnvelopeInputV2 | EnvelopeInputV3,
    options?: {
      protocolVersion?: 1 | 2 | 3;
      contactId?: string;
      publicKeyBase64?: string;
      key?: MajikKey;
      expectedSignerId?: string;
      expectedSigners?: readonly (ExpectedSignerV2 | ExpectedSignerV3)[];
      expectedSealer?: ExpectedSignerV3;
      expectedTsa?: ExpectedSignerV3;
      trustProvider?: TrustProvider;
      requireTrustedTimestamps?: boolean;
      maxTimestampAgeMs?: number;
      maxTimestampFutureSkewMs?: number;
      algorithmPolicyProvider?: SignatureAlgorithmPolicyProvider;
      requireTrustedSigners?: boolean;
      requireTrustedSealer?: boolean;
      requiredSigners?: readonly string[];
      quorum?: { minimumSigners: number };
      allowEmbeddedSigners?: boolean;
      mimeType?: string;
      now?: Date;
    },
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<VerifyResult & {
    handler?: string;
    mimeType?: string;
    fileVerification?: FileVerificationV2 | FileVerificationV3;
    keySource?: "caller" | "embedded";
  }> {
    try {
      let publicKeys =
        options?.contactId && !options?.key && options?.protocolVersion !== 1
          ? null
          : await this._resolveSignerPublicKeys(options);

      const v3Envelope = options?.protocolVersion === 1 || options?.protocolVersion === 2
        ? null
        : await this._getV3DetachedEnvelope(envelope);
      if (v3Envelope) {
        const signers = new Map<string, ExpectedSignerV3>(
          (options?.expectedSigners ?? []).map((signer) => [
            signer.signerId,
            signer as ExpectedSignerV3,
          ]),
        );
        if (options?.key) {
          const signer = MajikSignatureCore.expectedSignerFromKey(options.key);
          signers.set(signer.signerId, signer);
        } else if (options?.contactId) {
          const ownKey = this._keys.get(options.contactId);
          const contact = this._contacts.getContact(options.contactId);
          if (!ownKey?.hasSigningKeys && !contact) {
            throw new Error(`No contact found for id "${options.contactId}"`);
          }
          const signerId = ownKey?.fingerprint ?? contact!.fingerprint;
          const signature = v3Envelope.signatures.find(
            (entry) => entry.signerId === (options.expectedSignerId ?? signerId),
          );
          if (!signature) {
            throw new Error(`V3 detached envelope has no signature for trusted contact "${signerId}"`);
          }
          const algorithms = signature.toJSON().signatures.map((entry) => entry.alg);
          const signer = ownKey?.hasSigningKeys
            ? MajikSignatureCore.expectedSignerFromKey(ownKey, algorithms)
            : contact!.toExpectedSignerV2(algorithms);
          signers.set(signer.signerId, signer);
        } else if (publicKeys) {
          const signer = this._legacyPublicKeysToExpectedSigner(publicKeys);
          signers.set(signer.signerId, signer as ExpectedSignerV3);
        }

        const trustedSigners = [...signers.values()];
        const fileVerification: FileVerificationV3 = await MajikSignatureCore.verifyFileDetached(
          file,
          v3Envelope,
          {
            expectedSigners: trustedSigners.length ? trustedSigners : undefined,
            expectedSealer: options?.expectedSealer,
            expectedTsa: options?.expectedTsa,
            trustProvider: options?.trustProvider,
            requireTrustedTimestamps: options?.requireTrustedTimestamps,
            maxTimestampAgeMs: options?.maxTimestampAgeMs,
            maxTimestampFutureSkewMs: options?.maxTimestampFutureSkewMs,
            algorithmPolicyProvider: options?.algorithmPolicyProvider,
            requireTrustedSigners: options?.requireTrustedSigners,
            allowEmbeddedSigners: options?.allowEmbeddedSigners,
            requireTrustedSealer: options?.requireTrustedSealer,
            requiredSigners: options?.requiredSigners,
            quorum: options?.quorum,
            now: options?.now,
            mimeType: options?.mimeType,
          },
        );
        const selected = options?.expectedSignerId
          ? fileVerification.results.find(
              (entry) => entry.verification.signerId === options.expectedSignerId,
            )
          : fileVerification.results[0];
        const firstSignature = v3Envelope.signatures.find(
          (entry) => !options?.expectedSignerId || entry.signerId === options.expectedSignerId,
        ) ?? v3Envelope.signatures[0];
        const signerMatched = !options?.expectedSignerId || selected !== undefined;
        const digest = firstSignature?.contentHash.toJSON();
        const result: VerifyResult & {
          handler?: string;
          mimeType?: string;
          fileVerification: FileVerificationV3;
          keySource?: "caller" | "embedded";
        } = {
          valid: fileVerification.valid && signerMatched,
          cryptographicallyValid: fileVerification.cryptographicallyValid,
          trusted: fileVerification.trusted,
          contentVerified: fileVerification.contentVerified,
          verificationMode: fileVerification.verificationMode,
          policyIntegrity: fileVerification.policyIntegrity,
          policyEvaluation: fileVerification.policyEvaluation,
          sealIntegrity: fileVerification.sealIntegrity,
          signerVerifications: fileVerification.results,
          timestampTrustSatisfied: fileVerification.timestampTrustSatisfied,
          timestampCount: fileVerification.timestampCount,
          trustedTimestampCount: fileVerification.trustedTimestampCount,
          signerId: selected?.verification.signerId ?? firstSignature?.signerId ?? "",
          contentHash: digest?.hash ?? "",
          contentHashAlgorithm: digest?.alg,
          contentHashEntry: digest,
          algorithms: selected?.verification.algorithms ?? firstSignature?.toJSON().signatures.map((entry) => entry.alg),
          timestamp: selected?.verification.timestamp ?? firstSignature?.timestamp ?? new Date().toISOString(),
          contentType: selected?.verification.contentType,
          reason: !signerMatched
            ? `No V3 signature was found for expected signer ${options?.expectedSignerId}`
            : fileVerification.reason ?? selected?.verification.reason,
          handler: fileVerification.handler,
          mimeType: fileVerification.mimeType,
          keySource: selected?.keySource,
          fileVerification,
          signerLabel: (selected?.verification.signerId ?? firstSignature?.signerId)
            ? this.resolveSignerLabel(selected?.verification.signerId ?? firstSignature!.signerId)
            : undefined,
        };

        if (digest) {
          const historyReference = `${digest.alg}:${digest.hash}`;
          this._recordHistory(this.getActiveAccountKey()?.fingerprint, {
            reference_id: historyReference,
            historyType: HistoryTypes.VERIFY,
            status: result.valid ? HistoryStatuses.SUCCESS : HistoryStatuses.FAILED,
            source,
            operation: {
              ...historyDigestMetadata(digest, digest.hash),
              detached: true,
              sealed: !!v3Envelope.seal,
              tsa: fileVerification.timestampCount > 0,
            },
            valid: result.valid,
          }).catch((err) => console.warn(err));
        }
        return result;
      }
      if (options?.protocolVersion === 3) {
        throw new TypeError("protocolVersion: 3 requires a V3 detached signature envelope");
      }
      let v2Envelope: MajikSignatureEnvelopeV2 | undefined;
      const explicitV2 =
        options?.protocolVersion === 2 ||
        envelope instanceof MajikSignatureEnvelopeV2 ||
        (typeof envelope === "object" &&
          envelope !== null &&
          "version" in envelope &&
          (envelope as { version?: unknown }).version === 2);

      if (explicitV2 || (options?.protocolVersion !== 1 &&
        (envelope instanceof Blob || envelope instanceof Uint8Array || envelope instanceof ArrayBuffer))) {
        // Inspect the detached container's declared version before parsing.
        // A V2 MJKSIG payload is parsed strictly; malformed V2 data must never
        // fall through to the V1 parser merely because its V2 decoder failed.
        const parsedEnvelope = (await this._getV2DetachedEnvelope(envelope)) ?? undefined;
        v2Envelope = this._hasV2PayloadSignature(parsedEnvelope)
          ? parsedEnvelope
          : undefined;
      }

      if (v2Envelope) {
        const expectedSigners = new Map(
          (options?.expectedSigners ?? []).map((signer) => [signer.signerId, signer]),
        );
        if (options?.key) {
          const signer = MajikSignatureCore.expectedSignerFromKeyV2(options.key);
          expectedSigners.set(signer.signerId, signer);
        } else if (options?.contactId) {
          const ownKey = this._keys.get(options.contactId);
          const contact = this._contacts.getContact(options.contactId);
          if (!ownKey?.hasSigningKeys && !contact) {
            throw new Error(`No contact found for id "${options.contactId}"`);
          }
          const contactSignerId = ownKey?.fingerprint ?? contact!.fingerprint;
          const contactSignature = v2Envelope.signatures.find(
            (entry) => entry.signerId === (options?.expectedSignerId ?? contactSignerId),
          );
          if (!contactSignature) {
            throw new Error(
              `V2 envelope has no signature for trusted contact "${contactSignerId}"`,
            );
          }
          const signer = ownKey?.hasSigningKeys
            ? MajikSignatureCore.expectedSignerFromKeyV2(ownKey, contactSignature.algorithms)
            : this._expectedSignerV2FromContact(contact!, contactSignature.algorithms);
          expectedSigners.set(signer.signerId, signer);
        } else if (publicKeys) {
          const signer = this._legacyPublicKeysToExpectedSigner(publicKeys);
          expectedSigners.set(signer.signerId, signer);
        }
        const trustedSigners = [...expectedSigners.values()];
        const fileVerification = await MajikSignatureCore.verifyFileDetachedV2(
          file,
          v2Envelope,
          {
            expectedSigners: trustedSigners.length ? trustedSigners : undefined,
            allowEmbeddedSigners:
              options?.allowEmbeddedSigners ??
              (trustedSigners.length === 0 || !!options?.expectedSignerId),
            mimeType: options?.mimeType,
            now: options?.now,
          },
        );
        const selected = options?.expectedSignerId
          ? fileVerification.results.find((entry) => entry.signerId === options.expectedSignerId)
          : fileVerification.results[0];
        const firstSignature = fileVerification.envelope?.signatures.find(
          (entry) => !options?.expectedSignerId || entry.signerId === options.expectedSignerId,
        ) ?? fileVerification.envelope?.signatures[0];
        const digest = selected?.contentHash ?? firstSignature?.contentHash.toJSON();
        const signerMatched = !options?.expectedSignerId || selected !== undefined;
        const result = {
          valid: fileVerification.valid && signerMatched,
          signerId: selected?.signerId ?? firstSignature?.signerId ?? "",
          contentHash: digest?.hash ?? "",
          contentHashAlgorithm: digest?.alg,
          contentHashEntry: digest,
          algorithms: selected?.algorithms ?? firstSignature?.algorithms,
          timestamp: selected?.timestamp ?? firstSignature?.timestamp ?? new Date().toISOString(),
          contentType: selected?.contentType ?? firstSignature?.contentType,
          reason: !signerMatched
            ? `No V2 signature was found for expected signer ${options?.expectedSignerId}`
            : fileVerification.reason ?? selected?.reason,
          handler: fileVerification.handler,
          mimeType: fileVerification.mimeType,
          keySource: selected?.keySource,
          fileVerification,
          signerLabel: (selected?.signerId ?? firstSignature?.signerId)
            ? this.resolveSignerLabel(selected?.signerId ?? firstSignature!.signerId)
            : undefined,
        };

        if (digest) {
          const historyReference = `${digest.alg}:${digest.hash}`;
          this._recordHistory(this.getActiveAccountKey()?.fingerprint, {
            reference_id: historyReference,
            historyType: HistoryTypes.VERIFY,
            status: result.valid ? HistoryStatuses.SUCCESS : HistoryStatuses.FAILED,
            source,
            operation: {
              ...historyDigestMetadata(digest, digest?.hash ?? ""),
              detached: true,
              sealed: fileVerification.envelope?.isSealed ?? false,
              tsa: !!fileVerification.envelope?.signatures.some((entry) => entry.hasTSA),
            },
            valid: result.valid,
          }).catch((err) => console.warn(err));
        }
        return result;
      }

      if (options?.protocolVersion === 2) {
        throw new Error("The supplied detached envelope does not contain V2-payload signatures");
      }
      if (!publicKeys && options?.contactId) {
        publicKeys = await this._resolveSignerPublicKeys(options);
      }
      const resolvedEnvelope = await MajikSignatureEnvelope.from(envelope as EnvelopeInput);
      const firstSigJson = resolvedEnvelope.signatures[0];
      let result: VerifyResult;

      if (!firstSigJson) {
        result = {
          valid: false,
          signerId: "",
          contentHash: "",
          timestamp: new Date().toISOString(),
          reason: "Envelope contains no signatures",
        };
      } else {
        const targetSig = options?.expectedSignerId
          ? (resolvedEnvelope.signatures.find(
              (entry) => entry.signerId === options.expectedSignerId,
            ) ?? resolvedEnvelope.signatures[0])
          : resolvedEnvelope.signatures[0];
        const parsedTargetSig = MajikSignature.fromJSON(targetSig);
        const results = await MajikSignature.verifyFileDetached(
          file,
          resolvedEnvelope,
          publicKeys ?? parsedTargetSig.extractPublicKeys(),
          {
            expectedSignerId: options?.expectedSignerId ?? parsedTargetSig.signerId,
            mimeType: options?.mimeType,
            now: options?.now,
          },
        );
        result = {
          ...results[0],
          signerLabel: results[0]?.signerId
            ? this.resolveSignerLabel(results[0].signerId)
            : undefined,
        };
      }

      if (result.contentHash) {
        this._recordHistory(this.getActiveAccountKey()?.fingerprint, {
          reference_id: result.contentHash,
          historyType: HistoryTypes.VERIFY,
          status: result.valid ? HistoryStatuses.SUCCESS : HistoryStatuses.FAILED,
          source,
          operation: {
            digest: result.contentHash,
            detached: true,
            sealed: false,
            tsa: false,
          },
          valid: result.valid,
        }).catch((err) => console.warn(err));
      }
      return result;
    } catch (err) {
      this._emit("error", err, { context: "verifyFileDetached" });
      throw err;
    }
  }

  /**
   * Verifies the revision/signature chain embedded in a signed file.
   * @param file - Input file or Blob-like value to sign, verify, inspect, or transform.
   * @param options - Optional operation-specific settings.
   * @returns The result of the verify file chain operation (`Promise<ReturnType<typeof MajikSignature.verifyFileChain>>`).
   */
  async verifyFileChain(
    file: FileLike,
    options?: {
      protocolVersion?: 1 | 2 | 3;
      mimeType?: string;
      now?: Date;
      contactId?: string;
      key?: MajikKey;
      expectedSigners?: readonly ExpectedSignerV2[];
      allowEmbeddedSigners?: boolean;
    },
  ): Promise<
    | Awaited<ReturnType<typeof MajikSignature.verifyFileChain>>
    | {
        version: 2;
        valid: boolean;
        chainValid: boolean;
        latest: FileSignatureVerificationV2 | null;
        history: FileSignatureVerificationV2[];
        policyIntegrity: FileVerificationV2["policyIntegrity"];
        versionChainIntegrity: FileVerificationV2["versionChainIntegrity"];
        sealIntegrity: FileVerificationV2["sealIntegrity"];
        results: FileSignatureVerificationV2[];
        reason?: string;
      }
  > {
    if (options?.protocolVersion !== 1) {
      const result = await this.verifyFile(file, options);
      if (result.fileVerification && "versionChainIntegrity" in result.fileVerification) {
        const verification = result.fileVerification;
        const envelope = verification.envelope;
        const latestVersion = envelope?.fileVersions[envelope.fileVersions.length - 1];
        const latest = latestVersion
          ? result.fileVerification.results.find((entry) =>
              entry.signerId === latestVersion.createdBy &&
              entry.timestamp === latestVersion.timestamp,
            ) ?? null
          : result.fileVerification.results[result.fileVerification.results.length - 1] ?? null;
        return {
          version: 2,
          valid: verification.valid,
          chainValid: verification.versionChainIntegrity.valid,
          latest,
          history: verification.results.filter((entry) => entry !== latest),
          policyIntegrity: verification.policyIntegrity,
          versionChainIntegrity: verification.versionChainIntegrity,
          sealIntegrity: verification.sealIntegrity,
          results: verification.results,
          ...(verification.reason
            ? { reason: verification.reason }
            : {}),
        };
      }
      if (result.fileVerification) {
        throw new TypeError("V3 revision chains use authenticated versionChainHash commitments. Verify the complete chain with verifyRevisionChain() and trusted signer descriptors.");
      }
      if (options?.protocolVersion === 2) {
        throw new Error("No V2 envelope was found for file-chain verification");
      }
    }
    return MajikSignature.verifyFileChain(file, options);
  }

  /**
   * Verifies the revision chain of a detached envelope against the file.
   * Latest signer is checked against the file's current bytes; earlier signers
   * are commitment-only. Throws if the envelope has no fileVersions.
   */
  async verifyFileDetachedChain(
    file: FileLike,
    envelope: EnvelopeInput | EnvelopeInputV2 | EnvelopeInputV3,
    options?: {
      protocolVersion?: 1 | 2 | 3;
      mimeType?: string;
      now?: Date;
      contactId?: string;
      key?: MajikKey;
      expectedSigners?: readonly ExpectedSignerV2[];
      allowEmbeddedSigners?: boolean;
    },
  ): Promise<
    | Awaited<ReturnType<typeof MajikSignature.verifyFileDetachedChain>>
    | {
        version: 2;
        valid: boolean;
        chainValid: boolean;
        latest: FileSignatureVerificationV2 | null;
        history: FileSignatureVerificationV2[];
        policyIntegrity: FileVerificationV2["policyIntegrity"];
        versionChainIntegrity: FileVerificationV2["versionChainIntegrity"];
        sealIntegrity: FileVerificationV2["sealIntegrity"];
        results: FileSignatureVerificationV2[];
        reason?: string;
      }
  > {
    try {
      if (options?.protocolVersion !== 1) {
        const result = await this.verifyFileDetached(file, envelope, options);
        const verification = result.fileVerification;
        if (verification && "versionChainIntegrity" in verification) {
          const latestVersion = verification.envelope?.fileVersions[
            verification.envelope.fileVersions.length - 1
          ];
          const latest = latestVersion
            ? verification.results.find((entry) =>
                entry.signerId === latestVersion.createdBy &&
                entry.timestamp === latestVersion.timestamp,
              ) ?? null
            : verification.results[verification.results.length - 1] ?? null;
          return {
            version: 2,
            valid: verification.valid,
            chainValid: verification.versionChainIntegrity.valid,
            latest,
            history: verification.results.filter((entry) => entry !== latest),
            policyIntegrity: verification.policyIntegrity,
            versionChainIntegrity: verification.versionChainIntegrity,
            sealIntegrity: verification.sealIntegrity,
            results: verification.results,
            ...(verification.reason ? { reason: verification.reason } : {}),
          };
        }
        if (verification) {
          throw new TypeError("V3 revision chains use authenticated versionChainHash commitments. Verify the complete chain with verifyRevisionChain() and trusted signer descriptors.");
        }
        if (options?.protocolVersion === 2) {
          throw new Error("No V2 envelope was found for detached chain verification");
        }
      }
      return await MajikSignature.verifyFileDetachedChain(
        file,
        envelope as EnvelopeInput,
        options,
      );
    } catch (err) {
      this._emit("error", err, { context: "verifyFileDetachedChain" });
      throw err;
    }
  }

  /**
   * Verify every supplied historical file against an embedded V1 or V2
   * revision chain. The V2 path delegates digest calculation, revision
   * matching, and signature verification to the core SDK.
   *
   * @example
   *     const result = await majik.verifyFileRevisions(finalFile, [revisionOne], {
   *       expectedSigners: [aliceKey, bobKey],
   *     });
   *     if (!result.allValid) console.warn(result.results);
   * @param finalFile Latest file with its embedded signature envelope.
   * @param revisions Retained historical file bytes, excluding the final file.
   * @param options Protocol selection, trusted signer references, and verification options.
   * @returns Per-revision verification status and V2 integrity metadata when applicable.
   */
  async verifyFileRevisions(
    finalFile: FileLike,
    revisions: FileLike[],
    options?: {
      protocolVersion?: 1 | 2 | 3;
      mimeType?: string;
      now?: Date;
      expectedSigners?: readonly SignerRef[];
      allowEmbeddedSigners?: boolean;
      resolveExpectedSigner?: ResolveExpectedSignerV2;
      resolvePublicKeys?: (signerId: string) => MajikSignerPublicKeys | Promise<MajikSignerPublicKeys>;
    },
  ): Promise<Awaited<ReturnType<typeof MajikSignature.verifyFileRevisions>> | RevisionSetVerificationV2> {
    try {
      const v3Envelope = options?.protocolVersion === 1 || options?.protocolVersion === 2
        ? null
        : await this.getV3Envelope(finalFile, { mimeType: options?.mimeType });
      if (v3Envelope) {
        throw new TypeError("V3 revision chains use authenticated versionChainHash commitments. Verify the revision records with verifyRevisionChain() and trusted signer descriptors.");
      }
      const v2Envelope = await this.getV2Envelope(finalFile, { mimeType: options?.mimeType });
      if (v2Envelope && options?.protocolVersion === 1) {
        throw new TypeError("A V2 embedded envelope cannot be verified through the V1 revision path.");
      }
      if (!v2Envelope && options?.protocolVersion === 2) {
        throw new TypeError("protocolVersion: 2 requires an embedded V2 signature envelope.");
      }
      if (v2Envelope) {
        const expectedSigners = options?.expectedSigners
          ? this.buildExpectedSignersV2(options.expectedSigners)
          : undefined;
        return await MajikSignatureCore.verifyFileRevisions(finalFile, revisions, {
          ...(options?.mimeType ? { mimeType: options.mimeType } : {}),
          ...(options?.now ? { now: options.now } : {}),
          ...(expectedSigners ? { expectedSigners } : {}),
          ...(options?.allowEmbeddedSigners !== undefined || expectedSigners
            ? { allowEmbeddedSigners: options?.allowEmbeddedSigners ?? false }
            : {}),
          ...(options?.resolveExpectedSigner ? { resolveExpectedSigner: options.resolveExpectedSigner } : {}),
          ...(options?.resolvePublicKeys ? { resolvePublicKeys: options.resolvePublicKeys } : {}),
        });
      }
      return await MajikSignature.verifyFileRevisions(finalFile, revisions, {
        ...(options?.mimeType ? { mimeType: options.mimeType } : {}),
        ...(options?.now ? { now: options.now } : {}),
        ...(options?.resolvePublicKeys ? { resolvePublicKeys: options.resolvePublicKeys } : {}),
      });
    } catch (err) {
      this._emit("error", err, { context: "verifyFileRevisions" });
      throw err;
    }
  }

  /**
   * Verify supplied prior-revision bytes against an embedded or detached
   * V1/V2 revision chain. Detached V2 inputs are parsed by their declared
   * container/schema version before protocol-specific verification.
   */
  async verifyFileRevisionsDetached(
    finalFile: FileLike,
    revisions: FileLike[],
    envelope: EnvelopeInput | EnvelopeInputV2 | EnvelopeInputV3,
    options?: {
      protocolVersion?: 1 | 2 | 3;
      mimeType?: string;
      now?: Date;
      expectedSigners?: readonly SignerRef[];
      allowEmbeddedSigners?: boolean;
      resolveExpectedSigner?: ResolveExpectedSignerV2;
      resolvePublicKeys?: (signerId: string) => MajikSignerPublicKeys | Promise<MajikSignerPublicKeys>;
    },
  ): Promise<Awaited<ReturnType<typeof MajikSignature.verifyFileRevisionsDetached>> | RevisionSetVerificationV2> {
    try {
      const v3Envelope = options?.protocolVersion === 1 || options?.protocolVersion === 2
        ? null
        : await this._getV3DetachedEnvelope(envelope);
      if (v3Envelope) {
        throw new TypeError("V3 revision chains use authenticated versionChainHash commitments. Verify the revision records with verifyRevisionChain() and trusted signer descriptors.");
      }
      const v2Envelope = await this._getV2DetachedEnvelope(envelope);
      if (v2Envelope && options?.protocolVersion === 1) {
        throw new TypeError("A V2 detached envelope cannot be verified through the V1 revision path.");
      }
      if (!v2Envelope && options?.protocolVersion === 2) {
        throw new TypeError("protocolVersion: 2 requires a V2 detached signature envelope.");
      }
      if (v2Envelope) {
        const expectedSigners = options?.expectedSigners
          ? this.buildExpectedSignersV2(options.expectedSigners)
          : undefined;
        return await MajikSignatureCore.verifyFileRevisionsDetached(finalFile, revisions, v2Envelope, {
          ...(options?.mimeType ? { mimeType: options.mimeType } : {}),
          ...(options?.now ? { now: options.now } : {}),
          ...(expectedSigners ? { expectedSigners } : {}),
          ...(options?.allowEmbeddedSigners !== undefined || expectedSigners
            ? { allowEmbeddedSigners: options?.allowEmbeddedSigners ?? false }
            : {}),
          ...(options?.resolveExpectedSigner ? { resolveExpectedSigner: options.resolveExpectedSigner } : {}),
          ...(options?.resolvePublicKeys ? { resolvePublicKeys: options.resolvePublicKeys } : {}),
        });
      }
      const resolved = await MajikSignatureEnvelope.from(envelope as EnvelopeInput);
      return await MajikSignature.verifyFileRevisionsDetached(finalFile, revisions, resolved, {
        ...(options?.mimeType ? { mimeType: options.mimeType } : {}),
        ...(options?.now ? { now: options.now } : {}),
        ...(options?.resolvePublicKeys ? { resolvePublicKeys: options.resolvePublicKeys } : {}),
      });
    } catch (err) {
      this._emit("error", err, { context: "verifyFileRevisionsDetached" });
      throw err;
    }
  }

  // ── Verify ALL signatures (embedded) ──────────────────────────────────────

  /**
   * Verify every embedded signature in a file, each checked against its own
   * self-reported public keys.
   *
   * ⚠️ Self-reported: for each result, cross-check `signerId` against your
   * contact directory (see `resolveSignerLabel`) before trusting authenticity.
   * A tampered envelope can carry a signature whose self-reported keys pass
   * verification but don't belong to who they claim to be.
   * @param file - Input file or Blob-like value to sign, verify, inspect, or transform.
   * @param options - Optional operation-specific settings.
   * @param source - History source recorded for the operation.
   * @returns The result of the verify file all signatures operation (`Promise<VerifyResult[]>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  /**
   * Convert a V3 per-signer result into the client result shape without
   * collapsing external trust into cryptographic validity.
   */
  private _mapV3SignerVerification(
    entry: FileVerificationV3["results"][number],
  ): VerifyResult {
    const verification = entry.verification;
    const digest = verification.contentHash;
    return {
      valid: verification.valid,
      cryptographicallyValid: verification.valid,
      trusted: entry.trusted,
      signerId: verification.signerId ?? "",
      contentHash: digest?.hash ?? "",
      contentHashAlgorithm: digest?.alg as HashAlgorithmId | undefined,
      contentHashEntry: digest,
      algorithms: verification.algorithms,
      keySource: entry.keySource,
      timestamp: verification.timestamp,
      contentType: verification.contentType,
      expired: verification.expired,
      reason: verification.reason,
      timestampTrustSatisfied: entry.timestamp?.trusted,
      signerLabel: verification.signerId
        ? this.resolveSignerLabel(verification.signerId)
        : undefined,
    };
  }

  async verifyFileAllSignatures(
    file: FileLike,
    options?: { mimeType?: string; now?: Date },
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<VerifyResult[]> {
    try {
      const v3Envelope = await this.getV3Envelope(file, options);
      if (v3Envelope) {
        const aggregate = await this.verifyFile(file, { ...options, protocolVersion: 3 }, source);
        const verification = aggregate.fileVerification as FileVerificationV3 | undefined;
        const entries = verification?.results ?? [];
        if (!entries.length) return [aggregate];
        return entries.map((entry) => {
          const digest = entry.verification.contentHash;
          if (digest) {
            const reference = `${digest.alg}:${digest.hash}`;
            this._recordHistory(this.getActiveAccountKey()?.fingerprint, {
              reference_id: reference,
              historyType: HistoryTypes.VERIFY,
              status: entry.verification.valid ? HistoryStatuses.SUCCESS : HistoryStatuses.FAILED,
              source,
              operation: {
                ...historyDigestMetadata(digest, digest.hash),
                detached: false,
                sealed: !!v3Envelope.seal,
                tsa: !!entry.timestamp,
              },
              valid: entry.verification.valid,
            }).catch((err) => console.warn(err));
          }
          return this._mapV3SignerVerification(entry);
        });
      }

      const v2Envelope = await this.getV2Envelope(file, options);
      if (v2Envelope) {
        const aggregate = await this.verifyFile(file, options, source);
        const verification = aggregate.fileVerification;
        if (!verification || !("versionChainIntegrity" in verification)) {
          return [aggregate];
        }
        const results = verification.results;
        if (!results.length) return [aggregate];
        return results.map((entry) => {
          const digest = entry.contentHash;
          const hashReference = digest
            ? `${digest.alg}:${digest.hash}`
            : "";
          if (digest) {
            this._recordHistory(this.getActiveAccountKey()?.fingerprint, {
              reference_id: hashReference,
              historyType: HistoryTypes.VERIFY,
              status: entry.valid ? HistoryStatuses.SUCCESS : HistoryStatuses.FAILED,
              source,
              operation: {
                ...historyDigestMetadata(digest, hashReference),
                detached: false,
                sealed: v2Envelope.isSealed,
                tsa: !!v2Envelope.signatures.find((sig) => sig.signerId === entry.signerId)?.hasTSA,
              },
              valid: entry.valid,
            }).catch((err) => console.warn(err));
          }
          return {
            valid: entry.valid,
            signerId: entry.signerId ?? "",
            contentHash: digest?.hash ?? "",
            contentHashAlgorithm: digest?.alg,
            contentHashEntry: digest,
            algorithms: entry.algorithms,
            timestamp: entry.timestamp ?? new Date().toISOString(),
            contentType: entry.contentType,
            expired: entry.expired,
            reason: entry.reason,
            signerLabel: entry.signerId
              ? this.resolveSignerLabel(entry.signerId)
              : undefined,
          } satisfies VerifyResult;
        });
      }

      const extractedSignatures = await this.extractSignature(file, options);
      if (extractedSignatures.some(isV2SignatureRecord)) {
        throw new Error(
          "A V2 signature record was extracted without a V2 envelope. Refusing to verify it through the V1 path.",
        );
      }
      const signatures = extractedSignatures as MajikSignature[];
      if (!signatures.length) {
        return [
          {
            valid: false,
            signerId: "",
            contentHash: "",
            timestamp: new Date().toISOString(),
            reason: "No embedded signature found",
          } as VerifyResult,
        ];
      }

      const strippedBlob = await this.stripSignature(file, options);
      const contentBytes = new Uint8Array(await strippedBlob.arrayBuffer());
      const activeFingerprint = this.getActiveAccountKey()?.fingerprint;

      return signatures.map((sig) => {
        try {
          const result = MajikSignature.verify(
            contentBytes,
            sig,
            sig.extractPublicKeys(),
            options?.now,
          );

          this._recordHistory(activeFingerprint, {
            reference_id: result.contentHash!,
            historyType: HistoryTypes.VERIFY,
            status: result.valid
              ? HistoryStatuses.SUCCESS
              : HistoryStatuses.FAILED,
            source,
            operation: {
              digest: result.contentHash!,
              detached: false,
              sealed: false,
              tsa: false,
            },
            valid: result.valid,
          });

          return {
            ...result,
            signerLabel: result.signerId
              ? this.resolveSignerLabel(result.signerId)
              : undefined,
          };
        } catch (err) {
          return {
            valid: false,
            signerId: sig.signerId,
            contentHash: sig.contentHash,
            timestamp: sig.timestamp,
            reason: err instanceof Error ? err.message : String(err),
          } as VerifyResult;
        }
      });
    } catch (err) {
      this._emit("error", err, { context: "verifyFileAllSignatures" });
      throw err;
    }
  }

  // ── Verify ALL signatures (detached) ──────────────────────────────────────

  /**
   * Verify every signature inside a detached envelope against the stripped
   * content, each checked against its own self-reported public keys.
   * @param file - Input file or Blob-like value to sign, verify, inspect, or transform.
   * @param envelope - Detached envelope containing the signatures associated with the file.
   * @param source - History source recorded for the operation.
   * @param now - Optional point-in-time used when evaluating temporal validity; defaults to the current time when omitted.
   * @returns The result of the verify file detached all signatures operation (`Promise<VerifyResult[]>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async verifyFileDetachedAllSignatures(
    file: FileLike,
    envelope: EnvelopeInput | EnvelopeInputV2 | EnvelopeInputV3,
    source: HistorySource = HistorySources.SYSTEM,
    now?: Date,
  ): Promise<VerifyResult[]> {
    try {
      const v3Envelope = await this._getV3DetachedEnvelope(envelope);
      if (v3Envelope) {
        const v3Result = await this.verifyFileDetached(
          file,
          v3Envelope,
          { protocolVersion: 3, now },
          source,
        );
        const verification = v3Result.fileVerification as FileVerificationV3 | undefined;
        if (!verification?.results.length) return [v3Result];
        return verification.results.map((entry) => this._mapV3SignerVerification(entry));
      }

      const v2Envelope = await this._getV2DetachedEnvelope(envelope);
      const v2Result = await this.verifyFileDetached(
        file,
        v2Envelope ?? envelope,
        { protocolVersion: v2Envelope ? 2 : 1, now },
        source,
      );
      if (v2Result.fileVerification && "versionChainIntegrity" in v2Result.fileVerification) {
        const entries = v2Result.fileVerification.results;
        if (!entries.length) return [v2Result];
        return entries.map((entry) => ({
          valid: entry.valid,
          signerId: entry.signerId ?? "",
          contentHash: entry.contentHash?.hash ?? "",
          contentHashAlgorithm: entry.contentHash?.alg,
          contentHashEntry: entry.contentHash,
          algorithms: entry.algorithms,
          keySource: entry.keySource,
          timestamp: entry.timestamp ?? new Date().toISOString(),
          contentType: entry.contentType,
          expired: entry.expired,
          reason: entry.reason,
          signerLabel: entry.signerId
            ? this.resolveSignerLabel(entry.signerId)
            : undefined,
        }));
      }

      const resolvedEnvelope = await MajikSignatureEnvelope.from(envelope as EnvelopeInput);

      const integrity = resolvedEnvelope.verifyAllowlistIntegrity();
      if (!integrity.valid) {
        return [
          {
            valid: false,
            signerId: "",
            contentHash: "",
            timestamp: new Date().toISOString(),
            reason: integrity.reason,
          } as VerifyResult,
        ];
      }

      const signatures = resolvedEnvelope.signatures;

      if (!signatures.length) {
        return [
          {
            valid: false,
            signerId: "",
            contentHash: "",
            timestamp: new Date().toISOString(),
            reason: "Envelope contains no signatures",
          } as VerifyResult,
        ];
      }

      // Chained envelopes can't be checked flat: earlier revisions' bytes no longer exist.
      if (resolvedEnvelope.fileVersions.length > 0) {
        try {
          const chain = await MajikSignature.verifyFileDetachedChain(
            file,
            resolvedEnvelope,
            { now },
          );
          const results = [chain.latest, ...chain.history].map((r) => ({
            ...r,
            signerLabel: r.signerId
              ? this.resolveSignerLabel(r.signerId)
              : undefined,
          })) as VerifyResult[];

          // Per-signature results can all pass while the chain itself is broken.
          // Callers treat results.every(r => r.valid) as the verdict, so surface
          // that as an extra failing entry.
          if (!chain.chainValid && results.every((r) => r.valid)) {
            results.push({
              valid: false,
              signerId: "",
              contentHash: "",
              timestamp: new Date().toISOString(),
              reason: "Revision chain integrity check failed",
            } as VerifyResult);
          }
          return results;
        } catch (err) {
          return [
            {
              valid: false,
              signerId: "",
              contentHash: "",
              timestamp: new Date().toISOString(),
              reason: err instanceof Error ? err.message : String(err),
            } as VerifyResult,
          ];
        }
      }

      const contentBytes = await normalizeToBytes(file);

      const activeFingerprint = this.getActiveAccountKey()?.fingerprint;

      return signatures.map((sigJson) => {
        try {
          const sig = MajikSignature.fromJSON(sigJson);
          const result = MajikSignature.verify(
            contentBytes,
            sig,
            sig.extractPublicKeys(),
            now,
          );

          this._recordHistory(activeFingerprint, {
            reference_id: result.contentHash!,
            historyType: HistoryTypes.VERIFY,
            status: result.valid
              ? HistoryStatuses.SUCCESS
              : HistoryStatuses.FAILED,
            source,
            operation: {
              digest: result.contentHash!,
              detached: true,
              sealed: false,
              tsa: false,
            },
            valid: result.valid,
          });

          return {
            ...result,
            signerLabel: result.signerId
              ? this.resolveSignerLabel(result.signerId)
              : undefined,
          };
        } catch (err) {
          return {
            valid: false,
            signerId: sigJson.signerId,
            contentHash: sigJson.contentHash,
            timestamp: sigJson.timestamp,
            reason: err instanceof Error ? err.message : String(err),
          } as VerifyResult;
        }
      });
    } catch (err) {
      this._emit("error", err, { context: "verifyFileDetachedAllSignatures" });
      throw err;
    }
  }

  /**
   * Verify multiple files' embedded signatures against the same signer in
   * one call.
   *
   * @example
   *     const results = await majik.batchVerifyFiles(
   *       [pdfBlob, wavBlob, mp4Blob],
   *       { contactId: "contact_abc" },
   *     );
   *     const allValid = results.every(r => r.valid);
   * @param files - Collection of files to process as a batch.
   * @param options - Optional operation-specific settings.
   * @param source - History source recorded for the operation.
   * @returns The result of the batch verify files operation (`Promise< Array< VerificationResult & { handler: string | undefined; mimeType: string | undefined; error: Error | null; } > >`).
   */
  async batchVerifyFiles(
    files: Array<
      Blob | { file: Blob; mimeType?: string; expectedSignerId?: string }
    >,
    options?: {
      protocolVersion?: 1 | 2 | 3;
      contactId?: string;
      publicKeyBase64?: string;
      key?: MajikKey;
      expectedSignerId?: string;
      now?: Date;
    },
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<
    Array<
      VerifyResult & {
        handler: string | undefined;
        mimeType: string | undefined;
        error: Error | null;
        fileVerification?: FileVerificationV2 | FileVerificationV3;
      }
    >
  > {
    return Promise.all(
      files.map(async (entry) => {
        const { file, mimeType, expectedSignerId } =
          entry instanceof Blob
            ? {
                file: entry,
                mimeType: undefined,
                expectedSignerId: options?.expectedSignerId,
              }
            : {
                ...entry,
                expectedSignerId:
                  entry.expectedSignerId ?? options?.expectedSignerId,
              };
        try {
          const result = await this.verifyFile(
            file,
            {
              ...options,
              mimeType,
              expectedSignerId,
            },
            source,
          );
          return {
            ...result,
            handler: result.handler,
            mimeType: result.mimeType ?? mimeType,
            error: null,
          };
        } catch (err) {
          this._emit("error", err, { context: "batchVerifyFiles" });
          return {
            valid: false,
            signerId: "",
            contentHash: "",
            timestamp: new Date().toISOString(),
            handler: undefined,
            mimeType,
            error: err instanceof Error ? err : new Error(String(err)),
            reason: err instanceof Error ? err.message : String(err),
          };
        }
      }),
    );
  }

  // ── Signature Utilities ───────────────────────────────────────────────────

  /**
   * Extract the embedded MajikSignature from a file.
   * Does not verify — use verifyFile() to verify.
   * @param file - Input file or Blob-like value to sign, verify, inspect, or transform.
   * @param options - Optional operation-specific settings.
   * @returns The result of the extract signature operation (`Promise<MajikSignature[]>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async extractSignature(
    file: FileLike,
    options?: { mimeType?: string },
  ): Promise<ClientSignatureRecord[]> {
    try {
      const v2Envelope = await this.getV2Envelope(file, options);
      if (v2Envelope) return [...v2Envelope.signatures];

      const v3Envelope = await this.getV3Envelope(file, options);
      if (v3Envelope) return [...v3Envelope.signatures];

      // The shared version resolver has now positively ruled out V2/V3 and
      // positively recognized either a V1 record or an unsigned file.
      return await MajikSignature.extractFrom(file, options);
    } catch (err) {
      this._emit("error", err, { context: "extractSignature" });
      throw err;
    }
  }

  /**
   * Return a clean copy of the file with any embedded signature removed.
   * @param file - Input file or Blob-like value to sign, verify, inspect, or transform.
   * @param options - Optional operation-specific settings.
   * @returns The result of the strip signature operation (`Promise<Blob>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async stripSignature(
    file: FileLike,
    options?: { mimeType?: string },
  ): Promise<Blob> {
    try {
      if (await this.getV3Envelope(file, options)) {
        const unsigned = await MajikSignatureEmbedV3.prepareDetachedContent(file, {
          mimeType: options?.mimeType,
        });
        const ownedContent = Uint8Array.from(unsigned.content);
        return new Blob([ownedContent.buffer as ArrayBuffer], { type: unsigned.mimeType });
      }
      if (await this.getV2Envelope(file, options)) {
        const unsigned = await MajikSignatureEmbedV2.getUnsignedFileBytes(
          file,
          { mimeType: options?.mimeType },
        );
        return new Blob([Uint8Array.from(unsigned.bytes)], { type: unsigned.mimeType });
      }
      return await MajikSignature.stripFrom(file, options);
    } catch (err) {
      this._emit("error", err, { context: "stripSignature" });
      throw err;
    }
  }

  /**
   * Check whether a file contains an embedded MajikSignature.
   * @param file - Input file or Blob-like value to sign, verify, inspect, or transform.
   * @param options - Optional operation-specific settings.
   * @returns The result of the is file signed operation (`Promise<boolean>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async isFileSigned(
    file: FileLike,
    options?: { mimeType?: string },
  ): Promise<boolean> {
    try {
      if (await this.getV3Envelope(file, options)) return true;
      if (await this.getV2Envelope(file, options)) return true;
      return await MajikSignature.isSigned(file, options);
    } catch (err) {
      this._emit("error", err, { context: "isFileSigned" });
      throw err;
    }
  }

  /**
   * Get the public keys for the active account, ready for use with
   * MajikSignature.verify() or for sharing with another party.
   *
   * @example
   *     const myKeys = await majik.getSigningPublicKeys();
   * @param accountId - Account identifier to use. When omitted, the currently active account is used where supported.
   * @returns The result of the get signing public keys operation (`Promise<MajikSignerPublicKeys>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async getSigningPublicKeys(
    accountId?: string,
  ): Promise<MajikSignerPublicKeys> {
    const id = accountId ?? this.getActiveAccount()?.id;
    if (!id)
      throw new Error("No active account — call setActiveAccount() first");

    const key = this._keys.get(id);
    if (!key) throw new Error(`Account not found in keystore: "${id}"`);
    if (!key.hasSigningKeys) {
      throw new Error(
        `Account "${id}" has no signing keys. ` +
          `Re-import via importAccountFromMnemonicBackup() to enable signing.`,
      );
    }

    return MajikSignature.publicKeysFromMajikKey(key);
  }

  /**
   * Re-sign a V3 file by stripping the prior signature and creating a fresh
   * V3 envelope. Existing signer-admission, algorithm, required-signer, and
   * quorum policy rules are retained unless the caller supplies replacements;
   * the previous signature sequence is not continued as a co-sign chain.
   *
   * @example
   *     const { blob } = await majik.resignFile(oldSignedPdf);
   *     await r2.put(key, await blob.arrayBuffer());
   * @param file - Input file or Blob-like value to sign, verify, inspect, or transform.
   * @param options - Optional operation-specific settings.
   * @returns The result of the resign file operation (`Promise<ReturnType<typeof MajikSignature.signFile>>`).
   */
  async resignFile(
    file: FileLike,
    options?: {
      protocolVersion?: 1 | 2 | 3;
      contentType?: string;
      timestamp?: string;
      mimeType?: string;
      accountId?: string;
      validUntil?: string;
      expectedSigners?: Array<ExpectedSigner | ExpectedSignerV2 | ExpectedSignerV3>;
      algorithms?: readonly KeyId[];
      hashAlgorithm?: HashAlgorithmId;
      policy?: EnvelopePolicyOptionsV2 | EnvelopePolicyOptionsV3;
      message?: string;
    },
  ): Promise<SignFileV2Result | SignFileV3Result | Awaited<ReturnType<typeof MajikSignature.signFile>>> {
    const protocolVersion = options?.protocolVersion ?? 3;
    if (protocolVersion === 1) return this.signFile(file, { ...options, protocolVersion: 1 });

    if (protocolVersion === 2) {
      const v3Envelope = await this.getV3Envelope(file, { mimeType: options?.mimeType });
      if (v3Envelope) {
        throw new TypeError("Cannot create a V2 revision over a V3 envelope. Keep the artifact on its declared protocol.");
      }
      const envelope = await this.getV2Envelope(file, { mimeType: options?.mimeType });
      if (!envelope) return this.signFile(file, { ...options, protocolVersion: 2 });
      const resetEnvelope = MajikSignatureEnvelopeV2.fromJSON({
        ...envelope.toJSON(),
        alg: [],
        signatures: [],
      });
      return this.signFile(file, { ...options, protocolVersion: 2, existingEnvelope: resetEnvelope });
    }

    const envelope = await this.getV3Envelope(file, { mimeType: options?.mimeType });
    if (!envelope) return this.signFile(file, { ...options, protocolVersion: 3 });

    // A V3 co-sign operation must extend a complete authenticated signing
    // chain. Re-signing is a new signing operation, not a continuation of the
    // previous envelope, so retain its policy constraints but start a fresh
    // envelope with the selected signer as the new issuer.
    const previousPolicy = envelope.policy;
    const inheritedPolicy: EnvelopePolicyOptionsV3 = {
      signers: previousPolicy.signers,
      algorithms: previousPolicy.algorithms,
      ...(previousPolicy.requiredSigners !== undefined
        ? { requiredSigners: previousPolicy.requiredSigners }
        : {}),
      ...(previousPolicy.quorum !== undefined
        ? { quorum: previousPolicy.quorum }
        : {}),
    };
    const unsignedFile = await this.stripSignature(file, {
      mimeType: options?.mimeType,
    });
    return this.signFile(unsignedFile, {
      ...options,
      protocolVersion: 3,
      algorithms: options?.algorithms ?? previousPolicy.issuerAlgorithms,
      ...(!options?.policy && !options?.expectedSigners?.length
        ? { policy: inheritedPolicy }
        : {}),
    });
  }

  /**
   * Extract metadata from a file's embedded signature without verifying it.
   *
   * @example
   *     const info = await majik.getFileSignatureInfo(pdfBlob);
   *     if (info) {
   *       const contact = majik.getContactByID(info.signerId);
   *       console.log(`Signed by ${contact?.meta?.label ?? info.signerId}`);
   *     }
   * @param file - Input file or Blob-like value to sign, verify, inspect, or transform.
   * @param options - Optional operation-specific settings.
   * @returns The result of the get file signature info operation (`Promise<MajikSignature[]>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async getFileSignatureInfo(
    file: FileLike,
    options?: { mimeType?: string },
  ): Promise<ClientSignatureRecord[]> {
    return this.extractSignature(file, options);
  }

  /**
   * Parse a declared V2 detached-envelope input. Binary container version 1
   * remains on the legacy route; version 2 is parsed strictly by the V2 model.
   * No cryptographic failure is ever retried through the legacy verifier.
   */
  /**
   * Parse only a declared V3 detached envelope. The MJKSIG container version
   * is inspected before schema parsing, so malformed V3 payloads are never
   * retried as V1/V2 envelopes.
   */
  private async _getV3DetachedEnvelope(
    input: EnvelopeInput | EnvelopeInputV2 | EnvelopeInputV3,
  ): Promise<MajikSignatureEnvelopeV3 | null> {
    if (input instanceof MajikSignatureEnvelopeV3) return input;
    if (input instanceof MajikSignatureEnvelopeV2 || input instanceof MajikSignatureEnvelope) return null;
    if (input instanceof Blob || input instanceof Uint8Array || input instanceof ArrayBuffer) {
      const prefix = input instanceof Blob
        ? new Uint8Array(await input.slice(0, 7).arrayBuffer())
        : input instanceof Uint8Array
          ? input.subarray(0, 7)
          : new Uint8Array(input, 0, Math.min(7, input.byteLength));
      if (prefix.byteLength < 7 || String.fromCharCode(...prefix.subarray(0, 6)) !== "MJKSIG") {
        return null;
      }
      if (prefix[6] === 1 || prefix[6] === 2) return null;
      if (prefix[6] !== 3) {
        throw new TypeError("Unsupported MJKSIG detached-envelope container version");
      }
      return MajikSignatureEnvelopeV3.fromMJKSIG(input);
    }
    if (typeof input === "object" && input !== null && "version" in input &&
        (input as { version?: unknown }).version === 3) {
      return MajikSignatureEnvelopeV3.fromJSON(input);
    }
    return null;
  }

  private async _getV2DetachedEnvelope(
    input: EnvelopeInput | EnvelopeInputV2 | EnvelopeInputV3,
  ): Promise<MajikSignatureEnvelopeV2 | null> {
    if (input instanceof MajikSignatureEnvelopeV3) return null;
    if (input instanceof MajikSignatureEnvelopeV2) return input;
    if (input instanceof MajikSignatureEnvelope) return null;
    if (input instanceof Blob || input instanceof Uint8Array || input instanceof ArrayBuffer) {
      const prefix = input instanceof Blob
        ? new Uint8Array(await input.slice(0, 7).arrayBuffer())
        : input instanceof Uint8Array
          ? input.subarray(0, 7)
          : new Uint8Array(input, 0, Math.min(7, input.byteLength));
      if (prefix.byteLength < 7 || String.fromCharCode(...prefix.subarray(0, 6)) !== "MJKSIG") return null;
      if (prefix[6] === 1) return null;
      if (prefix[6] !== 2) throw new TypeError("Unsupported MJKSIG detached-envelope container version");
      return MajikSignatureEnvelopeV2.fromMJKSIG(input);
    }
    if (typeof input === "object" && input !== null && "version" in input &&
        (input as { version?: unknown }).version === 2) {
      return MajikSignatureEnvelopeV2.fromJSON(input);
    }
    return null;
  }

  /** True only when an envelope contains an authentic V2-payload signature. */
  private _hasV2PayloadSignature(
    envelope: MajikSignatureEnvelopeV2 | null | undefined,
  ): boolean {
    return !!envelope?.signatures.some(
      (signature) => signature.payloadVersion === 2,
    );
  }

  /**
   * Extract a validated V2 envelope for policy-aware application workflows.
   * Returns null when the file contains no V2 envelope; malformed V2 payloads
   * are surfaced as errors rather than interpreted as a legacy record.
   */
  async getV2Envelope(
    file: FileLike,
    options?: { mimeType?: string },
  ): Promise<MajikSignatureEnvelopeV2 | null> {
    try {
      // Resolve V3 first so the V2 codec is never asked to parse a V3 payload.
      try {
        const v3 = await MajikSignatureCore.extractEnvelope(file, options);
        if (v3.envelope) return null;
      } catch {
        // Continue with the strict V2 parser. A V3 parse failure alone is not
        // evidence of V2; the V2/V1 codecs must positively recognize the file.
      }
      const extracted = await MajikSignatureCore.extractEnvelopeV2(file, options);
      return this._hasV2PayloadSignature(extracted.envelope)
        ? extracted.envelope
        : null;
    } catch (v2Error) {
      try {
        const legacyRecords = await MajikSignature.extractFrom(file, options);
        if (legacyRecords.length > 0) return null;
        if (!(await MajikSignature.isSigned(file, options))) return null;
      } catch {
        // Preserve the V2 parser's error when neither protocol recognizes it.
      }
      throw v2Error;
    }
  }

  /**
   * Extract a V3 envelope. If V3 extraction fails, only a positively
   * recognized V1/V2 artifact is treated as another protocol; malformed
   * versioned artifacts are not silently reinterpreted.
   */
  async getV3Envelope(
    file: FileLike,
    options?: { mimeType?: string },
  ): Promise<MajikSignatureEnvelopeV3 | null> {
    try {
      const extracted = await MajikSignatureCore.extractEnvelope(file, options);
      return extracted.envelope;
    } catch (v3Error) {
      try {
        const extractedV2 = await MajikSignatureCore.extractEnvelopeV2(file, options);
        if (this._hasV2PayloadSignature(extractedV2.envelope)) return null;
      } catch {
        // Continue only to positively recognize a V1 legacy artifact.
      }
      try {
        const legacy = await MajikSignature.extractFrom(file, options);
        if (legacy.length > 0) return null;
        if (!(await MajikSignature.isSigned(file, options))) return null;
      } catch {
        // No older protocol positively recognized the file.
      }
      throw v3Error;
    }
  }

  /** Read the full V3-native envelope model, including policy and all signer keys. */
  async getV3EnvelopeInfo(
    file: FileLike,
    options?: { mimeType?: string },
  ): Promise<V3EnvelopeInfo | null> {
    const envelope = await this.getV3Envelope(file, options);
    if (!envelope) return null;
    const policy = envelope.policy;
    const allowlist = policy.signers.mode === "allowlist"
      ? policy.signers.allowedSigners.map((signer) => ({
          signerId: signer.signerId,
          keys: signer.keys.map((entry) => ({ id: entry.id, publicKey: entry.publicKey })),
        }))
      : null;
    const participants = allowlist ?? envelope.signatures.map((signature) => ({
      signerId: signature.signerId,
      keys: signature.keys.map((entry) => ({ id: entry.id, publicKey: entry.publicKey })),
    }));
    const signedById = new Map(envelope.signatures.map((signature) => [signature.signerId, signature]));
    const all = participants.map((signer): V3SignatoryInfo => {
      const signed = signedById.get(signer.signerId);
      return {
        signerId: signer.signerId,
        keys: signer.keys,
        algorithms: signed?.algorithms ?? signer.keys.map((entry) => entry.id),
        hasSigned: !!signed,
        ...(signed ? { signedAt: signed.timestamp } : {}),
      };
    });
    const signed = all.filter((entry) => entry.hasSigned);
    const pending = all.filter((entry) => !entry.hasSigned);
    const issuerSignature = signedById.get(policy.issuerSignerId);
    const issuerSigner = participants.find((entry) => entry.signerId === policy.issuerSignerId);
    const issuer: V3SignatoryInfo | null = issuerSigner
      ? {
          signerId: issuerSigner.signerId,
          keys: issuerSigner.keys,
          algorithms: issuerSignature?.algorithms ?? issuerSigner.keys.map((entry) => entry.id),
          hasSigned: !!issuerSignature,
          ...(issuerSignature ? { signedAt: issuerSignature.timestamp } : {}),
        }
      : null;
    const seal = envelope.seal;
    const sealInfo: SealInfo | undefined = seal
      ? {
          sealHash: `${seal.snapshotHash.alg}:${seal.snapshotHash.hash}`,
          sealTimestamp: seal.timestamp,
          sealedBy: seal.sealedBy,
        }
      : undefined;
    return {
      version: 3,
      isMultiSig: policy.signers.mode === "allowlist",
      hasMultipleSignatories: participants.length > 1 || envelope.signatures.length > 1,
      isSealed: envelope.isSealed,
      ...(sealInfo ? { sealInfo } : {}),
      issuer,
      signatories: allowlist ? { all, signed, pending } : null,
      allowlist,
      signatureCount: envelope.signatures.length,
      policy,
    };
  }

  /** Return the V3 algorithm-indexed signer allowlist without legacy projection. */
  async getV3Allowlist(
    file: FileLike,
    options?: { mimeType?: string },
  ): Promise<ExpectedSignerV3[] | null> {
    const envelope = await this.getV3Envelope(file, options);
    return envelope?.policy.signers.mode === "allowlist"
      ? envelope.policy.signers.allowedSigners.map((signer) => ({
          signerId: signer.signerId,
          keys: signer.keys.map((entry) => ({ id: entry.id, publicKey: entry.publicKey })),
        }))
      : null;
  }

  /** Return the V3 expected/signed/pending breakdown for an allowlisted envelope. */
  async getV3Signatories(
    file: FileLike,
    options?: { mimeType?: string },
    filter: SignatoriesFilter = "all",
  ): Promise<V3SignatoriesResult | null> {
    const info = await this.getV3EnvelopeInfo(file, options);
    if (!info?.signatories) return null;
    const { all, signed, pending } = info.signatories;
    return {
      all: filter === "signed" ? signed : filter === "pending" ? pending : all,
      signed,
      pending,
    };
  }

  /** Read V2 policy, signer, hash-algorithm, revision, and integrity metadata. */
  async getV2EnvelopeInfo(
    file: FileLike,
    options?: { mimeType?: string },
  ): Promise<{
    version: 2;
    policy?: ReturnType<MajikSignatureEnvelopeV2["toJSON"]>["policy"];
    algorithms: readonly KeyId[];
    signatures: Array<{
      signerId: string;
      algorithms: readonly KeyId[];
      contentHash: MajikHashJSON;
      keys: readonly { id: KeyId; publicKey: string }[];
      timestamp: string;
      hasTSA: boolean;
    }>;
    fileVersions: ReturnType<MajikSignatureEnvelopeV2["toJSON"]>["fileVersions"];
    isSealed: boolean;
    policyIntegrity: ReturnType<MajikSignatureEnvelopeV2["verifyPolicyIntegrity"]>;
    versionChainIntegrity: ReturnType<MajikSignatureEnvelopeV2["verifyVersionChainIntegrity"]>;
    sealIntegrity: ReturnType<MajikSignatureEnvelopeV2["verifySeal"]> | null;
  } | null> {
    const envelope = await this.getV2Envelope(file, options);
    if (!envelope) return null;
    return {
      version: 2,
      policy: envelope.policy,
      algorithms: envelope.alg,
      signatures: envelope.signatures.map((signature) => ({
        signerId: signature.signerId,
        algorithms: signature.algorithms,
        contentHash: signature.contentHash.toJSON(),
        keys: signature.keys.map((key) => ({ ...key })),
        timestamp: signature.timestamp,
        hasTSA: signature.hasTSA,
      })),
      fileVersions: envelope.toJSON().fileVersions,
      isSealed: envelope.isSealed,
      policyIntegrity: envelope.verifyPolicyIntegrity(),
      versionChainIntegrity: envelope.verifyVersionChainIntegrity(),
      sealIntegrity: envelope.isSealed ? envelope.verifySeal() : null,
    };
  }

  // ── Multi-sig & Allowlist ─────────────────────────────────────────────────

  /**
   * Build an ExpectedSigner entry from a MajikKey.
   *
   * @example
   *     const { blob } = await majik.signFile(file, {
   *       expectedSigners: [
   *         MajikSignatureClient.expectedSignerFromKey(aliceKey),
   *         MajikSignatureClient.expectedSignerFromKey(bobKey),
   *       ],
   *     });
   * @param key - MajikKey used as the cryptographic identity for the operation.
   * @returns The result of the expected signer from key operation (`ExpectedSigner`).
   */
  static expectedSignerFromKey(
    key: MajikKey,
    algorithms?: readonly KeyId[],
  ): ExpectedSignerV3 {
    return MajikSignatureCore.expectedSignerFromKey(key, algorithms);
  }

  /** Build the legacy fixed-field signer shape for explicit V1 operations. */
  static expectedSignerV1FromKey(key: MajikKey): ExpectedSigner {
    return MajikSignature.expectedSignerFromKey(key);
  }

  /** Resolve the V2 signer descriptor for a locally stored signing account. */
  getExpectedSignerV2(
    accountId?: string,
    algorithms?: readonly KeyId[],
  ): ExpectedSignerV2 {
    const id = accountId ?? this.getActiveAccount()?.id;
    if (!id) throw new Error("No active account — call setActiveAccount() first");
    const key = this._keys.get(id);
    if (!key) throw new Error(`Account not found in keystore: "${id}"`);
    if (!key.hasSigningKeys) {
      throw new Error(`Account "${id}" has no signing keys`);
    }
    return MajikSignatureCore.expectedSignerFromKeyV2(key, algorithms);
  }

  /**
   * Build V2 expected signers from local keys or trusted contacts. Contact
   * keys are selected only from algorithms registered as signature handlers;
   * KEM, key-agreement, and wallet keys are never projected into a signer.
   */
  buildExpectedSignersV2(refs: readonly SignerRef[]): ExpectedSignerV2[] {
    return refs.map((ref) => {
      if ("contactId" in ref) {
        const own = this._keys.get(ref.contactId);
        if (own?.hasSigningKeys) return MajikSignatureCore.expectedSignerFromKeyV2(own);
        const contact = this._contacts.getContact(ref.contactId);
        if (!contact) throw new Error(`Contact not found: "${ref.contactId}"`);
        return this._expectedSignerV2FromContact(contact);
      }
      if ("keys" in ref) return ref as ExpectedSignerV2;
      if (typeof (ref as ExpectedSigner).edPublicKey === "string") {
        return this._asExpectedSignerV2(ref as ExpectedSigner);
      }
      return MajikSignatureCore.expectedSignerFromKeyV2(ref as MajikKey);
    });
  }

  /**
   * Build a V2 expected signer from a contact, preserving the requested
   * algorithm set or selecting every locally registered signature algorithm
   * present on the contact. Contact package key IDs remain the canonical
   * source; unsupported/non-signature IDs are never selected implicitly.
   */
  private _expectedSignerV2FromContact(
    contact: MajikContact,
    algorithms?: readonly KeyId[],
  ): ExpectedSignerV2 {
    const availableSignatureIds: KeyId[] = knownSignatureAlgorithms().map(
      (handler) => handler.keyId,
    );
    const selected: readonly KeyId[] =
      algorithms ??
      availableSignatureIds.filter((id) => contact.hasPublicKey(id));

    if (selected.length === 0) {
      throw new Error(
        `Contact "${contact.id}" has no public keys for a supported signature algorithm.`,
      );
    }

    return contact.toExpectedSignerV2(selected);
  }

  /** Return the V2 algorithm-indexed signer allowlist without legacy projection. */
  async getV2Allowlist(
    file: FileLike,
    options?: { mimeType?: string },
  ): Promise<readonly ExpectedSignerV2[] | null> {
    const envelope = await this.getV2Envelope(file, options);
    return envelope?.allowlist ?? null;
  }

  /** Return V2 signer status while preserving each participant's registered key IDs. */
  async getV2Signatories(
    file: FileLike,
    options?: { mimeType?: string },
  ): Promise<{
    all: Array<ExpectedSignerV2 & { hasSigned: boolean; signedAt?: string }>;
    signed: Array<ExpectedSignerV2 & { hasSigned: true; signedAt: string }>;
    pending: Array<ExpectedSignerV2 & { hasSigned: false }>;
  } | null> {
    const envelope = await this.getV2Envelope(file, options);
    if (!envelope?.allowlist) return null;
    const signedById = new Map(
      envelope.signatures.map((signature) => [signature.signerId, signature]),
    );
    const all = envelope.allowlist.map((signer) => {
      const signature = signedById.get(signer.signerId);
      return {
        ...signer,
        hasSigned: !!signature,
        ...(signature ? { signedAt: signature.timestamp } : {}),
      };
    });
    return {
      all,
      signed: all.filter(
        (entry): entry is ExpectedSignerV2 & { hasSigned: true; signedAt: string } =>
          entry.hasSigned && typeof entry.signedAt === "string",
      ),
      pending: all.filter(
        (entry): entry is ExpectedSignerV2 & { hasSigned: false } =>
          !entry.hasSigned,
      ),
    };
  }

  /**
   * Get the allowlist from a file without verifying any signatures.
   * Returns null for open-signing files or unsigned files.
   * @param file - Input file or Blob-like value to sign, verify, inspect, or transform.
   * @param options - Optional operation-specific settings.
   * @returns The result of the get allowlist operation (`Promise<ExpectedSigner[] | null>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async getAllowlist(
    file: FileLike,
    options?: { mimeType?: string },
  ): Promise<ExpectedSigner[] | ExpectedSignerV3[] | null> {
    try {
      const v3Envelope = await this.getV3Envelope(file, options);
      if (v3Envelope) {
        return v3Envelope.policy.signers.mode === "allowlist"
          ? v3Envelope.policy.signers.allowedSigners.map((signer) => ({
              signerId: signer.signerId,
              keys: signer.keys.map((entry) => ({ id: entry.id, publicKey: entry.publicKey })),
            }))
          : null;
      }
      const v2Envelope = await this.getV2Envelope(file, options);
      if (v2Envelope) {
        const allowlist = (v2Envelope.allowlist ?? []).map((signer) =>
          this._asLegacyExpectedSigner(signer),
        );
        return allowlist.length ? allowlist : null;
      }
      return MajikSignature.getAllowlist(file, options);
    } catch (err) {
      this._emit("error", err, { context: "getAllowlist" });
      throw err;
    }
  }

  /**
   * Check whether a key may sign an existing V1 or V2 envelope. For V2,
   * admission and algorithm restrictions are evaluated by the core envelope.
   */
  async canSign(
    file: FileLike,
    key: MajikKey,
    options?: { mimeType?: string },
  ): Promise<Awaited<ReturnType<typeof MajikSignature.canSign>>> {
    try {
      const v3Envelope = await this.getV3Envelope(file, options);
      if (v3Envelope) {
        if (v3Envelope.isSealed) {
          return { permitted: false, reason: "The V3 envelope is sealed" };
        }
        const signer = MajikSignatureCore.expectedSignerFromKey(key);
        try {
          v3Envelope.assertCanSign(signer, signer.keys.map((entry) => entry.id));
          return { permitted: true };
        } catch (error) {
          return { permitted: false, reason: error instanceof Error ? error.message : String(error) };
        }
      }
      const v2Envelope = await this.getV2Envelope(file, options);
      if (v2Envelope) {
        if (v2Envelope.isSealed) return { permitted: false, reason: "The V2 envelope is sealed" };
        const signer = MajikSignatureCore.expectedSignerFromKeyV2(key);
        try {
          v2Envelope.assertPolicyAllows(signer.signerId, signer.keys, signer.keys.map((entry) => entry.id));
          return { permitted: true };
        } catch (error) {
          return { permitted: false, reason: error instanceof Error ? error.message : String(error) };
        }
      }
      return MajikSignature.canSign(file, key, options);
    } catch (err) {
      this._emit("error", err, { context: "canSign" });
      throw err;
    }
  }

  /** Whether a V1 or V2 file has a restricted signer policy or multiple signers. */
  async isMultiSig(
    file: FileLike,
    options?: { mimeType?: string },
  ): Promise<boolean> {
    try {
      const v3Envelope = await this.getV3Envelope(file, options);
      if (v3Envelope) {
        return v3Envelope.policy.signers.mode === "allowlist" || v3Envelope.signatures.length > 1;
      }
      const v2Envelope = await this.getV2Envelope(file, options);
      if (v2Envelope) {
        return v2Envelope.policy?.signers.mode === "allowlist" || v2Envelope.signatures.length > 1;
      }
      return MajikSignature.isMultiSig(file, options);
    } catch (err) {
      this._emit("error", err, { context: "isMultiSig" });
      throw err;
    }
  }

  /**
   * Return a V1-compatible signatory status view for a V2 allowlisted envelope.
   * The raw V2 keys and policy remain available from getV2Envelope().
   */
  async getSignatories(
    file: FileLike,
    options?: { mimeType?: string },
    filter: SignatoriesFilter = "all",
  ): Promise<SignatoriesResult | V3SignatoriesResult | null> {
    try {
      const v3Signatories = await this.getV3Signatories(file, options, filter);
      if (v3Signatories) return v3Signatories;
      const v3Envelope = await this.getV3Envelope(file, options);
      if (v3Envelope) return null;
      const v2Envelope = await this.getV2Envelope(file, options);
      if (v2Envelope) {
        if (!v2Envelope.allowlist) return null;
        const signedById = new Map(v2Envelope.signatures.map((signature) => [signature.signerId, signature]));
        const all: SignatoryInfo[] = v2Envelope.allowlist.map((signer) => {
          const legacySigner = this._asLegacyExpectedSigner(signer);
          const signed = signedById.get(signer.signerId);
          return {
            signerId: signer.signerId,
            edPublicKey: legacySigner.edPublicKey,
            mlDsaPublicKey: legacySigner.mlDsaPublicKey,
            hasSigned: !!signed,
            ...(signed ? { signedAt: signed.timestamp } : {}),
          };
        });
        const signed = all.filter((entry) => entry.hasSigned);
        const pending = all.filter((entry) => !entry.hasSigned);
        return { all: filter === "signed" ? signed : filter === "pending" ? pending : all, signed, pending };
      }
      return MajikSignature.getSignatories(file, options, filter);
    } catch (err) {
      this._emit("error", err, { context: "getSignatories" });
      throw err;
    }
  }

  async getSignedSignatories(
    file: FileLike,
    options?: { mimeType?: string },
  ): Promise<SignatoriesResult | V3SignatoriesResult | null> {
    return this.getSignatories(file, options, "signed");
  }

  async getPendingSignatories(
    file: FileLike,
    options?: { mimeType?: string },
  ): Promise<SignatoriesResult | V3SignatoriesResult | null> {
    return this.getSignatories(file, options, "pending");
  }

  async getAllSignatories(
    file: FileLike,
    options?: { mimeType?: string },
  ): Promise<SignatoriesResult | V3SignatoriesResult | null> {
    try {
      const v3Envelope = await this.getV3Envelope(file, options);
      if (v3Envelope) {
        const info = await this.getV3EnvelopeInfo(file, options);
        if (!info) return null;
        if (info.signatories) return info.signatories;
        const signed = info.allowlist ?? v3Envelope.signatures.map((signature) => ({
          signerId: signature.signerId,
          keys: signature.keys.map((entry) => ({ id: entry.id, publicKey: entry.publicKey })),
        }));
        const all: V3SignatoryInfo[] = signed.map((participant) => {
          const record = v3Envelope.signatures.find((entry) => entry.signerId === participant.signerId);
          return {
            signerId: participant.signerId,
            keys: participant.keys,
            algorithms: record?.algorithms ?? participant.keys.map((entry) => entry.id),
            hasSigned: !!record,
            ...(record ? { signedAt: record.timestamp } : {}),
          };
        });
        const signedEntries = all.filter((entry) => entry.hasSigned);
        return { all, signed: signedEntries, pending: all.filter((entry) => !entry.hasSigned) };
      }
      const v2Envelope = await this.getV2Envelope(file, options);
      if (v2Envelope) {
        const participants = v2Envelope.allowlist ?? v2Envelope.signatures.map((signature) => signature.extractPublicKeys());
        const signedById = new Map(v2Envelope.signatures.map((signature) => [signature.signerId, signature]));
        const all: SignatoryInfo[] = participants.map((signer) => {
          const legacySigner = this._asLegacyExpectedSigner(signer);
          const signed = signedById.get(signer.signerId);
          return {
            signerId: signer.signerId,
            edPublicKey: legacySigner.edPublicKey,
            mlDsaPublicKey: legacySigner.mlDsaPublicKey,
            hasSigned: !!signed,
            ...(signed ? { signedAt: signed.timestamp } : {}),
          };
        });
        const signed = all.filter((entry) => entry.hasSigned);
        const pending = all.filter((entry) => !entry.hasSigned);
        return { all, signed, pending };
      }
      return MajikSignature.getAllSignatories(file, options);
    } catch (err) {
      this._emit("error", err, { context: "getAllSignatories" });
      throw err;
    }
  }

  async getIssuer(
    file: FileLike,
    options?: { mimeType?: string },
  ): Promise<SignatoryInfo | V3SignatoryInfo | null> {
    try {
      const v3Info = await this.getV3EnvelopeInfo(file, options);
      if (v3Info) return v3Info.issuer;
      const v2Envelope = await this.getV2Envelope(file, options);
      if (v2Envelope) {
        const issuerId = v2Envelope.policy?.issuerSignerId ?? v2Envelope.signatures[0]?.signerId;
        if (!issuerId) return null;
        const signature = v2Envelope.signatures.find((entry) => entry.signerId === issuerId);
        const signer = v2Envelope.allowlist?.find((entry) => entry.signerId === issuerId) ?? signature?.extractPublicKeys();
        if (!signer) return null;
        const legacySigner = this._asLegacyExpectedSigner(signer);
        return {
          signerId: issuerId,
          edPublicKey: legacySigner.edPublicKey,
          mlDsaPublicKey: legacySigner.mlDsaPublicKey,
          hasSigned: !!signature,
          ...(signature ? { signedAt: signature.timestamp } : {}),
        };
      }
      return MajikSignature.getIssuer(file, options);
    } catch (err) {
      this._emit("error", err, { context: "getIssuer" });
      throw err;
    }
  }

  async getEnvelopeInfo(
    file: FileLike,
    options?: { mimeType?: string },
  ): Promise<EnvelopeInfo | V3EnvelopeInfo | null> {
    try {
      const v3Info = await this.getV3EnvelopeInfo(file, options);
      if (v3Info) return v3Info;
      const v2Envelope = await this.getV2Envelope(file, options);
      if (v2Envelope) {
        const allowlist = v2Envelope.allowlist
          ? v2Envelope.allowlist.map((signer) => this._asLegacyExpectedSigner(signer))
          : null;
        const signatories = await this.getAllSignatories(file, options) as SignatoriesResult | null;
        const issuer = await this.getIssuer(file, options) as SignatoryInfo | null;
        const seal = v2Envelope.getSealInfo();
        const sealHash = seal?.hash?.toJSON();
        return {
          isMultiSig: v2Envelope.policy?.signers.mode === "allowlist",
          hasMultipleSignatories: (allowlist?.length ?? 0) > 1 || v2Envelope.signatures.length > 1,
          isSealed: v2Envelope.isSealed,
          ...(seal && sealHash ? { sealInfo: {
            sealHash: `${sealHash.alg}:${sealHash.hash}`,
            sealTimestamp: seal.timestamp!,
            sealedBy: seal.sealedBy!,
          } } : {}),
          issuer,
          signatories,
          allowlist,
          signatureCount: v2Envelope.signatures.length,
        };
      }
      return MajikSignature.getEnvelopeInfo(file, options);
    } catch (err) {
      this._emit("error", err, { context: "getEnvelopeInfo" });
      throw err;
    }
  }

  // ── Seal ──────────────────────────────────────────────────────────────────

  /**
   * Seal a restricted multi-sig file, preventing any further signatures.
   *
   * @example
   *     const { blob, sealInfo } = await majik.seal(signedFile);
   *     console.log("Sealed at", sealInfo.sealTimestamp);
   * @param file - Input file or Blob-like value to sign, verify, inspect, or transform.
   * @param options - Optional operation-specific settings.
   * @param source - History source recorded for the operation.
   * @returns The result of the seal operation (`Promise<Awaited<ReturnType<typeof MajikSignature.seal>>>`).
   */

  async seal(
    file: FileLike,
    options?: {
      protocolVersion?: 1 | 2 | 3;
      mimeType?: string;
      timestamp?: string;
      accountId?: string;
      saveHistory?: boolean;
      hashAlgorithm?: HashAlgorithmId;
    },
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<
    | Awaited<ReturnType<typeof MajikSignature.seal>>
    | {
        blob: Blob;
        envelope: MajikSignatureEnvelopeV2;
        handler: string;
        mimeType: string;
        sealInfo: {
          sealHash: string;
          sealHashAlgorithm: HashAlgorithmId;
          sealTimestamp: string;
          sealedBy: string;
        };
      }
    | {
        blob: Blob;
        envelope: MajikSignatureEnvelopeV3;
        handler: string;
        mimeType: string;
        sealInfo: {
          sealHash: string;
          sealHashAlgorithm: HashAlgorithmId;
          sealTimestamp: string;
          sealedBy: string;
        };
      }
  > {
    return this._withSigningKey(options?.accountId, "seal", async (key) => {
      const protocolVersion = options?.protocolVersion ?? 3;
      let sealResult:
        | Awaited<ReturnType<typeof MajikSignature.seal>>
        | {
            blob: Blob;
            envelope: MajikSignatureEnvelopeV2 | MajikSignatureEnvelopeV3;
            handler: string;
            mimeType: string;
            sealInfo: {
              sealHash: string;
              sealHashAlgorithm: HashAlgorithmId;
              sealTimestamp: string;
              sealedBy: string;
            };
          };

      if (protocolVersion === 1) {
        sealResult = await MajikSignature.seal(file, key, {
          mimeType: options?.mimeType,
          timestamp: options?.timestamp,
        });
      } else if (protocolVersion === 2) {
        const result = await MajikSignatureCore.sealFileV2(
          file,
          key.fingerprint,
          {
            mimeType: options?.mimeType,
            timestamp: options?.timestamp,
            hashAlgorithm: options?.hashAlgorithm,
          },
        );
        const seal = result.envelope.seal;
        if (!seal) throw new Error("The V2 core returned an envelope without a seal");
        const digest = seal.hash.toJSON();
        sealResult = {
          ...result,
          sealInfo: {
            sealHash: `${digest.alg}:${digest.hash}`,
            sealHashAlgorithm: digest.alg as HashAlgorithmId,
            sealTimestamp: seal.timestamp,
            sealedBy: seal.sealedBy,
          },
        };
      } else {
        const result = await MajikSignatureCore.sealFile(file, key, {
          mimeType: options?.mimeType,
          timestamp: options?.timestamp,
          hashAlgorithm: options?.hashAlgorithm,
        });
        const seal = result.envelope.seal;
        if (!seal) throw new Error("The V3 core returned an envelope without an authenticated seal");
        const digest = seal.snapshotHash;
        sealResult = {
          ...result,
          sealInfo: {
            sealHash: `${digest.alg}:${digest.hash}`,
            sealHashAlgorithm: digest.alg as HashAlgorithmId,
            sealTimestamp: seal.timestamp,
            sealedBy: seal.sealedBy,
          },
        };
      }

      const sealedBytes = new Uint8Array(await sealResult.blob.arrayBuffer());
      const recordHistory = options?.saveHistory ?? true;
      const hashReference = sealResult.sealInfo.sealHash;
      const sealDigest =
        "envelope" in sealResult && sealResult.envelope instanceof MajikSignatureEnvelopeV2
          ? sealResult.envelope.seal?.hash.toJSON()
          : "envelope" in sealResult && sealResult.envelope instanceof MajikSignatureEnvelopeV3
            ? sealResult.envelope.seal?.snapshotHash
            : undefined;

      this._recordHistory(key.fingerprint, {
        reference_id: hashReference,
        historyType: HistoryTypes.SEAL,
        status: HistoryStatuses.SUCCESS,
        source,
        operation: {
          ...historyDigestMetadata(sealDigest, hashReference),
          detached: false,
          sealed: true,
          tsa: false,
        },
        data: recordHistory ? sealedBytes : undefined,
        identity: this._identityFromKey(key),
      }).catch((err) => console.warn(err));

      return sealResult;
    });
  }

  async verifySeal(
    file: FileLike,
    options?: {
      protocolVersion?: 1 | 2 | 3;
      mimeType?: string;
      expectedSealer?: ExpectedSignerV3;
      algorithmPolicyProvider?: SignatureAlgorithmPolicyProvider;
      now?: Date;
    },
  ): Promise<
    SealVerificationResult |
    ReturnType<MajikSignatureEnvelopeV2["verifySeal"]> |
    ReturnType<MajikSignatureEnvelopeV3["verifySeal"]>
  > {
    try {
      if (options?.protocolVersion !== 1 && options?.protocolVersion !== 2) {
        const v3Envelope = await this.getV3Envelope(file, {
          mimeType: options?.mimeType,
        });
        if (v3Envelope) {
          return v3Envelope.verifySeal(options?.expectedSealer, {
            algorithmPolicyProvider: options?.algorithmPolicyProvider,
            now: options?.now,
          });
        }
        if (options?.protocolVersion === 3) {
          return { valid: false, cryptographicallyValid: false, trusted: false, reason: "No V3 envelope is present" };
        }
      }
      if (options?.protocolVersion !== 1) {
        const envelope = await this.getV2Envelope(file, options);
        if (envelope) return envelope.verifySeal();
        if (options?.protocolVersion === 2) {
          return { valid: false, reason: "No V2 envelope is present" };
        }
      }
      return MajikSignature.verifySeal(file, options);
    } catch (err) {
      this._emit("error", err, { context: "verifySeal" });
      throw err;
    }
  }

  async getSealInfo(
    file: FileLike,
    options?: { protocolVersion?: 1 | 2 | 3; mimeType?: string },
  ): Promise<SealInfo | null> {
    try {
      if (options?.protocolVersion !== 1 && options?.protocolVersion !== 2) {
        const v3Envelope = await this.getV3Envelope(file, {
          mimeType: options?.mimeType,
        });
        const seal = v3Envelope?.seal;
        if (v3Envelope) {
          return seal
            ? {
                sealHash: `${seal.snapshotHash.alg}:${seal.snapshotHash.hash}`,
                sealTimestamp: seal.timestamp,
                sealedBy: seal.sealedBy,
              }
            : null;
        }
        if (options?.protocolVersion === 3) return null;
      }
      if (options?.protocolVersion !== 1) {
        const envelope = await this.getV2Envelope(file, options);
        if (envelope) {
          const seal = envelope.getSealInfo();
          const hash = seal?.hash?.toJSON();
          return seal && hash
            ? {
                sealHash: `${hash.alg}:${hash.hash}`,
                sealTimestamp: seal.timestamp!,
                sealedBy: seal.sealedBy!,
              }
            : null;
        }
        if (options?.protocolVersion === 2) return null;
      }
      return MajikSignature.getSealInfo(file, options);
    } catch (err) {
      this._emit("error", err, { context: "getSealInfo" });
      throw err;
    }
  }

  async isSealed(
    file: FileLike,
    options?: { protocolVersion?: 1 | 2 | 3; mimeType?: string },
  ): Promise<boolean> {
    try {
      if (options?.protocolVersion !== 1 && options?.protocolVersion !== 2) {
        const v3Envelope = await this.getV3Envelope(file, {
          mimeType: options?.mimeType,
        });
        if (v3Envelope) return !!v3Envelope.seal;
        if (options?.protocolVersion === 3) return false;
      }
      if (options?.protocolVersion !== 1) {
        const envelope = await this.getV2Envelope(file, options);
        if (envelope) return envelope.isSealed;
        if (options?.protocolVersion === 2) return false;
      }
      return MajikSignature.isSealed(file, options);
    } catch (err) {
      this._emit("error", err, { context: "isSealed" });
      throw err;
    }
  }


  // ── Stamps (encrypted reusable assets — signatures, audio, video, text) ────

  /**
   * Creates and persists an encrypted reusable signature stamp asset.
   * @param data - Raw asset bytes to store or stamp.
   * @param kind - Optional asset or stamp kind used to filter or classify the operation.
   * @param name - Human-readable name for the new or existing asset.
   * @param options - Optional operation-specific settings.
   * @returns The result of the create stamp operation (`Promise<MajikSignatureStamp>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async createStamp(
    data: Uint8Array | ArrayBuffer,
    kind: StampAssetKind,
    name: string,
    options?: { mimeType?: string; accountId?: string },
  ): Promise<MajikSignatureStamp> {
    const id = options?.accountId ?? this.getActiveAccount()?.id;
    if (!id)
      throw new Error("No active account — call setActiveAccount() first");

    try {
      await this._keys.ensureUnlocked(id);

      const identity = this._resolveMajikFileIdentity(id);
      const stamp = await this._stamps.create({
        data,
        identity,
        kind,
        name,
        mimeType: options?.mimeType,
      });

      this._recordActivity(identity.fingerprint, {
        reference_id: stamp.id,
        action: AuditActions.STAMP_CREATED, // ⚠️ verify member exists
        metadata: { kind, name },
      });

      this._emit("new-stamp", stamp);
      return stamp;
    } catch (err) {
      this._emit("error", err, { context: "createStamp" });
      throw err;
    }
  }

  /**
   * Lists locally stored signature stamps, optionally filtered by asset kind.
   * @param kind - Optional asset or stamp kind used to filter or classify the operation.
   * @returns The result of the list stamps operation (`MajikSignatureStamp[]`).
   */
  listStamps(kind?: StampAssetKind): MajikSignatureStamp[] {
    return kind ? this._stamps.listByKind(kind) : this._stamps.list();
  }

  /**
   * Hydrates stamp assets belonging to the currently active account.
   * @returns Completes when the operation has finished.
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async hydrateStampsForActiveAccount(): Promise<void> {
    const id = this.getActiveAccount()?.id;
    if (!id)
      throw new Error("No active account — call setActiveAccount() first");
    const key = this._keys.get(id);
    if (!key) throw new Error(`Account not found in keystore: "${id}"`);
    if (key.isLocked) {
      throw new Error(
        `Account "${id}" is locked. Call unlockAccount() before hydrating stamps.`,
      );
    }
    await this._stamps.hydrateForFingerprint(key.fingerprint, key);
  }

  /**
   * Locks in-memory stamp material so encrypted stamp content is no longer available for direct use.
   * @returns Completes when the operation has finished.
   */
  lockStamps(): void {
    this._stamps.lockAll();
  }

  /**
   * Returns decrypted stamp bytes currently available in memory, when present.
   * @param id - Unique identifier of the target entity.
   * @returns The result of the get decrypted stamp bytes operation (`Uint8Array | undefined`).
   */
  getDecryptedStampBytes(id: string): Uint8Array | undefined {
    return this._stamps.get(id)?.decryptedBytes;
  }

  /**
   * Lists stamps associated with the currently active account.
   * @param kind - Optional asset or stamp kind used to filter or classify the operation.
   * @returns The result of the list stamps for active account operation (`MajikSignatureStamp[]`).
   */
  listStampsForActiveAccount(kind?: StampAssetKind): MajikSignatureStamp[] {
    const key = this.getActiveAccountKey();
    if (!key) return [];
    const all = kind ? this._stamps.listByKind(kind) : this._stamps.list();
    return all.filter((s) => s.fingerprint === key.fingerprint);
  }

  /**
   * Returns a persisted stamp by identifier.
   * @param id - Unique identifier of the target entity.
   * @returns The result of the get stamp operation (`Promise<MajikSignatureStamp | null>`).
   */
  async getStamp(id: string): Promise<MajikSignatureStamp | null> {
    return this._stamps.load(id);
  }

  /**
   * Decrypts the content of a stored stamp using the specified or active account.
   * @param id - Unique identifier of the target entity.
   * @param accountId - Account identifier to use. When omitted, the currently active account is used where supported.
   * @returns The result of the decrypt stamp content operation (`Promise<Uint8Array>`).
   */
  async decryptStampContent(
    id: string,
    accountId?: string,
  ): Promise<Uint8Array> {
    const identity = this._resolveMajikFileIdentity(accountId);
    return this._stamps.decryptContent(id, identity);
  }

  /**
   * Renames an existing stamp.
   * @param id - Unique identifier of the target entity.
   * @param newName - Replacement human-readable name for the asset.
   * @returns The result of the rename stamp operation (`Promise<MajikSignatureStamp>`).
   */
  async renameStamp(id: string, newName: string): Promise<MajikSignatureStamp> {
    return this._stamps.rename(id, newName);
  }

  /**
   * Replaces the encrypted payload of an existing stamp.
   * @param id - Unique identifier of the target entity.
   * @param data - Raw asset bytes to store or stamp.
   * @param options - Optional operation-specific settings.
   * @returns The result of the replace stamp content operation (`Promise<MajikSignatureStamp>`).
   */
  async replaceStampContent(
    id: string,
    data: Uint8Array | ArrayBuffer,
    options?: { mimeType?: string; accountId?: string },
  ): Promise<MajikSignatureStamp> {
    const identity = this._resolveMajikFileIdentity(options?.accountId);
    const raw = data instanceof Uint8Array ? data : new Uint8Array(data);

    return this._stamps.replaceContent(id, raw, identity, options?.mimeType);
  }

  /**
   * Removes a persisted stamp and reports whether it existed.
   * @param id - Unique identifier of the target entity.
   * @returns The result of the remove stamp operation (`Promise<boolean>`).
   */
  async removeStamp(id: string): Promise<boolean> {
    const existed = await this._stamps.has(id);
    if (!existed) return false;
    await this._stamps.delete(id);

    this._recordActivity(this.getActiveAccountKey()?.fingerprint, {
      reference_id: id,
      action: AuditActions.STAMP_DELETED, // ⚠️
    });

    this._emit("removed-stamp", id);
    return true;
  }

  /**
   * Inspects an image for supported stamp markers without requiring full verification.
   * @param image - Value used by the inspect stamp operation.
   * @returns The result of the inspect stamp operation (`Promise<{ hasPixelRow: boolean; hasDct: boolean; pixelRowMeta?: { signerId: string; timestamp: string }; dctMeta?: { signerId: string; timestamp: string; pHash: string }; }>`).
   */
  static async inspectStamp(image: Blob): Promise<{
    hasPixelRow: boolean;
    hasDct: boolean;
    pixelRowMeta?: { signerId: string; timestamp: string };
    dctMeta?: { signerId: string; timestamp: string; pHash: string };
  }> {
    return MajikImageSignature.inspect(image);
  }

  /**
   * Checks whether an image contains a recognizable stamp marker.
   * @param image - Value used by the is stamped operation.
   * @returns The result of the is stamped operation (`Promise<boolean>`).
   */
  static async isStamped(image: Blob): Promise<boolean> {
    return MajikImageSignature.isSigned(image);
  }

  /**
   * Build V3 expected-signer descriptors from owned keys, trusted contacts, or
   * caller-supplied descriptors. Contact keys are explicitly limited to the
   * requested signing algorithms; encryption/KEM keys are never included.
   */
  buildExpectedSigners(refs: readonly SignerRef[]): ExpectedSignerV3[] {
    return refs.map((ref) => {
      if ("contactId" in ref) {
        const own = this._keys.get(ref.contactId);
        if (own?.hasSigningKeys) return MajikSignatureCore.expectedSignerFromKey(own);
        const contact = this._contacts.getContact(ref.contactId);
        if (!contact) throw new Error(`Contact not found: "${ref.contactId}"`);
        return contact.toExpectedSignerV2(DEFAULT_SIGNATURE_ALGORITHMS);
      }
      if ("keys" in ref) return ref as ExpectedSignerV3;
      if (typeof (ref as ExpectedSigner).edPublicKey === "string") {
        return this._asExpectedSignerV2(ref as ExpectedSigner) as ExpectedSignerV3;
      }
      return MajikSignatureCore.expectedSignerFromKey(ref as MajikKey);
    });
  }

  /** Build V2 expected-signer descriptors for explicitly selected legacy V2 workflows. */
  /** Build fixed-field V1 expected-signer objects for historical V1 APIs. */
  buildExpectedSignersV1(refs: readonly SignerRef[]): ExpectedSigner[] {
    return refs.map((ref) => {
      if ("contactId" in ref) return this._contactToExpectedSigner(ref.contactId);
      if ("keys" in ref) return this._asLegacyExpectedSigner(ref as ExpectedSignerV2);
      if (typeof (ref as ExpectedSigner).edPublicKey === "string") return ref as ExpectedSigner;
      return MajikSignature.expectedSignerFromKey(ref as MajikKey);
    });
  }

  /**
   * Converts a contact identifier into an ExpectedSigner descriptor.
   * @param contactId - Contact identifier used to resolve and trust a signer.
   * @returns The result of the contact to expected signer operation (`ExpectedSigner`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  private _contactToExpectedSigner(contactId: string): ExpectedSigner {
    // Own accounts: contact id === key id, keys live in the keystore
    const own = this._keys.get(contactId);
    if (own?.hasSigningKeys) return MajikSignature.expectedSignerFromKey(own);

    const contact = this._contacts.getContact(contactId);
    if (!contact) throw new Error(`Contact not found: "${contactId}"`);
    if (!contact.edPublicKeyBase64 || !contact.mlDsaPublicKeyBase64) {
      throw new Error(
        `Contact "${contactId}" has no signing public keys. ` +
          `They may need to share an updated contact card.`,
      );
    }
    return {
      signerId: contact.fingerprint,
      edPublicKey: contact.edPublicKeyBase64,
      mlDsaPublicKey: contact.mlDsaPublicKeyBase64,
    };
  }

  // ══════════════════════════════════════════════════════════════════════════
  // ── MJKSMAP (batch detached signing / verification) ──────────────────────
  // ══════════════════════════════════════════════════════════════════════════

  /**
   * Reads and parses an MJKS map from a blob or byte representation.
   * @param input - Serialized input to parse or inspect.
   * @returns The result of the read mjks map operation (`Promise<MajikSignatureMap>`).
   */
  /**
   * Read a V1 or V2 MJKSMAP. New workflows normalize to V2 by default;
   * choose protocolVersion: 1 only when an application needs the legacy model.
   */
  /**
   * Parse an MJKSMAP without changing its declared schema. Container decoding
   * inspects the logical schema version before selecting the core parser.
   */
  async readMjksMap(
    input: MjksMapInput,
    options?: { protocolVersion?: MjksMapProtocolVersion },
  ): Promise<MajikSignatureMap | MajikSignatureMapV2 | MajikSignatureMapV3> {
    const detected = await detectMjksMapProtocol(input);
    const requested = options?.protocolVersion;
    if (requested !== undefined && requested !== detected) {
      throw new TypeError(`Requested MJKSMAP V${requested}, but the artifact declares V${detected}`);
    }

    if (detected === 3) {
      if (input instanceof MajikSignatureMapV3) return input;
      return input instanceof Blob || input instanceof Uint8Array
        ? MajikSignatureMapV3.fromMJKSMAP(input)
        : MajikSignatureMapV3.fromJSON(input as MjksMapV3JSON);
    }
    if (detected === 2) {
      if (input instanceof MajikSignatureMapV2) return input;
      return input instanceof Blob || input instanceof Uint8Array
        ? MajikSignatureMapV2.fromMJKSMAP(input)
        : MajikSignatureMapV2.fromJSON(input as MjksMapV2JSON);
    }
    if (input instanceof MajikSignatureMap) return input;
    return input instanceof Blob || input instanceof Uint8Array
      ? MajikSignatureMap.from(input as Blob | Uint8Array)
      : MajikSignatureMap.fromJSON(input as MjksMapJSON);
  }

  /** Check whether bytes contain a structurally valid V1, V2, or V3 map. */
  async isMjksMap(input: Blob | Uint8Array): Promise<boolean> {
    try {
      const version = await detectMjksMapProtocol(input);
      if (version === 3) await MajikSignatureMapV3.fromMJKSMAP(input);
      else if (version === 2) await MajikSignatureMapV2.fromMJKSMAP(input);
      else await MajikSignatureMap.from(input);
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Describe a map without verifying signatures. The artifact's schema is
   * preserved; no V1/V2 manifest is upgraded to another version.
   */
  async describeMjksMap(
    input: MjksMapInput,
    options?: { protocolVersion?: MjksMapProtocolVersion },
  ) {
    const map = await this.readMjksMap(input, options);
    if (map instanceof MajikSignatureMap) {
      return {
        version: 1 as const,
        createdAt: map.createdAt,
        size: map.size,
        files: map.entries.map((entry) => ({
          path: entry.path,
          entry,
          info: MajikSignatureEnvelope.fromJSON(entry.envelope).getEnvelopeInfo(),
        })),
      };
    }
    if (map instanceof MajikSignatureMapV2) {
      return {
        version: 2 as const,
        createdAt: map.createdAt,
        size: map.size,
        hash: map.hash,
        files: map.entries.map((entry) => {
          const envelope = MajikSignatureEnvelopeV2.fromJSON(entry.envelope);
          return {
            path: entry.path,
            entry,
            info: {
              isMultiSig:
                envelope.policy?.signers.mode === "allowlist" ||
                envelope.signatures.length > 1,
              hasMultipleSignatories: envelope.signatures.length > 1,
              isSealed: envelope.isSealed,
              signatureCount: envelope.signatures.length,
              issuerSignerId: envelope.policy?.issuerSignerId,
              policyIntegrity: envelope.verifyPolicyIntegrity(),
              versionChainIntegrity: envelope.verifyVersionChainIntegrity(),
              sealIntegrity: envelope.isSealed ? envelope.verifySeal() : null,
            },
          };
        }),
      };
    }
    return {
      version: 3 as const,
      createdAt: map.createdAt,
      size: map.size,
      rootHash: map.rootHash,
      rootEnvelope: {
        version: 3 as const,
        issuerSignerId: map.rootEnvelope.policy.issuerSignerId,
        signatureCount: map.rootEnvelope.signatures.length,
        isSealed: map.rootEnvelope.isSealed,
        policy: map.rootEnvelope.policy,
      },
      files: map.entries.map((entry) => {
        const envelope = MajikSignatureEnvelopeV3.fromJSON(entry.envelope);
        return {
          path: entry.path,
          entry,
          info: {
            isMultiSig: envelope.signatures.length > 1,
            hasMultipleSignatories: envelope.signatures.length > 1,
            isSealed: envelope.isSealed,
            signatureCount: envelope.signatures.length,
            issuerSignerId: envelope.policy.issuerSignerId,
          },
        };
      }),
    };
  }

  /**
   * Sign detached files into an authenticated V3 MJKSMAP by default.
   * V1/V2 batch layouts remain available through explicit protocol selection.
   */
  async signBatchDetached(
    files: Array<BatchFileInput | BatchFileInputV3>,
    options?: ClientBatchSignOptions,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<
    BatchSignResultV2 |
    SignBatchMapV3Result |
    Awaited<ReturnType<typeof MajikSignature.signBatchDetached>>
  > {
    const protocolVersion = options?.protocolVersion ?? 3;
    const { accountId, protocolVersion: _version, ...signOptions } = options ?? {};
    return this._withSigningKey(accountId, "signBatchDetached", async (key) => {
      const identity = this._identityFromKey(key);

      if (protocolVersion === 3) {
        if (options?.mode === "separate") {
          throw new TypeError("V3 batch signing produces an authenticated MJKSMAP; separate sidecars are a V1/V2 compatibility mode");
        }
        if (options?.continueOnError) {
          throw new TypeError("V3 authenticated batch signing is atomic and does not support continueOnError");
        }
        const normalizedFiles: BatchFileInputV3[] = files.map((entry) => ({
          path: entry.path,
          file: "file" in entry ? entry.file : entry.blob,
          ...("mimeType" in entry && entry.mimeType ? { mimeType: entry.mimeType } : {}),
        }));
        const result = await MajikSignatureCore.signBatchDetached(
          normalizedFiles,
          key,
          {
            fileOptions: {
              algorithms: options?.algorithms,
              hashAlgorithm: options?.hashAlgorithm,
              policy: this._buildV3PolicyOptions(
                options?.policy as EnvelopePolicyOptionsV3 | undefined,
                options?.expectedSigners,
              ),
              contentType: options?.contentType,
              timestamp: options?.timestamp,
              validUntil: options?.validUntil,
              mimeType: options?.mimeType,
            },
          } satisfies SignBatchMapV3Options,
        );

        if (result.manifest.size > 0) {
          const bytes = result.manifest.toMJKSMAPBytes();
          const digest = await this._sha256Base64(bytes);
          this._recordHistory(key.fingerprint, {
            reference_id: digest,
            historyType: HistoryTypes.SIGN,
            status: HistoryStatuses.SUCCESS,
            source,
            operation: { digest, detached: true, sealed: false, tsa: false },
            signerCount: 1,
            data: bytes,
            identity,
          }).catch((err) => console.warn(err));
        }
        for (const entry of result.files) {
          const bytes = new Uint8Array(await entry.signed.mjksig.arrayBuffer());
          const digest = await this._sha256Base64(bytes);
          this._recordHistory(key.fingerprint, {
            reference_id: digest,
            historyType: HistoryTypes.SIGN,
            status: HistoryStatuses.SUCCESS,
            source,
            operation: { digest, detached: true, sealed: false, tsa: false },
            signerCount: entry.signed.envelope.signatures.length,
            data: bytes,
            identity,
          }).catch((err) => console.warn(err));
        }
        return result;
      }

      const legacyFiles: BatchFileInput[] = files.map((entry) => ({
        path: entry.path,
        blob: normalizeToBlob(
          "blob" in entry ? entry.blob : entry.file,
          "mimeType" in entry ? entry.mimeType : undefined,
        ),
      }));
      const result =
        protocolVersion === 1
          ? await MajikSignature.signBatchDetached(
              legacyFiles,
              key,
              {
                ...signOptions,
                expectedSigners: options?.expectedSigners?.map((signer) =>
                  this._asLegacyExpectedSigner(signer as ExpectedSigner | ExpectedSignerV2),
                ),
              } as BatchSignOptions,
            )
          : await MajikSignatureCore.signBatchDetachedV2(
              legacyFiles.map((entry) => ({ path: entry.path, blob: entry.blob })) as BatchFileInputV2[],
              key,
              {
                mode: options?.mode,
                continueOnError: options?.continueOnError,
                contentType: options?.contentType,
                mimeType: options?.mimeType,
                timestamp: options?.timestamp,
                validUntil: options?.validUntil,
                expectedSigners: options?.expectedSigners?.map((signer) =>
                  this._asExpectedSignerV2(signer),
                ),
                algorithms: options?.algorithms,
                hashAlgorithm: options?.hashAlgorithm,
                policy: options?.policy as EnvelopePolicyOptionsV2 | undefined,
              } satisfies BatchSignOptionsV2,
            );

      if (result.mode === "map") {
        if (result.map.size > 0) {
          const bytes = result.map.toMJKSMAPBytes();
          const digest = await this._sha256Base64(bytes);
          this._recordHistory(key.fingerprint, {
            reference_id: digest,
            historyType: HistoryTypes.SIGN,
            status: HistoryStatuses.SUCCESS,
            source,
            operation: { digest, detached: true, sealed: false, tsa: false },
            signerCount: 1,
            data: bytes,
            identity,
          }).catch((err) => console.warn(err));
        }
      } else {
        for (const entry of result.signatures) {
          const bytes = new Uint8Array(await entry.blob.arrayBuffer());
          const digest = await this._sha256Base64(bytes);
          this._recordHistory(key.fingerprint, {
            reference_id: digest,
            historyType: HistoryTypes.SIGN,
            status: HistoryStatuses.SUCCESS,
            source,
            operation: { digest, detached: true, sealed: false, tsa: false },
            signerCount: 1,
            data: bytes,
            identity,
          }).catch((err) => console.warn(err));
        }
      }
      return result;
    });
  }

  /**
   * Sign exact one-shot sources with V3 streaming and an authenticated manifest
   * by default. Explicit V1/V2 selections retain the legacy map/sidecar shape.
   */
  async signBatchDetachedStream(
    files: Array<StreamingBatchFileInput | StreamingBatchFileInputV3>,
    options?: ClientBatchStreamingOptions,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<
    BatchSignResultV2 |
    Awaited<ReturnType<typeof MajikSignatureCore.signBatchDetachedStream>> |
    Awaited<ReturnType<typeof MajikSignature.signBatchDetachedStream>>
  > {
    validateStreamingBatchInputs(files as StreamingBatchFileInput[], "signBatchDetachedStream");
    validateStreamingMaxBytes(options?.streaming?.maxBytes, "signBatchDetachedStream");
    if (options?.mode !== undefined && options.mode !== "map" && options.mode !== "separate") {
      throw new TypeError('signBatchDetachedStream: mode must be "map" or "separate"');
    }
    const protocolVersion = options?.protocolVersion ?? 3;
    const { accountId, protocolVersion: _version, ...streamOptions } = options ?? {};

    return this._withSigningKey(accountId, "signBatchDetachedStream", async (key) => {
      const identity = this._identityFromKey(key);
      if (protocolVersion === 3) {
        if (options?.mode === "separate") {
          throw new TypeError("V3 streaming batch signing produces an authenticated MJKSMAP; separate sidecars are a V1/V2 compatibility mode");
        }
        if (options?.continueOnError) {
          throw new TypeError("V3 authenticated batch signing is atomic and does not support continueOnError");
        }
        const result = await MajikSignatureCore.signBatchDetachedStream(
          files as StreamingBatchFileInputV3[],
          key,
          {
            fileOptions: {
              algorithms: options?.algorithms,
              hashAlgorithm: options?.hashAlgorithm,
              policy: this._buildV3PolicyOptions(
                options?.policy as EnvelopePolicyOptionsV3 | undefined,
                options?.expectedSigners,
              ),
              contentType: options?.contentType,
              timestamp: options?.timestamp,
              validUntil: options?.validUntil,
              mimeType: options?.mimeType,
            },
            ...(options?.streaming ? { streaming: options.streaming } : {}),
            ...(options?.onProgress ? { onProgress: options.onProgress as BatchStreamingOptionsV3["onProgress"] } : {}),
          } satisfies BatchStreamingOptionsV3,
        );
        const mapBytes = result.manifest.toMJKSMAPBytes();
        const mapDigest = await this._sha256Base64(mapBytes);
        this._recordHistory(key.fingerprint, {
          reference_id: mapDigest,
          historyType: HistoryTypes.SIGN,
          status: HistoryStatuses.SUCCESS,
          source,
          operation: { digest: mapDigest, detached: true, sealed: false, tsa: false },
          signerCount: 1,
          data: mapBytes,
          identity,
        }).catch((err) => console.warn(err));
        for (const entry of result.files) {
          const bytes = new Uint8Array(await entry.mjksig.arrayBuffer());
          const digest = await this._sha256Base64(bytes);
          this._recordHistory(key.fingerprint, {
            reference_id: digest,
            historyType: HistoryTypes.SIGN,
            status: HistoryStatuses.SUCCESS,
            source,
            operation: { digest, detached: true, sealed: false, tsa: false },
            signerCount: entry.envelope.signatures.length,
            data: bytes,
            identity,
          }).catch((err) => console.warn(err));
        }
        return result;
      }

      const legacyFiles = files as StreamingBatchFileInput[];
      const result =
        protocolVersion === 1
          ? await MajikSignature.signBatchDetachedStream(
              legacyFiles,
              key,
              streamOptions as BatchStreamingOptions,
            )
          : await MajikSignatureCore.signBatchDetachedStreamV2(
              legacyFiles as StreamingBatchFileInputV2[],
              key,
              {
                mode: options?.mode,
                continueOnError: options?.continueOnError,
                contentType: options?.contentType,
                mimeType: options?.mimeType,
                timestamp: options?.timestamp,
                validUntil: options?.validUntil,
                expectedSigners: options?.expectedSigners?.map((signer) =>
                  this._asExpectedSignerV2(signer),
                ),
                algorithms: options?.algorithms,
                hashAlgorithm: options?.hashAlgorithm,
                policy: options?.policy as EnvelopePolicyOptionsV2 | undefined,
                streaming: options?.streaming,
                onProgress: options?.onProgress as BatchStreamingOptionsV2["onProgress"],
              } satisfies BatchStreamingOptionsV2,
            );

      if (result.mode === "map") {
        const bytes = new Uint8Array(await result.mapBlob.arrayBuffer());
        const digest = await this._sha256Base64(bytes);
        this._recordHistory(key.fingerprint, {
          reference_id: digest,
          historyType: HistoryTypes.SIGN,
          status: HistoryStatuses.SUCCESS,
          source,
          operation: { digest, detached: true, sealed: false, tsa: false },
          signerCount: 1,
          data: bytes,
          identity,
        }).catch((err) => console.warn(err));
      } else {
        for (const entry of result.signatures) {
          const bytes = new Uint8Array(await entry.blob.arrayBuffer());
          const digest = await this._sha256Base64(bytes);
          this._recordHistory(key.fingerprint, {
            reference_id: digest,
            historyType: HistoryTypes.SIGN,
            status: HistoryStatuses.SUCCESS,
            source,
            operation: { digest, detached: true, sealed: false, tsa: false },
            signerCount: 1,
            data: bytes,
            identity,
          }).catch((err) => console.warn(err));
        }
      }
      return result;
    });
  }

  /**
   * Co-sign every matching file in an existing V1 or V2 map. V2 map entries
   * retain their tagged content hashes and issuer policy commitments.
   */
  /**
   * Add a signer to an existing V1, V2, or V3 manifest while preserving the
   * artifact's declared schema version and signed content commitments.
   */
  async cosignMjksMap(
    mapInput: MjksMapInput,
    files: BatchVerifyInput[],
    options?: {
      protocolVersion?: MjksMapProtocolVersion;
      accountId?: string;
      validUntil?: string;
      continueOnError?: boolean;
      hashAlgorithm?: HashAlgorithmId;
      algorithms?: readonly KeyId[];
    },
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<
    MjksMapCoSignResultV2 |
    { map: MajikSignatureMap; mapBlob: Blob; failures: Array<{path:string;error:string}> } |
    { map: MajikSignatureMapV3; mapBlob: Blob; failures: Array<{path:string;error:string}> }
  > {
    const detected = await detectMjksMapProtocol(mapInput);
    const protocolVersion = options?.protocolVersion ?? detected;
    if (protocolVersion !== detected) {
      throw new TypeError(`Cannot co-sign a V${detected} MJKSMAP using protocol V${protocolVersion}`);
    }

    if (protocolVersion === 3) {
      let map = mapInput instanceof MajikSignatureMapV3
        ? mapInput
        : mapInput instanceof Blob || mapInput instanceof Uint8Array
          ? await MajikSignatureMapV3.fromMJKSMAP(mapInput)
          : await MajikSignatureMapV3.fromJSON(mapInput as MjksMapV3JSON);
      return this._withSigningKey(options?.accountId, "cosignMjksMap", async (key) => {
        const failures: Array<{path:string;error:string}> = [];
        let signedCount = 0;
        for (const file of files) {
          try {
            const resolved = await map.resolveEntry(file.path, file.blob);
            if (!resolved.entry || (resolved.status !== "path_match" && resolved.status !== "relocated")) {
              throw new Error("File content does not match the V3 manifest entry; refusing to co-sign");
            }
            const entry = resolved.entry;
            const unsigned = await MajikSignatureEmbedV3.prepareDetachedContent(file.blob, {
              mimeType: entry.mimeType,
            });
            const signed = await MajikSignatureCore.signFileDetached(file.blob, key, {
              existingEnvelope: entry.envelope,
              mimeType: entry.mimeType,
              validUntil: options?.validUntil,
              hashAlgorithm: options?.hashAlgorithm,
              algorithms: options?.algorithms,
            });
            map = await map.withEntry({
              ...entry,
              size: unsigned.content.byteLength,
              contentHash: signed.signature.contentHash.toJSON(),
              envelope: signed.envelope.toJSON(),
            }, key);
            signedCount++;
          } catch (error) {
            failures.push({
              path: file.path,
              error: error instanceof Error ? error.message : String(error),
            });
            if (!options?.continueOnError) throw error;
          }
        }
        if (signedCount > 0) {
          const bytes = map.toMJKSMAPBytes();
          const digest = await this._sha256Base64(bytes);
          this._recordHistory(key.fingerprint, {
            reference_id: digest,
            historyType: HistoryTypes.SIGN,
            status: HistoryStatuses.SUCCESS,
            source,
            operation: { digest, detached: true, sealed: false, tsa: false },
            signerCount: 1,
            data: bytes,
            identity: this._identityFromKey(key),
          }).catch((err) => console.warn(err));
        }
        return { map, mapBlob: map.toMJKSMAP(), failures };
      });
    }

    if (protocolVersion === 1) {
      let map = mapInput instanceof MajikSignatureMap
        ? mapInput
        : mapInput instanceof Blob || mapInput instanceof Uint8Array
          ? await MajikSignatureMap.from(mapInput)
          : await MajikSignatureMap.fromJSON(mapInput as MjksMapJSON);
      return this._withSigningKey(options?.accountId, "cosignMjksMap", async (key) => {
        const failures: Array<{path:string;error:string}> = [];
        let signedCount = 0;
        for (const file of files) {
          try {
            const found = await map.findEntry(file.path, file.blob);
            if (!found.found || !found.entry || !found.hashMatches) {
              throw new Error("file path/content does not match the V1 map entry");
            }
            const signed = await MajikSignature.signFileDetached(file.blob, key, {
              existingEnvelope: found.entry.envelope,
              mimeType: found.entry.mimeType,
              validUntil: options?.validUntil,
            });
            map = map.withEntry({ ...found.entry, envelope: signed.envelope.toJSON() });
            signedCount++;
          } catch (error) {
            failures.push({ path: file.path, error: error instanceof Error ? error.message : String(error) });
            if (!options?.continueOnError) throw error;
          }
        }
        if (signedCount) {
          const bytes = map.toMJKSMAPBytes();
          const digest = await this._sha256Base64(bytes);
          this._recordHistory(key.fingerprint, {
            reference_id: digest,
            historyType: HistoryTypes.SIGN,
            status: HistoryStatuses.SUCCESS,
            source,
            operation: { digest, detached: true, sealed: false, tsa: false },
            signerCount: 1,
            data: bytes,
            identity: this._identityFromKey(key),
          }).catch((err) => console.warn(err));
        }
        return { map, mapBlob: map.toMJKSMAP(), failures };
      });
    }

    let map = mapInput instanceof MajikSignatureMapV2
      ? mapInput
      : mapInput instanceof Blob || mapInput instanceof Uint8Array
        ? await MajikSignatureMapV2.fromMJKSMAP(mapInput)
        : await MajikSignatureMapV2.fromJSON(mapInput as MjksMapV2JSON);
    return this._withSigningKey(options?.accountId, "cosignMjksMap", async (key) => {
      const failures: Array<{path:string;error:string}> = [];
      let signedCount = 0;
      for (const file of files) {
        try {
          const entry = map.getByPath(file.path);
          if (!entry) throw new Error("path is not in the V2 map");
          const unsigned = await MajikSignatureEmbedV2.getUnsignedFileBytes(file.blob, {
            mimeType: entry.mimeType,
          });
          const actualHash = MajikHash.digest(unsigned.bytes, entry.contentHash.alg);
          if (!actualHash.equals(MajikHash.fromJSON(entry.contentHash))) {
            throw new Error("file content no longer matches the V2 map entry; refusing to co-sign");
          }
          const signed = await MajikSignatureCore.signFileDetachedV2(file.blob, key, {
            existingEnvelope: entry.envelope,
            mimeType: entry.mimeType,
            validUntil: options?.validUntil,
            hashAlgorithm: options?.hashAlgorithm,
            algorithms: options?.algorithms,
          });
          map = map.withEntry({
            ...entry,
            contentHash: signed.signature.contentHash.toJSON(),
            size: unsigned.bytes.byteLength,
            envelope: signed.envelope.toJSON(),
          });
          signedCount++;
        } catch (error) {
          failures.push({ path: file.path, error: error instanceof Error ? error.message : String(error) });
          if (!options?.continueOnError) throw error;
        }
      }
      if (signedCount) {
        const bytes = map.toMJKSMAPBytes();
        const digest = await this._sha256Base64(bytes);
        this._recordHistory(key.fingerprint, {
          reference_id: digest,
          historyType: HistoryTypes.SIGN,
          status: HistoryStatuses.SUCCESS,
          source,
          operation: { digest, detached: true, sealed: false, tsa: false },
          signerCount: 1,
          data: bytes,
          identity: this._identityFromKey(key),
        }).catch((err) => console.warn(err));
      }
      return { map, mapBlob: map.toMJKSMAP(), failures };
    });
  }

  async verifyMjksMap(
    mapInput: MjksMapInput,
    files: Array<BatchVerifyInput | BatchVerifyInputV2 | BatchVerifyFileInputV3>,
    options?: MjksMapVerifyOptionsV2 | MjksMapVerifyOptionsV3 | MjksMapVerifyOptions,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<MjksMapVerifyResultV3 | MjksMapVerifyResultV2 | MjksMapVerifyResult> {
    const protocolVersion = options?.protocolVersion ?? await detectMjksMapProtocol(mapInput);
    if (protocolVersion !== await detectMjksMapProtocol(mapInput)) {
      throw new TypeError("Requested MJKSMAP protocol version does not match the artifact schema");
    }

    if (protocolVersion === 3) {
      try {
        const map = mapInput instanceof MajikSignatureMapV3
          ? mapInput
          : mapInput instanceof Blob || mapInput instanceof Uint8Array
            ? await MajikSignatureMapV3.fromMJKSMAP(mapInput)
            : await MajikSignatureMapV3.fromJSON(mapInput as MjksMapV3JSON);
        const v3Options = options as MjksMapVerifyOptionsV3 | undefined;
        const expectedSigners: ExpectedSignerV3[] = [
          ...(v3Options?.expectedSigners ?? []),
        ];
        if (v3Options?.key) {
          expectedSigners.push(MajikSignatureCore.expectedSignerFromKey(v3Options.key));
        } else if (v3Options?.contactId) {
          expectedSigners.push(...this.buildExpectedSigners([{ contactId: v3Options.contactId }]));
        } else if (v3Options?.address) {
          const contact = await this._contacts.getContactByAddress(v3Options.address);
          if (!contact) throw new Error("No trusted contact matches the supplied address");
          expectedSigners.push(
            contact.toExpectedSignerV2(DEFAULT_SIGNATURE_ALGORITHMS) as ExpectedSignerV3,
          );
        }

        const verification = await MajikSignatureCore.verifyFilesFromMjksMap(
          map,
          files.map((entry) => ({
            path: entry.path,
            file: "file" in entry ? entry.file : entry.blob,
          })),
          {
            expectedSigners: expectedSigners.length ? expectedSigners : undefined,
            expectedSignerId: v3Options?.expectedSignerId,
            requireAllPresent: v3Options?.requireAllPresent,
            expectedSealer: v3Options?.expectedSealer,
            expectedTsa: v3Options?.expectedTsa,
            trustProvider: v3Options?.trustProvider,
            requireTrustedTimestamps: v3Options?.requireTrustedTimestamps,
            maxTimestampAgeMs: v3Options?.maxTimestampAgeMs,
            maxTimestampFutureSkewMs: v3Options?.maxTimestampFutureSkewMs,
            algorithmPolicyProvider: v3Options?.algorithmPolicyProvider,
            requireTrustedSigners: v3Options?.requireTrustedSigners,
            requireTrustedSealer: v3Options?.requireTrustedSealer,
            requiredSigners: v3Options?.requiredSigners,
            quorum: v3Options?.quorum,
            now: v3Options?.now,
          } satisfies BatchVerifyOptionsV3,
        );
        const summary = MajikSignatureCore.summarizeBatchVerification(verification.files);
        const result: MjksMapVerifyResultV3 = {
          results: verification.files,
          summary,
          missingFromBatch: [...verification.missing],
          trustedKeys: expectedSigners.length > 0 || v3Options?.trustProvider !== undefined,
          verification,
        } as MjksMapVerifyResultV3;

        for (const entry of verification.files) {
          if (entry.entryVerification) {
            const digest = entry.entryVerification.results[0]?.verification.contentHash;
            if (digest) {
              const ref = `${digest.alg}:${digest.hash}`;
              this._recordHistory(this.getActiveAccountKey()?.fingerprint, {
                reference_id: ref,
                historyType: HistoryTypes.VERIFY,
                status: entry.valid ? HistoryStatuses.SUCCESS : HistoryStatuses.FAILED,
                source,
                operation: { ...historyDigestMetadata(digest, digest.hash), detached: true, sealed: false, tsa: false },
                valid: entry.valid,
              }).catch((err) => console.warn(err));
            }
          }
        }
        return result;
      } catch (error) {
        this._emit("error", error, { context: "verifyMjksMap" });
        throw error;
      }
    }

    if (protocolVersion === 1) {
      try {
        const map = mapInput instanceof MajikSignatureMap
          ? mapInput
          : mapInput instanceof Blob || mapInput instanceof Uint8Array
            ? await MajikSignatureMap.from(mapInput)
            : await MajikSignatureMap.fromJSON(mapInput as MjksMapJSON);
        const publicKeys = await this._resolveSignerPublicKeys(options);
        let results: FileVerifyResult[];
        const legacyFiles = files.map((entry) => ({
          path: entry.path,
          blob: normalizeToBlob(
            "blob" in entry ? entry.blob : entry.file,
            "mimeType" in entry ? entry.mimeType : undefined,
          ),
        }));
        if (publicKeys) {
          results = await MajikSignature.verifyFilesFromMjksMap(
            map,
            legacyFiles,
            publicKeys,
            {
              expectedSignerId: options?.expectedSignerId,
              now: options?.now,
              requireAllPresent: options?.requireAllPresent,
            },
          );
        } else {
          results = [];
          for (const file of legacyFiles) {
            const resolved = await map.resolveEntry(file.path, file.blob);
            if (resolved.status === "not_found" || !resolved.entry) {
              results.push({ path: file.path, status: "not_in_map", reason: "No map entry matches this path or content" });
              continue;
            }
            if (resolved.status === "path_tampered") {
              results.push({ path: file.path, status: "tampered", reason: "File content no longer matches what was signed" });
              continue;
            }
            const perSignature = await this.verifyFileDetachedAllSignatures(
              file.blob, resolved.entry.envelope, source, options?.now,
            );
            const valid = perSignature.length > 0 && perSignature.every((entry) => entry.valid);
            results.push({
              path: file.path,
              status: valid ? "verified" : "invalid",
              results: perSignature,
              reason: valid ? undefined : perSignature.find((entry) => !entry.valid)?.reason ?? "A signature failed",
              ...(resolved.status === "relocated" ? { relocatedFrom: resolved.originalPath } : {}),
            });
          }
          if (options?.requireAllPresent && results.some((result) => result.status === "not_in_map")) {
            throw new Error("verifyMjksMap: one or more files are not in the map");
          }
        }
        const covered = new Set(legacyFiles.map((file) => this._normalizeMapPath(file.path)));
        for (const result of results) if (result.relocatedFrom) covered.add(this._normalizeMapPath(result.relocatedFrom));
        return {
          results,
          summary: MajikSignature.summarizeBatchVerification(results),
          missingFromBatch: map.entries.map((entry) => entry.path).filter((path) => !covered.has(path)),
          trustedKeys: !!publicKeys,
        };
      } catch (error) {
        this._emit("error", error, { context: "verifyMjksMap" });
        throw error;
      }
    }

    try {
      const v2Options = options as MjksMapVerifyOptionsV2 | undefined;
      const map = mapInput instanceof MajikSignatureMapV2
        ? mapInput
        : mapInput instanceof Blob || mapInput instanceof Uint8Array
          ? await MajikSignatureMapV2.fromMJKSMAP(mapInput)
          : await MajikSignatureMapV2.fromJSON(mapInput as MjksMapV2JSON);
      const expectedSigners = await this._resolveV2BatchExpectedSigners(v2Options);
      const allowEmbeddedSigners =
        v2Options?.allowEmbeddedSigners ??
        (expectedSigners.length === 0 || !!v2Options?.expectedSignerId);
      const legacyFiles: BatchVerifyInputV2[] = files.map((entry) => ({
        path: entry.path,
        blob: normalizeToBlob(
          "blob" in entry ? entry.blob : entry.file,
          "mimeType" in entry ? entry.mimeType : undefined,
        ),
      }));
      const results = await MajikSignatureCore.verifyFilesFromMjksMapV2(
        map,
        legacyFiles,
        {
          expectedSigners: expectedSigners.length ? expectedSigners : undefined,
          expectedSignerId: v2Options?.expectedSignerId,
          allowEmbeddedSigners,
          requireAllPresent: v2Options?.requireAllPresent,
          now: v2Options?.now,
          mimeType: v2Options?.mimeType,
          forceFallback: v2Options?.forceFallback,
          requiredAlgorithms: v2Options?.requiredAlgorithms,
        },
      );
      this._recordV2BatchVerificationHistory(results, source);
      const covered = new Set(legacyFiles.map((file) => this._normalizeMapPath(file.path)));
      for (const result of results) {
        if (result.relocatedFrom) covered.add(this._normalizeMapPath(result.relocatedFrom));
      }
      return {
        results,
        summary: MajikSignatureCore.summarizeBatchVerificationV2(results),
        missingFromBatch: map.entries.map((entry) => entry.path).filter((path) => !covered.has(path)),
        trustedKeys: expectedSigners.length > 0,
      };
    } catch (error) {
      this._emit("error", error, { context: "verifyMjksMap" });
      throw error;
    }
  }

  /**
   * Verify streamed files against a V2 MJKSMAP. Trusted signer keys are
   * required unless allowEmbeddedSigners is explicitly enabled.
   */
  /**
   * Verify streamed files against a V1, V2, or authenticated V3 manifest.
   * The manifest schema is detected before selecting the matching verifier.
   */
  async verifyMjksMapStream(
    mapInput: MjksMapInput,
    files: Array<StreamingBatchVerifyInput | StreamingBatchVerifyInputV2 | StreamingBatchVerifyInputV3>,
    options?: MjksMapStreamingVerifyOptionsV2 | MjksMapStreamingVerifyOptionsV3 | MjksMapStreamingVerifyOptions,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<MjksMapVerifyResultV3 | MjksMapVerifyResultV2 | MjksMapVerifyResult> {
    validateStreamingBatchInputs(files as StreamingBatchVerifyInput[], "verifyMjksMapStream");
    validateStreamingMaxBytes(options?.streaming?.maxBytes, "verifyMjksMapStream");
    const protocolVersion = options?.protocolVersion ?? await detectMjksMapProtocol(mapInput);
    if (protocolVersion !== await detectMjksMapProtocol(mapInput)) {
      throw new TypeError("Requested MJKSMAP protocol version does not match the artifact schema");
    }

    if (protocolVersion === 3) {
      try {
        const map = mapInput instanceof MajikSignatureMapV3
          ? mapInput
          : mapInput instanceof Blob || mapInput instanceof Uint8Array
            ? await MajikSignatureMapV3.fromMJKSMAP(mapInput)
            : await MajikSignatureMapV3.fromJSON(mapInput as MjksMapV3JSON);
        const v3Options = options as MjksMapStreamingVerifyOptionsV3 | undefined;
        const expectedSigners: ExpectedSignerV3[] = [...(v3Options?.expectedSigners ?? [])];
        if (v3Options?.key) {
          expectedSigners.push(MajikSignatureCore.expectedSignerFromKey(v3Options.key));
        } else if (v3Options?.contactId) {
          expectedSigners.push(...this.buildExpectedSigners([{ contactId: v3Options.contactId }]));
        } else if (v3Options?.address) {
          const contact = await this._contacts.getContactByAddress(v3Options.address);
          if (!contact) throw new Error("No trusted contact matches the supplied address");
          expectedSigners.push(
            contact.toExpectedSignerV2(DEFAULT_SIGNATURE_ALGORITHMS) as ExpectedSignerV3,
          );
        }

        const verification = await MajikSignatureCore.verifyFilesFromMjksMapStream(
          map,
          files as StreamingBatchVerifyInputV3[],
          {
            expectedSigners: expectedSigners.length ? expectedSigners : undefined,
            expectedSignerId: v3Options?.expectedSignerId,
            requireAllPresent: v3Options?.requireAllPresent,
            expectedSealer: v3Options?.expectedSealer,
            expectedTsa: v3Options?.expectedTsa,
            trustProvider: v3Options?.trustProvider,
            requireTrustedTimestamps: v3Options?.requireTrustedTimestamps,
            maxTimestampAgeMs: v3Options?.maxTimestampAgeMs,
            maxTimestampFutureSkewMs: v3Options?.maxTimestampFutureSkewMs,
            algorithmPolicyProvider: v3Options?.algorithmPolicyProvider,
            requireTrustedSigners: v3Options?.requireTrustedSigners,
            requireTrustedSealer: v3Options?.requireTrustedSealer,
            requiredSigners: v3Options?.requiredSigners,
            quorum: v3Options?.quorum,
            now: v3Options?.now,
            ...(v3Options?.streaming ? { streaming: v3Options.streaming } : {}),
            ...(v3Options?.onProgress
              ? { onProgress: v3Options.onProgress as BatchStreamingOptionsV3["onProgress"] }
              : {}),
          } satisfies BatchStreamingVerifyOptionsV3,
        );
        const summary = MajikSignatureCore.summarizeBatchVerification(verification.files);
        return {
          results: verification.files,
          summary,
          missingFromBatch: [...verification.missing],
          trustedKeys: expectedSigners.length > 0 || v3Options?.trustProvider !== undefined,
          verification,
        };
      } catch (error) {
        this._emit("error", error, { context: "verifyMjksMapStream" });
        throw error;
      }
    }

    if (protocolVersion === 1) {
      try {
        const map = mapInput instanceof MajikSignatureMap
          ? mapInput
          : mapInput instanceof Blob || mapInput instanceof Uint8Array
            ? await MajikSignatureMap.from(mapInput)
            : await MajikSignatureMap.fromJSON(mapInput as MjksMapJSON);
        const publicKeys = await this._resolveSignerPublicKeys(options);
        if (!publicKeys) {
          throw new Error("V1 streaming MJKSMAP verification requires a trusted key/contact/address");
        }
        const legacyFiles = files as StreamingBatchVerifyInput[];
        const results = await MajikSignature.verifyFilesFromMjksMapStream(
          map,
          legacyFiles,
          publicKeys,
          {
            expectedSignerId: options?.expectedSignerId,
            now: options?.now,
            requireAllPresent: options?.requireAllPresent,
            streaming: options?.streaming,
            onProgress: options?.onProgress,
          },
        );
        const covered = new Set(legacyFiles.map((file) => this._normalizeMapPath(file.path)));
        for (const result of results) if (result.relocatedFrom) covered.add(this._normalizeMapPath(result.relocatedFrom));
        return {
          results,
          summary: MajikSignature.summarizeBatchVerification(results),
          missingFromBatch: map.entries.map((entry) => entry.path).filter((path) => !covered.has(path)),
          trustedKeys: true,
        };
      } catch (error) {
        this._emit("error", error, { context: "verifyMjksMapStream" });
        throw error;
      }
    }

    try {
      const v2Options = options as MjksMapStreamingVerifyOptionsV2 | undefined;
      const map = mapInput instanceof MajikSignatureMapV2
        ? mapInput
        : mapInput instanceof Blob || mapInput instanceof Uint8Array
          ? await MajikSignatureMapV2.fromMJKSMAP(mapInput)
          : await MajikSignatureMapV2.fromJSON(mapInput as MjksMapV2JSON);
      const expectedSigners = await this._resolveV2BatchExpectedSigners(v2Options);
      if (expectedSigners.length === 0 && !v2Options?.allowEmbeddedSigners) {
        throw new Error("V2 streaming MJKSMAP verification requires a trusted key or expected signer. Supply key, contactId, address, or expectedSigners.");
      }
      const results = await MajikSignatureCore.verifyFilesFromMjksMapStreamV2(
        map,
        files as StreamingBatchVerifyInputV2[],
        {
          expectedSigners: expectedSigners.length ? expectedSigners : undefined,
          expectedSignerId: v2Options?.expectedSignerId,
          allowEmbeddedSigners: v2Options?.allowEmbeddedSigners ?? false,
          requireAllPresent: v2Options?.requireAllPresent,
          now: v2Options?.now,
          mimeType: v2Options?.mimeType,
          forceFallback: v2Options?.forceFallback,
          requiredAlgorithms: v2Options?.requiredAlgorithms,
          streaming: v2Options?.streaming,
          onProgress: v2Options?.onProgress,
        },
      );
      this._recordV2BatchVerificationHistory(results, source);
      const covered = new Set(files.map((file) => this._normalizeMapPath(file.path)));
      for (const result of results) {
        if (result.relocatedFrom) covered.add(this._normalizeMapPath(result.relocatedFrom));
      }
      return {
        results,
        summary: MajikSignatureCore.summarizeBatchVerificationV2(results),
        missingFromBatch: map.entries.map((entry) => entry.path).filter((path) => !covered.has(path)),
        trustedKeys: expectedSigners.length > 0,
      };
    } catch (error) {
      this._emit("error", error, { context: "verifyMjksMapStream" });
      throw error;
    }
  }

  /**
   * V2 batch summary helper. Uses the same aggregate semantics as core SDK 2.1.0.
   */
  summarizeV2BatchVerification(results: readonly FileVerifyResultV2[]): BatchVerifySummaryV2 {
    return MajikSignatureCore.summarizeBatchVerificationV2(results);
  }

  /**
   * Resolve the caller-supplied/local V2 signer set. Contact-backed signer
   * lookup is bridged from the current legacy fields until majik-contact lands
   * its algorithm-indexed signing-key migration.
   */
  private async _resolveV2BatchExpectedSigners(options?: {
    expectedSigners?: readonly ExpectedSignerV2[];
    key?: MajikKey;
    contactId?: string;
    address?: MajikKeyAddress;
  }): Promise<ExpectedSignerV2[]> {
    const signers = [...(options?.expectedSigners ?? [])];
    if (options?.key) {
      signers.push(MajikSignatureCore.expectedSignerFromKeyV2(options.key));
    } else if (options?.contactId) {
      const ownKey = this._keys.get(options.contactId);
      if (ownKey?.hasSigningKeys) {
        signers.push(MajikSignatureCore.expectedSignerFromKeyV2(ownKey));
      } else {
        const contact = this._contacts.getContact(options.contactId);
        if (!contact) throw new Error(`No contact found for id "${options.contactId}"`);
        signers.push(this._expectedSignerV2FromContact(contact));
      }
    } else if (options?.address) {
      const contact = await this._contacts.getContactByAddress(options.address);
      if (!contact) throw new Error(`No contact found for public key "${options.address}"`);
      signers.push(this._expectedSignerV2FromContact(contact));
    }

    const seen = new Set<string>();
    for (const signer of signers) {
      if (seen.has(signer.signerId)) {
        throw new TypeError(`Duplicate trusted signer ID: ${signer.signerId}`);
      }
      seen.add(signer.signerId);
    }
    return signers;
  }

  /** Add V2 batch verification outcomes to the algorithm-aware history log. */
  private _recordV2BatchVerificationHistory(
    results: readonly FileVerifyResultV2[],
    source: HistorySource,
  ): void {
    for (const result of results) {
      for (const signature of result.verification?.results ?? []) {
        if (!signature.contentHash) continue;
        const reference = `${signature.contentHash.alg}:${signature.contentHash.hash}`;
        this._recordHistory(this.getActiveAccountKey()?.fingerprint, {
          reference_id: reference,
          historyType: HistoryTypes.VERIFY,
          status: signature.valid ? HistoryStatuses.SUCCESS : HistoryStatuses.FAILED,
          source,
          operation: {
            ...historyDigestMetadata(signature.contentHash, signature.contentHash.hash),
            detached: true,
            sealed: false,
            tsa: false,
          },
          valid: signature.valid,
        }).catch((err) => console.warn(err));
      }
    }
  }

  // ══════════════════════════════════════════════════════════════════════════
  // ── ORDER-AWARE VERIFICATION ─────────────────────────────────────────────
  // ══════════════════════════════════════════════════════════════════════════
  //
  // Order verification is trusted-key by construction: each expected signer is
  // verified against the key material in `expectedOrder` (contacts / own keys),
  // never the keys embedded in the envelope. The result already contains
  // allValid, so no separate verifyFile() pass is needed.
  //
  // UI notes:
  //  - Surface result.usesUnattestedTimestamp as a caveat ("order based on
  //    signer-reported clocks"), and result.softTieWarnings.
  //  - Re-signing overwrites a signer's entry and moves their timestamp forward,
  //    so a re-sign can flip an order that previously passed.

  /**
   * Verifies file signatures and checks that signatories follow the expected order.
   * @param file - Input file or Blob-like value to sign, verify, inspect, or transform.
   * @param expectedOrder - Expected signer order to enforce during ordered verification.
   * @param options - Optional operation-specific settings.
   * @param source - History source recorded for the operation.
   * @returns The result of the verify file order operation (`Promise<SignatureOrderResult>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  async verifyFileOrder(
    file: FileLike,
    expectedOrder: readonly SignerRef[],
    options?: {
      protocolVersion?: 1 | 2 | 3;
      mimeType?: string;
      strict?: boolean;
      now?: Date;
      expectedSigners?: readonly SignerRef[];
      allowEmbeddedSigners?: boolean;
      trustedTsaSigners?: readonly SignerRef[];
    },
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<SignatureOrderResult | SignatureOrderResultV2> {
    try {
      const v3Envelope = options?.protocolVersion === 1 || options?.protocolVersion === 2
        ? null
        : await this.getV3Envelope(file, { mimeType: options?.mimeType });
      if (v3Envelope) {
        throw new TypeError("V3 signing order is represented by a signed order attestation. Verify it with verifySigningOrder() rather than inferring an order from signature-array position.");
      }
      const v2Envelope = await this.getV2Envelope(file, { mimeType: options?.mimeType });
      if (v2Envelope && options?.protocolVersion === 1) {
        throw new TypeError("A V2 embedded envelope cannot be checked with the V1 signing-order verifier.");
      }
      if (!v2Envelope && options?.protocolVersion === 2) {
        throw new TypeError("protocolVersion: 2 requires an embedded V2 signature envelope.");
      }
      if (v2Envelope) {
        const trustedSigners = options?.expectedSigners ? this.buildExpectedSignersV2(options.expectedSigners) : undefined;
        const trustedTsaSigners = options?.trustedTsaSigners ? this.buildExpectedSignersV2(options.trustedTsaSigners) : undefined;
        const result = await MajikSignatureCore.verifyFileOrder(file, this.buildExpectedSignersV2(expectedOrder), {
          ...(options?.mimeType ? { mimeType: options.mimeType } : {}),
          ...(options?.strict !== undefined ? { strict: options.strict } : {}),
          ...(options?.now ? { now: options.now } : {}),
          ...(trustedSigners ? { expectedSigners: trustedSigners } : {}),
          ...(options?.allowEmbeddedSigners !== undefined || trustedSigners
            ? { allowEmbeddedSigners: options?.allowEmbeddedSigners ?? false }
            : {}),
          ...(trustedTsaSigners ? { trustedTsaSigners } : {}),
        });
        const digest = v2Envelope.signatures[0]?.contentHash.toBase64();
        if (digest) this._recordOrderHistory(digest, result.valid, false, source);
        return result;
      }
      const expected = this.buildExpectedSignersV1(expectedOrder);
      const result = await MajikSignature.verifyFileOrder(file, expected, {
        mimeType: options?.mimeType,
        strict: options?.strict,
      });
      const digest = (await MajikSignature.extractFrom(file, { mimeType: options?.mimeType }))[0]?.contentHash;
      if (digest) this._recordOrderHistory(digest, result.valid, false, source);
      return result;
    } catch (err) {
      this._emit("error", err, { context: "verifyFileOrder" });
      throw err;
    }
  }

  /**
   * Verify a detached V1 or V2 envelope and check the expected signer order.
   * V2 uses algorithm-indexed trusted descriptors and core policy, revision,
   * seal, and timestamp-trust checks.
   */
  async verifyFileDetachedOrder(
    file: FileLike,
    envelope: EnvelopeInput | EnvelopeInputV2 | EnvelopeInputV3,
    expectedOrder: readonly SignerRef[],
    options?: {
      protocolVersion?: 1 | 2 | 3;
      mimeType?: string;
      strict?: boolean;
      now?: Date;
      expectedSigners?: readonly SignerRef[];
      allowEmbeddedSigners?: boolean;
      trustedTsaSigners?: readonly SignerRef[];
    },
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<SignatureOrderResult | SignatureOrderResultV2> {
    try {
      const v3Envelope = options?.protocolVersion === 1 || options?.protocolVersion === 2
        ? null
        : await this._getV3DetachedEnvelope(envelope);
      if (v3Envelope) {
        throw new TypeError("V3 signing order is represented by a signed order attestation. Verify it with verifySigningOrder() rather than inferring an order from signature-array position.");
      }
      const v2Envelope = await this._getV2DetachedEnvelope(envelope);
      if (v2Envelope) {
        if (options?.protocolVersion === 1) {
          throw new TypeError("A V2 detached envelope cannot be checked with the V1 signing-order verifier.");
        }
        const trustedSigners = options?.expectedSigners ? this.buildExpectedSignersV2(options.expectedSigners) : undefined;
        const trustedTsaSigners = options?.trustedTsaSigners ? this.buildExpectedSignersV2(options.trustedTsaSigners) : undefined;
        const result = await MajikSignatureCore.verifyFileDetachedOrder(file, v2Envelope, this.buildExpectedSignersV2(expectedOrder), {
          ...(options?.mimeType ? { mimeType: options.mimeType } : {}),
          ...(options?.strict !== undefined ? { strict: options.strict } : {}),
          ...(options?.now ? { now: options.now } : {}),
          ...(trustedSigners ? { expectedSigners: trustedSigners } : {}),
          ...(options?.allowEmbeddedSigners !== undefined || trustedSigners
            ? { allowEmbeddedSigners: options?.allowEmbeddedSigners ?? false }
            : {}),
          ...(trustedTsaSigners ? { trustedTsaSigners } : {}),
        });
        const digest = v2Envelope.signatures[0]?.contentHash.toBase64();
        if (digest) this._recordOrderHistory(digest, result.valid, true, source);
        return result;
      }
      if (options?.protocolVersion !== 1) {
        throw new Error("Detached signing-order verification for V1 envelopes requires protocolVersion: 1. V2 envelopes are detected from their declared schema/container version.");
      }
      const expected = this.buildExpectedSignersV1(expectedOrder);
      const resolved = await MajikSignatureEnvelope.from(envelope as EnvelopeInput);
      const result = await MajikSignature.verifyFileDetachedOrder(file, resolved, expected, {
        mimeType: options?.mimeType,
        strict: options?.strict,
      });
      const digest = resolved.signatures[0]?.contentHash;
      if (digest) this._recordOrderHistory(digest, result.valid, true, source);
      return result;
    } catch (err) {
      this._emit("error", err, { context: "verifyFileDetachedOrder" });
      throw err;
    }
  }

  /**
   * Verify signing order for every file covered by an MJKSMAP. V2 maps delegate
   * each resolved detached envelope to the core V2 order verifier; V1 maps keep
   * their explicit compatibility path.
   */
  /**
   * Verify legacy V1/V2 signing-order projections for every file in a map.
   * V3 uses a separately signed order attestation; the signature-array order
   * is not authenticated evidence.
   */
  async verifyMjksMapOrder(
    mapInput: MjksMapInput,
    files: BatchVerifyInput[],
    expectedOrder: readonly SignerRef[] | ((path: string) => readonly SignerRef[]),
    options?: {
      protocolVersion?: MjksMapProtocolVersion;
      mimeType?: string;
      strict?: boolean;
      now?: Date;
      expectedSigners?: readonly SignerRef[];
      allowEmbeddedSigners?: boolean;
      trustedTsaSigners?: readonly SignerRef[];
    },
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<{ results: MjksMapOrderFileResult[]; allOrdered: boolean }> {
    try {
      const detected = await detectMjksMapProtocol(mapInput);
      if (options?.protocolVersion !== undefined && options.protocolVersion !== detected) {
        throw new TypeError(`Requested MJKSMAP V${options.protocolVersion}, but the artifact declares V${detected}`);
      }
      if (detected === 3) {
        throw new TypeError("V3 order is represented by a signed order attestation. Verify the attestation with verifySigningOrder(); do not infer order from signature-array position.");
      }

      const results: MjksMapOrderFileResult[] = [];
      if (detected === 1) {
        const map = mapInput instanceof MajikSignatureMap
          ? mapInput
          : mapInput instanceof Blob || mapInput instanceof Uint8Array
            ? await MajikSignatureMap.from(mapInput)
            : await MajikSignatureMap.fromJSON(mapInput as MjksMapJSON);
        for (const file of files) {
          const resolved = await map.resolveEntry(file.path, file.blob);
          if (!resolved.entry || resolved.status === "not_found" || resolved.status === "path_tampered") {
            results.push({ path: file.path, resolveStatus: resolved.status, reason: "No matching V1 map entry exists or the file content was changed" });
            continue;
          }
          try {
            const refs = typeof expectedOrder === "function" ? expectedOrder(resolved.entry.path) : expectedOrder;
            const order = await this.verifyFileDetachedOrder(
              file.blob,
              resolved.entry.envelope,
              refs,
              { protocolVersion: 1, mimeType: options?.mimeType ?? resolved.entry.mimeType, strict: options?.strict },
              source,
            );
            results.push({ path: file.path, resolveStatus: resolved.status, order, reason: order.reason });
          } catch (error) {
            results.push({ path: file.path, resolveStatus: resolved.status, reason: error instanceof Error ? error.message : String(error) });
          }
        }
      } else {
        const map = mapInput instanceof MajikSignatureMapV2
          ? mapInput
          : mapInput instanceof Blob || mapInput instanceof Uint8Array
            ? await MajikSignatureMapV2.fromMJKSMAP(mapInput)
            : await MajikSignatureMapV2.fromJSON(mapInput as MjksMapV2JSON);
        for (const file of files) {
          const resolved = await map.resolveEntry(file.path, file.blob);
          if (!resolved.entry || resolved.status === "not_found" || resolved.status === "path_tampered") {
            results.push({ path: file.path, resolveStatus: resolved.status, reason: "No matching V2 map entry exists or the file content was changed" });
            continue;
          }
          try {
            const hasV2Signatures = resolved.entry.envelope.signatures.some((signature) => signature.payloadVersion === 2);
            if (!hasV2Signatures) throw new Error("This V2 map entry does not contain V2 signatures");
            const refs = typeof expectedOrder === "function" ? expectedOrder(resolved.entry.path) : expectedOrder;
            const expectedSigners = options?.expectedSigners ? this.buildExpectedSignersV2(options.expectedSigners) : undefined;
            const trustedTsaSigners = options?.trustedTsaSigners ? this.buildExpectedSignersV2(options.trustedTsaSigners) : undefined;
            const order = await MajikSignatureCore.verifyFileDetachedOrder(
              file.blob,
              resolved.entry.envelope,
              this.buildExpectedSignersV2(refs),
              {
                ...(options?.mimeType ?? resolved.entry.mimeType ? { mimeType: options?.mimeType ?? resolved.entry.mimeType } : {}),
                ...(options?.strict !== undefined ? { strict: options.strict } : {}),
                ...(options?.now ? { now: options.now } : {}),
                ...(expectedSigners ? { expectedSigners } : {}),
                ...(options?.allowEmbeddedSigners !== undefined || expectedSigners
                  ? { allowEmbeddedSigners: options?.allowEmbeddedSigners ?? false }
                  : {}),
                ...(trustedTsaSigners ? { trustedTsaSigners } : {}),
              },
            );
            const digest = resolved.entry.envelope.signatures[0]?.contentHash;
            if (digest) this._recordOrderHistory(MajikHash.fromJSON(digest).toBase64(), order.valid, true, source);
            results.push({ path: file.path, resolveStatus: resolved.status, order, reason: order.reason });
          } catch (error) {
            results.push({ path: file.path, resolveStatus: resolved.status, reason: error instanceof Error ? error.message : String(error) });
          }
        }
      }
      return {
        results,
        allOrdered: results.length > 0 && results.every((entry) => entry.order?.valid === true),
      };
    } catch (err) {
      this._emit("error", err, { context: "verifyMjksMapOrder" });
      throw err;
    }
  }

  /**
   * Sign a detached file as a SignRoom participant using V3's authenticated
   * session-context commitment. Unsuffixed creation uses V3.
   */
  async signSessionFile(
    file: FileLike,
    options: SignRoomSignFileV3Options & {
      accountId?: string;
      saveHistory?: boolean;
    },
    source: HistorySource = HistorySources.SYSTEM,
  ) {
    return this._withSigningKey(options.accountId, "signSessionFile", async (key) => {
      const result = await MajikSignatureCore.signSessionFile(file, key, options);
      const digest = result.signature.contentHash.toJSON();
      const historyReference = `${digest.alg}:${digest.hash}`;
      const evidenceBytes = new Uint8Array(await result.mjksig.arrayBuffer());
      this._recordHistory(key.fingerprint, {
        reference_id: historyReference,
        historyType: HistoryTypes.SIGN,
        status: HistoryStatuses.SUCCESS,
        source,
        operation: {
          ...historyDigestMetadata(digest, digest.hash),
          detached: true,
          sealed: false,
          tsa: !!result.signature.tsa,
        },
        signerCount: result.envelope.signatures.length,
        data: options.saveHistory === false ? undefined : evidenceBytes,
        identity: this._identityFromKey(key),
      }).catch((err) => console.warn(err));
      this._emit("sign", {
        signerId: result.signature.signerId,
        timestamp: result.signature.timestamp,
        protocolVersion: 3,
        contentHash: digest.hash,
        contentHashAlgorithm: digest.alg,
        contentHashEntry: digest,
      });
      return result;
    });
  }

  /** Sign and embed a V3 file bound to an authoritative SignRoom context. */
  async signSessionFileEmbedded(
    file: FileLike,
    options: SignRoomSignFileV3Options & {
      accountId?: string;
      saveHistory?: boolean;
    },
    source: HistorySource = HistorySources.SYSTEM,
  ) {
    return this._withSigningKey(options.accountId, "signSessionFileEmbedded", async (key) => {
      const result = await MajikSignatureCore.signSessionFileEmbedded(file, key, options);
      const digest = result.signature.contentHash.toJSON();
      const historyReference = `${digest.alg}:${digest.hash}`;
      const evidenceBytes = new Uint8Array(await result.blob.arrayBuffer());
      this._recordHistory(key.fingerprint, {
        reference_id: historyReference,
        historyType: HistoryTypes.SIGN,
        status: HistoryStatuses.SUCCESS,
        source,
        operation: {
          ...historyDigestMetadata(digest, digest.hash),
          detached: false,
          sealed: false,
          tsa: !!result.signature.tsa,
        },
        signerCount: result.envelope.signatures.length,
        data: options.saveHistory === false ? undefined : evidenceBytes,
        identity: this._identityFromKey(key),
      }).catch((err) => console.warn(err));
      this._emit("sign", {
        signerId: result.signature.signerId,
        timestamp: result.signature.timestamp,
        protocolVersion: 3,
        contentHash: digest.hash,
        contentHashAlgorithm: digest.alg,
        contentHashEntry: digest,
      });
      return result;
    });
  }

  /** Verify a detached V3 SignRoom envelope against supplied session contexts. */
  async verifySessionFile(
    file: FileLike,
    envelope: EnvelopeInputV3,
    options: SignRoomVerifyFileV3Options,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<SessionFileVerificationResultV3> {
    const result = await MajikSignatureCore.verifySessionFile(file, envelope, options);
    const first = result.envelope.results[0]?.verification;
    const digest = first?.contentHash;
    if (digest) {
      const historyReference = `${digest.alg}:${digest.hash}`;
      this._recordHistory(this.getActiveAccountKey()?.fingerprint, {
        reference_id: historyReference,
        historyType: HistoryTypes.VERIFY,
        status: result.valid ? HistoryStatuses.SUCCESS : HistoryStatuses.FAILED,
        source,
        operation: {
          ...historyDigestMetadata(digest, digest.hash),
          detached: true,
          sealed: false,
          tsa: result.envelope.timestampCount > 0,
        },
        valid: result.valid,
      }).catch((err) => console.warn(err));
    }
    this._emit("verify", result);
    return result;
  }

  /** Verify an embedded V3 SignRoom file against supplied session contexts. */
  async verifySessionFileEmbedded(
    file: FileLike,
    options: SignRoomVerifyFileV3Options,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<SessionFileVerificationResultV3> {
    const extracted = await MajikSignatureCore.extractEnvelope(file, {
      mimeType: options.mimeType,
    });
    if (!extracted.envelope) {
      throw new Error("No embedded V3 SignRoom envelope was found in the supplied file");
    }
    const result = await MajikSignatureProtocolImplementations.v3.capabilities.Session.verifyFile({
      file,
      envelope: extracted.envelope,
      options,
    });
    const digest = result.envelope.results[0]?.verification.contentHash;
    if (digest) {
      this._recordHistory(this.getActiveAccountKey()?.fingerprint, {
        reference_id: `${digest.alg}:${digest.hash}`,
        historyType: HistoryTypes.VERIFY,
        status: result.valid ? HistoryStatuses.SUCCESS : HistoryStatuses.FAILED,
        source,
        operation: {
          ...historyDigestMetadata(digest, digest.hash),
          detached: false,
          sealed: false,
          tsa: result.envelope.timestampCount > 0,
        },
        valid: result.valid,
      }).catch((err) => console.warn(err));
    }
    this._emit("verify", result);
    return result;
  }

  /**
   * Sign one detached file in a legacy V1 SignRoom session.
   *
   * @remarks
   * V1 session support is detached-only in the core SDK. The caller remains
   * responsible for obtaining authoritative context and consuming its
   * one-time challenge through the session service.
   */
  async signSessionFileV1(
    file: FileLike,
    options: Parameters<typeof MajikSignature.signSessionFile>[2] & {
      accountId?: string;
      saveHistory?: boolean;
    },
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<Awaited<ReturnType<typeof MajikSignature.signSessionFile>>> {
    return this._withSigningKey(options.accountId, "signSessionFileV1", async (key) => {
      const { accountId: _accountId, saveHistory, ...signingOptions } = options;
      const result = await MajikSignature.signSessionFile(file, key, signingOptions);
      const digest = result.signature.toJSON().contentHash;
      const evidenceBytes = new Uint8Array(await result.mjksig.arrayBuffer());
      this._recordHistory(key.fingerprint, {
        reference_id: digest,
        historyType: HistoryTypes.SIGN,
        status: HistoryStatuses.SUCCESS,
        source,
        operation: {
          digest,
          detached: true,
          sealed: false,
          tsa: result.signature.hasTSA,
        },
        signerCount: result.envelope.signatures.length,
        data: saveHistory === false ? undefined : evidenceBytes,
        identity: this._identityFromKey(key),
      }).catch((err) => console.warn(err));
      this._emit("sign", {
        signerId: result.signature.signerId,
        timestamp: result.signature.timestamp,
        protocolVersion: 1,
        contentHash: digest,
      });
      return result;
    });
  }

  /**
   * Verify a detached V1 SignRoom file using authoritative session contexts
   * and trusted public keys for every participant.
   */
  async verifySessionFileV1(
    file: FileLike,
    envelope: Parameters<typeof MajikSignature.verifySessionFile>[1],
    options: Parameters<typeof MajikSignature.verifySessionFile>[2],
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<Awaited<ReturnType<typeof MajikSignature.verifySessionFile>>> {
    const result = await MajikSignature.verifySessionFile(file, envelope, options);
    const first = result.results[0];
    if (first?.contentHash) {
      this._recordHistory(this.getActiveAccountKey()?.fingerprint, {
        reference_id: first.contentHash,
        historyType: HistoryTypes.VERIFY,
        status: result.valid ? HistoryStatuses.SUCCESS : HistoryStatuses.FAILED,
        source,
        operation: {
          digest: first.contentHash,
          detached: true,
          sealed: false,
          tsa: result.tsaResults.some((item) => item.present),
        },
        valid: result.valid,
      }).catch((err) => console.warn(err));
    }
    this._emit("verify", result);
    return result;
  }

  /** Explicit V2 detached SignRoom signing compatibility API. */
  async signSessionFileV2(
    file: FileLike,
    options: SessionFileSignOptionsV2 & {
      accountId?: string;
      saveHistory?: boolean;
    },
    source: HistorySource = HistorySources.SYSTEM,
  ) {
    return this._withSigningKey(options.accountId, "signSessionFileV2", async (key) => {
      const result = await MajikSignatureCore.signSessionFileV2(file, key, options);
      const digest = result.signature.contentHash.toJSON();
      const historyReference = `${digest.alg}:${digest.hash}`;
      const evidenceBytes = new Uint8Array(await result.mjksig.arrayBuffer());
      this._recordHistory(key.fingerprint, {
        reference_id: historyReference,
        historyType: HistoryTypes.SIGN,
        status: HistoryStatuses.SUCCESS,
        source,
        operation: {
          ...historyDigestMetadata(digest, digest.hash),
          detached: true,
          sealed: false,
          tsa: !!options.tsa,
        },
        signerCount: result.envelope.signatures.length,
        data: options.saveHistory === false ? undefined : evidenceBytes,
        identity: this._identityFromKey(key),
      }).catch((err) => console.warn(err));
      this._emit("sign", {
        signerId: result.signature.signerId,
        timestamp: result.signature.timestamp,
        protocolVersion: 2,
        contentHash: digest.hash,
        contentHashAlgorithm: digest.alg,
        contentHashEntry: digest,
      });
      return result;
    });
  }

  /** Explicit V2 detached SignRoom verification compatibility API. */
  async verifySessionFileV2(
    file: FileLike,
    envelope: EnvelopeInputV2,
    options: SessionFileVerifyOptionsV2,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<SessionFileVerificationResultV2> {
    const result = await MajikSignatureCore.verifySessionFileV2(file, envelope, options);
    const first = result.results[0];
    if (first?.contentHash) {
      const historyReference = `${first.contentHash.alg}:${first.contentHash.hash}`;
      this._recordHistory(this.getActiveAccountKey()?.fingerprint, {
        reference_id: historyReference,
        historyType: HistoryTypes.VERIFY,
        status: result.valid ? HistoryStatuses.SUCCESS : HistoryStatuses.FAILED,
        source,
        operation: {
          ...historyDigestMetadata(first.contentHash, first.contentHash.hash),
          detached: true,
          sealed: false,
          tsa: result.tsaResults.some((item) => item.present),
        },
        valid: result.valid,
      }).catch((err) => console.warn(err));
    }
    this._emit("verify", result);
    return result;
  }

  /**
   * Issue a legacy V1 timestamp token using the selected account's signing key.
   *
   * @remarks
   * V1 timestamps are retained for compatibility with historical records.
   * The supplied TSA fingerprint must match the selected signing identity.
   */
  async signTSAV1(
    request: Parameters<typeof MajikSignature.signTSA>[0],
    tsa: { id: string; signerFingerprint: string },
    options?: NonNullable<Parameters<typeof MajikSignature.signTSA>[3]> & {
      accountId?: string;
    },
  ): Promise<MajikTimestamp> {
    return this._withSigningKey(options?.accountId, "signTSAV1", async (key) => {
      if (tsa.signerFingerprint !== key.fingerprint) {
        throw new Error("TSA signerFingerprint must match the selected account");
      }
      return MajikSignature.signTSA(request, key, tsa, {
        ...(options?.timestamp !== undefined ? { timestamp: options.timestamp } : {}),
      });
    });
  }

  /** Verify a V1 timestamp attached to a legacy signature record. */
  verifyTSAV1(
    signature: MajikSignature,
    trustedTsaPublicKeys?: Parameters<MajikSignature["verifyTSA"]>[0],
  ) {
    return signature.verifyTSA(trustedTsaPublicKeys);
  }

  /** Issue a nonce-bound V3 timestamp token for a prepared V3 request. */
  async signTSA(
    request: MajikTSARequestV3,
    tsa: { id: string; signerFingerprint: string; policyId?: string },
    options?: SignTSAOptionsV3 & { accountId?: string },
  ): Promise<MajikTimestampV3> {
    return this._withSigningKey(options?.accountId, "signTSA", async (key) => {
      if (tsa.signerFingerprint !== key.fingerprint) {
        throw new Error("TSA signerFingerprint must match the selected account");
      }
      return MajikSignatureCore.signTSA(request, key, tsa, options);
    });
  }

  /** Explicit V2 timestamp issuance compatibility API. */
  async signTSAV2(
    request: MajikTSARequestV2,
    tsa: { id: string; signerFingerprint: string },
    options?: SignTSAOptionsV2 & { accountId?: string },
  ): Promise<MajikTimestampV2> {
    return this._withSigningKey(options?.accountId, "signTSAV2", async (key) => {
      if (tsa.signerFingerprint !== key.fingerprint) {
        throw new Error("TSA signerFingerprint must match the selected account");
      }
      return MajikSignatureCore.signTSAV2(request, key, tsa, options);
    });
  }

  /** Attach a V3 timestamp token and preserve request/trust requirements. */
  async attachTSA(
    signature: MajikSignatureRecordV3,
    timestamp: MajikTimestampV3,
    trustedTsaSigner?: ExpectedSignerV3,
    options?: Omit<TSAVerificationOptionsV3, "expectedTsa">,
  ): Promise<MajikSignatureRecordV3>;
  /** Attach a historical V2 timestamp token. */
  async attachTSA(
    signature: MajikSignatureRecordV2,
    timestamp: MajikTimestampV2,
    trustedTsaSigner?: ExpectedSignerV2,
  ): Promise<MajikSignatureRecordV2>;
  async attachTSA(
    signature: MajikSignatureRecordV2 | MajikSignatureRecordV3,
    timestamp: MajikTimestampV2 | MajikTimestampV3,
    trustedTsaSigner?: ExpectedSignerV2 | ExpectedSignerV3,
    options?: Omit<TSAVerificationOptionsV3, "expectedTsa">,
  ): Promise<MajikSignatureRecordV2 | MajikSignatureRecordV3> {
    if (signature instanceof MajikSignatureRecordV3) {
      if (!("payloadVersion" in timestamp) || timestamp.version !== 3) {
        throw new TypeError("A V3 signature requires a V3 timestamp token");
      }
      return signature.withTSA(timestamp, {
        ...options,
        ...(trustedTsaSigner ? { expectedTsa: trustedTsaSigner as ExpectedSignerV3 } : {}),
      });
    }
    if (!("payloadVersion" in timestamp) || timestamp.version !== 2) {
      throw new TypeError("A V2 signature requires a V2 timestamp token");
    }
    return signature.withTSA(timestamp, trustedTsaSigner as ExpectedSignerV2 | undefined);
  }

  /** Verify a V3 timestamp token with optional caller-supplied TSA trust. */
  async verifyTSA(
    signature: MajikSignatureRecordV3,
    trustedTsaSigner?: ExpectedSignerV3,
    options?: Omit<TSAVerificationOptionsV3, "expectedTsa">,
  ) {
    return signature.verifyTSA({
      ...options,
      ...(trustedTsaSigner ? { expectedTsa: trustedTsaSigner } : {}),
    });
  }

  /** Verify a historical V2 timestamp token with optional trusted TSA key. */
  async verifyTSAV2(
    signature: MajikSignatureRecordV2,
    trustedTsaSigner?: ExpectedSignerV2,
  ) {
    return signature.verifyTSA(trustedTsaSigner);
  }

  // ── Explicit V1/V2 creation compatibility APIs ──────────────────────────

  /**
   * Create a raw-content V1 signature without exposing a protocol selector.
   *
   * @remarks
   * The unsuffixed {@link sign} method remains V3-first. This helper pins the
   * legacy wire version and rejects any unexpected result-version drift.
   */
  async signV1(
    content: Uint8Array | string,
    options?: Omit<ClientSignOptions, "protocolVersion">,
    accountId?: string,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<SignResult & { signature: MajikSignature }> {
    const result = await this.sign(content, { ...options, protocolVersion: 1 }, accountId, source);
    if (!(result.signature instanceof MajikSignature)) {
      throw new TypeError("The V1 signing path returned a non-V1 signature record");
    }
    return { ...result, signature: result.signature };
  }

  /**
   * Create a raw-content V2 signature without exposing a protocol selector.
   *
   * @remarks
   * The unsuffixed {@link sign} method remains V3-first. This helper pins the
   * algorithm-agile V2 wire version.
   */
  async signV2(
    content: Uint8Array | string,
    options?: Omit<ClientSignOptions, "protocolVersion">,
    accountId?: string,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<SignResult & { signature: MajikSignatureRecordV2 }> {
    const result = await this.sign(content, { ...options, protocolVersion: 2 }, accountId, source);
    if (!(result.signature instanceof MajikSignatureRecordV2)) {
      throw new TypeError("The V2 signing path returned a non-V2 signature record");
    }
    return { ...result, signature: result.signature };
  }

  /** Serialize a V1 raw-content signature using the historical transport form. */
  async signAndSerializeV1(
    content: Uint8Array | string,
    options?: Omit<ClientSignOptions, "protocolVersion">,
    accountId?: string,
  ): Promise<string> {
    return this.signAndSerialize(content, { ...options, protocolVersion: 1 }, accountId);
  }

  /** Serialize a V2 raw-content signature using the V2 transport form. */
  async signAndSerializeV2(
    content: Uint8Array | string,
    options?: Omit<ClientSignOptions, "protocolVersion">,
    accountId?: string,
  ): Promise<string> {
    return this.signAndSerialize(content, { ...options, protocolVersion: 2 }, accountId);
  }

  /** Return the exact historical V1 JSON signature representation. */
  async signToJSONV1(
    content: Uint8Array | string,
    options?: Omit<ClientSignOptions, "protocolVersion">,
    accountId?: string,
  ): Promise<MajikSignatureJSON> {
    const result = await this.signV1(content, options, accountId);
    return result.signature.toJSON();
  }

  /** Return the exact V2 JSON signature representation. */
  async signToJSONV2(
    content: Uint8Array | string,
    options?: Omit<ClientSignOptions, "protocolVersion">,
    accountId?: string,
  ): Promise<MajikSignatureV2JSON> {
    const result = await this.signV2(content, options, accountId);
    return result.signature.toJSON();
  }

  /** Create and return a legacy V1 raw-content signature record. */
  async signContentV1(
    content: Uint8Array | string,
    options?: Omit<NonNullable<Parameters<MajikSignatureClient["signContent"]>[1]>, "protocolVersion">,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<MajikSignature> {
    const signature = await this.signContent(content, { ...options, protocolVersion: 1 }, source);
    if (!(signature instanceof MajikSignature)) {
      throw new TypeError("The V1 content-signing path returned a non-V1 signature record");
    }
    return signature;
  }

  /** Create and return an algorithm-agile V2 raw-content signature record. */
  async signContentV2(
    content: Uint8Array | string,
    options?: Omit<NonNullable<Parameters<MajikSignatureClient["signContent"]>[1]>, "protocolVersion">,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<MajikSignatureRecordV2> {
    const signature = await this.signContent(content, { ...options, protocolVersion: 2 }, source);
    if (!(signature instanceof MajikSignatureRecordV2)) {
      throw new TypeError("The V2 content-signing path returned a non-V2 signature record");
    }
    return signature;
  }

  /** Create an embedded V1 signed file using the historical file container. */
  async signFileV1(
    file: FileLike,
    options?: Omit<NonNullable<Parameters<MajikSignatureClient["signFile"]>[1]>, "protocolVersion">,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<Awaited<ReturnType<typeof MajikSignature.signFile>>> {
    const result = await this.signFile(file, { ...options, protocolVersion: 1 }, source);
    if (result.signature.version !== 1) {
      throw new TypeError("The V1 file-signing path returned a non-V1 signature record");
    }
    return result as Awaited<ReturnType<typeof MajikSignature.signFile>>;
  }

  /** Create an embedded V2 signed file using the V2 envelope contract. */
  async signFileV2(
    file: FileLike,
    options?: Omit<NonNullable<Parameters<MajikSignatureClient["signFile"]>[1]>, "protocolVersion">,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<SignFileV2Result> {
    const result = await this.signFile(file, { ...options, protocolVersion: 2 }, source);
    if (result.signature.version !== 2) {
      throw new TypeError("The V2 file-signing path returned a non-V2 signature record");
    }
    return result as SignFileV2Result;
  }

  /** Create a detached V1 signature sidecar using the historical MJKSIG format. */
  async signFileDetachedV1(
    file: FileLike,
    options?: Omit<NonNullable<Parameters<MajikSignatureClient["signFileDetached"]>[1]>, "protocolVersion">,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<Awaited<ReturnType<typeof MajikSignature.signFileDetached>>> {
    const result = await this.signFileDetached(file, { ...options, protocolVersion: 1 }, source);
    if (result.signature.version !== 1) {
      throw new TypeError("The V1 detached-signing path returned a non-V1 signature record");
    }
    return result as Awaited<ReturnType<typeof MajikSignature.signFileDetached>>;
  }

  /** Create a detached V2 signature sidecar with a versioned V2 envelope. */
  async signFileDetachedV2(
    file: FileLike,
    options?: Omit<NonNullable<Parameters<MajikSignatureClient["signFileDetached"]>[1]>, "protocolVersion">,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<SignFileDetachedV2Result> {
    const result = await this.signFileDetached(file, { ...options, protocolVersion: 2 }, source);
    if (result.signature.version !== 2) {
      throw new TypeError("The V2 detached-signing path returned a non-V2 signature record");
    }
    return result as SignFileDetachedV2Result;
  }

  /** Seal a file using the historical V1 sealing implementation. */
  async sealV1(
    file: FileLike,
    options?: Omit<NonNullable<Parameters<MajikSignatureClient["seal"]>[1]>, "protocolVersion">,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<Awaited<ReturnType<MajikSignatureClient["seal"]>>> {
    return this.seal(file, { ...options, protocolVersion: 1 }, source);
  }

  /** Seal a file using the algorithm-agile V2 envelope implementation. */
  async sealV2(
    file: FileLike,
    options?: Omit<NonNullable<Parameters<MajikSignatureClient["seal"]>[1]>, "protocolVersion">,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<Awaited<ReturnType<MajikSignatureClient["seal"]>>> {
    return this.seal(file, { ...options, protocolVersion: 2 }, source);
  }

  /** Fan out embedded V1 file signatures while unlocking the account only once. */
  async batchSignFilesV1(
    files: Parameters<MajikSignatureClient["batchSignFiles"]>[0],
    options?: Omit<NonNullable<Parameters<MajikSignatureClient["batchSignFiles"]>[1]>, "protocolVersion">,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<Awaited<ReturnType<MajikSignatureClient["batchSignFiles"]>>> {
    return this.batchSignFiles(files, { ...options, protocolVersion: 1 }, source);
  }

  /** Fan out embedded V2 file signatures while unlocking the account only once. */
  async batchSignFilesV2(
    files: Parameters<MajikSignatureClient["batchSignFiles"]>[0],
    options?: Omit<NonNullable<Parameters<MajikSignatureClient["batchSignFiles"]>[1]>, "protocolVersion">,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<Awaited<ReturnType<MajikSignatureClient["batchSignFiles"]>>> {
    return this.batchSignFiles(files, { ...options, protocolVersion: 2 }, source);
  }

  /** Create a detached V1 batch map or historical individual sidecars. */
  async signBatchDetachedV1(
    files: Parameters<MajikSignatureClient["signBatchDetached"]>[0],
    options?: Omit<ClientBatchSignOptions, "protocolVersion">,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<Awaited<ReturnType<typeof MajikSignature.signBatchDetached>>> {
    const result = await this.signBatchDetached(files, { ...options, protocolVersion: 1 }, source);
    if ("manifest" in result) throw new TypeError("The V1 batch path returned a non-V1 manifest");
    return result as Awaited<ReturnType<typeof MajikSignature.signBatchDetached>>;
  }

  /** Create a detached V2 batch map or separate V2 MJKSIG sidecars. */
  async signBatchDetachedV2(
    files: Parameters<MajikSignatureClient["signBatchDetached"]>[0],
    options?: Omit<ClientBatchSignOptions, "protocolVersion">,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<BatchSignResultV2> {
    const result = await this.signBatchDetached(files, { ...options, protocolVersion: 2 }, source);
    if ("manifest" in result) throw new TypeError("The V2 batch path returned a non-V2 manifest");
    return result as BatchSignResultV2;
  }

  /** Stream a V1 detached batch without changing the historical output schema. */
  async signBatchDetachedStreamV1(
    files: Parameters<MajikSignatureClient["signBatchDetachedStream"]>[0],
    options?: Omit<ClientBatchStreamingOptions, "protocolVersion">,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<Awaited<ReturnType<typeof MajikSignature.signBatchDetachedStream>>> {
    const result = await this.signBatchDetachedStream(files, { ...options, protocolVersion: 1 }, source);
    if ("manifest" in result) throw new TypeError("The V1 stream path returned a non-V1 manifest");
    return result as Awaited<ReturnType<typeof MajikSignature.signBatchDetachedStream>>;
  }

  /** Stream a V2 detached batch while retaining V2 manifest and sidecar formats. */
  async signBatchDetachedStreamV2(
    files: Parameters<MajikSignatureClient["signBatchDetachedStream"]>[0],
    options?: Omit<ClientBatchStreamingOptions, "protocolVersion">,
    source: HistorySource = HistorySources.SYSTEM,
  ): Promise<Awaited<ReturnType<typeof MajikSignatureCore.signBatchDetachedStreamV2>>> {
    const result = await this.signBatchDetachedStream(files, { ...options, protocolVersion: 2 }, source);
    if ("manifest" in result) throw new TypeError("The V2 stream path returned a non-V2 manifest");
    return result as Awaited<ReturnType<typeof MajikSignatureCore.signBatchDetachedStreamV2>>;
  }

  /** Build the authenticated V3 revision-chain hash for versionChainHash. */
  buildRevisionChainHash(input: ClientRevisionChainBuildInputV3) {
    return buildRevisionChainHashV3(input);
  }

  /** Verify a V3 revision chain against caller-supplied trusted signer descriptors. */
  verifyRevisionChain(
    input: ClientRevisionChainVerifyInputV3,
  ): Promise<ClientRevisionChainVerificationV3> {
    return verifyRevisionChainV3(input);
  }

  /** Verify a V3 signing-order attestation against its envelope and trusted issuer. */
  verifySigningOrder(
    input: ClientSigningOrderVerifyInputV3,
  ): Promise<ClientSigningOrderVerificationV3> {
    return verifySigningOrderV3(input);
  }

  /** Create an external chain-anchor request for the exact V3 envelope seal. */
  createChainAnchorRequest(
    input: ClientChainAnchorCreateInputV3,
  ): ClientChainAnchorRequestV3 {
    return createChainAnchorRequestV3(input);
  }

  /** Verify external V3 chain-anchor evidence using the caller's provider. */
  verifyChainAnchor(
    input: ClientChainAnchorVerifyInputV3,
  ): Promise<ClientChainAnchorVerificationV3> {
    return verifyChainAnchorV3(input);
  }

  private _isV2EnvelopeInput(input: EnvelopeInput | EnvelopeInputV2): boolean {
    return (
      input instanceof MajikSignatureEnvelopeV2 ||
      (typeof input === "object" &&
        input !== null &&
        "version" in input &&
        (input as { version?: unknown }).version === 2)
    );
  }

  /**
   * Translate the client's compatibility expectedSigners option into the
   * issuer-authenticated V3 allowlist policy. Explicit policy and the legacy
   * convenience list are mutually exclusive to avoid ambiguous policy merges.
   */
  private _buildV3PolicyOptions(
    policy?: EnvelopePolicyOptionsV3,
    expectedSigners?: readonly (ExpectedSigner | ExpectedSignerV2 | ExpectedSignerV3)[],
  ): EnvelopePolicyOptionsV3 | undefined {
    if (!expectedSigners?.length) return policy;
    if (policy) {
      throw new TypeError("Provide either an explicit V3 policy or expectedSigners, not both");
    }
    return {
      signers: {
        mode: "allowlist",
        allowedSigners: expectedSigners.map((signer) => this._asExpectedSignerV3(signer)),
      },
      algorithms: { mode: "issuer" },
    };
  }

  /** Convert a public signer descriptor to the V3 algorithm-indexed shape. */
  private _asExpectedSignerV3(
    signer: ExpectedSigner | ExpectedSignerV2 | ExpectedSignerV3,
  ): ExpectedSignerV3 {
    if ("keys" in signer) return signer as ExpectedSignerV3;
    return this._asExpectedSignerV2(signer as ExpectedSigner) as ExpectedSignerV3;
  }

  /** Convert either supported signer descriptor into the V2 key-indexed form. */
  private _asExpectedSignerV2(
    signer: ExpectedSigner | ExpectedSignerV2 | ExpectedSignerV3,
  ): ExpectedSignerV2 {
    if ("keys" in signer) return signer;
    return {
      signerId: signer.signerId,
      keys: [
        { id: "classic:ed25519" as KeyId, publicKey: signer.edPublicKey },
        { id: "pq:ml-dsa-87" as KeyId, publicKey: signer.mlDsaPublicKey },
      ],
    };
  }

  /** Convert a V2 signer descriptor into the legacy V1 expected-signer shape. */
  private _asLegacyExpectedSigner(
    signer: ExpectedSigner | ExpectedSignerV2,
  ): ExpectedSigner {
    if (!("keys" in signer)) return signer;
    const ed = signer.keys.find((entry) => entry.id === "classic:ed25519");
    const mlDsa = signer.keys.find((entry) => entry.id === "pq:ml-dsa-87");
    if (!ed || !mlDsa) {
      throw new TypeError("V1 signer descriptors require Ed25519 and ML-DSA-87 keys");
    }
    return {
      signerId: signer.signerId,
      edPublicKey: ed.publicKey,
      mlDsaPublicKey: mlDsa.publicKey,
    };
  }

  /**
   * Convert the current contact-card public-key representation into the
   * algorithm-indexed V2 trusted-signer contract. ML-KEM encryption material
   * is intentionally excluded.
   */
  private _legacyPublicKeysToExpectedSigner(
    publicKeys: MajikSignerPublicKeys,
  ): ExpectedSignerV2 {
    return {
      signerId: publicKeys.signerId,
      keys: [
        {
          id: "classic:ed25519" as KeyId,
          publicKey: arrayToBase64(publicKeys.edPublicKey),
        },
        {
          id: "pq:ml-dsa-87" as KeyId,
          publicKey: arrayToBase64(publicKeys.mlDsaPublicKey),
        },
      ],
    };
  }

  /** Convert a V2 trusted signer to the legacy V1 verification-key shape. */
  private _expectedSignerV2ToLegacyPublicKeys(
    signer: ExpectedSignerV2,
  ): MajikSignerPublicKeys {
    const ed = signer.keys.find((entry) => entry.id === "classic:ed25519");
    const mlDsa = signer.keys.find((entry) => entry.id === "pq:ml-dsa-87");
    if (
      !ed ||
      !mlDsa ||
      signer.keys.length !== 2 ||
      signer.keys.some((entry) =>
        entry.id !== "classic:ed25519" && entry.id !== "pq:ml-dsa-87",
      )
    ) {
      throw new TypeError(
        "This V2 signer cannot be projected to the legacy V1 key shape. Use the V2 signer/envelope APIs instead.",
      );
    }
    return {
      signerId: signer.signerId,
      edPublicKey: base64ToUint8Array(ed.publicKey),
      mlDsaPublicKey: base64ToUint8Array(mlDsa.publicKey),
    };
  }

  /** Expose the current V2 signer descriptor without changing the legacy helper. */
  static expectedSignerV2FromKey(
    key: MajikKey,
    algorithms?: readonly KeyId[],
  ): ExpectedSignerV2 {
    return MajikSignatureCore.expectedSignerFromKeyV2(key, algorithms);
  }

  // ── Private: Signer resolution ────────────────────────────────────────────

  /**
   *
   * Callers pass { contactId, publicKeyBase64 } but the old resolver only read
   * { contactID, address }. Result: contactId was silently ignored, the method
   * returned null, and verifyContent/verifyFile/verifyFileDetached/batchVerifyFiles
   * fell back to SELF-REPORTED envelope keys — i.e. "verify against a known
   * contact" wasn't happening. This accepts both spellings.
   *
   * (Assumes publicKeyBase64 is the contact's MajikKeyAddress, as in
   *  getContactByAddress — adjust if not.)
   * @param options - Optional operation-specific settings.
   * @returns The result of the resolve signer public keys operation (`Promise<MajikSignerPublicKeys | null>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  private async _resolveSignerPublicKeys(options?: {
    contactId?: string;
    address?: MajikKeyAddress;
    publicKeyBase64?: string;
    key?: MajikKey;
    expectedSignerId?: string;
  }): Promise<MajikSignerPublicKeys | null> {
    if (!options) return null;

    if (options.key) return MajikSignature.publicKeysFromMajikKey(options.key);
    const contactId = options.contactId;
    const address = options.address ?? options.publicKeyBase64;
    let contact: MajikContact | undefined | null;

    if (contactId) {
      contact = this._contacts.getContact(contactId);
      if (!contact) throw new Error(`No contact found for id "${contactId}"`);

      const own = this._keys.get(contactId);
      if (own?.hasSigningKeys)
        return MajikSignature.publicKeysFromMajikKey(own);
    } else if (address) {
      contact = await this._contacts.getContactByAddress(address);
      if (!contact)
        throw new Error(`No contact found for public key "${address}"`);
    } else {
      return null;
    }

    if (!contact.edPublicKeyBase64 || !contact.mlDsaPublicKeyBase64) {
      throw new Error(
        `Contact "${contact.id}" has no signing public keys. ` +
          `They may need to share an updated contact card.`,
      );
    }

    return {
      signerId: contact.fingerprint,
      edPublicKey: base64ToUint8Array(contact.edPublicKeyBase64),
      mlDsaPublicKey: base64ToUint8Array(contact.mlDsaPublicKeyBase64),
    };
  }

  /**
   * Resolve a MajikFileIdentity from an unlocked account, for stamp
   * encryption/decryption. Requires the account to have ML-KEM keys and
   * to already be unlocked — call ensureIdentityUnlocked() first if needed.
   * @param accountId - Account identifier to use. When omitted, the currently active account is used where supported.
   * @returns The result of the resolve majik file identity operation (`MajikFileIdentity`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  private _resolveMajikFileIdentity(accountId?: string): MajikFileIdentity {
    const id = accountId ?? this.getActiveAccount()?.id;
    if (!id)
      throw new Error("No active account — call setActiveAccount() first");

    const key = this._keys.get(id);
    if (!key) throw new Error(`Account not found in keystore: "${id}"`);
    if (key.isLocked) {
      throw new Error(
        `Account "${id}" is locked. Call unlockAccount() before using stamps.`,
      );
    }

    const mlKemSecretKey = this._keys.getMlKemSecretKey(id);
    if (!mlKemSecretKey) {
      throw new Error(
        `Account "${id}" has no ML-KEM keys. Re-import via ` +
          `importAccountFromMnemonicBackup() to enable stamp encryption.`,
      );
    }

    return {
      publicKey: key.publicKeyBase64,
      fingerprint: key.fingerprint,
      mlKemPublicKey: key.mlKemPublicKey,
      mlKemSecretKey,
    };
  }

  /**
   * One place for unlock -> signing-keys check -> one-time-unlock relock.
   * New methods use this; you can migrate sign()/signFile()/seal() onto it later
   * to delete the copy-pasted boilerplate.
   * @param accountId - Account identifier to use. When omitted, the currently active account is used where supported.
   * @param context - Value used by the _with signing key operation.
   * @param fn - Value used by the _with signing key operation.
   * @returns The result of the with signing key operation (`Promise<T>`).
   * @throws {Error} When validation fails, required local data is unavailable, or the underlying operation cannot be completed.
   */
  private async _withSigningKey<T>(
    accountId: string | undefined,
    context: string,
    fn: (key: MajikKey) => Promise<T>,
  ): Promise<T> {
    const id = accountId ?? this.getActiveAccount()?.id;
    if (!id)
      throw new Error("No active account — call setActiveAccount() first");

    let key: MajikKey | undefined;
    let shouldRelock = false;
    try {
      await this._keys.ensureUnlocked(id);
      key = this._keys.get(id);
      if (!key) throw new Error(`Account not found in keystore: "${id}"`);
      if (!key.hasKeys([KeyId.ED25519, KeyId.ML_DSA_87])) {
        throw new Error(
          `Account "${id}" has no signing keys. ` +
            `Re-import via importAccountFromMnemonicBackup() to enable signing.`,
        );
      }
      shouldRelock =
        this._signingSessionDepth === 0 &&
        !(await this.isOnetimeUnlockEnabled());
      return await fn(key);
    } catch (err) {
      this._emit("error", err, { context });
      throw err;
    } finally {
      if (shouldRelock) key?.lock();
    }
  }

  /**
   * Unlock once, run `fn` (which may call signFile/seal/etc. any number of
   * times), then re-lock once at the end if one-time unlock is disabled.
   */
  async withSigningSession<T>(
    accountId: string | undefined,
    fn: () => Promise<T>,
  ): Promise<T> {
    const id = accountId ?? this.getActiveAccount()?.id;
    if (!id)
      throw new Error("No active account — call setActiveAccount() first");

    await this._keys.ensureUnlocked(id);
    this._signingSessionDepth++;
    try {
      return await fn();
    } finally {
      this._signingSessionDepth = Math.max(0, this._signingSessionDepth - 1);
      if (this._signingSessionDepth === 0) {
        try {
          if (!(await this.isOnetimeUnlockEnabled())) {
            this._keys.get(id)?.lock();
          }
        } catch (err) {
          // Fail closed: if we can't read the preference, lock anyway.
          this._keys.get(id)?.lock();
          console.warn("withSigningSession: relock check failed", err);
        }
      }
    }
  }

  /**
   * Whether at least one managed signing session is currently active.
   *
   * This reports the client's signing-session scope; it is not a guarantee
   * that a particular account is unlocked outside that scope.
   */
  get isSigningSessionActive(): boolean {
    return this._signingSessionDepth > 0;
  }

  /**
   * Clear the managed signing-session depth during explicit recovery or teardown.
   *
   * This does not delete key material or change the one-time-unlock preference.
   */
  forceEndSigningSession(): void {
    this._signingSessionDepth = 0;
    return;
  }

  /**
   * Computes a SHA-256 digest and encodes it as base64.
   * @param bytes - Value used by the _sha256 base64 operation.
   * @returns The result of the sha256 base64 operation (`Promise<string>`).
   */
  private async _sha256Base64(bytes: Uint8Array): Promise<string> {
    const digest = new Uint8Array(
      await crypto.subtle.digest("SHA-256", bytes as BufferSource),
    );
    let bin = "";
    for (let i = 0; i < digest.length; i++)
      bin += String.fromCharCode(digest[i]);
    return btoa(bin);
  }

  /**
   *  Same normalization MajikSignatureMap uses internally (it isn't exported).
   * @param path - Map or storage path used for normalization or lookup.
   * @returns The result of the normalize map path operation (`string`).
   */
  private _normalizeMapPath(path: string): string {
    return path
      .replace(/\\/g, "/")
      .trim()
      .replace(/^[a-zA-Z]:/, "")
      .replace(/^\/+/, "");
  }

  /**
   * Records history for a signature-order verification operation.
   * @param digest - Content digest used as the stable history reference for the operation.
   * @param valid - Whether the associated verification succeeded.
   * @param detached - Whether the operation targets a detached envelope.
   * @param source - History source recorded for the operation.
   * @returns Completes when the operation has finished.
   */
  private _recordOrderHistory(
    digest: string,
    valid: boolean,
    detached: boolean,
    source: HistorySource,
  ): void {
    this._recordHistory(this.getActiveAccountKey()?.fingerprint, {
      reference_id: digest,
      historyType: HistoryTypes.VERIFY,
      status: valid ? HistoryStatuses.SUCCESS : HistoryStatuses.FAILED,
      source,
      operation: { digest, detached, sealed: false, tsa: false },
      valid,
    }).catch((err) => console.warn(err));
  }

  // ==========================================================================
  // ── Backup App Data ───────────────────────────────────────────────────────
  // ==========================================================================

  /**
   * Creates a portable, integrity-protected backup of the contact directory.
   * @returns The result of the backup contacts operation (`Promise<Blob>`).
   */
  async backupContacts(): Promise<Blob> {
    const managerJSON = await this._contacts.toJSON();
    const cj = MajikCompressedJSON.create<MajikContactManagerJSON>(managerJSON);
    const payload = cj.toBinary();
    const stamped = prependMagic(
      MAJIK_SIGNATURE_BACKUP_MAGIC.contacts,
      payload,
    );
    return new Blob([stamped as BlobPart], {
      type: "application/octet-stream",
    });
  }

  /**
   * Creates a portable, integrity-protected backup of stored signature stamps.
   * @returns The result of the backup stamps operation (`Promise<Blob>`).
   */
  async backupStamps(): Promise<Blob> {
    const stampsJSON = await this._stamps.toJSON();
    const cj =
      MajikCompressedJSON.create<MajikSignatureStampJSON[]>(stampsJSON);
    const payload = cj.toBinary();
    const stamped = prependMagic(MAJIK_SIGNATURE_BACKUP_MAGIC.stamps, payload);
    return new Blob([stamped as BlobPart], {
      type: "application/octet-stream",
    });
  }

  /**
   * Validates and parses the internal stamp backup payload.
   * @param input - Serialized input to parse or inspect.
   * @returns The result of the parse stamps backup operation (`Promise<MajikSignatureStampJSON[]>`).
   */
  private async _parseStampsBackup(
    input: Blob | ArrayBufferLike | ArrayBufferView,
  ): Promise<MajikSignatureStampJSON[]> {
    const payload = await readBackupBlob(
      input,
      MAJIK_SIGNATURE_BACKUP_MAGIC.stamps,
      "stamps",
    );
    const cj =
      await MajikCompressedJSON.fromMJKCJSON<MajikSignatureStampJSON[]>(
        payload,
      );
    return cj.payload;
  }

  /**
   * Validates and reads a stamp backup without restoring it.
   * @param input - Serialized input to parse or inspect.
   * @returns The result of the read stamps backup operation (`Promise<MajikSignatureStampJSON[]>`).
   */
  async readStampsBackup(
    input: Blob | ArrayBufferLike | ArrayBufferView,
  ): Promise<MajikSignatureStampJSON[]> {
    return this._parseStampsBackup(input);
  }

  /**
   * Creates a portable backup containing contacts, stamps, and applicable application state.
   * @returns The result of the backup app data operation (`Promise<Blob>`).
   */
  async backupAppData(): Promise<Blob> {
    const contactsJSON = await this._contacts.toJSON();
    const stampsJSON = await this._stamps.toJSON();
    const userPref = await this.getUserAppPreferences();

    const backupJSON: AppBackUpData = {
      contacts: contactsJSON,
      stamps: stampsJSON,
      preferences: userPref ?? undefined,
    };

    const cj = MajikCompressedJSON.create<AppBackUpData>(backupJSON);
    const payload = cj.toBinary();
    const stamped = prependMagic(MAJIK_SIGNATURE_BACKUP_MAGIC.appData, payload);
    return new Blob([stamped as BlobPart], {
      type: "application/octet-stream",
    });
  }

  // ==========================================================================
  // ── Restore App Data ──────────────────────────────────────────────────────
  // ==========================================================================

  /**
   * Validates and parses the internal contact backup payload.
   * @param input - Serialized input to parse or inspect.
   * @returns The result of the parse contacts backup operation (`Promise<ContactManagerSnapshot>`).
   */
  private async _parseContactsBackup(
    input: Blob | ArrayBufferLike | ArrayBufferView,
  ): Promise<ContactManagerSnapshot> {
    const payload = await readBackupBlob(
      input,
      MAJIK_SIGNATURE_BACKUP_MAGIC.contacts,
      "contacts",
    );
    const cj =
      await MajikCompressedJSON.fromMJKCJSON<MajikContactManagerJSON>(payload);

    const managerJSON = cj.payload;

    const tempManager = await MajikContactManager.fromJSON(managerJSON);

    const contacts = tempManager.listContacts(false);
    const groups = tempManager.listGroups(false);

    return { managerJSON, contacts, groups };
  }

  /**
   * Restores stamps from a validated stamp backup.
   * @param input - Serialized input to parse or inspect.
   * @returns The result of the restore stamps operation (`Promise<{ restored: number }>`).
   */
  async restoreStamps(
    input: Blob | ArrayBufferLike | ArrayBufferView,
  ): Promise<{ restored: number }> {
    const stampsJSON = await this._parseStampsBackup(input);
    await Promise.all(
      stampsJSON.map((json) =>
        this._stamps.save(MajikSignatureStamp.fromJSON(json)),
      ),
    );
    return { restored: stampsJSON.length };
  }

  /**
   * Restores contacts (and optionally groups) from a contacts backup blob.
   * @param input - Serialized input to parse or inspect.
   * @param options - Optional operation-specific settings.
   * @returns The result of the restore contacts operation (`Promise<{ contacts: number; groups: number }>`).
   */
  async restoreContacts(
    input: Blob | ArrayBufferLike | ArrayBufferView,
    options: {
      overwriteContacts?: boolean;
      includeGroups?: boolean;
    } = {},
  ): Promise<{ contacts: number; groups: number }> {
    const { overwriteContacts = true, includeGroups = true } = options;

    const { contacts, groups } = await this._parseContactsBackup(input);

    let contactCount = 0;
    for (const contact of contacts) {
      const exists = !!this._contacts.getContact(contact.id);
      if (exists && !overwriteContacts) continue;
      await this.addContact(contact);
      contactCount++;
    }

    let groupCount = 0;
    if (includeGroups) {
      for (const group of groups) {
        if (group.isSystem) continue;

        if (!this._contacts.hasGroup(group.id)) {
          await this._contacts.addGroup(group);
        } else {
          for (const memberId of group.listMemberIds()) {
            if (this._contacts.hasContact(memberId)) {
              await this._contacts.addContactToGroupIfAbsent(
                group.id,
                memberId,
              );
            }
          }
        }
        groupCount++;
      }
    }

    return { contacts: contactCount, groups: groupCount };
  }

  /**
   * Validates and reads a contact backup without restoring it.
   * @param input - Serialized input to parse or inspect.
   * @returns The result of the read contacts backup operation (`Promise<ContactManagerSnapshot>`).
   */
  async readContactsBackup(
    input: Blob | ArrayBufferLike | ArrayBufferView,
  ): Promise<ContactManagerSnapshot> {
    return this._parseContactsBackup(input);
  }

  /**
   * Restores all data from a full backup blob produced by `backupAppData()`.
   * @param blob - Backup or file Blob containing the serialized data.
   * @returns The result of the restore app data operation (`Promise<{ contacts: number; groups: number; }>`).
   */
  async restoreAppData(blob: Blob): Promise<{
    contacts: number;
    groups: number;
    stamps: number;
  }> {
    const payload = await readBackupBlob(
      blob,
      MAJIK_SIGNATURE_BACKUP_MAGIC.appData,
      "app data",
    );
    const cj = await MajikCompressedJSON.fromMJKCJSON<AppBackUpData>(payload);
    const data = cj.payload;

    const tempManager = await MajikContactManager.fromJSON(data.contacts);
    const contacts = tempManager.listContacts(false);
    const groups = tempManager.listGroups(false);

    for (const contact of contacts) {
      await this._contacts.addContact(contact);
    }

    for (const group of groups) {
      if (group.isSystem) continue;
      if (!this._contacts.hasGroup(group.id)) {
        await this._contacts.addGroup(group);
      } else {
        for (const memberId of group.listMemberIds()) {
          if (this._contacts.hasContact(memberId)) {
            await this._contacts.addContactToGroupIfAbsent(group.id, memberId);
          }
        }
      }
    }

    await Promise.all(
      (data.stamps ?? []).map((json) => {
        const stamp = MajikSignatureStamp.fromJSON(json);
        return this._stamps.save(stamp);
      }),
    );

    if (data.preferences) {
      await this.setUserAppPreferences(data.preferences);
    }

    this._recordActivity(this.getActiveAccountKey()?.fingerprint, {
      reference_id: "app-data-restore",
      action: AuditActions.RESTORE_APP_DATA, // ⚠️
      metadata: {
        contactsRestored: contacts.length,
        groupsRestored: groups.filter((g) => !g.isSystem).length,
        stampsRestored: (data.stamps ?? []).length,
      },
    });

    return {
      contacts: contacts.length,
      groups: groups.filter((g) => !g.isSystem).length,
      stamps: data.stamps?.length ?? 0,
    };
  }

  /**
   * Probes the first bytes of a blob and returns which backup type it is,
   * without fully parsing it.
   * @param blob - Backup or file Blob containing the serialized data.
   * @returns The result of the probe backup type operation (`Promise<"stamps" | "contacts" | "appData" | "unknown">`).
   */
  static async probeBackupType(
    blob: Blob,
  ): Promise<"stamps" | "contacts" | "appData" | "unknown"> {
    const header = new Uint8Array(
      await blob.slice(0, MAJIK_SIGNATURE_BACKUP_MAGIC_SIZE).arrayBuffer(),
    );

    for (const [type, magic] of Object.entries(
      MAJIK_SIGNATURE_BACKUP_MAGIC,
    ) as [keyof typeof MAJIK_SIGNATURE_BACKUP_MAGIC, Uint8Array][]) {
      if (magic.every((byte, i) => header[i] === byte)) return type;
    }

    return "unknown";
  }

  /**
   * Validates and parses the internal application backup payload.
   * @param input - Serialized input to parse or inspect.
   * @returns The result of the parse app data backup operation (`Promise<AppDataSnapshot>`).
   */
  private async _parseAppDataBackup(
    input: Blob | ArrayBufferLike | ArrayBufferView,
  ): Promise<AppDataSnapshot> {
    const payload = await readBackupBlob(
      input,
      MAJIK_SIGNATURE_BACKUP_MAGIC.appData,
      "app data",
    );
    const cj = await MajikCompressedJSON.fromMJKCJSON<AppBackUpData>(payload);
    const data = cj.payload;

    const tempManager = await MajikContactManager.fromJSON(data.contacts);
    const contacts = tempManager.listContacts(false);
    const groups = tempManager.listGroups(false);

    return {
      contacts,
      groups,
      stamps: data.stamps ?? [],
      preferences: data.preferences ?? null,
      _contactsManagerJSON: data.contacts,
    };
  }

  /**
   * Validates and reads an application backup without restoring it.
   * @param input - Serialized input to parse or inspect.
   * @returns The result of the read app data backup operation (`Promise<AppDataSnapshot>`).
   */
  async readAppDataBackup(
    input: Blob | ArrayBufferLike | ArrayBufferView,
  ): Promise<AppDataSnapshot> {
    return this._parseAppDataBackup(input);
  }

  /**
   * Restores selected sections from an app data backup snapshot.
   * @param snapshot - Parsed application snapshot containing restorable contacts, groups, stamps, and preferences.
   * @param options - Optional operation-specific settings.
   * @returns The result of the restore app data selective operation (`Promise<{ contacts: number; groups: number; preferences: boolean; }>`).
   */
  async restoreAppDataSelective(
    snapshot: AppDataSnapshot,
    options: {
      stamps?: boolean;
      contacts?: boolean;
      groups?: boolean;
      preferences?: boolean;
      overwriteContacts?: boolean;
    } = {},
  ): Promise<{
    contacts: number;
    groups: number;
    stamps: number;
    preferences: boolean;
  }> {
    const {
      stamps: doStamps = true,
      contacts: doContacts = true,
      groups: doGroups = true,
      preferences: doPreferences = true,
      overwriteContacts = true,
    } = options;

    let stampCount = 0;
    let contactCount = 0;
    let groupCount = 0;
    let defaultsRestored = false;
    let preferencesRestored = false;

    if (doContacts) {
      for (const contact of snapshot.contacts) {
        const exists = !!this._contacts.getContact(contact.id);
        if (exists && !overwriteContacts) continue;
        await this.addContact(contact);
        contactCount++;
      }
    }

    if (doGroups) {
      for (const group of snapshot.groups) {
        if (group.isSystem) continue;
        if (!this._contacts.hasGroup(group.id)) {
          await this.addGroup(group);
        } else {
          for (const memberId of group.listMemberIds()) {
            if (this._contacts.hasContact(memberId)) {
              await this._contacts.addContactToGroupIfAbsent(
                group.id,
                memberId,
              );
            }
          }
        }
        groupCount++;
      }
    }

    if (doStamps) {
      await Promise.all(
        snapshot.stamps.map((json) =>
          this._stamps.save(MajikSignatureStamp.fromJSON(json)),
        ),
      );
      stampCount = snapshot.stamps.length;
    }

    if (doPreferences && snapshot.preferences) {
      await this.setUserAppPreferences(snapshot.preferences);
      preferencesRestored = true;
    }
    const restoredData = {
      stamps: stampCount,
      contacts: contactCount,
      groups: groupCount,
      defaults: defaultsRestored,
      preferences: preferencesRestored,
    };

    this._emit("restore-backup", restoredData);

    return restoredData;
  }
}
