/**
 * Client-facing adapters for authenticated V3 evidence capabilities.
 *
 * All hashing, signature verification, revision-link validation, and
 * chain-anchor evidence checks remain implemented by the core SDK. These
 * helpers provide a stable client entry point without introducing a separate
 * protocol implementation.
 */
import { MajikSignatureProtocolImplementationV3 } from "@majikah/majik-signature";

/**
 * Pin the capability type to the core package's exported V3 implementation
 * contract. This keeps generated declarations portable and avoids leaking
 * private protocol module paths into this package's public .d.ts files.
 */
type V3Capabilities = typeof MajikSignatureProtocolImplementationV3.capabilities;
const capabilities: V3Capabilities =
  MajikSignatureProtocolImplementationV3.capabilities;

/** Input accepted by the core V3 revision-chain hash builder. */
export type ClientRevisionChainBuildInputV3 =
  Parameters<typeof capabilities.RevisionChain.build>[0];

/** Input accepted by the core V3 revision-chain verifier. */
export type ClientRevisionChainVerifyInputV3 =
  Parameters<typeof capabilities.RevisionChain.verify>[0];

/** Result returned by the core V3 revision-chain verifier. */
export type ClientRevisionChainVerificationV3 =
  Awaited<ReturnType<typeof capabilities.RevisionChain.verify>>;

/** Input accepted by the core V3 signing-order verifier. */
export type ClientSigningOrderVerifyInputV3 =
  Parameters<typeof capabilities.SigningOrder.verify>[0];

/** Result returned by the core V3 signing-order verifier. */
export type ClientSigningOrderVerificationV3 =
  Awaited<ReturnType<typeof capabilities.SigningOrder.verify>>;

/** Input accepted by the core V3 chain-anchor request builder. */
export type ClientChainAnchorCreateInputV3 =
  Parameters<typeof capabilities.ChainAnchor.createRequest>[0];

/** Chain-anchor request produced by the core V3 builder. */
export type ClientChainAnchorRequestV3 =
  ReturnType<typeof capabilities.ChainAnchor.createRequest>;

/** Input accepted by the core V3 chain-anchor verifier. */
export type ClientChainAnchorVerifyInputV3 =
  Parameters<typeof capabilities.ChainAnchor.verify>[0];

/** Result returned by the core V3 chain-anchor verifier. */
export type ClientChainAnchorVerificationV3 =
  Awaited<ReturnType<typeof capabilities.ChainAnchor.verify>>;

/**
 * Build the authenticated V3 revision-chain hash to commit into a revision
 * signature's `versionChainHash`.
 */
export function buildRevisionChainHashV3(
  input: ClientRevisionChainBuildInputV3,
) {
  return capabilities.RevisionChain.build(input);
}

/**
 * Verify the V3 revision sequence, predecessor links, signer commitments,
 * and trusted signatures using caller-supplied expected signer descriptors.
 */
export function verifyRevisionChainV3(
  input: ClientRevisionChainVerifyInputV3,
): Promise<ClientRevisionChainVerificationV3> {
  return capabilities.RevisionChain.verify(input);
}

/**
 * Verify a separate V3 signing-order attestation against its V3 envelope and
 * trusted issuer. Array order alone is not treated as authenticated evidence.
 */
export function verifySigningOrderV3(
  input: ClientSigningOrderVerifyInputV3,
): Promise<ClientSigningOrderVerificationV3> {
  return capabilities.SigningOrder.verify(input);
}

/**
 * Create a V3 external chain-anchor request for an authenticated envelope seal.
 * This prepares a request only; it does not submit a transaction or perform
 * implicit RPC calls.
 */
export function createChainAnchorRequestV3(
  input: ClientChainAnchorCreateInputV3,
): ClientChainAnchorRequestV3 {
  return capabilities.ChainAnchor.createRequest(input);
}

/**
 * Verify supplied external chain-anchor evidence through an explicit,
 * caller-controlled provider adapter.
 */
export function verifyChainAnchorV3(
  input: ClientChainAnchorVerifyInputV3,
): Promise<ClientChainAnchorVerificationV3> {
  return capabilities.ChainAnchor.verify(input);
}
