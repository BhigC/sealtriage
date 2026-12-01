import { encodePacked, keccak256, stringToHex } from "viem";
import { VulnerabilityClass, type VulnerabilityReport } from "./types.js";

export const CLAIM_DIGEST_DOMAIN = "SEALTRIAGE_CLAIM_V1";
export const POLICY_DIGEST_DOMAIN = "SEALTRIAGE_POLICY_V1";
export const SCOPE_DIGEST_DOMAIN = "SEALTRIAGE_SCOPE_V1";
export const UNPAUSE_DIGEST_DOMAIN = "SEALTRIAGE_UNPAUSE_V1";

export interface ClaimDigestParams {
  chainId: bigint;
  vaultAddress: `0x${string}`;
  reportHash: `0x${string}`;
  researcher: `0x${string}`;
  targetContract: `0x${string}`;
  vulnClass: VulnerabilityClass;
}

export interface PolicyDigestParams {
  chainId: bigint;
  vaultAddress: `0x${string}`;
  newAgent: `0x${string}`;
  newDailyCap: bigint;
  newTierCaps: [bigint, bigint, bigint, bigint];
  nonce: bigint;
}

export interface ScopeDigestParams {
  chainId: bigint;
  vaultAddress: `0x${string}`;
  target: `0x${string}`;
  allowed: boolean;
  nonce: bigint;
}

export interface UnpauseDigestParams {
  chainId: bigint;
  vaultAddress: `0x${string}`;
  nonce: bigint;
}

function canonicalize(value: unknown): unknown {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  const input = value as Record<string, unknown>;
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(input).sort()) {
    const entry = input[key];
    if (entry !== undefined) {
      sorted[key] = canonicalize(entry);
    }
  }
  return sorted;
}

/** Computes a deterministic keccak256 hash over canonical key-sorted JSON of a vulnerability report. */
export function computeReportHash(report: VulnerabilityReport): `0x${string}` {
  const canonicalJson = JSON.stringify(canonicalize(report));
  return keccak256(stringToHex(canonicalJson));
}

/** Matches `SealBountyVault` claim digest: `keccak256(abi.encodePacked("SEALTRIAGE_CLAIM_V1", ...))`. */
export function computeClaimDigest(params: ClaimDigestParams): `0x${string}` {
  return keccak256(
    encodePacked(
      ["string", "uint256", "address", "bytes32", "address", "address", "uint8"],
      [
        CLAIM_DIGEST_DOMAIN,
        params.chainId,
        params.vaultAddress,
        params.reportHash,
        params.researcher,
        params.targetContract,
        params.vulnClass,
      ],
    ),
  );
}

/** Matches `SealBountyVault` policy digest: `keccak256(abi.encodePacked("SEALTRIAGE_POLICY_V1", ...))`. */
export function computePolicyDigest(params: PolicyDigestParams): `0x${string}` {
  return keccak256(
    encodePacked(
      [
        "string",
        "uint256",
        "address",
        "address",
        "uint256",
        "uint256",
        "uint256",
        "uint256",
        "uint256",
        "uint256",
      ],
      [
        POLICY_DIGEST_DOMAIN,
        params.chainId,
        params.vaultAddress,
        params.newAgent,
        params.newDailyCap,
        params.newTierCaps[0],
        params.newTierCaps[1],
        params.newTierCaps[2],
        params.newTierCaps[3],
        params.nonce,
      ],
    ),
  );
}

/** Matches `SealBountyVault` target-scope digest: `keccak256(abi.encodePacked("SEALTRIAGE_SCOPE_V1", ...))`. */
export function computeScopeDigest(params: ScopeDigestParams): `0x${string}` {
  return keccak256(
    encodePacked(
      ["string", "uint256", "address", "address", "bool", "uint256"],
      [
        SCOPE_DIGEST_DOMAIN,
        params.chainId,
        params.vaultAddress,
        params.target,
        params.allowed,
        params.nonce,
      ],
    ),
  );
}

/** Matches `SealBountyVault` unpause digest: `keccak256(abi.encodePacked("SEALTRIAGE_UNPAUSE_V1", ...))`. */
export function computeUnpauseDigest(params: UnpauseDigestParams): `0x${string}` {
  return keccak256(
    encodePacked(
      ["string", "uint256", "address", "uint256"],
      [UNPAUSE_DIGEST_DOMAIN, params.chainId, params.vaultAddress, params.nonce],
    ),
  );
}

/** Computes `keccak256` over the hex-encoded sealed envelope bytes. */
export function computeCiphertextHash(ciphertextHex: `0x${string}`): `0x${string}` {
  return keccak256(ciphertextHex);
}
