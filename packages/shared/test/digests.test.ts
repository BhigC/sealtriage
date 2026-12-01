import { describe, it, expect } from "vitest";
import { encodePacked, keccak256 } from "viem";
import {
  computeReportHash,
  computeClaimDigest,
  computePolicyDigest,
  computeScopeDigest,
  computeUnpauseDigest,
  computeCiphertextHash,
  VulnerabilityClass,
} from "../src";

describe("digests", () => {
  const baseReport = {
    version: "1" as const,
    targetContract: "0x1111111111111111111111111111111111111111" as const,
    vulnClass: VulnerabilityClass.MISSING_PQC_PRECOMPILE,
    title: "Missing 0x0A01 guard",
    description: "ownerWithdraw uses ECDSA only",
    expectedPqcCheck: "0x0A01",
    researcherAddress: "0x2222222222222222222222222222222222222222" as const,
    researcherQorAddress: "qor1testresearcher",
    timestamp: 1796133600,
    nonce: "nonce-1",
  };

  it("produces deterministic reportHash independent of object key order", () => {
    const reordered = {
      nonce: baseReport.nonce,
      timestamp: baseReport.timestamp,
      researcherQorAddress: baseReport.researcherQorAddress,
      researcherAddress: baseReport.researcherAddress,
      expectedPqcCheck: baseReport.expectedPqcCheck,
      description: baseReport.description,
      title: baseReport.title,
      vulnClass: baseReport.vulnClass,
      targetContract: baseReport.targetContract,
      version: baseReport.version,
    };
    expect(computeReportHash(baseReport)).toBe(computeReportHash(reordered));
    expect(computeReportHash(baseReport)).toMatch(/^0x[0-9a-f]{64}$/);
  });

  it("changes reportHash when report content changes", () => {
    const modified = { ...baseReport, nonce: "nonce-2" };
    expect(computeReportHash(baseReport)).not.toBe(computeReportHash(modified));
  });

  it("domain-separates claimDigest across chainId, vaultAddress, and vulnClass", () => {
    const reportHash = ("0x" + "aa".repeat(32)) as `0x${string}`;
    const d1 = computeClaimDigest({
      chainId: 9800n,
      vaultAddress: "0x3333333333333333333333333333333333333333",
      reportHash,
      researcher: "0x2222222222222222222222222222222222222222",
      targetContract: "0x1111111111111111111111111111111111111111",
      vulnClass: VulnerabilityClass.MISSING_PQC_PRECOMPILE,
    });
    const d2 = computeClaimDigest({
      chainId: 9800n,
      vaultAddress: "0x3333333333333333333333333333333333333333",
      reportHash,
      researcher: "0x2222222222222222222222222222222222222222",
      targetContract: "0x1111111111111111111111111111111111111111",
      vulnClass: VulnerabilityClass.UNREGISTERED_ADMIN_PQC_KEY,
    });
    const dOtherChain = computeClaimDigest({
      chainId: 31337n,
      vaultAddress: "0x3333333333333333333333333333333333333333",
      reportHash,
      researcher: "0x2222222222222222222222222222222222222222",
      targetContract: "0x1111111111111111111111111111111111111111",
      vulnClass: VulnerabilityClass.MISSING_PQC_PRECOMPILE,
    });
    const dOtherVault = computeClaimDigest({
      chainId: 9800n,
      vaultAddress: "0x4444444444444444444444444444444444444444",
      reportHash,
      researcher: "0x2222222222222222222222222222222222222222",
      targetContract: "0x1111111111111111111111111111111111111111",
      vulnClass: VulnerabilityClass.MISSING_PQC_PRECOMPILE,
    });

    expect(d1).not.toBe(d2);
    expect(d1).not.toBe(dOtherChain);
    expect(d1).not.toBe(dOtherVault);

    const expectedSolidity = keccak256(
      encodePacked(
        ["string", "uint256", "address", "bytes32", "address", "address", "uint8"],
        [
          "SEALTRIAGE_CLAIM_V1",
          9800n,
          "0x3333333333333333333333333333333333333333",
          reportHash,
          "0x2222222222222222222222222222222222222222",
          "0x1111111111111111111111111111111111111111",
          VulnerabilityClass.MISSING_PQC_PRECOMPILE,
        ],
      ),
    );
    expect(d1).toBe(expectedSolidity);
  });

  it("domain-separates policyDigest by nonce and matches Solidity packing", () => {
    const tierCaps: [bigint, bigint, bigint, bigint] = [
      10n ** 17n,
      3n * 10n ** 17n,
      7n * 10n ** 17n,
      10n ** 18n,
    ];
    const p1 = computePolicyDigest({
      chainId: 9800n,
      vaultAddress: "0x3333333333333333333333333333333333333333",
      newAgent: "0x4444444444444444444444444444444444444444",
      newDailyCap: 3n * 10n ** 18n,
      newTierCaps: tierCaps,
      nonce: 0n,
    });
    const p2 = computePolicyDigest({
      chainId: 9800n,
      vaultAddress: "0x3333333333333333333333333333333333333333",
      newAgent: "0x4444444444444444444444444444444444444444",
      newDailyCap: 3n * 10n ** 18n,
      newTierCaps: tierCaps,
      nonce: 1n,
    });
    expect(p1).not.toBe(p2);

    const expectedSolidity = keccak256(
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
          "SEALTRIAGE_POLICY_V1",
          9800n,
          "0x3333333333333333333333333333333333333333",
          "0x4444444444444444444444444444444444444444",
          3n * 10n ** 18n,
          tierCaps[0],
          tierCaps[1],
          tierCaps[2],
          tierCaps[3],
          0n,
        ],
      ),
    );
    expect(p1).toBe(expectedSolidity);
  });

  it("domain-separates scopeDigest and matches Solidity packing", () => {
    const sAllow = computeScopeDigest({
      chainId: 9800n,
      vaultAddress: "0x3333333333333333333333333333333333333333",
      target: "0x1111111111111111111111111111111111111111",
      allowed: true,
      nonce: 2n,
    });
    const sDeny = computeScopeDigest({
      chainId: 9800n,
      vaultAddress: "0x3333333333333333333333333333333333333333",
      target: "0x1111111111111111111111111111111111111111",
      allowed: false,
      nonce: 2n,
    });
    const sNextNonce = computeScopeDigest({
      chainId: 9800n,
      vaultAddress: "0x3333333333333333333333333333333333333333",
      target: "0x1111111111111111111111111111111111111111",
      allowed: true,
      nonce: 3n,
    });
    expect(sAllow).not.toBe(sDeny);
    expect(sAllow).not.toBe(sNextNonce);

    const expectedSolidity = keccak256(
      encodePacked(
        ["string", "uint256", "address", "address", "bool", "uint256"],
        [
          "SEALTRIAGE_SCOPE_V1",
          9800n,
          "0x3333333333333333333333333333333333333333",
          "0x1111111111111111111111111111111111111111",
          true,
          2n,
        ],
      ),
    );
    expect(sAllow).toBe(expectedSolidity);
  });

  it("domain-separates unpauseDigest and matches Solidity packing", () => {
    const u1 = computeUnpauseDigest({
      chainId: 9800n,
      vaultAddress: "0x3333333333333333333333333333333333333333",
      nonce: 5n,
    });
    const u2 = computeUnpauseDigest({
      chainId: 9800n,
      vaultAddress: "0x3333333333333333333333333333333333333333",
      nonce: 6n,
    });
    expect(u1).not.toBe(u2);

    const expectedSolidity = keccak256(
      encodePacked(
        ["string", "uint256", "address", "uint256"],
        [
          "SEALTRIAGE_UNPAUSE_V1",
          9800n,
          "0x3333333333333333333333333333333333333333",
          5n,
        ],
      ),
    );
    expect(u1).toBe(expectedSolidity);
  });

  it("computes deterministic keccak256 ciphertextHash", () => {
    const h1 = computeCiphertextHash("0xdeadbeef");
    const h2 = computeCiphertextHash("0xdeadbeef");
    const h3 = computeCiphertextHash("0xdeadbeee");
    expect(h1).toBe(h2);
    expect(h1).not.toBe(h3);
    expect(h1).toBe(keccak256("0xdeadbeef"));
  });
});
