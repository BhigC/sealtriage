import { describe, it, expect } from "vitest";
import { getAddress } from "viem";
import {
  generateMlDsaKeypair,
  generateMlKemKeypair,
  sealAndSignReport,
  unsealAndVerifyReport,
  computeCiphertextHash,
  VulnerabilityClass,
} from "../src";

describe("Sign-then-Encrypt QoreSign + QoreSeal", () => {
  it("generates FIPS-204 ML-DSA-87 and FIPS-203 ML-KEM-1024 keypairs with exact sizes", async () => {
    const dsa = await generateMlDsaKeypair();
    const kem = await generateMlKemKeypair();

    expect(dsa.publicKey).toBeInstanceOf(Uint8Array);
    expect(dsa.secretKey).toBeInstanceOf(Uint8Array);
    expect(dsa.publicKey.length).toBe(2592);
    expect(dsa.secretKey.length).toBe(4896);

    expect(kem.publicKey).toBeInstanceOf(Uint8Array);
    expect(kem.secretKey).toBeInstanceOf(Uint8Array);
    expect(kem.publicKey.length).toBe(1568);
    expect(kem.secretKey.length).toBe(3168);
  });

  it("seals report + ML-DSA-87 sig inside ML-KEM-1024 ciphertext without plaintext leakage and verifies on unseal", async () => {
    const researcher = await generateMlDsaKeypair();
    const programKem = await generateMlKemKeypair();
    const report = {
      version: "1" as const,
      targetContract: "0x1111111111111111111111111111111111111111" as const,
      vulnClass: VulnerabilityClass.MISSING_PQC_PRECOMPILE,
      title: "Secret zero-day in VulnerableDemoVault",
      description: "UNIQUE_SECRET_POC_STRING_9941",
      expectedPqcCheck: "0x0A01",
      researcherAddress: "0x2222222222222222222222222222222222222222" as const,
      researcherQorAddress: "qor1researcher",
      timestamp: 1796133600,
      nonce: "n-1",
    };

    const { envelope, reportHash, claimDigest } = await sealAndSignReport({
      report,
      chainId: 9800n,
      vaultAddress: "0x3333333333333333333333333333333333333333",
      researcherMlDsaSecretKey: researcher.secretKey,
      programKemPublicKey: programKem.publicKey,
      recipientKemKeyId: "program-kem-1",
    });

    expect(envelope.version).toBe("1");
    expect(envelope.recipientKemKeyId).toBe("program-kem-1");
    expect(envelope.ciphertextHash).toBe(computeCiphertextHash(envelope.ciphertextHex));

    const ciphertextUtf8 = Buffer.from(envelope.ciphertextHex.slice(2), "hex").toString("utf8");
    expect(ciphertextUtf8).not.toContain("UNIQUE_SECRET_POC_STRING_9941");
    expect(ciphertextUtf8).not.toContain("qor1researcher");

    const unsealed = await unsealAndVerifyReport({
      envelope,
      chainId: 9800n,
      vaultAddress: "0x3333333333333333333333333333333333333333",
      programKemSecretKey: programKem.secretKey,
      expectedResearcherMlDsaPubkey: researcher.publicKey,
    });

    expect(unsealed.signatureValid).toBe(true);
    expect(unsealed.reportHash).toBe(reportHash);
    expect(unsealed.claimDigest).toBe(claimDigest);
    expect(unsealed.researcherMlDsaSig).toBeInstanceOf(Uint8Array);
    expect(unsealed.researcherMlDsaSig.length).toBe(4627);
    expect(unsealed.report.description).toBe("UNIQUE_SECRET_POC_STRING_9941");
  });

  it("rejects verification when unsealed with a different researcher ML-DSA-87 public key", async () => {
    const researcher = await generateMlDsaKeypair();
    const imposter = await generateMlDsaKeypair();
    const programKem = await generateMlKemKeypair();

    const { envelope } = await sealAndSignReport({
      report: {
        version: "1",
        targetContract: "0x1111111111111111111111111111111111111111",
        vulnClass: VulnerabilityClass.MISSING_PQC_PRECOMPILE,
        title: "t",
        description: "d",
        expectedPqcCheck: "0x0A01",
        researcherAddress: "0x2222222222222222222222222222222222222222",
        researcherQorAddress: "qor1r",
        timestamp: 1,
        nonce: "n-2",
      },
      chainId: 9800n,
      vaultAddress: "0x3333333333333333333333333333333333333333",
      researcherMlDsaSecretKey: researcher.secretKey,
      programKemPublicKey: programKem.publicKey,
      recipientKemKeyId: "program-kem-1",
    });

    const unsealed = await unsealAndVerifyReport({
      envelope,
      chainId: 9800n,
      vaultAddress: "0x3333333333333333333333333333333333333333",
      programKemSecretKey: programKem.secretKey,
      expectedResearcherMlDsaPubkey: imposter.publicKey,
    });

    expect(unsealed.signatureValid).toBe(false);
  });

  it("throws when unsealed with a different program ML-KEM-1024 secret key or mismatched ciphertextHash", async () => {
    const researcher = await generateMlDsaKeypair();
    const programKem = await generateMlKemKeypair();
    const wrongKem = await generateMlKemKeypair();

    const { envelope } = await sealAndSignReport({
      report: {
        version: "1",
        targetContract: "0x1111111111111111111111111111111111111111",
        vulnClass: VulnerabilityClass.UNREGISTERED_ADMIN_PQC_KEY,
        title: "Admin lacks PQC key",
        description: "0x0A02 returns registered=false",
        expectedPqcCheck: "0x0A02",
        researcherAddress: "0x2222222222222222222222222222222222222222",
        researcherQorAddress: "qor1r",
        timestamp: 2,
        nonce: "n-3",
      },
      chainId: 9800n,
      vaultAddress: getAddress("0xabcdef1234567890abcdef1234567890abcdef12"),
      researcherMlDsaSecretKey: researcher.secretKey,
      programKemPublicKey: programKem.publicKey,
      recipientKemKeyId: "program-kem-1",
    });

    await expect(
      unsealAndVerifyReport({
        envelope,
        chainId: 9800n,
        vaultAddress: "0xabcdef1234567890abcdef1234567890abcdef12",
        programKemSecretKey: wrongKem.secretKey,
        expectedResearcherMlDsaPubkey: researcher.publicKey,
      }),
    ).rejects.toThrow();

    await expect(
      unsealAndVerifyReport({
        envelope: {
          ...envelope,
          ciphertextHash: ("0x" + "00".repeat(32)) as `0x${string}`,
        },
        chainId: 9800n,
        vaultAddress: "0xabcdef1234567890abcdef1234567890abcdef12",
        programKemSecretKey: programKem.secretKey,
        expectedResearcherMlDsaPubkey: researcher.publicKey,
      }),
    ).rejects.toThrow();

    // Wrong chainId or wrong vaultAddress fails AAD/KDF authentication
    await expect(
      unsealAndVerifyReport({
        envelope,
        chainId: 9801n,
        vaultAddress: "0xabcdef1234567890abcdef1234567890abcdef12",
        programKemSecretKey: programKem.secretKey,
        expectedResearcherMlDsaPubkey: researcher.publicKey,
      }),
    ).rejects.toThrow();

    await expect(
      unsealAndVerifyReport({
        envelope,
        chainId: 9800n,
        vaultAddress: "0x9999999999999999999999999999999999999999",
        programKemSecretKey: programKem.secretKey,
        expectedResearcherMlDsaPubkey: researcher.publicKey,
      }),
    ).rejects.toThrow();

    // Case-normalized same vaultAddress succeeds
    const ok = await unsealAndVerifyReport({
      envelope,
      chainId: 9800n,
      vaultAddress: "0xabcdef1234567890abcdef1234567890abcdef12",
      programKemSecretKey: programKem.secretKey,
      expectedResearcherMlDsaPubkey: researcher.publicKey,
    });
    expect(ok.signatureValid).toBe(true);
  });
});
