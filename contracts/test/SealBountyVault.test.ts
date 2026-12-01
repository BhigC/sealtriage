import { expect } from "chai";
import { ethers } from "hardhat";
import { loadFixture, time } from "@nomicfoundation/hardhat-network-helpers";
import {
  computeClaimDigest,
  computePolicyDigest,
  computeReportHash,
  computeScopeDigest,
  computeUnpauseDigest,
  generateMlDsaKeypair,
  generateMlKemKeypair,
  sealAndSignReport,
  unsealAndVerifyReport,
  Severity,
  VulnerabilityClass,
  type VulnerabilityReport,
} from "@sealtriage/shared";

const CANONICAL_PQC_VERIFY = "0x0000000000000000000000000000000000000A01";
const CANONICAL_PQC_KEY_STATUS = "0x0000000000000000000000000000000000000A02";

const ONE_QOR = ethers.parseEther("1");
const DEFAULT_TIER_CAPS: [bigint, bigint, bigint, bigint] = [
  ethers.parseEther("0.1"),
  ethers.parseEther("0.3"),
  ethers.parseEther("0.7"),
  ethers.parseEther("1.0"),
];
const DEFAULT_DAILY_CAP = ethers.parseEther("2.0");

function toHex(bytes: Uint8Array): `0x${string}` {
  return ethers.hexlify(bytes) as `0x${string}`;
}

/**
 * Checks whether compiled EVM runtime bytecode contains a PUSH* of the 20-byte
 * precompile short address (0x0a01 or 0x0a02) followed within `windowOps`
 * opcodes by STATICCALL (0xfa) or CALL (0xf1), properly skipping PUSH immediate data.
 */
function hasPrecompileCall(bytecodeHex: string, shortAddrHex: string): boolean {
  const bytes = ethers.getBytes(bytecodeHex);
  const targetVal = BigInt(shortAddrHex);
  let lastMatchedPushOpIndex = -1000;
  let opIndex = 0;

  for (let pc = 0; pc < bytes.length; pc++) {
    const op = bytes[pc];
    if (op >= 0x60 && op <= 0x7f) {
      const pushLen = op - 0x5f;
      const immSlice = bytes.slice(pc + 1, pc + 1 + pushLen);
      let val = 0n;
      for (const b of immSlice) {
        val = (val << 8n) | BigInt(b);
      }
      if (val === targetVal) {
        lastMatchedPushOpIndex = opIndex;
      }
      pc += pushLen;
    } else if (op === 0xfa || op === 0xf1) {
      if (opIndex - lastMatchedPushOpIndex <= 32) {
        return true;
      }
    }
    opIndex++;
  }
  return false;
}

describe("SealBountyVault & VulnerableDemoVault", function () {
  async function deployVaultFixture() {
    const [deployer, owner, triageAgent, researcher, attacker, otherAgent] =
      await ethers.getSigners();

    const ownerDsa = await generateMlDsaKeypair();
    const researcherDsa = await generateMlDsaKeypair();
    const programKem = await generateMlKemKeypair();

    const MockQorePQC = await ethers.getContractFactory("MockQorePQC");
    const mockPqc = await MockQorePQC.deploy();
    await mockPqc.waitForDeployment();
    const mockPqcAddr = await mockPqc.getAddress();

    // Register owner and researcher ML-DSA-87 keys with proof of possession
    await mockPqc.setKeyStatus(
      owner.address,
      true,
      1,
      true,
      toHex(ownerDsa.publicKey),
    );
    await mockPqc.setKeyStatus(
      researcher.address,
      true,
      1,
      true,
      toHex(researcherDsa.publicKey),
    );

    const SealBountyVault = await ethers.getContractFactory("SealBountyVault");
    const vault = await SealBountyVault.deploy(
      owner.address,
      triageAgent.address,
      DEFAULT_DAILY_CAP,
      DEFAULT_TIER_CAPS,
      mockPqcAddr,
      mockPqcAddr,
    );
    await vault.waitForDeployment();
    const vaultAddr = (await vault.getAddress()) as `0x${string}`;

    const VulnerableDemoVault = await ethers.getContractFactory("VulnerableDemoVault");
    const demoTarget = await VulnerableDemoVault.connect(owner).deploy();
    await demoTarget.waitForDeployment();
    const demoTargetAddr = (await demoTarget.getAddress()) as `0x${string}`;

    const network = await ethers.provider.getNetwork();
    const chainId = network.chainId;

    // Scope demoTarget via Owner ML-DSA-87 signature
    const scopeDigest = computeScopeDigest({
      chainId,
      vaultAddress: vaultAddr,
      target: demoTargetAddr,
      allowed: true,
      nonce: 0n,
    });
    const scopeSig = ethers.hexlify(ethers.toUtf8Bytes("ml-dsa-scope-0"));
    await mockPqc.approveSignature(
      toHex(ownerDsa.publicKey),
      scopeSig,
      scopeDigest,
    );
    await vault.connect(owner).setTargetScope(demoTargetAddr, true, scopeSig);

    return {
      deployer,
      owner,
      triageAgent,
      researcher,
      attacker,
      otherAgent,
      ownerDsa,
      researcherDsa,
      programKem,
      mockPqc,
      mockPqcAddr,
      vault,
      vaultAddr,
      demoTarget,
      demoTargetAddr,
      chainId,
    };
  }

  function makeReport(
    targetContract: `0x${string}`,
    researcherAddress: `0x${string}`,
    vulnClass: VulnerabilityClass = VulnerabilityClass.MISSING_PQC_PRECOMPILE,
    nonce = "nonce-1",
  ): VulnerabilityReport {
    return {
      version: "1",
      targetContract,
      vulnClass,
      title: "ECDSA-only ownerWithdraw missing 0x0A01 guard",
      description: "VulnerableDemoVault lacks post-quantum signature check",
      expectedPqcCheck: "0x0A01",
      researcherAddress,
      researcherQorAddress: "qor1researcher",
      timestamp: 1796133600,
      nonce,
    };
  }

  it("deploys with verified owner ML-DSA key and rejects owner without proof of possession", async function () {
    const { owner, triageAgent, mockPqc, mockPqcAddr, vault, ownerDsa } =
      await loadFixture(deployVaultFixture);

    expect(await vault.owner()).to.equal(owner.address);
    expect(await vault.triageAgent()).to.equal(triageAgent.address);
    expect(await vault.dailyCap()).to.equal(DEFAULT_DAILY_CAP);
    expect(await vault.getTierCaps()).to.deep.equal(DEFAULT_TIER_CAPS);
    expect(await vault.ownerMlDsaPubkey()).to.equal(toHex(ownerDsa.publicKey));
    expect(await vault.pqcVerifyAddr()).to.equal(mockPqcAddr);
    expect(await vault.pqcKeyStatusAddr()).to.equal(mockPqcAddr);
    expect(await vault.paused()).to.equal(false);
    expect(await vault.policyNonce()).to.equal(1n); // incremented once by initial setTargetScope

    const SealBountyVault = await ethers.getContractFactory("SealBountyVault");

    // Unregistered owner must revert OwnerPqcNotProven
    const [, , , , , , unregisteredOwner] = await ethers.getSigners();
    await expect(
      SealBountyVault.deploy(
        unregisteredOwner.address,
        triageAgent.address,
        DEFAULT_DAILY_CAP,
        DEFAULT_TIER_CAPS,
        mockPqcAddr,
        mockPqcAddr,
      ),
    ).to.be.revertedWithCustomError(SealBountyVault, "OwnerPqcNotProven");

    // Registered owner WITHOUT proof of possession must also revert OwnerPqcNotProven
    await mockPqc.setKeyStatus(
      unregisteredOwner.address,
      true,
      1,
      false,
      toHex(ownerDsa.publicKey),
    );
    await expect(
      SealBountyVault.deploy(
        unregisteredOwner.address,
        triageAgent.address,
        DEFAULT_DAILY_CAP,
        DEFAULT_TIER_CAPS,
        mockPqcAddr,
        mockPqcAddr,
      ),
    ).to.be.revertedWithCustomError(SealBountyVault, "OwnerPqcNotProven");
  });

  it("disburses native QOR pass-through payout to ML-DSA-87 verified researcher and stores receipt", async function () {
    const {
      triageAgent,
      researcher,
      researcherDsa,
      programKem,
      mockPqc,
      vault,
      vaultAddr,
      demoTargetAddr,
      chainId,
    } = await loadFixture(deployVaultFixture);

    const report = makeReport(
      demoTargetAddr,
      researcher.address as `0x${string}`,
      VulnerabilityClass.MISSING_PQC_PRECOMPILE,
      "happy-path-1",
    );

    const { envelope, reportHash, claimDigest } = await sealAndSignReport({
      report,
      chainId,
      vaultAddress: vaultAddr,
      researcherMlDsaSecretKey: researcherDsa.secretKey,
      programKemPublicKey: programKem.publicKey,
      recipientKemKeyId: "kem-1",
    });

    const unsealed = await unsealAndVerifyReport({
      envelope,
      chainId,
      vaultAddress: vaultAddr,
      programKemSecretKey: programKem.secretKey,
      expectedResearcherMlDsaPubkey: researcherDsa.publicKey,
    });
    expect(unsealed.signatureValid).to.equal(true);

    const sigHex = toHex(unsealed.researcherMlDsaSig);
    await mockPqc.approveSignature(
      toHex(researcherDsa.publicKey),
      sigHex,
      claimDigest,
    );

    const payoutWei = ethers.parseEther("0.7"); // High tier cap
    const attestationHash = ethers.keccak256(ethers.toUtf8Bytes("mcp-audit-ok"));
    const findingKey = ethers.solidityPackedKeccak256(
      ["address", "uint8"],
      [demoTargetAddr, VulnerabilityClass.MISSING_PQC_PRECOMPILE],
    );

    const researcherBalanceBefore = await ethers.provider.getBalance(
      researcher.address,
    );

    await expect(
      vault
        .connect(triageAgent)
        .disburseBounty(
          reportHash,
          envelope.ciphertextHash,
          researcher.address,
          demoTargetAddr,
          VulnerabilityClass.MISSING_PQC_PRECOMPILE,
          Severity.High,
          attestationHash,
          sigHex,
          { value: payoutWei },
        ),
    )
      .to.emit(vault, "BountyDisbursed")
      .withArgs(
        0n,
        reportHash,
        findingKey,
        envelope.ciphertextHash,
        researcher.address,
        demoTargetAddr,
        VulnerabilityClass.MISSING_PQC_PRECOMPILE,
        Severity.High,
        payoutWei,
        attestationHash,
      );

    const researcherBalanceAfter = await ethers.provider.getBalance(
      researcher.address,
    );
    expect(researcherBalanceAfter - researcherBalanceBefore).to.equal(payoutWei);
    expect(await ethers.provider.getBalance(vaultAddr)).to.equal(0n);

    expect(await vault.paidReports(reportHash)).to.equal(true);
    expect(await vault.paidFindings(findingKey)).to.equal(true);
    expect(await vault.dailySpent()).to.equal(payoutWei);
    expect(await vault.getReceiptsCount()).to.equal(1n);

    const receipt = await vault.getReceipt(0n);
    expect(receipt.reportHash).to.equal(reportHash);
    expect(receipt.ciphertextHash).to.equal(envelope.ciphertextHash);
    expect(receipt.attestationHash).to.equal(attestationHash);
    expect(receipt.researcher).to.equal(researcher.address);
    expect(receipt.targetContract).to.equal(demoTargetAddr);
    expect(receipt.vulnClass).to.equal(VulnerabilityClass.MISSING_PQC_PRECOMPILE);
    expect(receipt.severity).to.equal(Severity.High);
    expect(receipt.payoutWei).to.equal(payoutWei);
  });

  it("reverts ResearcherPqcNotProven when 0x0A02 returns registered=true but possessionProven=false", async function () {
    const {
      triageAgent,
      researcher,
      researcherDsa,
      mockPqc,
      vault,
      vaultAddr,
      demoTargetAddr,
      chainId,
    } = await loadFixture(deployVaultFixture);

    // Override researcher key status: registered=true, possessionProven=false
    await mockPqc.setKeyStatus(
      researcher.address,
      true,
      1,
      false,
      toHex(researcherDsa.publicKey),
    );

    const report = makeReport(
      demoTargetAddr,
      researcher.address as `0x${string}`,
      VulnerabilityClass.MISSING_PQC_PRECOMPILE,
      "unproven-researcher",
    );
    const reportHash = computeReportHash(report);
    const claimDigest = computeClaimDigest({
      chainId,
      vaultAddress: vaultAddr,
      reportHash,
      researcher: researcher.address as `0x${string}`,
      targetContract: demoTargetAddr,
      vulnClass: VulnerabilityClass.MISSING_PQC_PRECOMPILE,
    });
    const sigHex = ethers.hexlify(ethers.toUtf8Bytes("valid-sig-for-unproven-key"));
    // Approve signature in 0x0A01 mock so only 0x0A02 possessionProven=false triggers
    await mockPqc.approveSignature(
      toHex(researcherDsa.publicKey),
      sigHex,
      claimDigest,
    );

    await expect(
      vault
        .connect(triageAgent)
        .disburseBounty(
          reportHash,
          ethers.ZeroHash,
          researcher.address,
          demoTargetAddr,
          VulnerabilityClass.MISSING_PQC_PRECOMPILE,
          Severity.Low,
          ethers.ZeroHash,
          sigHex,
          { value: ethers.parseEther("0.1") },
        ),
    ).to.be.revertedWithCustomError(vault, "ResearcherPqcNotProven");
  });

  it("reverts InvalidPqcSignature when classical ECDSA owner calls updatePolicy or setTargetScope without valid ML-DSA-87 sig", async function () {
    const {
      owner,
      otherAgent,
      ownerDsa,
      mockPqc,
      vault,
      vaultAddr,
      demoTargetAddr,
      chainId,
    } = await loadFixture(deployVaultFixture);

    const newCaps: [bigint, bigint, bigint, bigint] = [
      ethers.parseEther("0.2"),
      ethers.parseEther("0.5"),
      ethers.parseEther("1.0"),
      ethers.parseEther("2.0"),
    ];
    const newDailyCap = ethers.parseEther("10.0");

    // Attack 2a: classical ECDSA owner passes empty ML-DSA-87 sig to updatePolicy
    await expect(
      vault
        .connect(owner)
        .updatePolicy(otherAgent.address, newDailyCap, newCaps, "0x"),
    ).to.be.revertedWithCustomError(vault, "InvalidPqcSignature");

    // Attack 2b: classical ECDSA owner passes forged bytes to setTargetScope
    await expect(
      vault
        .connect(owner)
        .setTargetScope(demoTargetAddr, false, ethers.hexlify(ethers.randomBytes(64))),
    ).to.be.revertedWithCustomError(vault, "InvalidPqcSignature");

    // Valid ML-DSA-87 signature succeeds and increments policyNonce
    const currentNonce = await vault.policyNonce();
    const policyDigest = computePolicyDigest({
      chainId,
      vaultAddress: vaultAddr,
      newAgent: otherAgent.address as `0x${string}`,
      newDailyCap,
      newTierCaps: newCaps,
      nonce: currentNonce,
    });
    const validSig = ethers.hexlify(ethers.toUtf8Bytes("owner-policy-sig"));
    await mockPqc.approveSignature(
      toHex(ownerDsa.publicKey),
      validSig,
      policyDigest,
    );

    await expect(
      vault
        .connect(owner)
        .updatePolicy(otherAgent.address, newDailyCap, newCaps, validSig),
    )
      .to.emit(vault, "PolicyUpdated")
      .withArgs(otherAgent.address, newDailyCap, newCaps, currentNonce);

    expect(await vault.triageAgent()).to.equal(otherAgent.address);
    expect(await vault.dailyCap()).to.equal(newDailyCap);
    expect(await vault.getTierCaps()).to.deep.equal(newCaps);
    expect(await vault.policyNonce()).to.equal(currentNonce + 1n);

    // Replaying the same signature fails because policyNonce incremented
    await expect(
      vault
        .connect(owner)
        .updatePolicy(otherAgent.address, newDailyCap, newCaps, validSig),
    ).to.be.revertedWithCustomError(vault, "InvalidPqcSignature");
  });

  it("allows classical pause ratchet and requires ML-DSA-87 unpause with monotonic nonce", async function () {
    const {
      owner,
      triageAgent,
      researcher,
      attacker,
      ownerDsa,
      mockPqc,
      vault,
      vaultAddr,
      demoTargetAddr,
      chainId,
    } = await loadFixture(deployVaultFixture);

    // Unauthorized caller cannot pause
    await expect(vault.connect(attacker).pause()).to.be.revertedWithCustomError(
      vault,
      "Unauthorized",
    );

    // Triage agent can classically pause (tightening ratchet)
    await expect(vault.connect(triageAgent).pause()).to.emit(vault, "Paused");
    expect(await vault.paused()).to.equal(true);

    // Payout reverts while paused
    await expect(
      vault
        .connect(triageAgent)
        .disburseBounty(
          ethers.ZeroHash,
          ethers.ZeroHash,
          researcher.address,
          demoTargetAddr,
          VulnerabilityClass.MISSING_PQC_PRECOMPILE,
          Severity.Low,
          ethers.ZeroHash,
          "0x",
          { value: ethers.parseEther("0.1") },
        ),
    ).to.be.revertedWithCustomError(vault, "VaultPaused");

    // Classical ECDSA owner cannot unpause without valid ML-DSA-87 signature
    await expect(
      vault.connect(owner).unpause("0x"),
    ).to.be.revertedWithCustomError(vault, "InvalidPqcSignature");

    // Valid ML-DSA-87 unpause succeeds and increments policyNonce
    const nonceBefore = await vault.policyNonce();
    const unpauseDigest = computeUnpauseDigest({
      chainId,
      vaultAddress: vaultAddr,
      nonce: nonceBefore,
    });
    const unpauseSig = ethers.hexlify(ethers.toUtf8Bytes("owner-unpause-sig"));
    await mockPqc.approveSignature(
      toHex(ownerDsa.publicKey),
      unpauseSig,
      unpauseDigest,
    );

    await expect(vault.connect(owner).unpause(unpauseSig))
      .to.emit(vault, "Unpaused")
      .withArgs(owner.address, nonceBefore);
    expect(await vault.paused()).to.equal(false);
    expect(await vault.policyNonce()).to.equal(nonceBefore + 1n);

    // Owner pauses again; replaying old unpauseSig reverts InvalidPqcSignature
    await vault.connect(owner).pause();
    await expect(
      vault.connect(owner).unpause(unpauseSig),
    ).to.be.revertedWithCustomError(vault, "InvalidPqcSignature");
  });

  it("reverts ExceedsTierCap and ExceedsDailyCap when agent sends over-cap msg.value", async function () {
    const {
      triageAgent,
      researcher,
      researcherDsa,
      mockPqc,
      vault,
      vaultAddr,
      demoTargetAddr,
      chainId,
    } = await loadFixture(deployVaultFixture);

    // Over tier cap: Low tier cap is 0.1 QOR, agent attempts 0.2 QOR
    await expect(
      vault
        .connect(triageAgent)
        .disburseBounty(
          ethers.keccak256(ethers.toUtf8Bytes("r-over-tier")),
          ethers.ZeroHash,
          researcher.address,
          demoTargetAddr,
          VulnerabilityClass.MISSING_PQC_PRECOMPILE,
          Severity.Low,
          ethers.ZeroHash,
          "0x",
          { value: ethers.parseEther("0.2") },
        ),
    ).to.be.revertedWithCustomError(vault, "ExceedsTierCap");

    // Pay two Critical findings (different vulnClass) at 1.0 QOR each -> hits dailyCap (2.0 QOR)
    for (const vulnClass of [
      VulnerabilityClass.MISSING_PQC_PRECOMPILE,
      VulnerabilityClass.UNREGISTERED_ADMIN_PQC_KEY,
    ]) {
      const report = makeReport(
        demoTargetAddr,
        researcher.address as `0x${string}`,
        vulnClass,
        `cap-${vulnClass}`,
      );
      const reportHash = computeReportHash(report);
      const claimDigest = computeClaimDigest({
        chainId,
        vaultAddress: vaultAddr,
        reportHash,
        researcher: researcher.address as `0x${string}`,
        targetContract: demoTargetAddr,
        vulnClass,
      });
      const sig = ethers.hexlify(ethers.toUtf8Bytes(`sig-${vulnClass}`));
      await mockPqc.approveSignature(
        toHex(researcherDsa.publicKey),
        sig,
        claimDigest,
      );
      await vault
        .connect(triageAgent)
        .disburseBounty(
          reportHash,
          ethers.ZeroHash,
          researcher.address,
          demoTargetAddr,
          vulnClass,
          Severity.Critical,
          ethers.ZeroHash,
          sig,
          { value: ONE_QOR },
        );
    }

    expect(await vault.dailySpent()).to.equal(DEFAULT_DAILY_CAP);

    // 3rd finding within Low tier cap (0.1 QOR) exceeds dailyCap (2.0 QOR)
    await expect(
      vault
        .connect(triageAgent)
        .disburseBounty(
          ethers.keccak256(ethers.toUtf8Bytes("r-over-daily")),
          ethers.ZeroHash,
          researcher.address,
          demoTargetAddr,
          VulnerabilityClass.OVERBROAD_EVM_WINDOW,
          Severity.Low,
          ethers.ZeroHash,
          "0x",
          { value: ethers.parseEther("0.1") },
        ),
    ).to.be.revertedWithCustomError(vault, "ExceedsDailyCap");

    // Zero payout reverts ZeroPayout
    await expect(
      vault
        .connect(triageAgent)
        .disburseBounty(
          ethers.keccak256(ethers.toUtf8Bytes("r-zero")),
          ethers.ZeroHash,
          researcher.address,
          demoTargetAddr,
          VulnerabilityClass.OVERBROAD_EVM_WINDOW,
          Severity.Low,
          ethers.ZeroHash,
          "0x",
          { value: 0 },
        ),
    ).to.be.revertedWithCustomError(vault, "ZeroPayout");

    // Out-of-range severity reverts InvalidSeverity
    await expect(
      vault
        .connect(triageAgent)
        .disburseBounty(
          ethers.keccak256(ethers.toUtf8Bytes("r-bad-sev")),
          ethers.ZeroHash,
          researcher.address,
          demoTargetAddr,
          VulnerabilityClass.OVERBROAD_EVM_WINDOW,
          4,
          ethers.ZeroHash,
          "0x",
          { value: ethers.parseEther("0.1") },
        ),
    ).to.be.revertedWithCustomError(vault, "InvalidSeverity");
  });

  it("resets dailySpent across UTC day boundary and permits new payout on day N+1", async function () {
    const {
      triageAgent,
      researcher,
      researcherDsa,
      mockPqc,
      vault,
      vaultAddr,
      demoTargetAddr,
      chainId,
    } = await loadFixture(deployVaultFixture);

    // Spend full dailyCap (2.0 QOR) on Day N
    for (const vulnClass of [
      VulnerabilityClass.MISSING_PQC_PRECOMPILE,
      VulnerabilityClass.UNREGISTERED_ADMIN_PQC_KEY,
    ]) {
      const report = makeReport(
        demoTargetAddr,
        researcher.address as `0x${string}`,
        vulnClass,
        `day-n-${vulnClass}`,
      );
      const reportHash = computeReportHash(report);
      const claimDigest = computeClaimDigest({
        chainId,
        vaultAddress: vaultAddr,
        reportHash,
        researcher: researcher.address as `0x${string}`,
        targetContract: demoTargetAddr,
        vulnClass,
      });
      const sig = ethers.hexlify(ethers.toUtf8Bytes(`day-n-sig-${vulnClass}`));
      await mockPqc.approveSignature(
        toHex(researcherDsa.publicKey),
        sig,
        claimDigest,
      );
      await vault
        .connect(triageAgent)
        .disburseBounty(
          reportHash,
          ethers.ZeroHash,
          researcher.address,
          demoTargetAddr,
          vulnClass,
          Severity.Critical,
          ethers.ZeroHash,
          sig,
          { value: ONE_QOR },
        );
    }

    const dayN = await vault.currentDay();
    expect(await vault.dailySpent()).to.equal(DEFAULT_DAILY_CAP);

    // Same day N: 3rd finding must revert ExceedsDailyCap
    const reportDayNPlus1 = makeReport(
      demoTargetAddr,
      researcher.address as `0x${string}`,
      VulnerabilityClass.OVERBROAD_EVM_WINDOW,
      "day-n-plus-1",
    );
    const reportHash3 = computeReportHash(reportDayNPlus1);
    const claimDigest3 = computeClaimDigest({
      chainId,
      vaultAddress: vaultAddr,
      reportHash: reportHash3,
      researcher: researcher.address as `0x${string}`,
      targetContract: demoTargetAddr,
      vulnClass: VulnerabilityClass.OVERBROAD_EVM_WINDOW,
    });
    const sig3 = ethers.hexlify(ethers.toUtf8Bytes("day-n1-sig"));
    await mockPqc.approveSignature(
      toHex(researcherDsa.publicKey),
      sig3,
      claimDigest3,
    );

    await expect(
      vault
        .connect(triageAgent)
        .disburseBounty(
          reportHash3,
          ethers.ZeroHash,
          researcher.address,
          demoTargetAddr,
          VulnerabilityClass.OVERBROAD_EVM_WINDOW,
          Severity.High,
          ethers.ZeroHash,
          sig3,
          { value: ethers.parseEther("0.5") },
        ),
    ).to.be.revertedWithCustomError(vault, "ExceedsDailyCap");

    // Advance block.timestamp past next UTC day boundary (00:00:01 UTC of day N+1)
    const nextUtcMidnight = (dayN + 1n) * 86400n;
    await time.increaseTo(nextUtcMidnight + 1n);

    // Day N+1: dailySpent resets to 0 and new payout of 0.5 QOR succeeds
    const payoutDayN1 = ethers.parseEther("0.5");
    await vault
      .connect(triageAgent)
      .disburseBounty(
        reportHash3,
        ethers.ZeroHash,
        researcher.address,
        demoTargetAddr,
        VulnerabilityClass.OVERBROAD_EVM_WINDOW,
        Severity.High,
        ethers.ZeroHash,
        sig3,
        { value: payoutDayN1 },
      );

    expect(await vault.currentDay()).to.equal(dayN + 1n);
    expect(await vault.dailySpent()).to.equal(payoutDayN1);
  });

  it("reverts FindingAlreadyPaid when same (targetContract, vulnClass) is re-submitted with a new reportHash/nonce", async function () {
    const {
      triageAgent,
      researcher,
      researcherDsa,
      mockPqc,
      vault,
      vaultAddr,
      demoTargetAddr,
      chainId,
    } = await loadFixture(deployVaultFixture);

    const report1 = makeReport(
      demoTargetAddr,
      researcher.address as `0x${string}`,
      VulnerabilityClass.MISSING_PQC_PRECOMPILE,
      "finding-nonce-1",
    );
    const reportHash1 = computeReportHash(report1);
    const claimDigest1 = computeClaimDigest({
      chainId,
      vaultAddress: vaultAddr,
      reportHash: reportHash1,
      researcher: researcher.address as `0x${string}`,
      targetContract: demoTargetAddr,
      vulnClass: VulnerabilityClass.MISSING_PQC_PRECOMPILE,
    });
    const sig1 = ethers.hexlify(ethers.toUtf8Bytes("finding-sig-1"));
    await mockPqc.approveSignature(
      toHex(researcherDsa.publicKey),
      sig1,
      claimDigest1,
    );

    await vault
      .connect(triageAgent)
      .disburseBounty(
        reportHash1,
        ethers.ZeroHash,
        researcher.address,
        demoTargetAddr,
        VulnerabilityClass.MISSING_PQC_PRECOMPILE,
        Severity.Low,
        ethers.ZeroHash,
        sig1,
        { value: ethers.parseEther("0.1") },
      );

    // Exact reportHash replay reverts ReportAlreadyPaid
    await expect(
      vault
        .connect(triageAgent)
        .disburseBounty(
          reportHash1,
          ethers.ZeroHash,
          researcher.address,
          demoTargetAddr,
          VulnerabilityClass.MISSING_PQC_PRECOMPILE,
          Severity.Low,
          ethers.ZeroHash,
          sig1,
          { value: ethers.parseEther("0.1") },
        ),
    ).to.be.revertedWithCustomError(vault, "ReportAlreadyPaid");

    // Brand new reportHash/nonce for SAME (targetContract, vulnClass) reverts FindingAlreadyPaid
    const report2 = makeReport(
      demoTargetAddr,
      researcher.address as `0x${string}`,
      VulnerabilityClass.MISSING_PQC_PRECOMPILE,
      "finding-nonce-2",
    );
    const reportHash2 = computeReportHash(report2);
    expect(reportHash2).to.not.equal(reportHash1);

    const claimDigest2 = computeClaimDigest({
      chainId,
      vaultAddress: vaultAddr,
      reportHash: reportHash2,
      researcher: researcher.address as `0x${string}`,
      targetContract: demoTargetAddr,
      vulnClass: VulnerabilityClass.MISSING_PQC_PRECOMPILE,
    });
    const sig2 = ethers.hexlify(ethers.toUtf8Bytes("finding-sig-2"));
    await mockPqc.approveSignature(
      toHex(researcherDsa.publicKey),
      sig2,
      claimDigest2,
    );

    await expect(
      vault
        .connect(triageAgent)
        .disburseBounty(
          reportHash2,
          ethers.ZeroHash,
          researcher.address,
          demoTargetAddr,
          VulnerabilityClass.MISSING_PQC_PRECOMPILE,
          Severity.Low,
          ethers.ZeroHash,
          sig2,
          { value: ethers.parseEther("0.1") },
        ),
    ).to.be.revertedWithCustomError(vault, "FindingAlreadyPaid");
  });

  it("reverts TargetOutOfScope and Unauthorized for non-agent callers", async function () {
    const {
      owner,
      triageAgent,
      researcher,
      attacker,
      vault,
    } = await loadFixture(deployVaultFixture);

    // Non-agent callers revert Unauthorized on disburseBounty
    for (const caller of [owner, researcher, attacker]) {
      await expect(
        vault
          .connect(caller)
          .disburseBounty(
            ethers.keccak256(ethers.toUtf8Bytes("unauth")),
            ethers.ZeroHash,
            researcher.address,
            attacker.address,
            VulnerabilityClass.MISSING_PQC_PRECOMPILE,
            Severity.Low,
            ethers.ZeroHash,
            "0x",
            { value: ethers.parseEther("0.1") },
          ),
      ).to.be.revertedWithCustomError(vault, "Unauthorized");
    }

    // Non-owner callers revert Unauthorized on policy / scope / unpause
    await expect(
      vault.connect(triageAgent).setTargetScope(attacker.address, true, "0x"),
    ).to.be.revertedWithCustomError(vault, "Unauthorized");
    await expect(
      vault
        .connect(attacker)
        .updatePolicy(attacker.address, DEFAULT_DAILY_CAP, DEFAULT_TIER_CAPS, "0x"),
    ).to.be.revertedWithCustomError(vault, "Unauthorized");
    await expect(
      vault.connect(triageAgent).unpause("0x"),
    ).to.be.revertedWithCustomError(vault, "Unauthorized");

    // Out-of-scope target reverts TargetOutOfScope
    await expect(
      vault
        .connect(triageAgent)
        .disburseBounty(
          ethers.keccak256(ethers.toUtf8Bytes("out-of-scope")),
          ethers.ZeroHash,
          researcher.address,
          attacker.address,
          VulnerabilityClass.MISSING_PQC_PRECOMPILE,
          Severity.Low,
          ethers.ZeroHash,
          "0x",
          { value: ethers.parseEther("0.1") },
        ),
    ).to.be.revertedWithCustomError(vault, "TargetOutOfScope");
  });

  it("deploys VulnerableDemoVault without 0x0A01 precompile reference", async function () {
    const { owner, attacker, demoTarget, demoTargetAddr, vaultAddr } =
      await loadFixture(deployVaultFixture);

    expect(await demoTarget.owner()).to.equal(owner.address);

    // Fund VulnerableDemoVault via receive()
    await owner.sendTransaction({
      to: demoTargetAddr,
      value: ethers.parseEther("0.5"),
    });
    expect(await ethers.provider.getBalance(demoTargetAddr)).to.equal(
      ethers.parseEther("0.5"),
    );

    // Non-owner cannot withdraw
    await expect(
      demoTarget
        .connect(attacker)
        .ownerWithdraw(attacker.address, ethers.parseEther("0.1")),
    ).to.be.revertedWithCustomError(demoTarget, "NotOwner");

    // Owner can withdraw using classical ECDSA only
    await expect(
      demoTarget
        .connect(owner)
        .ownerWithdraw(owner.address, ethers.parseEther("0.25")),
    ).to.emit(demoTarget, "Withdrawn");
    expect(await ethers.provider.getBalance(demoTargetAddr)).to.equal(
      ethers.parseEther("0.25"),
    );

    // Runtime bytecode of VulnerableDemoVault MUST have zero 0x0A01/0x0A02 calls
    const demoRuntime = await ethers.provider.getCode(demoTargetAddr);
    expect(hasPrecompileCall(demoRuntime, CANONICAL_PQC_VERIFY)).to.equal(false);
    expect(hasPrecompileCall(demoRuntime, CANONICAL_PQC_KEY_STATUS)).to.equal(
      false,
    );

    // Runtime bytecode of SealBountyVault MUST contain 0x0A01 and 0x0A02 precompile call sites
    const vaultRuntime = await ethers.provider.getCode(vaultAddr);
    expect(hasPrecompileCall(vaultRuntime, CANONICAL_PQC_VERIFY)).to.equal(true);
    expect(hasPrecompileCall(vaultRuntime, CANONICAL_PQC_KEY_STATUS)).to.equal(
      true,
    );
  });

  it("matches packages/shared digest builders byte-for-byte", async function () {
    const { vault, vaultAddr, demoTargetAddr, researcher, otherAgent, chainId } =
      await loadFixture(deployVaultFixture);

    const reportHash = ethers.keccak256(ethers.toUtf8Bytes("parity-report"));
    const tsClaim = computeClaimDigest({
      chainId,
      vaultAddress: vaultAddr,
      reportHash: reportHash as `0x${string}`,
      researcher: researcher.address as `0x${string}`,
      targetContract: demoTargetAddr,
      vulnClass: VulnerabilityClass.OVERBROAD_EVM_WINDOW,
    });
    const solClaim = await vault.computeClaimDigest(
      reportHash,
      researcher.address,
      demoTargetAddr,
      VulnerabilityClass.OVERBROAD_EVM_WINDOW,
    );
    expect(solClaim).to.equal(tsClaim);

    const tsPolicy = computePolicyDigest({
      chainId,
      vaultAddress: vaultAddr,
      newAgent: otherAgent.address as `0x${string}`,
      newDailyCap: DEFAULT_DAILY_CAP,
      newTierCaps: DEFAULT_TIER_CAPS,
      nonce: 7n,
    });
    const solPolicy = await vault.computePolicyDigest(
      otherAgent.address,
      DEFAULT_DAILY_CAP,
      DEFAULT_TIER_CAPS,
      7n,
    );
    expect(solPolicy).to.equal(tsPolicy);

    const tsScopeTrue = computeScopeDigest({
      chainId,
      vaultAddress: vaultAddr,
      target: demoTargetAddr,
      allowed: true,
      nonce: 3n,
    });
    const solScopeTrue = await vault.computeScopeDigest(demoTargetAddr, true, 3n);
    expect(solScopeTrue).to.equal(tsScopeTrue);

    const tsScopeFalse = computeScopeDigest({
      chainId,
      vaultAddress: vaultAddr,
      target: demoTargetAddr,
      allowed: false,
      nonce: 4n,
    });
    const solScopeFalse = await vault.computeScopeDigest(
      demoTargetAddr,
      false,
      4n,
    );
    expect(solScopeFalse).to.equal(tsScopeFalse);

    const tsUnpause = computeUnpauseDigest({
      chainId,
      vaultAddress: vaultAddr,
      nonce: 9n,
    });
    const solUnpause = await vault.computeUnpauseDigest(9n);
    expect(solUnpause).to.equal(tsUnpause);
  });

  it("reverts InvalidPqcSignature on wrong researcher sig, supports de-scoping, and reverts TransferFailed on non-payable recipient", async function () {
    const {
      owner,
      triageAgent,
      researcher,
      ownerDsa,
      researcherDsa,
      mockPqc,
      vault,
      vaultAddr,
      demoTargetAddr,
      chainId,
    } = await loadFixture(deployVaultFixture);

    // 1. Valid researcher 0x0A02 status, but bad/unapproved ML-DSA signature -> InvalidPqcSignature
    const report = makeReport(
      demoTargetAddr,
      researcher.address as `0x${string}`,
      VulnerabilityClass.MISSING_PQC_PRECOMPILE,
      "bad-sig-1",
    );
    const reportHash = computeReportHash(report);
    await expect(
      vault
        .connect(triageAgent)
        .disburseBounty(
          reportHash,
          ethers.ZeroHash,
          researcher.address,
          demoTargetAddr,
          VulnerabilityClass.MISSING_PQC_PRECOMPILE,
          Severity.Low,
          ethers.ZeroHash,
          ethers.hexlify(ethers.randomBytes(64)),
          { value: ethers.parseEther("0.1") },
        ),
    ).to.be.revertedWithCustomError(vault, "InvalidPqcSignature");

    // 2. Non-payable contract recipient (vault itself has no receive/fallback) -> TransferFailed
    await mockPqc.setKeyStatus(
      vaultAddr,
      true,
      1,
      true,
      toHex(researcherDsa.publicKey),
    );
    const nonPayableClaimDigest = computeClaimDigest({
      chainId,
      vaultAddress: vaultAddr,
      reportHash,
      researcher: vaultAddr,
      targetContract: demoTargetAddr,
      vulnClass: VulnerabilityClass.MISSING_PQC_PRECOMPILE,
    });
    const nonPayableSig = ethers.hexlify(ethers.toUtf8Bytes("non-payable-sig"));
    await mockPqc.approveSignature(
      toHex(researcherDsa.publicKey),
      nonPayableSig,
      nonPayableClaimDigest,
    );
    await expect(
      vault
        .connect(triageAgent)
        .disburseBounty(
          reportHash,
          ethers.ZeroHash,
          vaultAddr,
          demoTargetAddr,
          VulnerabilityClass.MISSING_PQC_PRECOMPILE,
          Severity.Low,
          ethers.ZeroHash,
          nonPayableSig,
          { value: ethers.parseEther("0.1") },
        ),
    ).to.be.revertedWithCustomError(vault, "TransferFailed");

    // Verify CEI rollback: failed payout did NOT mark report/finding paid or increment dailySpent
    expect(await vault.paidReports(reportHash)).to.equal(false);
    expect(await vault.dailySpent()).to.equal(0n);

    // 3. De-scoping a previously in-scope target causes TargetOutOfScope
    const nonce = await vault.policyNonce();
    const descopeDigest = computeScopeDigest({
      chainId,
      vaultAddress: vaultAddr,
      target: demoTargetAddr,
      allowed: false,
      nonce,
    });
    const descopeSig = ethers.hexlify(ethers.toUtf8Bytes("descope-sig"));
    await mockPqc.approveSignature(
      toHex(ownerDsa.publicKey),
      descopeSig,
      descopeDigest,
    );
    await expect(vault.connect(owner).setTargetScope(demoTargetAddr, false, descopeSig))
      .to.emit(vault, "TargetScopeUpdated")
      .withArgs(demoTargetAddr, false, nonce);

    await expect(
      vault
        .connect(triageAgent)
        .disburseBounty(
          reportHash,
          ethers.ZeroHash,
          researcher.address,
          demoTargetAddr,
          VulnerabilityClass.MISSING_PQC_PRECOMPILE,
          Severity.Low,
          ethers.ZeroHash,
          "0x",
          { value: ethers.parseEther("0.1") },
        ),
    ).to.be.revertedWithCustomError(vault, "TargetOutOfScope");
  });
});
