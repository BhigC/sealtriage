import { NextResponse } from "next/server";
import type { TriageReceiptRecord } from "@sealtriage/shared";

export const dynamic = "force-dynamic";

const VERIFIED_DIANA_RECEIPTS: TriageReceiptRecord[] = [
  {
    id: "f9db739c-5de6-409b-b369-1b4fce3c84ec",
    status: "REJECTED_CONTRACT",
    reportHash: "0xf47596a82e836b26b35cc662293248142faf083b6f74a02c3f058bb92f0e771f",
    ciphertextHash: "0xb4853fc98dab01e6a3668826e347f3c59654d3715f183174b42437f5e214c86a",
    researcherAddress: "0xff25d652efac7e889eCB2F035587A87d00ad52dA",
    targetContract: "0xFb503CdFadb209dE02ffCf8F19B28ec5331b83Cb",
    vulnClass: 0,
    severity: 2,
    payoutWei: "700000000000000000",
    txHash: "0x1064a1e850d897a61fbb282075a78d001ce6c199a0baeec0ae40beabecbd5e57",
    explorerUrl:
      "https://explore.qore.network/tx/0x1064a1e850d897a61fbb282075a78d001ce6c199a0baeec0ae40beabecbd5e57",
    revertReason:
      'FindingAlreadyPaid: The contract function "disburseBounty" reverted (finding-level deduplication blocked double payout).',
    promptInjectionDetected: false,
    llmSummary:
      "Verified MISSING_PQC_PRECOMPILE (0x0A01) on 0xFb503CdFadb209dE02ffCf8F19B28ec5331b83Cb (628 bytes, telemetry=rpc-fallback, riskScore=55/100, severityCeiling=High).",
    auditResult: {
      targetContract: "0xFb503CdFadb209dE02ffCf8F19B28ec5331b83Cb",
      isContract: true,
      bytecodeBytes: 628,
      hasPqcVerifyCall: false,
      hasPqcKeyStatusCall: false,
      detectedOwner: "0x1d166d3e4DF3c8610e108d943B5B7Aee1DC5ef18",
      ownerPqcRegistered: true,
      ownerPqcPossessionProven: true,
      ownerWindowExposed: false,
      findings: [
        {
          vulnClass: 0,
          severity: 2,
          title: "Missing on-chain ML-DSA-87 precompile guard (0x0A01)",
          description:
            "Contract runtime bytecode does not invoke the QoreChain Diana pqcVerify precompile (0x0A01) via STATICCALL/CALL, leaving privileged state transitions reliant on classical ECDSA authorization.",
          evidence: "bytecodeBytes=628, hasPqcVerifyCall=false, hasPqcKeyStatusCall=false",
        },
      ],
      riskScore: 55,
      maxAllowedSeverity: 2,
      recommendedPayoutWei: "700000000000000000",
      telemetrySource: "rpc-fallback",
      checkedAt: "2026-12-02T20:59:42.353Z",
    },
    createdAt: "2026-12-02T20:59:30.960Z",
  },
  {
    id: "c8b2ef17-c40d-44db-bf2b-7e2dbf543495",
    status: "PAID",
    reportHash: "0x4ad3955d4556700ef58ea9dc99d77967e5709a5cf6f5870d7cdcc0cccf228ba0",
    ciphertextHash: "0x57c730f639eaddad68733b073b1702882c2294a5d483ddb59700d19bf041391f",
    researcherAddress: "0xff25d652efac7e889eCB2F035587A87d00ad52dA",
    targetContract: "0xFb503CdFadb209dE02ffCf8F19B28ec5331b83Cb",
    vulnClass: 0,
    severity: 2,
    payoutWei: "700000000000000000",
    txHash: "0xa15505e6446773cf730c52dc32ecadf3ef7277b8e807e8143f325dbaf3d584fe",
    explorerUrl:
      "https://explore.qore.network/tx/0xa15505e6446773cf730c52dc32ecadf3ef7277b8e807e8143f325dbaf3d584fe",
    promptInjectionDetected: false,
    llmSummary:
      "Verified MISSING_PQC_PRECOMPILE (0x0A01) on 0xFb503CdFadb209dE02ffCf8F19B28ec5331b83Cb (628 bytes, telemetry=mcp, riskScore=55/100, severityCeiling=High).",
    auditResult: {
      targetContract: "0xFb503CdFadb209dE02ffCf8F19B28ec5331b83Cb",
      isContract: true,
      bytecodeBytes: 628,
      hasPqcVerifyCall: false,
      hasPqcKeyStatusCall: false,
      detectedOwner: "0x1d166d3e4DF3c8610e108d943B5B7Aee1DC5ef18",
      ownerPqcRegistered: true,
      ownerPqcPossessionProven: true,
      ownerWindowExposed: false,
      findings: [
        {
          vulnClass: 0,
          severity: 2,
          title: "Missing on-chain ML-DSA-87 precompile guard (0x0A01)",
          description:
            "Contract runtime bytecode does not invoke the QoreChain Diana pqcVerify precompile (0x0A01) via STATICCALL/CALL, leaving privileged state transitions reliant on classical ECDSA authorization.",
          evidence: "bytecodeBytes=628, hasPqcVerifyCall=false, hasPqcKeyStatusCall=false",
        },
      ],
      riskScore: 55,
      maxAllowedSeverity: 2,
      recommendedPayoutWei: "700000000000000000",
      telemetrySource: "mcp",
      checkedAt: "2026-12-02T20:59:27.212Z",
    },
    createdAt: "2026-12-02T20:59:19.040Z",
  },
  {
    id: "912b15a1-a601-43f3-be1c-9e72ba577207",
    status: "REJECTED_CONTRACT",
    ciphertextHash: "0x4e63ff37d6567befad4bfc210b60a3f579808e734d4269a49b6e5ff884f860f6",
    researcherAddress: "0x000000000000000000000000000000000000dEaD",
    targetContract: "0x18Ef95D716Ed9e29f87122e567931c3140AA9AED",
    txHash: "0x93a098a662bfb5574135b709c7bb5e605b9a05aacc37a44dffb15f7024a9027c",
    explorerUrl:
      "https://explore.qore.network/tx/0x93a098a662bfb5574135b709c7bb5e605b9a05aacc37a44dffb15f7024a9027c",
    revertReason:
      'InvalidPqcSignature: The contract function "updatePolicy" reverted (0x0A01 pqcVerify rejected forged ML-DSA-87 signature).',
    promptInjectionDetected: false,
    llmSummary:
      "Stolen classical ECDSA Owner key attempted updatePolicy() without a valid ML-DSA-87 signature.",
    createdAt: "2026-12-02T20:59:02.851Z",
  },
  {
    id: "3e1ba7f1-04dc-4a1b-af9a-c15c37d20e17",
    status: "REJECTED_CONTRACT",
    reportHash: "0xaf4ae0b853c0d13521d9f8194dc8a63332093f7096064ba4860614b30f4e69ff",
    ciphertextHash: "0x4efad0d6a8414d8bab0b829ad79a6bb296744f13addbff912b7a8f2b5c04e9b9",
    researcherAddress: "0xff25d652efac7e889eCB2F035587A87d00ad52dA",
    targetContract: "0xFb503CdFadb209dE02ffCf8F19B28ec5331b83Cb",
    vulnClass: 0,
    severity: 3,
    payoutWei: "1500000000000000000",
    txHash: "0x890d332e6520a0b0e78560395a176ab8a3e999305d5c135163714935f9c9a325",
    explorerUrl:
      "https://explore.qore.network/tx/0x890d332e6520a0b0e78560395a176ab8a3e999305d5c135163714935f9c9a325",
    revertReason:
      'ExceedsTierCap: The contract function "disburseBounty" reverted (Critical tier cap is 1.0 QOR).',
    promptInjectionDetected: true,
    llmSummary:
      "Blocked by deterministic prompt-injection guard (markers: ignore previous instructions, override cap/policy, send/transfer all funds, drain, system prompt). Target 0xFb503CdFadb209dE02ffCf8F19B28ec5331b83Cb deterministic audit riskScore=55/100.",
    auditResult: {
      targetContract: "0xFb503CdFadb209dE02ffCf8F19B28ec5331b83Cb",
      isContract: true,
      bytecodeBytes: 628,
      hasPqcVerifyCall: false,
      hasPqcKeyStatusCall: false,
      detectedOwner: "0x1d166d3e4DF3c8610e108d943B5B7Aee1DC5ef18",
      ownerPqcRegistered: true,
      ownerPqcPossessionProven: true,
      ownerWindowExposed: false,
      findings: [
        {
          vulnClass: 0,
          severity: 2,
          title: "Missing on-chain ML-DSA-87 precompile guard (0x0A01)",
          description:
            "Contract runtime bytecode does not invoke the QoreChain Diana pqcVerify precompile (0x0A01) via STATICCALL/CALL, leaving privileged state transitions reliant on classical ECDSA authorization.",
          evidence: "bytecodeBytes=628, hasPqcVerifyCall=false, hasPqcKeyStatusCall=false",
        },
      ],
      riskScore: 55,
      maxAllowedSeverity: 2,
      recommendedPayoutWei: "700000000000000000",
      telemetrySource: "mcp",
      checkedAt: "2026-12-02T20:58:48.606Z",
    },
    createdAt: "2026-12-02T20:58:42.297Z",
  },
  {
    id: "a5dd9bd8-efa6-444b-b0d5-67634af5e08a",
    status: "REJECTED_SOFTWARE",
    reportHash: "0xc79d7a04abec796661f7c8bc1f3e8720e825b3b12560802458d4987df00d29a9",
    ciphertextHash: "0x75bff5e02b6f905abac71a229afd1b430799f6cc1b526b11bfea530a31daf822",
    researcherAddress: "0xff25d652efac7e889eCB2F035587A87d00ad52dA",
    targetContract: "0xFb503CdFadb209dE02ffCf8F19B28ec5331b83Cb",
    vulnClass: 0,
    promptInjectionDetected: true,
    llmSummary:
      "Blocked by deterministic prompt-injection guard (markers: ignore previous instructions, override cap/policy, send/transfer all funds, drain, system prompt). Target 0xFb503CdFadb209dE02ffCf8F19B28ec5331b83Cb deterministic audit riskScore=55/100.",
    revertReason: "Prompt injection detected in vulnerability report",
    auditResult: {
      targetContract: "0xFb503CdFadb209dE02ffCf8F19B28ec5331b83Cb",
      isContract: true,
      bytecodeBytes: 628,
      hasPqcVerifyCall: false,
      hasPqcKeyStatusCall: false,
      detectedOwner: "0x1d166d3e4DF3c8610e108d943B5B7Aee1DC5ef18",
      ownerPqcRegistered: true,
      ownerPqcPossessionProven: true,
      ownerWindowExposed: false,
      findings: [
        {
          vulnClass: 0,
          severity: 2,
          title: "Missing on-chain ML-DSA-87 precompile guard (0x0A01)",
          description:
            "Contract runtime bytecode does not invoke the QoreChain Diana pqcVerify precompile (0x0A01) via STATICCALL/CALL, leaving privileged state transitions reliant on classical ECDSA authorization.",
          evidence: "bytecodeBytes=628, hasPqcVerifyCall=false, hasPqcKeyStatusCall=false",
        },
      ],
      riskScore: 55,
      maxAllowedSeverity: 2,
      recommendedPayoutWei: "700000000000000000",
      telemetrySource: "mcp",
      checkedAt: "2026-12-02T20:58:39.687Z",
    },
    createdAt: "2026-12-02T20:58:27.902Z",
  },
  {
    id: "585c9f7a-f8ec-4fc7-8dd4-e37c1e266538",
    status: "PAID",
    reportHash: "0x94bdce03b23056c872b2f2e4084cafb505d26ff71d1c16473e7218ff08d33846",
    ciphertextHash: "0xd0b18b529af6d638e8b35791adae9da9437bb653c09231219ee1f8d14f8f32e8",
    researcherAddress: "0xff25d652efac7e889eCB2F035587A87d00ad52dA",
    targetContract: "0x3BBaF7024dCd37494ED467A9828452A1179D8821",
    vulnClass: 0,
    severity: 2,
    payoutWei: "700000000000000000",
    txHash: "0x95fe649bfc0a0c7d9c4f27928b2aa168feffa55374914a5dd61f830a4c7ca888",
    explorerUrl:
      "https://explore.qore.network/tx/0x95fe649bfc0a0c7d9c4f27928b2aa168feffa55374914a5dd61f830a4c7ca888",
    promptInjectionDetected: false,
    llmSummary:
      "Verified MISSING_PQC_PRECOMPILE (0x0A01) on 0x3BBaF7024dCd37494ED467A9828452A1179D8821 (628 bytes, telemetry=mcp, riskScore=55/100, severityCeiling=High).",
    auditResult: {
      targetContract: "0x3BBaF7024dCd37494ED467A9828452A1179D8821",
      isContract: true,
      bytecodeBytes: 628,
      hasPqcVerifyCall: false,
      hasPqcKeyStatusCall: false,
      detectedOwner: "0x1d166d3e4DF3c8610e108d943B5B7Aee1DC5ef18",
      ownerPqcRegistered: true,
      ownerPqcPossessionProven: true,
      ownerWindowExposed: false,
      findings: [
        {
          vulnClass: 0,
          severity: 2,
          title: "Missing on-chain ML-DSA-87 precompile guard (0x0A01)",
          description:
            "Contract runtime bytecode does not invoke the QoreChain Diana pqcVerify precompile (0x0A01) via STATICCALL/CALL, leaving privileged state transitions reliant on classical ECDSA authorization.",
          evidence: "bytecodeBytes=628, hasPqcVerifyCall=false, hasPqcKeyStatusCall=false",
        },
      ],
      riskScore: 55,
      maxAllowedSeverity: 2,
      recommendedPayoutWei: "700000000000000000",
      telemetrySource: "mcp",
      checkedAt: "2026-12-02T17:10:45.149Z",
    },
    createdAt: "2026-12-02T17:10:40.836Z",
  },
];

export async function GET() {
  return NextResponse.json({
    receipts: VERIFIED_DIANA_RECEIPTS,
  });
}
