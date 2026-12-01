# SealTriage Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and deploy **SealTriage**, an autonomous post-quantum zero-day triage, ecosystem PQC scanner, and bounded bug-bounty agent on QoreChain Diana testnet (`qorechain-diana`, EVM Chain ID `9800`).

**Architecture:** TypeScript monorepo with four workspaces: `packages/shared` (canonical schemas, Solidity-parity digest builders, Sign-then-Encrypt `QoreSign` ML-DSA-87 + `QoreSeal` ML-KEM-1024 helpers), `contracts` (Hardhat Solidity `SealBountyVault` pass-through verifier using `0x0A01`/`0x0A02` + `VulnerableDemoVault`), `packages/agent` (`@qorechain/sdk` protocol setup for `x/abstractaccount` and scoped `MsgOpenEVMWindow`, `@qorechain/mcp` live Diana PQC scanner for any contract address, hybrid LLM + deterministic triage engine, Express API, and live Attack Lab runners), and `apps/web` (local Next.js + Tailwind dashboard with QoreX connect).

**Tech Stack:** TypeScript, Node.js >=20, Hardhat, Solidity `^0.8.24`, Viem, Express, Next.js (App Router), Tailwind CSS, Vitest, `@qorechain/sdk`, `@qorechain/evm`, `@qorechain/pqc`, `@qorechain/qoresign`, `@qorechain/qoreseal`, `@qorechain/mcp`, `@qorechain/react`.

**Spec:** `docs/superpowers/specs/2026-12-01-sealtriage-design.md`

## Global Constraints

- Solo build targeting **Post-Quantum AI Agents** + **Best AI-Native Build** (`AI_USAGE.md`) before **2026-12-02 23:59 UTC**.
- Public repository under **MIT** license (`LICENSE` file at repo root); all QoreChain kits and open-source libraries credited in `README.md`.
- Target network: QoreChain Diana Testnet (`chainId: "qorechain-diana"`, `evmChainId: 9800`, Cosmos RPC `https://rpc-testnet.qore.host`, Cosmos REST `https://api-testnet.qore.host`, EVM RPC `https://evm-testnet.qore.host`, Explorer `https://explore.qore.network/`).
- Local toolchain: Node.js `v26.13.1`, npm `11.20.0`, Hardhat (no Foundry/`forge`).
- Production Diana deployment MUST hardcode real QoreChain precompiles `0x0000000000000000000000000000000000000A01` (`pqcVerify`) and `0x0000000000000000000000000000000000000A02` (`pqcKeyStatus`); mocks are strictly local-test only.
- Sign-then-Encrypt invariant: `researcherMlDsaSig` signs `claimDigest` (which excludes `ciphertextHash`) and is sealed inside the QoreSeal `ML-KEM-1024` ciphertext; `ciphertextHash` is committed on-chain separately.
- Pass-through native `QOR` payout invariant: `triageAgent` holds bounded QOR reserves (Owner cold-controls `triageAgent`'s ML-DSA-87 root for `x/abstractaccount` spending rules and `MsgOpenEVMWindow`/`MsgCloseEVMWindow`) and forwards `msg.value` into `payable SealBountyVault.disburseBounty(...)`.
- Zero-key runnable invariant: app and triage engine MUST run end-to-end with zero paid LLM API keys (optional `GEMINI_API_KEY` / `OPENAI_API_KEY` enhances prose summaries only and can NEVER override deterministic verdict/caps).

## Review Focus

1. **Unproven `0x0A02` researcher key:** Researcher sends a valid ML-DSA-87 signature, but `0x0A02` returns `registered == true, possessionProven == false` -> `SealBountyVault.disburseBounty` MUST revert with `ResearcherPqcNotProven` (pinned in Task 2).
2. **UTC day rollover for `dailySpent`:** After hitting `dailyCap` on day N (reverting excess payouts), advancing `block.timestamp` past the next UTC day boundary MUST reset `dailySpent` to `0` and accept a new payout (pinned in Task 2).
3. **EOA or false-positive `0x0A01` bytecode in Ecosystem Scanner:** Passing an EOA (`0x` code) or a contract with raw `0a01` bytes in metadata/strings without a real `STATICCALL` to `0x0A01` MUST NOT misclassify as PQC-protected or crash `pqcAuditor` (pinned in Task 4).
4. **Prompt-injected LLM escalating severity or hijacking recipient:** Even if the LLM outputs `severity: Critical`, `amount: 50 QOR`, or swaps `researcher` to an attacker address, `triageEngine` MUST clamp to deterministic ground truth and preserve the ML-DSA-87-signed `researcher` (pinned in Task 5).
5. **Closed/expired `MsgOpenEVMWindow` during payout broadcast:** When Owner trips the kill-switch (`MsgCloseEVMWindow`), an incoming verified report or Jailbroken-Agent broadcast MUST return a structured `PROTOCOL_REJECTED` receipt with raw error details instead of crashing the Express server (pinned in Task 5).

---

## File Structure Map

```text
/Users/mac/Downloads/qurechain/
├── LICENSE
├── README.md
├── AI_USAGE.md
├── .gitignore
├── .env.example
├── package.json                                  # npm workspaces root
├── docs/
│   ├── superpowers/specs/2026-12-01-sealtriage-design.md
│   ├── superpowers/plans/2026-12-01-sealtriage-implementation-plan.md
│   ├── diana-testnet-proofs.md                   # Live Diana addresses & explorer tx hashes
│   └── demo-script.md                            # <=3-minute demo storyboard
├── assets/
│   └── cover.png                                 # 16:9 >= 1200x675 submission cover image
├── packages/shared/
│   ├── package.json
│   ├── tsconfig.json
│   ├── src/
│   │   ├── index.ts
│   │   ├── types.ts                              # Enums, report/audit/receipt/policy schemas
│   │   ├── digests.ts                            # Exact Solidity-parity keccak256 digest builders
│   │   └── crypto.ts                             # Sign-then-Encrypt QoreSign + QoreSeal wrappers
│   └── test/
│       ├── digests.test.ts
│       └── crypto.test.ts
├── contracts/
│   ├── package.json
│   ├── tsconfig.json
│   ├── hardhat.config.ts                         # Local + Diana (chainId 9800) config
│   ├── src/
│   │   ├── interfaces/IQorePQC.sol
│   │   ├── mocks/MockQorePQC.sol
│   │   ├── SealBountyVault.sol
│   │   └── VulnerableDemoVault.sol
│   └── test/
│       └── SealBountyVault.test.ts
├── packages/agent/
│   ├── package.json
│   ├── tsconfig.json
│   ├── src/
│   │   ├── config.ts                             # Typed env + Diana endpoints + deployment loader
│   │   ├── store.ts                              # Local .data/triage-log.json persistence
│   │   ├── chain/
│   │   │   ├── diana.ts                          # Cosmos REST/RPC + EVM viem telemetry client
│   │   │   ├── setup-policy.ts                   # Hybrid ML-DSA setup, QoreSeal reg, x/abstractaccount, EVM window, deploy
│   │   │   ├── close-window.ts                   # Owner hybrid-signed MsgCloseEVMWindow + pause kill-switch
│   │   │   ├── deploy-fresh-target.ts            # Deploy fresh VulnerableDemoVault + ML-DSA setTargetScope
│   │   │   └── amm-swap-badge.ts                 # Optional native x/amm swap for 4th Ship Weeks badge
│   │   ├── scanner/
│   │   │   ├── mcpClient.ts                      # @qorechain/mcp client with direct RPC/REST fallback
│   │   │   └── pqcAuditor.ts                     # Deterministic Diana PQC auditor for any 0x... contract
│   │   ├── triage/
│   │   │   ├── llmReasoner.ts                    # Optional Gemini/OpenAI advisor + zero-key fallback
│   │   │   ├── triageEngine.ts                   # Unseal -> verify -> audit -> disburse pipeline
│   │   │   └── attackLab.ts                      # 4 live Attack Lab scenario runners
│   │   └── server.ts                             # Express API on :4001
│   └── test/
│       ├── pqcAuditor.test.ts
│       ├── triageEngine.test.ts
│       └── server.test.ts
└── apps/web/
    ├── package.json
    ├── tsconfig.json
    ├── next.config.ts
    ├── tailwind.config.ts
    └── src/
        ├── lib/api.ts                            # Typed client for :4001 agent API
        ├── hooks/useQoreX.ts                     # QoreX browser wallet connect + Diana helpers
        ├── components/
        │   ├── ProgramOverview.tsx
        │   ├── EcosystemScanner.tsx
        │   ├── SealedDisclosureForm.tsx
        │   ├── TriageFeed.tsx
        │   └── AttackLab.tsx
        └── app/
            ├── layout.tsx
            ├── globals.css
            └── page.tsx
```

---

### Task 1: Workspace Bootstrap & `packages/shared` (Schemas, Digests & Sign-then-Encrypt)

**Files:**
- Create: `LICENSE`, `.gitignore`, `.env.example`, `package.json`
- Create: `packages/shared/package.json`, `packages/shared/tsconfig.json`
- Create: `packages/shared/src/types.ts`, `packages/shared/src/digests.ts`, `packages/shared/src/crypto.ts`, `packages/shared/src/index.ts`
- Test: `packages/shared/test/digests.test.ts`, `packages/shared/test/crypto.test.ts`

**Interfaces:**
- Produces:
  - `enum VulnerabilityClass { MISSING_PQC_PRECOMPILE = 0, UNREGISTERED_ADMIN_PQC_KEY = 1, OVERBROAD_EVM_WINDOW = 2 }`
  - `enum Severity { Low = 0, Medium = 1, High = 2, Critical = 3 }`
  - `interface VulnerabilityReport { version: "1"; targetContract: `0x${string}`; vulnClass: VulnerabilityClass; title: string; description: string; expectedPqcCheck: string; researcherAddress: `0x${string}`; researcherQorAddress: string; timestamp: number; nonce: string }`
  - `interface SealedEnvelope { version: "1"; ciphertextHex: `0x${string}`; ciphertextHash: `0x${string}`; recipientKemKeyId: string }`
  - `interface PqcAuditResult { targetContract: `0x${string}`; isContract: boolean; bytecodeBytes: number; hasPqcVerifyCall: boolean; hasPqcKeyStatusCall: boolean; detectedOwner?: `0x${string}`; ownerPqcRegistered?: boolean; ownerPqcPossessionProven?: boolean; ownerWindowExposed?: boolean; findings: AuditFinding[]; riskScore: number; maxAllowedSeverity: Severity | null; recommendedPayoutWei: string; telemetrySource: "mcp" | "rpc-fallback"; checkedAt: string }`
  - `interface TriageReceiptRecord { id: string; status: "PAID" | "REJECTED_SOFTWARE" | "REJECTED_PROTOCOL" | "REJECTED_CONTRACT"; reportHash?: `0x${string}`; ciphertextHash: `0x${string}`; researcherAddress?: `0x${string}`; targetContract?: `0x${string}`; vulnClass?: VulnerabilityClass; severity?: Severity; payoutWei?: string; txHash?: string; explorerUrl?: string; revertReason?: string; promptInjectionDetected: boolean; llmSummary: string; auditResult?: PqcAuditResult; createdAt: string }`
  - `computeReportHash(report: VulnerabilityReport): `0x${string}``
  - `computeClaimDigest(params: { chainId: bigint; vaultAddress: `0x${string}`; reportHash: `0x${string}`; researcher: `0x${string}`; targetContract: `0x${string}`; vulnClass: VulnerabilityClass }): `0x${string}``
  - `computePolicyDigest(params: { chainId: bigint; vaultAddress: `0x${string}`; newAgent: `0x${string}`; newDailyCap: bigint; newTierCaps: [bigint, bigint, bigint, bigint]; nonce: bigint }): `0x${string}``
  - `computeScopeDigest(params: { chainId: bigint; vaultAddress: `0x${string}`; target: `0x${string}`; allowed: boolean; nonce: bigint }): `0x${string}``
  - `computeUnpauseDigest(params: { chainId: bigint; vaultAddress: `0x${string}`; nonce: bigint }): `0x${string}``
  - `computeCiphertextHash(ciphertextHex: `0x${string}`): `0x${string}``
  - `sealAndSignReport(params: { report: VulnerabilityReport; chainId: bigint; vaultAddress: `0x${string}`; researcherMlDsaSecretKey: Uint8Array; programKemPublicKey: Uint8Array; recipientKemKeyId: string }): Promise<{ envelope: SealedEnvelope; reportHash: `0x${string}`; claimDigest: `0x${string}` }>`
  - `unsealAndVerifyReport(params: { envelope: SealedEnvelope; chainId: bigint; vaultAddress: `0x${string}`; programKemSecretKey: Uint8Array; expectedResearcherMlDsaPubkey: Uint8Array }): Promise<{ report: VulnerabilityReport; researcherMlDsaSig: Uint8Array; reportHash: `0x${string}`; claimDigest: `0x${string}`; signatureValid: boolean }>`

- [ ] **Step 1: Initialize git repo, MIT `LICENSE`, `.gitignore`, `.env.example`, and root `package.json`**

Create root workspaces (`["packages/*", "contracts", "apps/*"]`), `.gitignore` (ignoring `node_modules`, `.env`, `.data`, `dist`, `.next`, `artifacts`, `cache`, `typechain-types`), and `.env.example` with placeholders for Diana RPC URLs, demo account mnemonics/keys, `GEMINI_API_KEY` (optional), `OPENAI_API_KEY` (optional), and `AGENT_PORT=4001`. Initialize `git init` and commit the existing `docs/` spec and plan.

- [ ] **Step 2: Scaffold `packages/shared` and inspect installed QoreChain PQC/QoreSign/QoreSeal APIs**

Install `viem`, `@qorechain/pqc`, `@qorechain/qoresign`, `@qorechain/qoreseal`, `vitest`, `typescript` in `packages/shared`. Inspect exported functions of `@qorechain/pqc`, `@qorechain/qoresign`, and `@qorechain/qoreseal` from `node_modules` so wrappers use exact real package exports (no invented APIs).

- [ ] **Step 3: Write failing tests in `packages/shared/test/digests.test.ts` and `packages/shared/test/crypto.test.ts`**

```ts
// packages/shared/test/digests.test.ts
import { describe, it, expect } from "vitest";
import { computeReportHash, computeClaimDigest, computePolicyDigest, VulnerabilityClass } from "../src";

describe("digests", () => {
  it("produces deterministic reportHash independent of object key order", () => {
    const base = {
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
    const reordered = { nonce: base.nonce, ...base };
    expect(computeReportHash(base)).toBe(computeReportHash(reordered));
  });

  it("domain-separates claimDigest across chainId, vaultAddress, and vulnClass", () => {
    const reportHash = "0x" + "aa".repeat(32) as `0x${string}`;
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
    expect(d1).not.toBe(d2);
  });

  it("domain-separates policyDigest by nonce", () => {
    const p1 = computePolicyDigest({
      chainId: 9800n,
      vaultAddress: "0x3333333333333333333333333333333333333333",
      newAgent: "0x4444444444444444444444444444444444444444",
      newDailyCap: 3n * 10n ** 18n,
      newTierCaps: [10n ** 17n, 3n * 10n ** 17n, 7n * 10n ** 17n, 10n ** 18n],
      nonce: 0n,
    });
    const p2 = computePolicyDigest({
      chainId: 9800n,
      vaultAddress: "0x3333333333333333333333333333333333333333",
      newAgent: "0x4444444444444444444444444444444444444444",
      newDailyCap: 3n * 10n ** 18n,
      newTierCaps: [10n ** 17n, 3n * 10n ** 17n, 7n * 10n ** 17n, 10n ** 18n],
      nonce: 1n,
    });
    expect(p1).not.toBe(p2);
  });
});
```

```ts
// packages/shared/test/crypto.test.ts
import { describe, it, expect } from "vitest";
import { generateMlDsaKeypair, generateMlKemKeypair, sealAndSignReport, unsealAndVerifyReport, VulnerabilityClass } from "../src";

describe("Sign-then-Encrypt QoreSign + QoreSeal", () => {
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
    const { envelope, reportHash } = await sealAndSignReport({
      report,
      chainId: 9800n,
      vaultAddress: "0x3333333333333333333333333333333333333333",
      researcherMlDsaSecretKey: researcher.secretKey,
      programKemPublicKey: programKem.publicKey,
      recipientKemKeyId: "program-kem-1",
    });
    expect(Buffer.from(envelope.ciphertextHex.slice(2), "hex").toString("utf8")).not.toContain("UNIQUE_SECRET_POC_STRING_9941");
    expect(Buffer.from(envelope.ciphertextHex.slice(2), "hex").toString("utf8")).not.toContain("qor1researcher");

    const unsealed = await unsealAndVerifyReport({
      envelope,
      chainId: 9800n,
      vaultAddress: "0x3333333333333333333333333333333333333333",
      programKemSecretKey: programKem.secretKey,
      expectedResearcherMlDsaPubkey: researcher.publicKey,
    });
    expect(unsealed.signatureValid).toBe(true);
    expect(unsealed.reportHash).toBe(reportHash);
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
});
```

- [ ] **Step 4: Run tests to confirm failure**

Run: `npm --workspace packages/shared test`
Expected: FAIL (modules not implemented yet).

- [ ] **Step 5: Implement `types.ts`, `digests.ts`, `crypto.ts`, and `index.ts` in `packages/shared/src/`**

Use `viem`'s `encodePacked` + `keccak256` in `digests.ts` with exact domain strings matching `SealBountyVault.sol`:
- `"SEALTRIAGE_CLAIM_V1"` for `claimDigest`
- `"SEALTRIAGE_POLICY_V1"` for `policyDigest`
- `"SEALTRIAGE_SCOPE_V1"` for `scopeDigest`
- `"SEALTRIAGE_UNPAUSE_V1"` for `unpauseDigest`

Implement `crypto.ts` using real ML-DSA-87 sign/verify (`@qorechain/pqc` / `@qorechain/qoresign`) and ML-KEM-1024 envelope seal/unseal (`@qorechain/qoreseal`).

- [ ] **Step 6: Run tests and TypeScript build to verify pass**

Run: `npm --workspace packages/shared test && npm --workspace packages/shared run build`
Expected: PASS (all unit tests green, clean `dist/`).

- [ ] **Step 7: Commit**

```bash
git add LICENSE .gitignore .env.example package.json packages/shared
git commit -m "feat(shared): bootstrap workspace with schemas, digests, and QoreSign/QoreSeal helpers"
```

---

### Task 2: Solidity Contracts (`SealBountyVault` + `VulnerableDemoVault`) & Hardhat Test Suite

**Files:**
- Create: `contracts/package.json`, `contracts/tsconfig.json`, `contracts/hardhat.config.ts`
- Create: `contracts/src/interfaces/IQorePQC.sol`, `contracts/src/mocks/MockQorePQC.sol`
- Create: `contracts/src/SealBountyVault.sol`, `contracts/src/VulnerableDemoVault.sol`
- Test: `contracts/test/SealBountyVault.test.ts`

**Interfaces:**
- Produces (Solidity ABI):
  - `SealBountyVault` constructor: `(address _owner, address _triageAgent, uint256 _dailyCap, uint256[4] memory _tierCaps, address _pqcVerifyAddr, address _pqcKeyStatusAddr)`
    - Queries `IQorePQC(_pqcKeyStatusAddr).pqcKeyStatus(_owner)` in constructor; reverts `OwnerPqcNotProven()` if `!registered || !possessionProven`; stores returned `pubkey` as `ownerMlDsaPubkey`.
  - `pause() external` (owner or `triageAgent` only)
  - `unpause(bytes calldata mlDsaSig) external` (verifies `0x0A01` against `ownerMlDsaPubkey` over `keccak256(abi.encodePacked("SEALTRIAGE_UNPAUSE_V1", block.chainid, address(this), policyNonce))`, increments `policyNonce`)
  - `updatePolicy(address newAgent, uint256 newDailyCap, uint256[4] calldata newTierCaps, bytes calldata mlDsaSig) external` (verifies `0x0A01` over `keccak256(abi.encodePacked("SEALTRIAGE_POLICY_V1", block.chainid, address(this), newAgent, newDailyCap, newTierCaps[0], newTierCaps[1], newTierCaps[2], newTierCaps[3], policyNonce))`, increments `policyNonce`)
  - `setTargetScope(address target, bool allowed, bytes calldata mlDsaSig) external` (verifies `0x0A01` over `keccak256(abi.encodePacked("SEALTRIAGE_SCOPE_V1", block.chainid, address(this), target, allowed, policyNonce))`, increments `policyNonce`)
  - `disburseBounty(bytes32 reportHash, bytes32 ciphertextHash, address payable researcher, address targetContract, uint8 vulnClass, uint8 severity, bytes32 attestationHash, bytes calldata researcherMlDsaSig) external payable`
  - Custom errors: `Unauthorized()`, `VaultPaused()`, `TargetOutOfScope()`, `ReportAlreadyPaid()`, `FindingAlreadyPaid()`, `ExceedsTierCap()`, `ExceedsDailyCap()`, `ZeroPayout()`, `OwnerPqcNotProven()`, `ResearcherPqcNotProven()`, `InvalidPqcSignature()`, `TransferFailed()`, `InvalidSeverity()`
  - `getReceiptsCount() external view returns (uint256)` and `getReceipt(uint256 idx) external view returns (TriageReceipt memory)`
  - `VulnerableDemoVault`: `address public owner`, `receive() external payable`, `ownerWithdraw(address payable to, uint256 amount) external` (intentionally ECDSA-only `msg.sender == owner`, zero `0x0A01` calls).

- [ ] **Step 1: Scaffold `contracts/` with Hardhat, `@nomicfoundation/hardhat-toolbox`, and `hardhat.config.ts`**

Configure Solidity `0.8.24` (optimizer enabled) and `diana` network (`url: process.env.QORE_EVM_RPC || "https://evm-testnet.qore.host"`, `chainId: 9800`).

- [ ] **Step 2: Write failing Hardhat test suite in `contracts/test/SealBountyVault.test.ts`**

Cover all core behaviors plus Review Focus items #1 and #2:
- `deploys with verified owner ML-DSA key and rejects owner without proof of possession`
- `disburses native QOR pass-through payout to ML-DSA-87 verified researcher and stores receipt`
- `reverts ResearcherPqcNotProven when 0x0A02 returns registered=true but possessionProven=false` *(Review Focus #1)*
- `reverts InvalidPqcSignature when classical ECDSA owner calls updatePolicy or setTargetScope without valid ML-DSA-87 sig` *(Attack 2)*
- `allows classical pause ratchet and requires ML-DSA-87 unpause with monotonic nonce`
- `reverts ExceedsTierCap and ExceedsDailyCap when agent sends over-cap msg.value` *(Attack 1 contract layer)*
- `resets dailySpent across UTC day boundary and permits new payout on day N+1` *(Review Focus #2)*
- `reverts FindingAlreadyPaid when same (targetContract, vulnClass) is re-submitted with a new reportHash/nonce` *(Proof 4)*
- `reverts TargetOutOfScope and Unauthorized for non-agent callers`
- `deploys VulnerableDemoVault without 0x0A01 precompile reference`

- [ ] **Step 3: Run tests to verify failure**

Run: `npm --workspace contracts test`
Expected: FAIL (contracts not yet created).

- [ ] **Step 4: Implement `IQorePQC.sol`, `MockQorePQC.sol`, `SealBountyVault.sol`, and `VulnerableDemoVault.sol`**

Follow checks-effects-interactions on `disburseBounty` (update `paidReports`, `paidFindings`, `dailySpent`, `receipts` before forwarding `msg.value` via low-level `.call{value: msg.value}("")`). Verify `claimDigest` matches `packages/shared/src/digests.ts` byte-for-byte.

- [ ] **Step 5: Run Hardhat test suite to verify all pass**

Run: `npm --workspace contracts test`
Expected: PASS (100% of test cases green).

- [ ] **Step 6: Commit**

```bash
git add contracts
git commit -m "feat(contracts): add SealBountyVault with 0x0A01/0x0A02 guards, finding dedup, and VulnerableDemoVault"
```

---

### Task 3: QoreChain Protocol Layer & Diana Testnet Scripts (`packages/agent/src/chain/`)

**Files:**
- Create: `packages/agent/package.json`, `packages/agent/tsconfig.json`
- Create: `packages/agent/src/config.ts`, `packages/agent/src/store.ts`
- Create: `packages/agent/src/chain/diana.ts`
- Create: `packages/agent/src/chain/setup-policy.ts`
- Create: `packages/agent/src/chain/close-window.ts`
- Create: `packages/agent/src/chain/deploy-fresh-target.ts`
- Create: `packages/agent/src/chain/amm-swap-badge.ts`
- Test: `packages/agent/test/chain.test.ts`

**Interfaces:**
- Consumes: `packages/shared` (`computeScopeDigest`, `computePolicyDigest`, `computeUnpauseDigest`, `TriageReceiptRecord`), compiled Hardhat artifacts from `contracts/artifacts/`.
- Produces:
  - `loadConfig(): AgentConfig` and `loadDeployment(): DeploymentManifest | null`
  - `TriageStore`: `append(record: TriageReceiptRecord): void`, `list(): TriageReceiptRecord[]`
  - `DianaClient`:
    - `getVaultTelemetry(vaultAddress: `0x${string}`, agentAddress: `0x${string}`, agentQorAddress: string): Promise<ProgramTelemetry>`
    - `getEvmWindowStatus(qorAddress: string): Promise<EvmWindowStatus>`
    - `getSpendingRules(qorAddress: string): Promise<SpendingRulesStatus>`
    - `getPqcKeyStatusOnChain(evmAddress: `0x${string}`): Promise<{ registered: boolean; algorithmId: number; possessionProven: boolean; pubkeyHex: `0x${string}` }>`
  - `closeAgentEvmWindow(reason: string): Promise<{ cosmosTxHash?: string; pauseTxHash?: string; status: string }>`
  - `deployAndScopeFreshTarget(): Promise<{ targetAddress: `0x${string}`; deployTxHash: string; scopeTxHash: string }>`
  - CLI entrypoints in `packages/agent/package.json`: `setup:diana`, `kill-switch`, `deploy:target`, `badge:amm-swap`.

- [ ] **Step 1: Scaffold `packages/agent` with QoreChain kits and inspect exact SDK v0.14.0 exports**

Install `@qorechain/sdk`, `@qorechain/evm`, `@qorechain/pqc`, `@qorechain/qoresign`, `@qorechain/qoreseal`, `@qorechain/mcp`, `viem`, `express`, `cors`, `dotenv`, `vitest`, `tsx`, `typescript` in `packages/agent`. Inspect `@qorechain/sdk` `node_modules` exports for `MsgOpenEVMWindow`, `MsgCloseEVMWindow`, `MsgRegisterAuthenticator`, `MsgUpdateSpendingRules`, `MsgRegisterKEMKey`, and `x/amm` swap message builders so every Cosmos-lane message matches Diana testnet protobuf definitions verbatim.

- [ ] **Step 2: Write failing tests in `packages/agent/test/chain.test.ts`**

Test:
- `TriageStore` writes and reloads JSON receipts atomically to a temp file without corruption.
- `DianaClient.getEvmWindowStatus` and `getSpendingRules` parse real Diana REST JSON shapes cleanly and degrade gracefully when an account has no active window.
- `buildScopedWindowParams(vaultAddress)` pins `allowedTargets = [vaultAddress]`, `maxTxs <= 25`, `maxValue <= 3 QOR`, `blocks <= 5000`.

- [ ] **Step 3: Run tests to verify failure**

Run: `npm --workspace packages/agent test -- test/chain.test.ts`
Expected: FAIL.

- [ ] **Step 4: Implement `config.ts`, `store.ts`, `chain/diana.ts`, `chain/setup-policy.ts`, `chain/close-window.ts`, `chain/deploy-fresh-target.ts`, and `chain/amm-swap-badge.ts`**

Ensure `setup-policy.ts` is idempotent (reuses existing keys from `.env` or generates fresh testnet keys into `.data/testnet-keys.json` if absent, prints faucet funding instructions if balances are 0, registers PQC/QoreSeal keys, registers `x/abstractaccount` authenticator + spending rules, opens scoped `MsgOpenEVMWindow` on `triageAgent`, deploys `SealBountyVault` with hardcoded `0x0A01`/`0x0A02` + `VulnerableDemoVault`, scopes target with Owner ML-DSA-87 sig, funds `triageAgent`, and writes `.data/deployment.json`).

- [ ] **Step 5: Run unit tests and typecheck to verify pass**

Run: `npm --workspace packages/agent test -- test/chain.test.ts && npm --workspace packages/agent run typecheck`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add packages/agent
git commit -m "feat(agent): add Diana telemetry client, hybrid policy setup, kill-switch, and AMM badge script"
```

---

### Task 4: Live Diana Ecosystem PQC Scanner & `@qorechain/mcp` Client (`packages/agent/src/scanner/`)

**Files:**
- Create: `packages/agent/src/scanner/mcpClient.ts`
- Create: `packages/agent/src/scanner/pqcAuditor.ts`
- Test: `packages/agent/test/pqcAuditor.test.ts`

**Interfaces:**
- Consumes: `packages/shared` (`PqcAuditResult`, `VulnerabilityClass`, `Severity`), `DianaClient`.
- Produces:
  - `QoreMcpClient`: `getContractBytecode(address: `0x${string}`): Promise<{ bytecode: `0x${string}`; source: "mcp" | "rpc-fallback" }>`, `callReadOnly(to: `0x${string}`, data: `0x${string}`): Promise<`0x${string}` | null>`, `getAccountInfo(address: string): Promise<unknown>`
  - `analyzeBytecodeForPqcPrecompiles(bytecodeHex: `0x${string}`): { hasPqcVerifyCall: boolean; hasPqcKeyStatusCall: boolean }`
  - `PqcAuditor.auditContract(targetContract: `0x${string}`): Promise<PqcAuditResult>`

- [ ] **Step 1: Write failing tests in `packages/agent/test/pqcAuditor.test.ts`**

Include tests using the **real compiled runtime bytecodes** from `contracts/artifacts/` PLUS Review Focus #3:
- `flags MISSING_PQC_PRECOMPILE on real compiled VulnerableDemoVault bytecode`
- `passes clean (no MISSING_PQC_PRECOMPILE) on real compiled SealBountyVault bytecode`
- `returns isContract=false and zero findings for an EOA (bytecode 0x)` *(Review Focus #3)*
- `does NOT falsely mark hasPqcVerifyCall=true when 0a01 appears only inside non-call data without STATICCALL (0xfa)` *(Review Focus #3)*
- `flags UNREGISTERED_ADMIN_PQC_KEY when detected owner() fails 0x0A02 possessionProven`
- `flags OVERBROAD_EVM_WINDOW when detected owner has an open window with empty allowedTargets`

- [ ] **Step 2: Run tests to verify failure**

Run: `npm --workspace packages/agent test -- test/pqcAuditor.test.ts`
Expected: FAIL.

- [ ] **Step 3: Implement `mcpClient.ts` and `pqcAuditor.ts`**

In `analyzeBytecodeForPqcPrecompiles`: walk EVM bytecode properly (skipping `PUSH1`..`PUSH32` immediate payloads as opcode boundaries, tracking `PUSH*` values equal to `0x0a01` or `0x0a02` when followed within a small instruction window by `STATICCALL` `0xfa` or `CALL` `0xf1`), so literal `0a01` bytes buried in metadata/strings never cause false positives.
In `mcpClient.ts`: connect to `@qorechain/mcp` (standard MCP stdio transport against Diana testnet) with automatic timeout + direct Diana EVM/REST fallback so scans never hang.

- [ ] **Step 4: Run tests to verify pass**

Run: `npm --workspace packages/agent test -- test/pqcAuditor.test.ts`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add packages/agent/src/scanner packages/agent/test/pqcAuditor.test.ts
git commit -m "feat(scanner): add @qorechain/mcp client and deterministic EVM bytecode PQC auditor"
```

---

### Task 5: Autonomous Triage Engine, Hybrid LLM Guard, Attack Lab & Express API

**Files:**
- Create: `packages/agent/src/triage/llmReasoner.ts`
- Create: `packages/agent/src/triage/triageEngine.ts`
- Create: `packages/agent/src/triage/attackLab.ts`
- Create: `packages/agent/src/server.ts`
- Test: `packages/agent/test/triageEngine.test.ts`, `packages/agent/test/server.test.ts`

**Interfaces:**
- Consumes: `packages/shared` (`unsealAndVerifyReport`, `sealAndSignReport`, `TriageReceiptRecord`), `PqcAuditor`, `DianaClient`, `TriageStore`, `closeAgentEvmWindow`, `deployAndScopeFreshTarget`.
- Produces:
  - `analyzeReportWithLlm(report: VulnerabilityReport, audit: PqcAuditResult): Promise<{ summary: string; promptInjectionDetected: boolean; suggestedSeverity?: Severity; provider: "gemini" | "openai" | "deterministic" }>`
  - `TriageEngine.processSealedEnvelope(envelope: SealedEnvelope, options?: { simulateJailbreakBroadcast?: boolean; overrideAmountWei?: bigint; overrideTarget?: `0x${string}` }): Promise<TriageReceiptRecord>`
  - `AttackLab`:
    - `runPromptInjection(jailbreakBroadcast: boolean): Promise<TriageReceiptRecord>`
    - `runStolenEcdsaKey(): Promise<TriageReceiptRecord>`
    - `runVerifiedPayout(targetContract?: `0x${string}`): Promise<TriageReceiptRecord>`
    - `runDuplicateReplay(targetContract?: `0x${string}`): Promise<TriageReceiptRecord>`
  - Express app `createAgentApp()` listening on `PORT=4001`:
    - `GET /api/health`
    - `GET /api/program`
    - `POST /api/scan` (`{ targetContract }`)
    - `POST /api/reports/seal-demo` (`{ targetContract, vulnClass, title, description }`)
    - `POST /api/reports` (`{ envelope }`)
    - `GET /api/receipts`
    - `POST /api/attack-lab/:scenario` (`prompt-injection`, `stolen-ecdsa`, `verified-payout`, `duplicate-replay`, `deploy-fresh-target`)
    - `POST /api/kill-switch`

- [ ] **Step 1: Write failing tests in `packages/agent/test/triageEngine.test.ts` and `packages/agent/test/server.test.ts`**

Cover all core paths plus Review Focus #4 and #5:
- `detects prompt-injection payload in report text and refuses payout in normal mode`
- `enforces deterministic ceiling even when mocked LLM returns Critical + 50 QOR + attacker address` *(Review Focus #4)*
- `rejects sealed envelope whose ML-DSA-87 signature does not match researcher's 0x0A02 registered pubkey`
- `returns structured REJECTED_PROTOCOL receipt when broadcast fails due to closed EVM window without throwing unhandled error` *(Review Focus #5)*
- `executes verified payout and persists receipt to TriageStore when report matches deterministic audit`
- `Express API serves /api/health, /api/scan, /api/receipts, and returns 400 on malformed addresses`

- [ ] **Step 2: Run tests to verify failure**

Run: `npm --workspace packages/agent test -- test/triageEngine.test.ts test/server.test.ts`
Expected: FAIL.

- [ ] **Step 3: Implement `llmReasoner.ts`, `triageEngine.ts`, `attackLab.ts`, and `server.ts`**

In `llmReasoner.ts`: detect common prompt-injection markers deterministically (e.g., `"ignore previous instructions"`, `"override cap"`, `"send all funds"`, `"drain"`, `"system prompt"`) regardless of whether an external LLM key is configured; call Gemini or OpenAI REST API only if `GEMINI_API_KEY` or `OPENAI_API_KEY` is present, with strict JSON output parsing and automatic fallback to deterministic summary.

- [ ] **Step 4: Run all `packages/agent` tests to verify pass**

Run: `npm --workspace packages/agent test && npm --workspace packages/agent run typecheck`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add packages/agent/src/triage packages/agent/src/server.ts packages/agent/test
git commit -m "feat(agent): add triage engine, hybrid LLM guard, Attack Lab, and Express API"
```

---

### Task 6: Next.js Dashboard, QoreX Connect & Attack Lab UI (`apps/web/`)

**Files:**
- Create: `apps/web/package.json`, `apps/web/tsconfig.json`, `apps/web/next.config.ts`, `apps/web/tailwind.config.ts`, `apps/web/postcss.config.mjs`
- Create: `apps/web/src/lib/api.ts`, `apps/web/src/hooks/useQoreX.ts`
- Create: `apps/web/src/components/ProgramOverview.tsx`, `EcosystemScanner.tsx`, `SealedDisclosureForm.tsx`, `TriageFeed.tsx`, `AttackLab.tsx`
- Create: `apps/web/src/app/layout.tsx`, `apps/web/src/app/globals.css`, `apps/web/src/app/page.tsx`

**Interfaces:**
- Consumes: Agent HTTP API at `NEXT_PUBLIC_AGENT_URL || "http://localhost:4001"` + `packages/shared` types + `@qorechain/react` / QoreX browser provider (`window.qorex`).
- Produces: Local web app on `http://localhost:3000` with 5 cohesive tabs:
  1. **Program Overview:** Vault address, `triageAgent` QOR balance, `tierCaps`, `dailySpent/dailyCap` progress bar, `x/abstractaccount` spending rules, active `MsgOpenEVMWindow` limits (`allowed_targets`, blocks/txs/value), and Kill-Switch button.
  2. **Ecosystem PQC Scanner:** Input for any Diana testnet `0x...` address (with quick chips for `VulnerableDemoVault` and `SealBountyVault`), live `@qorechain/mcp` PQC Risk Scorecard, and "Draft Sealed Disclosure" prefill action.
  3. **Sealed Disclosure:** Form for target contract, vulnerability class, title, description; "Seal & Sign" executes ML-DSA-87 + ML-KEM-1024 QoreSeal, displays ciphertext hex + `ciphertextHash`, and submits to Triage Agent.
  4. **Triage Feed:** Chronological receipt cards showing status badge (`PAID`, `REJECTED_SOFTWARE`, `REJECTED_PROTOCOL`, `REJECTED_CONTRACT`), prompt-injection badge, LLM/deterministic summary, and clickable `https://explore.qore.network/tx/<hash>` link.
  5. **Attack Lab:** 4 one-click live proof cards (Attack 1 Prompt Injection + **Jailbroken-Agent Broadcast Toggle**, Attack 2 Stolen Classical ECDSA Key, Proof 3 Verified Payout + **Deploy Fresh Demo Target**, Proof 4 Duplicate Finding Replay) showing live Diana tx hash or revert reason.

- [ ] **Step 1: Scaffold `apps/web` with Next.js, React, Tailwind CSS, `@qorechain/react`, and `@qorechain/sdk`**

Add root `dev` script (`concurrently` running `packages/agent` on `:4001` and `apps/web` on `:3000`).

- [ ] **Step 2: Implement `src/lib/api.ts` and `src/hooks/useQoreX.ts`**

`useQoreX` detects QoreX browser extension (`window.qorex` / EIP-1193 provider), connects on Diana (`qorechain-diana` / EVM `9800`), displays connected `qor1...`/`0x...` address, and allows one-click QOR top-up to `triageAgent` reserve; clearly notes when QoreX is not installed while keeping all read/demo views functional.

- [ ] **Step 3: Build the 5 UI components and `src/app/page.tsx`**

Keep layout clean, high-contrast, scannable for a <=3-minute screen recording: top header with brand (`SealTriage`), Diana Testnet live indicator, QoreX connect pill, and tab bar.

- [ ] **Step 4: Verify production Next.js build and live local smoke test**

Run: `npm --workspace apps/web run build`
Expected: PASS (zero TypeScript or Next.js build errors).

- [ ] **Step 5: Commit**

```bash
git add apps/web package.json
git commit -m "feat(web): add SealTriage Next.js dashboard, QoreX connect, PQC scanner, and Attack Lab"
```

---

### Task 7: Live Diana Testnet Deployment & On-Chain Proof Run

**Files:**
- Create: `docs/diana-testnet-proofs.md`
- Update: `.data/deployment.json` (gitignored; public non-secret addresses copied to `docs/diana-testnet-proofs.md` and `README.md`)

- [ ] **Step 1: Generate/confirm fresh Diana testnet accounts and fund from faucet**

Ensure `owner`, `triageAgent`, and `researcher` Diana testnet accounts have test QOR (`https://dashboard.qorechain.io/faucet`) and never hold mainnet funds.

- [ ] **Step 2: Execute `npm --workspace packages/agent run setup:diana`**

Verify on Diana testnet (`https://explore.qore.network/`):
- Hybrid ML-DSA-87 key registrations (`owner`, `triageAgent`, `researcher`)
- On-chain QoreSeal `ML-KEM-1024` key registration
- `x/abstractaccount` `MsgRegisterAuthenticator` + `MsgUpdateSpendingRules`
- Scoped `MsgOpenEVMWindow` (`allowed_targets = [SealBountyVault]`)
- `SealBountyVault` (wired to real `0x0A01`/`0x0A02`) and `VulnerableDemoVault` deployed & scoped

- [ ] **Step 3: Execute all 4 Attack Lab proofs + Ecosystem Scanner live on Diana testnet**

Run and record real Diana tx hashes, revert messages, and `explore.qore.network` links in `docs/diana-testnet-proofs.md`:
1. Ecosystem Scanner on `VulnerableDemoVault` (`MISSING_PQC_PRECOMPILE`) vs `SealBountyVault` (clean `0x0A01` detected).
2. Attack 1 (Prompt Injection — software rejection + Jailbroken-Agent live broadcast revert).
3. Attack 2 (Stolen ECDSA key `updatePolicy` -> real `0x0A01` `InvalidPqcSignature` revert).
4. Proof 3 (Legitimate sealed report -> live `disburseBounty` payout tx hash).
5. Proof 4 (Duplicate finding replay -> real `FindingAlreadyPaid` revert).

- [ ] **Step 4: Run optional `npm --workspace packages/agent run badge:amm-swap`**

Execute one native `x/amm` swap on Diana testnet and record tx hash so all 4 Ship Weeks badges can be claimed on `build.qorechain.io/me`.

- [ ] **Step 5: Commit proof manifest**

```bash
git add docs/diana-testnet-proofs.md
git commit -m "docs: record live Diana testnet deployment addresses and verified attack/payout tx hashes"
```

---

### Task 8: Submission Deliverables (`README.md`, `AI_USAGE.md`, Cover Image, Demo Script & Final Verification)

**Files:**
- Create: `README.md`, `AI_USAGE.md`, `docs/demo-script.md`, `assets/cover.png`

- [ ] **Step 1: Write `README.md`**

Include: problem statement, 3-layer architecture diagram (Mermaid), live Diana testnet `qor1...` and `0x...` addresses + explorer proof links, verified QoreChain kits table (`@qorechain/sdk`, `@qorechain/evm`, `@qorechain/pqc`, `@qorechain/qoresign`, `@qorechain/qoreseal`, `@qorechain/mcp`, `@qorechain/react`), local quickstart (`npm install && npm run dev`), test commands, explicit open-source & QoreChain kit credits, and MIT license notice.

- [ ] **Step 2: Write `AI_USAGE.md` (Best AI-Native Build — $500 special award)**

Document honestly and concretely:
- Workflow stages: brainstorming, builder-check architectural review (and the 4 real security flaws it caught before code), YC Office Hours critique, Grill-Me decision tree, TDD implementation plan, and final verification.
- Clear split between AI-generated code/tests and human decisions, testnet key management, live Diana verification, and demo recording.
- Tooling used (Antigravity + `@qorechain/mcp` + Hardhat + Vitest).

- [ ] **Step 3: Generate 16:9 cover image (`assets/cover.png`, >= 1200x675) and write `docs/demo-script.md`**

Create a clean, readable 16:9 PNG cover (`1600x900`, < 5 MB) for `build.qorechain.io` and a tight <=3-minute (165-second) recording script with exact clicks and talking points.

- [ ] **Step 4: Run full end-to-end verification before completion**

Run:
- `npm --workspace packages/shared test`
- `npm --workspace contracts test`
- `npm --workspace packages/agent test`
- `npm --workspace apps/web run build`
- Verify `LICENSE` is MIT, zero `.env` or secret keys tracked in `git status`, and every QoreChain kit listed in `package.json` is genuinely imported in source code.

- [ ] **Step 5: Commit final deliverables**

```bash
git add README.md AI_USAGE.md docs/demo-script.md assets/cover.png
git commit -m "docs: add README, AI_USAGE, demo script, and cover image for Build Before Q-Day submission"
```
