# AI Usage & Engineering Log (`AI_USAGE.md`)

This log documents how AI tooling (`Antigravity` paired with `@qorechain/mcp`, Hardhat, and Vitest) was used to design, critique, build, test, and debug **SealTriage** for the *Build Before Q-Day* hackathon (**Best AI-Native Build** submission). Every milestone, commit, and bug fix listed below maps directly to files in this repository.

---

## 1. AI-Assisted Workflow Stages

### Stage 1: Brainstorming & 306-Project Ecosystem Scan

- Surveyed the 306 projects registered across Build Before Q-Day tracks to identify uncrowded problem territory and genuine QoreChain ecosystem pain points.
- Evaluated three candidate concepts: (1) an MEV-shielded native AMM rebalancer agent, (2) an autonomous post-quantum grant milestone verifier, and (3) **SealTriage**, an autonomous post-quantum zero-day triage and bounded bounty agent.
- Selected SealTriage because zero competitors in *Post-Quantum AI Agents* addressed Harvest-Now-Decrypt-Later (HNDL) vulnerability disclosure while naturally exercising QoreChain's `0x0A01` (`pqcVerify`), `0x0A02` (`pqcKeyStatus`), `QoreSeal`, `QoreSign`, `x/abstractaccount`, `MsgOpenEVMWindow`, and `@qorechain/mcp` together.

### Stage 2: Pre-Code Builder-Check Review (4 Security & Crypto Flaws Caught Early)

Before writing implementation code, an adversarial architecture review of the initial draft caught four concrete flaws and reshaped [docs/superpowers/specs/2026-12-01-sealtriage-design.md](docs/superpowers/specs/2026-12-01-sealtriage-design.md):

1. **AI runtime custody and key boundary:** Moving from vault-held funds or shared PQC keys to a non-custodial pass-through `payable disburseBounty(...)` design where `triageAgent` holds bounded QOR reserves under Owner cold `ML-DSA-87` control, while the AI runtime holds only a delegated classical key. This lets QoreChain's `x/abstractaccount` rules and `MsgOpenEVMWindow.maxValue` inspect every payout `msg.value` at the protocol layer.
2. **Fresh-nonce Sybil payout replay:** Tracking only `paidReports[reportHash]` would allow an attacker to resubmit the exact same vulnerability with a new `nonce` and `timestamp` until `dailyCap` drained. Added finding-level deduplication (`paidFindings[keccak256(abi.encodePacked(targetContract, vulnClass))]`) on-chain.
3. **Circular `ciphertextHash` inside `claimDigest`:** Including `ciphertextHash` in the researcher's signed digest prevented placing `researcherMlDsaSig` inside the QoreSeal `ML-KEM-1024` envelope without circular hashing. Separated `claimDigest` (signed before sealing) from `ciphertextHash` (computed over ciphertext and committed on-chain), preserving reporter confidentiality.
4. **Classical key policy loosening & untrusted PoC execution:** Restricted classical keys to a one-way `pause()` ratchet while gating `unpause()`, `updatePolicy()`, and `setTargetScope()` behind `0x0A01` `ML-DSA-87` verification and a monotonic `policyNonce`. Eliminated arbitrary exploit binary execution in favor of deterministic on-chain bytecode/`0x0A02`/window verification and strict LLM ceiling clamping.

### Stage 3: YC Office Hours Product Critique

- Stress-tested product usefulness beyond a single demo contract. Added two features directly from that critique:
  - **Ecosystem PQC Scanner:** Accepts any live Diana Testnet `0x...` address (`EcosystemScanner.tsx` + `PqcAuditor`), turning SealTriage into an instant PQC posture scanner for any contract on the network.
  - **Jailbroken-Agent Broadcast Toggle:** Added an explicit toggle on Attack 1 (`AttackLab.tsx`) that bypasses the Layer 1 software injection guard and forces a real Diana broadcast so judges can verify Layer 2 (`MsgOpenEVMWindow` `allowed_targets`) and Layer 3 (`ExceedsTierCap()`) enforcement on-chain.

### Stage 4: Grill-Me 5-Branch Decision Tree

Resolved five architectural branches into explicit locks before writing the implementation plan ([docs/superpowers/plans/2026-12-01-sealtriage-implementation-plan.md](docs/superpowers/plans/2026-12-01-sealtriage-implementation-plan.md)):

1. **Category & track:** Solo *Post-Quantum AI Agents* + *Best AI-Native Build* (`AI_USAGE.md`).
2. **Product scope:** Ecosystem PQC Scanner for any Diana contract + `SealBountyVault` and 4-proof Attack Lab on `VulnerableDemoVault`.
3. **Hosting & wallet split:** Local Next.js + Express full-stack (`npm run dev`) backed by live Diana Testnet contracts, QoreX browser wallet connection for funding/custom submissions, and pre-funded demo keys for repeatable Attack Lab runs.
4. **Account topology & asset:** Pass-through native `QOR` payouts plus `amm-swap-badge.ts` helper for native `x/amm` swap verification.
5. **AI reasoning mode:** Optional Gemini/OpenAI prose summarization with automatic zero-key deterministic fallback and strict deterministic ground-truth clamping.

### Stage 5: Subagent-Driven Development (SDD) Implementer & Reviewer Loops

Implemented Tasks 1 through 7 sequentially using RED-GREEN TDD, five pinned Review Focus regression checks, and automated spec + code review passes after each task. Five tasks required targeted fix rounds before approval, resolving 9 real code, protocol, and test defects across five fix commits:

| Task | Fix Commit | Defects Caught & Resolved During Review |
| :--- | :--- | :--- |
| **Task 1 (`packages/shared`)** | `160969a` | Added `assertValidSealedPayload` runtime schema and hex signature checks inside `unsealAndVerifyReport` so malformed decrypted JSON fails deterministically instead of crashing `pqVerify`. |
| **Task 3 (`packages/agent/src/chain`)** | `59b406a` | Fixed 4 defects: (1) added `deriveClassicalPrivateKeyFromMnemonic` so mnemonic-only agent keystores derive only secp256k1 without touching ML-DSA-87; (2) split `MsgUpdateSpendingRules`-only updates from duplicate `MsgRegisterAuthenticator` registration; (3) added `computeSetupFundingPlan` pre-flight check for partial owner balances; (4) fixed `isPoolActive` to reject `POOL_STATUS_INACTIVE`. |
| **Task 4 (`packages/agent/src/scanner`)** | `9766403` | Replaced network-dependent stdio MCP fallback test with a hermetic local JSON-RPC 2.0 stub script so offline and online test environments behave identically. |
| **Task 5 (`packages/agent/src/triage`)** | `e161649` | Fixed 2 defects: (1) added all 13 `SealBountyVault` custom error ABI definitions + raw 4-byte hex selector scanning to `classifyOnChainBroadcastError`; (2) added explicit `gas` limits on `sendTransaction` (`100_000n`) and `writeContract` (`400_000n`) so `viem` submits transactions to QoreChain's AnteHandler rather than failing early in `eth_estimateGas`. |
| **Task 6 (`apps/web`)** | `7b3753d` | Fixed React effect snap-back (`lastAutoFilledDemoRef`) in `EcosystemScanner.tsx` and `SealedDisclosureForm.tsx` so clearing an auto-filled `demoTargetAddress` input stays cleared. |

### Stage 6: Live Diana Testnet Integration & Protocol Debugging (`9221ac8`)

Running `setup:diana` and live Attack Lab proofs against `qorechain-diana` (`evmChainId: 9800`) uncovered three real protocol mismatches that local mocks could not expose:

1. **EIP-55 precompile checksums (`packages/agent/src/config.ts`):** `viem` rejected non-checksummed `0x...0A01` / `0x...0A02` literals in `deployContract` constructor ABI encoding. Fixed `CANONICAL_PQC_VERIFY` and `CANONICAL_PQC_KEY_STATUS` to EIP-55 valid `0x...0a01` and `0x...0a02`.
2. **Live `0x0a02` `pqcKeyStatus(address)` return tuple order:** Probing Diana Testnet revealed `0x0a02` returns `(bool registered, uint8 algorithmId, bytes pubkey, bool possessionProven)`, differing from both `@qorechain/evm@0.14.0`'s older 3-output ABI and our initial `(bool, uint8, bool, bytes)` assumption. Fixed `IQorePQC.sol`, `MockQorePQC.sol`, `SealBountyVault.sol` (`_queryKeyStatus`), `diana.ts`, `pqcAuditor.ts`, and all unit/integration fixtures in commit `9221ac8`.
3. **Live `disburseBounty` gas consumption & window budget refresh:** Live `eth_estimateGas` for `disburseBounty` (executing `0x0a02`, `0x0a01` ML-DSA-87 verification, receipt storage, and native transfer) required `509,932` gas, causing our `400,000n` explicit gas limit to revert out-of-gas. Raised `disburseBounty` gas limit to `700_000n` in `triageEngine.ts` and added a `remainingValueUqor >= 1_500_000n` check in `setup-policy.ts` to refresh depleted windows.

---

## 2. Human vs. AI Ownership Split

| Responsibility | Owner | Notes |
| :--- | :--- | :--- |
| **Problem framing & architecture approvals** | Human | Chose SealTriage over alternative agent ideas, locked trade-offs during Office Hours & Grill-Me, and approved spec and plan milestones. |
| **Diana testnet wallets, funding & custody** | Human | Created/managed testnet accounts, funded `owner` from the Diana faucet, and kept `.env` and `.data/testnet-keys.json` local and gitignored. |
| **Live proof execution & video recording** | Human | Verified explorer receipts (`docs/diana-testnet-proofs.md`), inspected the local UI, and recorded the demo walkthrough (`docs/demo-script.md`). |
| **Solidity contracts & TypeScript monorepo** | AI (Human-reviewed) | Authored `contracts/`, `packages/shared/`, `packages/agent/`, and `apps/web/`, with human-guided review gates on every commit. |
| **Test suites & live protocol diagnostics** | AI (Human-verified) | Wrote 64 automated unit/contract tests (13 `shared`, 12 `contracts`, 39 `agent`) plus Next.js production build checks, and diagnosed live `0x0a02` / gas bugs against Diana RPC. |
| **Documentation & submission deliverables** | AI (Human-reviewed) | Authored `README.md`, `AI_USAGE.md`, `docs/demo-script.md`, and `diagrams/sealtriage-architecture.mmd` directly from verified code and transaction manifests. |

---

## 3. AI & Verification Tooling Used

- **Agentic IDE & Workflow:** Antigravity with structured spec, plan, SDD implementer/reviewer loops, and `/gstack-document-generate` + `/gstack-diagram` workflows
- **Chain Context & Live Auditing:** `@qorechain/mcp` (`0.1.1`) local stdio MCP server (`get_address_info`, `read_contract`, `get_pq_status`)
- **QoreChain Kits:** `@qorechain/sdk` (`0.14.0`), `@qorechain/evm` (`0.14.0`), `@qorechain/pqc` (`0.2.3`), `@qorechain/qoresign` (`0.2.0`), `@qorechain/qoreseal` (`0.1.0`), `@qorechain/react` (`0.14.0`)
- **Build & Test Harness:** Hardhat (`2.30.0`, Solidity `0.8.24`), Vitest (`2.1.9`), `viem` (`2.58.8`), Next.js (`15.5.29`), Express (`4.22.3`)
