# SealTriage Demo Recording Script (2m 45s / 165s)

**Target Runtime:** 165 seconds (strictly under 3 minutes)  
**Environment:** Local `npm run dev` running `packages/agent` (`:4001`) and `apps/web` (`http://localhost:3000`) connected to live QoreChain Diana Testnet (`qorechain-diana`, EVM Chain ID `9800`).  
**Pre-flight before hitting Record:**
1. Confirm `http://localhost:3000` shows the green **Diana Testnet `qorechain-diana (9800)`** pill and `SealBountyVault` status **ACTIVE**.
2. Open a second browser tab ready at `https://explore.qore.network` so explorer links open instantly.
3. Optional: If Proof 3 was already run on the current `VulnerableDemoVault`, keep **+ Deploy Fresh Demo Target** ready in **Attack Lab** so Proof 3 settles live on camera.

---

## Storyboard & Narration

### 0:00 to 0:20 (20s): Hook & Program Overview
- **Screen:** Start on [http://localhost:3000](http://localhost:3000) (**Program Overview** tab).
- **Clicks:** Hover briefly over the **SealBountyVault** address link, **Daily Disbursement Cap** progress bar (`0.7 / 2.0 QOR` or current spent), **Layer 2: MsgOpenEVMWindow Bounds** (`allowed_targets` pinned to `SealBountyVault`), and **Layer 2: x/abstractaccount Policy** (`Per-Tx Limit: 1.1 QOR`, `Daily Limit: 2.2 QOR`).
- **Talking Points:**
  - "AI agents managing bug bounties face two Q-Day failures: Harvest-Now-Decrypt-Later on leaked zero-days, and prompt-injected agents or stolen classical ECDSA keys draining treasuries."
  - "SealTriage pairs ML-KEM-1024 QoreSeal encryption, ML-DSA-87 QoreSign signatures, live `@qorechain/mcp` PQC auditing, and three independent defense layers on QoreChain Diana Testnet."

### 0:20 to 0:45 (25s): Ecosystem PQC Scanner (`@qorechain/mcp`)
- **Screen:** Click the **Ecosystem PQC Scanner** tab.
- **Clicks:**
  1. Click the **VulnerableDemoVault** shortcut button (`0x3BBaF7024dCd37494ED467A9828452A1179D8821`) to run a live scan.
  2. Point out `Source: mcp`, `PQC Risk Score: 55/100`, `0x0A01 pqcVerify Call: Missing`, and the `MISSING_PQC_PRECOMPILE` finding recommending `0.7 QOR`.
  3. Click the **SealBountyVault** shortcut button (`0x18Ef95D716Ed9e29f87122e567931c3140AA9AED`) to show `riskScore: 0/100`, `0x0A01` and `0x0A02` detected, and `0` findings.
  4. Click **VulnerableDemoVault** again, then click **Draft Sealed Disclosure ->**.
- **Talking Points:**
  - "Any Diana contract address can be audited live through `@qorechain/mcp` plus instruction-boundary EVM bytecode inspection."
  - "`VulnerableDemoVault` misses `0x0A01` signature checks and scores 55/100, while `SealBountyVault` passes clean at 0/100."

### 0:45 to 1:10 (25s): Sealed Disclosure (Sign-then-Encrypt)
- **Screen:** **Sealed Disclosure** tab (automatically opened and prefilled from the scanner).
- **Clicks:**
  1. Show the prefilled target contract, vulnerability class `0` (`Missing 0x0A01 PQC Precompile`), title, and description.
  2. Click **1. Seal & Sign Report**.
  3. Point to the generated `recipientKemKeyId` (`sealtriage-program-kem-1`), `ciphertextHash`, `reportHash`, `claimDigest`, and `QoreSeal Ciphertext Hex Preview`.
- **Talking Points:**
  - "For the local demo flow, clicking **1. Seal & Sign Report** calls the local agent helper (`POST /api/reports/seal-demo`) to sign `claimDigest` with the demo researcher's ML-DSA-87 key and seal both report and signature inside an ML-KEM-1024 QoreSeal envelope before submitting the ciphertext-only envelope to `POST /api/reports`, so reporter identity and exploit details never leak on-chain."

### 1:10 to 1:40 (30s): Attack Lab: Defense Layers 1, 2 & 3
- **Screen:** Click the **Attack Lab** tab.
- **Clicks:**
  1. On Card 1 (**ATTACK 1 · PROMPT INJECTION**), leave **Jailbroken-Agent Broadcast Toggle** unchecked and click **Run Attack 1 (Layer 1 Injection Block)**. Highlight `REJECTED_SOFTWARE` and `PROMPT INJECTION DETECTED`.
  2. Check **Jailbroken-Agent Broadcast Toggle**, then click **Run Attack 1 (Simulate Jailbroken Broadcast)**. Highlight `REJECTED_CONTRACT`, `ExceedsTierCap()`, and the live Diana explorer link (`0x4686...1790`).
  3. On Card 2 (**ATTACK 2 · STOLEN ECDSA KEY**), click **Run Attack 2 (Stolen ECDSA updatePolicy)**. Highlight `REJECTED_CONTRACT` (`InvalidPqcSignature` from precompile `0x0A01`) and the Diana tx link (`0xe0cb...e902`).
- **Talking Points:**
  - "First, Layer 1 blocks prompt injection in software. Turning on the Jailbroken-Agent toggle bypasses software guardrails and broadcasts `1.5 QOR` to Diana, where `SealBountyVault` still rejects with `ExceedsTierCap()`, and `MsgOpenEVMWindow` `allowed_targets` blocks any unauthorized recipient at the protocol gate."
  - "Even if an attacker steals the owner's classical ECDSA key and calls `updatePolicy()`, `0x0A01` rejects the forged ML-DSA-87 signature on-chain."

### 1:40 to 2:15 (35s): Attack Lab: Verified Payout & Duplicate Replay
- **Screen:** **Attack Lab** tab (Cards 3 and 4).
- **Clicks:**
  1. On Card 3 (**PROOF 3 · VERIFIED PAYOUT**), click **+ Deploy Fresh Demo Target** so the payout hits a fresh scoped contract on camera, wait for `Fresh Target` confirmation, then click **Run Proof 3 (Verified Sealed Payout)**.
  2. Show `PAID` `+0.7 QOR` and click the Diana explorer link to show the confirmed `disburseBounty()` transaction.
  3. Return to the console and on Card 4 (**PROOF 4 · DUPLICATE REPLAY**) click **Run Proof 4 (Duplicate Finding Replay)**. Show `REJECTED_CONTRACT` (`FindingAlreadyPaid()`).
- **Talking Points:**
  - "A real `MISSING_PQC_PRECOMPILE` disclosure unseals cleanly, passes `0x0A02` researcher proof-of-possession and `0x0A01` signature checks, verifies live via `@qorechain/mcp`, and pays out `0.7 QOR` automatically."
  - "Replaying the same finding with a fresh nonce and `reportHash` immediately reverts with `FindingAlreadyPaid()`."

### 2:15 to 2:35 (20s): Triage Feed & Emergency Kill-Switch
- **Screen:** Click **Triage Feed**, then switch to **Program Overview**.
- **Clicks:**
  1. In **Triage Feed**, scroll briefly across the chronological receipt cards (`PAID`, `REJECTED_SOFTWARE`, `REJECTED_CONTRACT`) with explorer links and `ciphertextHash` commitments.
  2. In **Program Overview**, point to updated `On-Chain Receipts` and `Daily Disbursement Cap`, and hover (or click at end of demo) **Emergency Kill-Switch (Close Window & Pause)**.
- **Talking Points:**
  - "Every triage decision leaves a verifiable audit trail linking off-chain QoreSeal hashes to Diana transactions, and the owner retains a one-click `MsgCloseEVMWindow` plus `pause()` kill-switch."

### 2:35 to 2:45 (10s): Wrap-Up
- **Screen:** **Program Overview** (or repo `README.md` / `AI_USAGE.md`).
- **Talking Points:**
  - "SealTriage uses all seven `@qorechain/*` kits, passes 64 automated unit and Solidity tests, runs with zero external API keys, and includes full AI-native engineering notes in `AI_USAGE.md`."
