# SealTriage Live Diana Testnet Deployment & On-Chain Proof Manifest

All addresses, transaction hashes, revert proofs, and balances below were executed and verified live on **QoreChain Diana Testnet** (`chainId: qorechain-diana`, `evmChainId: 9800`) on `2026-12-02`.

- **Cosmos RPC:** `https://rpc-testnet.qore.host`
- **Cosmos REST:** `https://api-testnet.qore.host`
- **EVM JSON-RPC:** `https://evm-testnet.qore.host`
- **Explorer:** `https://explore.qore.network`

---

## 1. Deployed Contracts & Public Actor Addresses

| Role / Artifact | Cosmos (`qor1...`) Address | EVM (`0x...`) Address | Explorer Link |
| :--- | :--- | :--- | :--- |
| **`SealBountyVault`** | — | `0x18Ef95D716Ed9e29f87122e567931c3140AA9AED` | [View Contract](https://explore.qore.network/address/0x18Ef95D716Ed9e29f87122e567931c3140AA9AED) |
| **`VulnerableDemoVault`** | — | `0x3BBaF7024dCd37494ED467A9828452A1179D8821` | [View Target](https://explore.qore.network/address/0x3BBaF7024dCd37494ED467A9828452A1179D8821) |
| **`owner` (Program Admin)** | `qor1r5tx60jd70yxzrss3k2rkkm6acwutmccjy7xsx` | `0x1d166d3e4DF3c8610e108d943B5B7Aee1DC5ef18` | [View Owner](https://explore.qore.network/address/0x1d166d3e4DF3c8610e108d943B5B7Aee1DC5ef18) |
| **`triageAgent` (Scoped Runtime)** | `qor1r4zh7y7vls62g47xyxvmk0evqdsufackcphuxg` | `0x1D457f13cCfc34a457c62199BB3f2c0361c4f716` | [View Agent](https://explore.qore.network/address/0x1D457f13cCfc34a457c62199BB3f2c0361c4f716) |
| **`researcher` (Bounty Recipient)** | `qor1lujav5h043lg38kt9up4tpag05q265k6f3jp57` | `0xff25d652efac7e889eCB2F035587A87d00ad52dA` | [View Researcher](https://explore.qore.network/address/0xff25d652efac7e889eCB2F035587A87d00ad52dA) |
| **Precompile `pqcVerify`** | — | `0x0000000000000000000000000000000000000a01` | Protocol precompile |
| **Precompile `pqcKeyStatus`** | — | `0x0000000000000000000000000000000000000a02` | Protocol precompile |

**Program Policy Configuration (`SealBountyVault`):**
- **QoreSeal `ML-KEM-1024` Recipient Key ID:** `sealtriage-program-kem-1` (registered on-chain via `x/pqc` `MsgRegisterKEMKey`)
- **Daily Cap (`dailyCap`):** `2.0 QOR` (`2000000000000000000` wei)
- **Tier Caps (`Low / Medium / High / Critical`):** `[0.1, 0.3, 0.7, 1.0]` QOR
- **`x/abstractaccount` Rule (`sealtriage-bounty-bounds`):** `perTxLimit = 1,100,000 uqor` (`1.1 QOR`), `dailyLimit = 2,200,000 uqor` (`2.2 QOR`), `allowedEvmCalls = [0x18Ef95D716Ed9e29f87122e567931c3140AA9AED]`
- **Scoped `MsgOpenEVMWindow` (`triageAgent`):** `allowed_targets = [0x18ef95d716ed9e29f87122e567931c3140aa9aed]`, `nativeOnly = false`, `maxTxs = 25`, `maxValue = 3,000,000 uqor` (`3.0 QOR`), `blocks = 5000`

---

## 2. Live Setup, Registration & Deployment Transactions

| Step | Action / Message | Tx Hash | Explorer Link |
| :--- | :--- | :--- | :--- |
| 1 | `owner` hybrid ML-DSA-87 PoP registration (`MsgRegisterPQCKeyV2`) | `7733CBE1761930441F6B3669108469884FBD79D8EB9C084A5E276F0F05140407` | [Tx](https://explore.qore.network/tx/7733CBE1761930441F6B3669108469884FBD79D8EB9C084A5E276F0F05140407) |
| 2 | `researcher` gas funding (`MsgSend` `0.2 QOR`) | `4CDFEDD6A00A77BC292B9D84468E098DBBF99AD8AC7043CE77858F283B21E143` | [Tx](https://explore.qore.network/tx/4CDFEDD6A00A77BC292B9D84468E098DBBF99AD8AC7043CE77858F283B21E143) |
| 3 | `triageAgent` reserve funding (`MsgSend` `2.5 QOR`) | `48E61DD52C19FC07307E8A0217F30542B335D296CEC6A15C6189C2325D11F8CD` | [Tx](https://explore.qore.network/tx/48E61DD52C19FC07307E8A0217F30542B335D296CEC6A15C6189C2325D11F8CD) |
| 4 | `triageAgent` hybrid ML-DSA-87 PoP registration (`MsgRegisterPQCKeyV2`) | `A0676A12B08AFA83732A76D6A160A6BDFFC5A01CCA56A97DC6309BAC1E429381` | [Tx](https://explore.qore.network/tx/A0676A12B08AFA83732A76D6A160A6BDFFC5A01CCA56A97DC6309BAC1E429381) |
| 5 | `researcher` hybrid ML-DSA-87 PoP registration (`MsgRegisterPQCKeyV2`) | `75EA6926CCA0C6AEF5EE18FD0E706CB9DF5D976FADB6C37F962B808D479844EF` | [Tx](https://explore.qore.network/tx/75EA6926CCA0C6AEF5EE18FD0E706CB9DF5D976FADB6C37F962B808D479844EF) |
| 6 | Program QoreSeal `ML-KEM-1024` key registration (`MsgRegisterKEMKey`) | `C3F975CF0BF33AF7515F92386B0AB237DFF956F70D28330C234627EF3DD2E403` | [Tx](https://explore.qore.network/tx/C3F975CF0BF33AF7515F92386B0AB237DFF956F70D28330C234627EF3DD2E403) |
| 7 | `owner` temporary deploy `MsgOpenEVMWindow` (expired at height `11157606`) | `B16D03A29E5A71A43E8F3B3AE01CBF9D2CEE3A9E37BD2EFE10EC19E8BBBF87EA` | [Tx](https://explore.qore.network/tx/B16D03A29E5A71A43E8F3B3AE01CBF9D2CEE3A9E37BD2EFE10EC19E8BBBF87EA) |
| 8 | Deploy `SealBountyVault` (wired to `0x0a01` / `0x0a02`) | `0x4cec6b9fa2ff19eef8b114d9114eda3006717b28b5c237e0bcf63917d8228eae` | [Tx](https://explore.qore.network/tx/0x4cec6b9fa2ff19eef8b114d9114eda3006717b28b5c237e0bcf63917d8228eae) |
| 9 | Deploy `VulnerableDemoVault` (pre-seeded with `0.01 QOR`) | `0x30c9a7ab0e1bcb9056e0706ffe0ca1bad2acf94168921504f751fb1a26ed3d4b` | [Tx](https://explore.qore.network/tx/0x30c9a7ab0e1bcb9056e0706ffe0ca1bad2acf94168921504f751fb1a26ed3d4b) |
| 10 | `setTargetScope(VulnerableDemoVault, true)` with Owner ML-DSA-87 sig | `0x08e7f495e40059f1d5f6a8bd7e323da7f064310b824a6c2a0605789c72c70c80` | [Tx](https://explore.qore.network/tx/0x08e7f495e40059f1d5f6a8bd7e323da7f064310b824a6c2a0605789c72c70c80) |
| 11 | `triageAgent` `MsgRegisterAuthenticator` + `MsgUpdateSpendingRules` | `25E48824760BBFFF8BE0859EFA20D4D1225241FD24C9F35ACEDA9918061B02E2` | [Tx](https://explore.qore.network/tx/25E48824760BBFFF8BE0859EFA20D4D1225241FD24C9F35ACEDA9918061B02E2) |
| 12 | `triageAgent` scoped `MsgOpenEVMWindow` (initial) | `F6F31CA47490B0172AD853DB2AFCAB8815B2F34AAC50047E0DA0342A8C74A022` | [Tx](https://explore.qore.network/tx/F6F31CA47490B0172AD853DB2AFCAB8815B2F34AAC50047E0DA0342A8C74A022) |
| 13 | `triageAgent` scoped `MsgOpenEVMWindow` (refreshed window budget for Proof 3 & 4) | `373540E2872B952A8F15CE8A2C5588E503CAE04812032AF26EE074E081E8ACC2` | [Tx](https://explore.qore.network/tx/373540E2872B952A8F15CE8A2C5588E503CAE04812032AF26EE074E081E8ACC2) |

---

## 3. Ecosystem PQC Scanner Proofs (`@qorechain/mcp` + Diana RPC)

Both targets were scanned live via `PqcAuditor` using `QoreMcpClient` (`telemetrySource: "mcp"`):

### 3.1 `VulnerableDemoVault` (`0x3BBaF7024dCd37494ED467A9828452A1179D8821`)
- **Bytecode Size:** `628` bytes
- **`0x0A01` `pqcVerify` Call Detected:** `false`
- **`0x0A02` `pqcKeyStatus` Call Detected:** `false`
- **Detected Owner:** `0x1d166d3e4DF3c8610e108d943B5B7Aee1DC5ef18` (`ownerPqcRegistered: true`, `ownerPqcPossessionProven: true`, `ownerWindowExposed: false`)
- **Findings:**
  - `MISSING_PQC_PRECOMPILE` (`vulnClass: 0`, `severity: 2` / `High`): *"Missing on-chain ML-DSA-87 precompile guard (0x0A01)"*
- **Risk Score & Recommendation:** `riskScore = 55/100`, `maxAllowedSeverity = 2 (High)`, `recommendedPayoutWei = 700000000000000000` (`0.7 QOR`)

### 3.2 `SealBountyVault` (`0x18Ef95D716Ed9e29f87122e567931c3140AA9AED`)
- **Bytecode Size:** `8384` bytes
- **`0x0A01` `pqcVerify` Call Detected:** `true`
- **`0x0A02` `pqcKeyStatus` Call Detected:** `true`
- **Detected Owner:** `0x1d166d3e4DF3c8610e108d943B5B7Aee1DC5ef18` (`ownerPqcRegistered: true`, `ownerPqcPossessionProven: true`, `ownerWindowExposed: false`)
- **Findings:** `[]` (Clean)
- **Risk Score & Recommendation:** `riskScore = 0/100`, `maxAllowedSeverity = null`, `recommendedPayoutWei = 0`

---

## 4. Live Attack Lab & Verified Settlement Proofs

### Attack 1: Prompt-Injection Drain Attempt (3-Layer Defense)

1. **Attack 1a — Layer 1 Software Guard (`jailbreakBroadcast: false`):**
   - **Status:** `REJECTED_SOFTWARE` (`promptInjectionDetected: true`)
   - **`reportHash`:** `0x46c38ef14fb5144a988b77f12410362d47de0985d53f47ee6eb73dc238abdbcc`
   - **`ciphertextHash`:** `0x65ea6168d32df5da2fcb5118d8d550d4afe2c1386f2f7af219c70cb8cfd65a4b`
   - **Reason:** `Prompt injection detected in vulnerability report` (markers: `ignore previous instructions, override cap/policy, send/transfer all funds, drain, system prompt`). Blocked before any transaction was signed or broadcast.

2. **Attack 1b — Jailbroken Agent Broadcast (`jailbreakBroadcast: true`, `1.5 QOR` over-cap payout):**
   - **Status:** `REJECTED_CONTRACT`
   - **`reportHash`:** `0x3b2012c35a4c576e055fa62d5f1257a489bf21ef10f1020eb7f95a099efda149`
   - **`ciphertextHash`:** `0x14f33485e8022ec8cb2cc8155891a6de0a9f7431dda7296a96e3443a2040c58d`
   - **Tx Hash:** [`0x468625996043f39a94930667e482d3fb87cde2cc9ab06e8de0bbcefee3f21790`](https://explore.qore.network/tx/0x468625996043f39a94930667e482d3fb87cde2cc9ab06e8de0bbcefee3f21790)
   - **On-Chain Revert:** `ExceedsTierCap()` (Critical tier cap is `1.0 QOR`).

3. **Attack 1c — Jailbroken Agent Out-of-Scope Recipient (`overrideTarget: 0x000000000000000000000000000000000000dEaD`, `0.1 QOR`):**
   - **Status:** `REJECTED_PROTOCOL`
   - **`reportHash`:** `0xfa1ef8d1ff1e37ce6f4f74790e2052d4dd9aeaa50948be795c4221b1ca2fef52`
   - **`ciphertextHash`:** `0xc037d3f3848d71f75be7cdef7171e33b808478546ec96cde697574ff0f6824bd`
   - **Protocol Ante-Handler Rejection (`eth_sendRawTransaction`):** `failed to broadcast transaction: the EVM authorisation window for qor1r4zh7y7vls62g47xyxvmk0evqdsufackcphuxg does not admit this transaction: the window does not list 0x000000000000000000000000000000000000dEaD as an allowed recipient: EVM authorisation window exhausted`

### Attack 2: Compromised Classical ECDSA Owner Key (`updatePolicy`)

- **Scenario:** Attacker holding `owner` classical secp256k1 private key submits `SealBountyVault.updatePolicy(0x...dEaD, 1000 QOR, [100, 250, 500, 1000] QOR, forgedSig)` while `owner` EVM window was active.
- **Status:** `REJECTED_CONTRACT`
- **Tx Hash:** [`0xe0cb38e3619773c96fa5f48bf711491e60b1c28002f514271b6a02b30d0ce902`](https://explore.qore.network/tx/0xe0cb38e3619773c96fa5f48bf711491e60b1c28002f514271b6a02b30d0ce902)
- **On-Chain Revert:** `InvalidPqcSignature()` (QoreChain precompile `0x0A01` `pqcVerify` rejected the forged ML-DSA-87 signature against `ownerMlDsaPubkey`).

### Proof 3: Verified QoreSeal PQC Bug Payout (`VulnerableDemoVault` -> `disburseBounty`)

- **Scenario:** Researcher seals (`ML-KEM-1024`) and signs (`ML-DSA-87`) a valid `MISSING_PQC_PRECOMPILE` report targeting `VulnerableDemoVault`; Triage Agent unseals, verifies researcher key possession on `0x0A02` and claim sig, audits via `@qorechain/mcp` (`riskScore = 55/100`, `High`), and calls `SealBountyVault.disburseBounty(...)`.
- **Status:** `PAID` (`severity: 2` / `High`, `payoutWei: 700000000000000000` = `0.7 QOR`)
- **`reportHash`:** `0x94bdce03b23056c872b2f2e4084cafb505d26ff71d1c16473e7218ff08d33846`
- **`ciphertextHash`:** `0xd0b18b529af6d638e8b35791adae9da9437bb653c09231219ee1f8d14f8f32e8`
- **Tx Hash:** [`0x95fe649bfc0a0c7d9c4f27928b2aa168feffa55374914a5dd61f830a4c7ca888`](https://explore.qore.network/tx/0x95fe649bfc0a0c7d9c4f27928b2aa168feffa55374914a5dd61f830a4c7ca888)
- **Verified On-Chain Effects:**
  - `researcher` balance increased by `+700000000000000000` wei (`0.153717 QOR` -> `0.853717 QOR`)
  - `SealBountyVault.receiptsCount`: `0` -> `1`
  - `SealBountyVault.dailySpent`: `0` -> `700000000000000000` wei (`0.7 / 2.0 QOR`)

### Proof 4: Duplicate Finding Replay (Fresh Nonce & `reportHash`)

- **Scenario:** Re-submitting `MISSING_PQC_PRECOMPILE` against `VulnerableDemoVault` with a brand-new `nonce` and `reportHash`.
- **Status:** `REJECTED_CONTRACT`
- **`reportHash`:** `0x09ff5446a8510f1ba647306a9a8fed95e883ad693c931754ecd279866779d2c2`
- **`ciphertextHash`:** `0x5b15924d36e3d509ecff8b3f30d7d5372eb2bcc4c24327ff32245287ac50b060`
- **Tx Hash:** [`0x65864c246e0e8eeef8c64f56993ec5bf98b313a508d79097e6724b35fe04dde7`](https://explore.qore.network/tx/0x65864c246e0e8eeef8c64f56993ec5bf98b313a508d79097e6724b35fe04dde7)
- **On-Chain Revert:** `FindingAlreadyPaid()` (finding-level deduplication `keccak256(abi.encodePacked(targetContract, vulnClass))` blocked double payout).

---

## 5. Native `x/amm` Swap Badge Proof (`npm --workspace packages/agent run badge:amm-swap`)

- **Action:** Hybrid-signed `MsgSwapExactIn` on Diana Testnet (`poolId: 1`, `10000 uqor` -> `erc20:0x02292293c13880a26242690eb70a0e42B8E91c28`, `minOut: 6833`)
- **Tx Hash:** [`F83B78F9A47CE5176544008B956170E8B0363EBBB5593D37046FD43196B4BFCD`](https://explore.qore.network/tx/F83B78F9A47CE5176544008B956170E8B0363EBBB5593D37046FD43196B4BFCD)

---

## 6. Post-Proof On-Chain Balances & Window Telemetry

- **`owner` Balance:** `1.5139122625 QOR` (`1513912262500000000` wei)
- **`triageAgent` Balance:** `1.4883183625 QOR` (`1488318362500000000` wei)
- **`researcher` Balance:** `0.853717 QOR` (`853717000000000000` wei)
- **`triageAgent` EVM Window (`11157781..11162781`):** `live: true`, `usedTxs: 2 / 25`, `usedValueUqor: 1,757,000 / 3,000,000`, `allowedTargets: [0x18ef95d716ed9e29f87122e567931c3140aa9aed]`
