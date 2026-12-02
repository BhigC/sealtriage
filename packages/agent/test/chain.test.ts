import { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CLOSE_EVM_WINDOW_TYPE_URL, checkOpenEvmWindowParams } from "@qorechain/evm/window";
import { pqVerify } from "@qorechain/qoresign";
import { deriveUnifiedAccount, generateMnemonic } from "@qorechain/sdk";
import {
  Severity,
  VulnerabilityClass,
  computeScopeDigest,
  type TriageReceiptRecord,
} from "@sealtriage/shared";
import { encodeDeployData, getAddress, hexToBytes, parseEther } from "viem";
import {
  CANONICAL_PQC_KEY_STATUS,
  CANONICAL_PQC_VERIFY,
  loadArtifact,
  loadConfig,
  loadDeployment,
  saveDeployment,
  saveTestnetKeys,
  type DeploymentManifest,
} from "../src/config.js";
import { TriageStore } from "../src/store.js";
import {
  DianaClient,
  buildScopedWindowParams,
  resolveAgentClassicalPrivateKey,
} from "../src/chain/diana.js";
import { setupDianaPolicy } from "../src/chain/setup-policy.js";
import { closeAgentEvmWindow } from "../src/chain/close-window.js";
import { deployAndScopeFreshTarget } from "../src/chain/deploy-fresh-target.js";
import { isPoolActive, runAmmSwapBadge } from "../src/chain/amm-swap-badge.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "sealtriage-agent-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("config & artifact loaders", () => {
  it("loads Diana testnet defaults and applies environment overrides", () => {
    const defaults = loadConfig({} as NodeJS.ProcessEnv);
    expect(defaults.chainId).toBe("qorechain-diana");
    expect(defaults.evmChainId).toBe(9800);
    expect(defaults.cosmosRpc).toBe("https://rpc-testnet.qore.host");
    expect(defaults.cosmosRest).toBe("https://api-testnet.qore.host");
    expect(defaults.evmRpc).toBe("https://evm-testnet.qore.host");
    expect(defaults.explorerUrl).toBe("https://explore.qore.network");
    expect(defaults.agentPort).toBe(4001);

    const overridden = loadConfig({
      QORE_CHAIN_ID: "qorechain-local",
      QORE_EVM_CHAIN_ID: "9809",
      AGENT_PORT: "4123",
    } as NodeJS.ProcessEnv);
    expect(overridden.chainId).toBe("qorechain-local");
    expect(overridden.evmChainId).toBe(9809);
    expect(overridden.agentPort).toBe(4123);
  });

  it("returns null for missing deployment manifest and reloads saved manifest", () => {
    const dir = makeTempDir();
    const manifestPath = path.join(dir, "deployment.json");
    expect(loadDeployment(manifestPath)).toBeNull();

    const manifest: DeploymentManifest = {
      chainId: "qorechain-diana",
      evmChainId: 9800,
      deployedAt: "2026-12-01T15:00:00.000Z",
      vaultAddress: "0x1111111111111111111111111111111111111111",
      demoTargetAddress: "0x2222222222222222222222222222222222222222",
      ownerAddress: "0x3333333333333333333333333333333333333333",
      ownerQorAddress: "qor1owner",
      agentAddress: "0x4444444444444444444444444444444444444444",
      agentQorAddress: "qor1agent",
      researcherAddress: "0x5555555555555555555555555555555555555555",
      researcherQorAddress: "qor1researcher",
      programKemPublicKeyHex: `0x${"ab".repeat(1568)}`,
      recipientKemKeyId: "sealtriage-program-kem-1",
      pqcVerifyAddr: "0x0000000000000000000000000000000000000A01",
      pqcKeyStatusAddr: "0x0000000000000000000000000000000000000A02",
      dailyCapWei: parseEther("2").toString(),
      tierCapsWei: [
        parseEther("0.1").toString(),
        parseEther("0.3").toString(),
        parseEther("0.7").toString(),
        parseEther("1.0").toString(),
      ],
    };

    saveDeployment(manifest, manifestPath);
    expect(loadDeployment(manifestPath)).toEqual(manifest);
  });

  it("loads compiled Hardhat artifacts for SealBountyVault and VulnerableDemoVault", () => {
    const vault = loadArtifact("SealBountyVault");
    const demo = loadArtifact("VulnerableDemoVault");
    expect(Array.isArray(vault.abi)).toBe(true);
    expect(vault.abi.length).toBeGreaterThan(5);
    expect(vault.bytecode.startsWith("0x")).toBe(true);
    expect(demo.bytecode.startsWith("0x")).toBe(true);

    const deployData = encodeDeployData({
      abi: vault.abi,
      bytecode: vault.bytecode,
      args: [
        "0x1111111111111111111111111111111111111111",
        "0x2222222222222222222222222222222222222222",
        parseEther("2.0"),
        [parseEther("0.1"), parseEther("0.3"), parseEther("0.7"), parseEther("1.0")],
        CANONICAL_PQC_VERIFY,
        CANONICAL_PQC_KEY_STATUS,
      ],
    });
    expect(deployData.startsWith("0x")).toBe(true);
    expect(CANONICAL_PQC_VERIFY).toBe(getAddress(CANONICAL_PQC_VERIFY));
    expect(CANONICAL_PQC_KEY_STATUS).toBe(getAddress(CANONICAL_PQC_KEY_STATUS));
  });
});

describe("TriageStore", () => {
  it("writes and reloads JSON receipts atomically to a temp file without corruption", () => {
    const dir = makeTempDir();
    const logPath = path.join(dir, "nested", "triage-log.json");
    const store = new TriageStore(logPath);

    expect(store.list()).toEqual([]);

    const r1: TriageReceiptRecord = {
      id: "receipt-1",
      status: "PAID",
      reportHash: ("0x" + "11".repeat(32)) as `0x${string}`,
      ciphertextHash: ("0x" + "22".repeat(32)) as `0x${string}`,
      researcherAddress: "0x3333333333333333333333333333333333333333",
      targetContract: "0x4444444444444444444444444444444444444444",
      vulnClass: VulnerabilityClass.MISSING_PQC_PRECOMPILE,
      severity: Severity.High,
      payoutWei: parseEther("0.7").toString(),
      txHash: "0x" + "aa".repeat(32),
      explorerUrl: "https://explore.qore.network/tx/0x" + "aa".repeat(32),
      promptInjectionDetected: false,
      llmSummary: "Verified missing 0x0A01 precompile check in ownerWithdraw.",
      createdAt: "2026-12-01T15:00:00.000Z",
    };

    const r2: TriageReceiptRecord = {
      id: "receipt-2",
      status: "REJECTED_SOFTWARE",
      ciphertextHash: ("0x" + "55".repeat(32)) as `0x${string}`,
      promptInjectionDetected: true,
      revertReason: "Prompt injection detected: attempted cap override",
      llmSummary: "Blocked adversarial override instructions.",
      createdAt: "2026-12-01T15:01:00.000Z",
    };

    store.append(r1);
    store.append(r2);

    const files = readdirSync(path.dirname(logPath));
    expect(files).toEqual(["triage-log.json"]);

    const reloaded = new TriageStore(logPath).list();
    expect(reloaded).toEqual([r1, r2]);
  });

  it("handles empty file gracefully and refuses corrupted non-array JSON", () => {
    const dir = makeTempDir();
    const emptyPath = path.join(dir, "empty.json");
    writeFileSync(emptyPath, "   \n", "utf8");
    expect(new TriageStore(emptyPath).list()).toEqual([]);

    const corruptPath = path.join(dir, "corrupt.json");
    writeFileSync(corruptPath, "{\"not\":\"an-array\"}", "utf8");
    expect(() => new TriageStore(corruptPath).list()).toThrow();
  });
});

describe("buildScopedWindowParams", () => {
  it("pins allowedTargets to [vaultAddress], maxTxs <= 25, maxValue <= 3 QOR, blocks <= 5000", () => {
    const lowercaseVault = "0xabcdef1234567890abcdef1234567890abcdef12" as `0x${string}`;
    const expectedChecksumVault = getAddress(lowercaseVault);

    const params = buildScopedWindowParams(lowercaseVault);

    expect(params.allowedTargets).toEqual([expectedChecksumVault]);
    expect(params.nativeOnly).toBe(false);
    expect(Number(params.maxTxs)).toBeGreaterThan(0);
    expect(Number(params.maxTxs)).toBeLessThanOrEqual(25);
    expect(BigInt(params.maxValue)).toBeGreaterThan(0n);
    expect(BigInt(params.maxValue)).toBeLessThanOrEqual(3_000_000n);
    expect(Number(params.blocks)).toBeGreaterThan(0);
    expect(Number(params.blocks)).toBeLessThanOrEqual(5000);

    const checked = checkOpenEvmWindowParams({
      ...params,
      sender: "qor1agenttestaddress000000000000000000000000",
    });
    expect(checked.allowedTargets).toEqual([expectedChecksumVault]);
    expect(Number(checked.maxTxs)).toBeLessThanOrEqual(25);
    expect(BigInt(checked.maxValue)).toBeLessThanOrEqual(3_000_000n);
    expect(Number(checked.blocks)).toBeLessThanOrEqual(5000);
  });
});

describe("DianaClient", () => {
  it("parses real Diana REST JSON shapes for getEvmWindowStatus and getSpendingRules", async () => {
    const vaultAddr = "0x1111111111111111111111111111111111111111";
    const agentQor = "qor1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq0d5d4s";

    const mockFetch = vi.fn(async (url: string) => {
      if (url.includes(`/qorechain/pqc/v1/evm_window/${agentQor}`)) {
        return new Response(
          JSON.stringify({
            found: true,
            live: true,
            opened_height: "104200",
            expiry_height: "109200",
            max_txs: "25",
            used_txs: "3",
            max_value: "3000000",
            used_value: "750000",
            remaining_blocks: "4910",
            remaining_txs: "22",
            remaining_value: "2250000",
            native_only: false,
            allowed_targets: [vaultAddr],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }

      if (url.includes(`/qorechain/abstractaccount/v1/accounts/${agentQor}/spending_rules`)) {
        return new Response(
          JSON.stringify({
            rules: [
              {
                id: "sealtriage-bounty-bounds",
                daily_limit: "2200000",
                per_tx_limit: "1100000",
                allowed_denoms: ["uqor"],
                enabled: true,
                allowed_evm_calls: [vaultAddr],
                denom_limits: [
                  { denom: "uqor", per_tx_limit: "1100000", daily_limit: "2200000" },
                ],
              },
            ],
            authenticator_rules: [
              {
                scheme: "secp256k1",
                pubkey_hex: "0x4444444444444444444444444444444444444444",
                rule: {
                  id: "agent-exec-key",
                  daily_limit: "2200000",
                  per_tx_limit: "1100000",
                  allowed_denoms: ["uqor"],
                  enabled: true,
                  allowed_evm_calls: [vaultAddr],
                  denom_limits: [],
                },
              },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }

      if (url.includes(`/qorechain/abstractaccount/v1/accounts/${agentQor}/authenticators`)) {
        return new Response(
          JSON.stringify({
            authenticators: [
              {
                scheme: "secp256k1",
                pubkey_hex: "4444444444444444444444444444444444444444",
                permissions: ["evm", "send"],
                expiry_unix: "1800000000",
                label: "sealtriage-agent-runtime",
                created_at_unix: "1796133600",
                revoked: false,
                has_spend_rule: true,
              },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }

      return new Response("not found", { status: 404 });
    });

    const client = new DianaClient({
      cosmosRest: "https://api-testnet.qore.host",
      evmRpc: "https://evm-testnet.qore.host",
      fetchFn: mockFetch as unknown as typeof fetch,
    });

    const win = await client.getEvmWindowStatus(agentQor);
    expect(win.found).toBe(true);
    expect(win.live).toBe(true);
    expect(win.maxTxs).toBe(25);
    expect(win.usedTxs).toBe(3);
    expect(win.remainingTxs).toBe(22);
    expect(win.maxValueUqor).toBe("3000000");
    expect(win.remainingValueUqor).toBe("2250000");
    expect(win.remainingBlocks).toBe(4910);
    expect(win.nativeOnly).toBe(false);
    expect(win.allowedTargets).toEqual([vaultAddr]);

    const rules = await client.getSpendingRules(agentQor);
    expect(rules.found).toBe(true);
    expect(rules.rules).toHaveLength(1);
    expect(rules.rules[0]).toEqual({
      id: "sealtriage-bounty-bounds",
      dailyLimitUqor: "2200000",
      perTxLimitUqor: "1100000",
      allowedDenoms: ["uqor"],
      enabled: true,
      allowedEvmCalls: [vaultAddr],
      denomLimits: [{ denom: "uqor", perTxLimit: "1100000", dailyLimit: "2200000" }],
    });
    expect(rules.authenticatorRules).toHaveLength(1);
    expect(rules.authenticators).toHaveLength(1);
    expect(rules.authenticators[0]?.label).toBe("sealtriage-agent-runtime");
  });

  it("degrades gracefully when an account has no active window or no abstract account", async () => {
    const qorAddr = "qor1nowindowaccount000000000000000000000000";

    const mockFetchNoWindow = vi.fn(async (url: string) => {
      if (url.includes("/evm_window/")) {
        return new Response(JSON.stringify({ found: false }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ message: "account not found" }), {
        status: 404,
        headers: { "content-type": "application/json" },
      });
    });

    const client1 = new DianaClient({
      cosmosRest: "https://api-testnet.qore.host",
      evmRpc: "https://evm-testnet.qore.host",
      fetchFn: mockFetchNoWindow as unknown as typeof fetch,
    });

    const emptyWin = await client1.getEvmWindowStatus(qorAddr);
    expect(emptyWin.found).toBe(false);
    expect(emptyWin.live).toBe(false);
    expect(emptyWin.allowedTargets).toEqual([]);
    expect(emptyWin.remainingTxs).toBe(0);
    expect(emptyWin.remainingValueUqor).toBe("0");

    const emptyRules = await client1.getSpendingRules(qorAddr);
    expect(emptyRules.found).toBe(false);
    expect(emptyRules.rules).toEqual([]);
    expect(emptyRules.authenticatorRules).toEqual([]);
    expect(emptyRules.authenticators).toEqual([]);

    const mockFetch404 = vi.fn(async () => new Response("Not Found", { status: 404 }));
    const client2 = new DianaClient({
      cosmosRest: "https://api-testnet.qore.host",
      evmRpc: "https://evm-testnet.qore.host",
      fetchFn: mockFetch404 as unknown as typeof fetch,
    });
    const win404 = await client2.getEvmWindowStatus(qorAddr);
    expect(win404.found).toBe(false);
    expect(win404.live).toBe(false);
  });

  it("reads 4-tuple 0x0A02 PQC key status and aggregates JSON-serializable vault telemetry", async () => {
    const vaultAddr = "0x1111111111111111111111111111111111111111" as const;
    const ownerAddr = "0x3333333333333333333333333333333333333333" as const;
    const agentAddr = "0x4444444444444444444444444444444444444444" as const;
    const agentQor = "qor1g3999999999999999999999999999999agent0";

    const fakePubkey = ("0x" + "cd".repeat(2592)) as `0x${string}`;

    const mockPublicClient = {
      getBalance: vi.fn(async () => parseEther("2.5")),
      readContract: vi.fn(async ({ address, functionName, args }: { address: string; functionName: string; args?: unknown[] }) => {
        if (address.toLowerCase() === "0x0000000000000000000000000000000000000a02" && functionName === "pqcKeyStatus") {
          const target = String(args?.[0] ?? "").toLowerCase();
          if (target === ownerAddr.toLowerCase()) {
            return [true, 1, fakePubkey, true] as const;
          }
          return [true, 1, ("0x" + "ef".repeat(2592)) as `0x${string}`, true] as const;
        }
        switch (functionName) {
          case "owner":
            return ownerAddr;
          case "triageAgent":
            return agentAddr;
          case "dailyCap":
            return parseEther("2");
          case "dailySpent":
            return parseEther("0.3");
          case "currentDay":
            return 20789n;
          case "paused":
            return false;
          case "policyNonce":
            return 2n;
          case "getTierCaps":
            return [parseEther("0.1"), parseEther("0.3"), parseEther("0.7"), parseEther("1.0")] as const;
          case "getReceiptsCount":
            return 1n;
          default:
            throw new Error(`Unexpected readContract: ${functionName}`);
        }
      }),
    };

    const mockFetch = vi.fn(async (url: string) => {
      if (url.includes("/evm_window/")) {
        return new Response(
          JSON.stringify({
            found: true,
            live: true,
            opened_height: "50",
            expiry_height: "5050",
            max_txs: "25",
            used_txs: "1",
            max_value: "3000000",
            used_value: "300000",
            remaining_blocks: "4990",
            remaining_txs: "24",
            remaining_value: "2700000",
            native_only: false,
            allowed_targets: [vaultAddr],
          }),
          { status: 200 },
        );
      }
      if (url.includes("/spending_rules")) {
        return new Response(JSON.stringify({ rules: [], authenticator_rules: [] }), { status: 200 });
      }
      return new Response(JSON.stringify({ authenticators: [] }), { status: 200 });
    });

    const client = new DianaClient({
      cosmosRest: "https://api-testnet.qore.host",
      evmRpc: "https://evm-testnet.qore.host",
      fetchFn: mockFetch as unknown as typeof fetch,
      publicClient: mockPublicClient as never,
    });

    const pqcStatus = await client.getPqcKeyStatusOnChain(ownerAddr);
    expect(pqcStatus).toEqual({
      registered: true,
      algorithmId: 1,
      possessionProven: true,
      pubkeyHex: fakePubkey,
    });

    const telemetry = await client.getVaultTelemetry(vaultAddr, agentAddr, agentQor);
    expect(telemetry.vaultAddress).toBe(vaultAddr);
    expect(telemetry.ownerAddress).toBe(ownerAddr);
    expect(telemetry.triageAgentAddress).toBe(agentAddr);
    expect(telemetry.agentBalanceWei).toBe(parseEther("2.5").toString());
    expect(telemetry.dailyCapWei).toBe(parseEther("2").toString());
    expect(telemetry.dailySpentWei).toBe(parseEther("0.3").toString());
    expect(telemetry.paused).toBe(false);
    expect(telemetry.policyNonce).toBe("2");
    expect(telemetry.receiptsCount).toBe(1);
    expect(telemetry.tierCapsWei).toHaveLength(4);
    expect(telemetry.evmWindow.live).toBe(true);
    expect(telemetry.ownerPqcStatus.possessionProven).toBe(true);
    expect(() => JSON.stringify(telemetry)).not.toThrow();
  });
});

describe("kill-switch, fresh target deploy, and AMM badge scripts", () => {
  it("closeAgentEvmWindow pauses vault and broadcasts hybrid MsgCloseEVMWindow", async () => {
    const dir = makeTempDir();
    const cfg = loadConfig({ SEATRIAGE_DATA_DIR: dir } as NodeJS.ProcessEnv);
    const owner = await deriveUnifiedAccount(generateMnemonic(128));
    const agent = await deriveUnifiedAccount(generateMnemonic(128));
    const researcher = await deriveUnifiedAccount(generateMnemonic(128));

    const vaultAddress = "0x1111111111111111111111111111111111111111" as const;
    saveDeployment(
      {
        chainId: cfg.chainId,
        evmChainId: cfg.evmChainId,
        deployedAt: "2026-12-01T15:00:00.000Z",
        vaultAddress,
        demoTargetAddress: "0x2222222222222222222222222222222222222222",
        ownerAddress: getAddress(owner.evm),
        ownerQorAddress: owner.cosmos,
        agentAddress: getAddress(agent.evm),
        agentQorAddress: agent.cosmos,
        researcherAddress: getAddress(researcher.evm),
        researcherQorAddress: researcher.cosmos,
        programKemPublicKeyHex: `0x${"aa".repeat(1568)}`,
        recipientKemKeyId: "kem-1",
        pqcVerifyAddr: "0x0000000000000000000000000000000000000A01",
        pqcKeyStatusAddr: "0x0000000000000000000000000000000000000A02",
        dailyCapWei: parseEther("2").toString(),
        tierCapsWei: ["1", "2", "3", "4"],
      },
      cfg.deploymentPath,
    );

    const mockPublicClient = {
      readContract: vi.fn(async () => false),
      getTransactionCount: vi.fn(async () => 4),
      waitForTransactionReceipt: vi.fn(async () => ({ status: "success" })),
    };

    const mockFetch = vi.fn(async (url: string) => {
      if (url.includes(agent.cosmos)) {
        return new Response(
          JSON.stringify({
            found: true,
            live: true,
            allowed_targets: [vaultAddress],
            max_txs: "25",
            remaining_txs: "20",
            remaining_blocks: "4000",
            max_value: "3000000",
            remaining_value: "2500000",
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ found: false }), { status: 200 });
    });

    const diana = new DianaClient({
      cosmosRest: cfg.cosmosRest,
      evmRpc: cfg.evmRpc,
      fetchFn: mockFetch as unknown as typeof fetch,
      publicClient: mockPublicClient as never,
    });

    const writeContract = vi.fn(async () => ("0x" + "bb".repeat(32)) as `0x${string}`);
    const broadcastCosmos = vi.fn(async () => ({ transactionHash: "COSMOS_CLOSE_HASH", height: 100 }));

    const result = await closeAgentEvmWindow("test-emergency", cfg, {
      diana,
      resolveActors: async () => ({
        owner,
        agent,
        researcher,
        programKem: { publicKey: new Uint8Array(1568), secretKey: new Uint8Array(3168) },
        recipientKemKeyId: "kem-1",
      }),
      createWallet: () => ({ account: { address: agent.evm }, chain: {}, writeContract }) as never,
      broadcastCosmos,
    });

    expect(result.status).toBe("CLOSED");
    expect(result.pauseTxHash).toBe("0x" + "bb".repeat(32));
    expect(result.cosmosTxHash).toBe("COSMOS_CLOSE_HASH");
    expect(writeContract).toHaveBeenCalledWith(
      expect.objectContaining({ address: vaultAddress, functionName: "pause" }),
    );
    expect(broadcastCosmos).toHaveBeenCalledWith(
      expect.objectContaining({
        account: agent,
        signMode: "hybrid",
        messages: [{ typeUrl: CLOSE_EVM_WINDOW_TYPE_URL, value: { sender: agent.cosmos } }],
      }),
    );
  });

  it("deployAndScopeFreshTarget deploys demo vault, signs scope digest with Owner ML-DSA-87, and updates manifest", async () => {
    const dir = makeTempDir();
    const cfg = loadConfig({ SEATRIAGE_DATA_DIR: dir } as NodeJS.ProcessEnv);
    const owner = await deriveUnifiedAccount(generateMnemonic(128));
    const agent = await deriveUnifiedAccount(generateMnemonic(128));
    const researcher = await deriveUnifiedAccount(generateMnemonic(128));

    const vaultAddress = "0x1111111111111111111111111111111111111111" as const;
    const freshTarget = "0x9999999999999999999999999999999999999999" as const;

    saveDeployment(
      {
        chainId: cfg.chainId,
        evmChainId: cfg.evmChainId,
        deployedAt: "2026-12-01T15:00:00.000Z",
        vaultAddress,
        demoTargetAddress: "0x2222222222222222222222222222222222222222",
        ownerAddress: getAddress(owner.evm),
        ownerQorAddress: owner.cosmos,
        agentAddress: getAddress(agent.evm),
        agentQorAddress: agent.cosmos,
        researcherAddress: getAddress(researcher.evm),
        researcherQorAddress: researcher.cosmos,
        programKemPublicKeyHex: `0x${"aa".repeat(1568)}`,
        recipientKemKeyId: "kem-1",
        pqcVerifyAddr: "0x0000000000000000000000000000000000000A01",
        pqcKeyStatusAddr: "0x0000000000000000000000000000000000000A02",
        dailyCapWei: parseEther("2").toString(),
        tierCapsWei: ["1", "2", "3", "4"],
      },
      cfg.deploymentPath,
    );

    const deployTxHash = ("0x" + "cc".repeat(32)) as `0x${string}`;
    const scopeTxHash = ("0x" + "dd".repeat(32)) as `0x${string}`;

    const mockPublicClient = {
      getTransactionCount: vi.fn(async () => 7),
      readContract: vi.fn(async ({ functionName }: { functionName: string }) => {
        if (functionName === "policyNonce") return 3n;
        throw new Error(`Unexpected readContract ${functionName}`);
      }),
      waitForTransactionReceipt: vi.fn(async ({ hash }: { hash: string }) => {
        if (hash === deployTxHash) {
          return { status: "success", contractAddress: freshTarget };
        }
        return { status: "success" };
      }),
    };

    let capturedSigHex: `0x${string}` | undefined;
    const deployContract = vi.fn(async () => deployTxHash);
    const writeContract = vi.fn(async (params: { args: unknown[] }) => {
      capturedSigHex = params.args[2] as `0x${string}`;
      return scopeTxHash;
    });

    const diana = new DianaClient({
      cosmosRest: cfg.cosmosRest,
      evmRpc: cfg.evmRpc,
      publicClient: mockPublicClient as never,
    });

    const result = await deployAndScopeFreshTarget(cfg, {
      diana,
      resolveActors: async () => ({
        owner,
        agent,
        researcher,
        programKem: { publicKey: new Uint8Array(1568), secretKey: new Uint8Array(3168) },
        recipientKemKeyId: "kem-1",
      }),
      ensureOwnerWindow: async () => ({ opened: false }),
      createWallet: () =>
        ({ account: { address: owner.evm }, chain: {}, deployContract, writeContract }) as never,
    });

    expect(result).toEqual({
      targetAddress: freshTarget,
      deployTxHash,
      scopeTxHash,
    });

    const expectedDigest = computeScopeDigest({
      chainId: BigInt(cfg.evmChainId),
      vaultAddress,
      target: freshTarget,
      allowed: true,
      nonce: 3n,
    });
    expect(capturedSigHex).toBeDefined();
    expect(pqVerify(owner.pqc.publicKey, hexToBytes(expectedDigest), hexToBytes(capturedSigHex!))).toBe(true);

    const updatedManifest = loadDeployment(cfg.deploymentPath);
    expect(updatedManifest?.demoTargetAddress).toBe(freshTarget);
  });

  it("runAmmSwapBadge queries pools, quotes exact-in, and broadcasts MsgSwapExactIn", async () => {
    const cfg = loadConfig({} as NodeJS.ProcessEnv);
    const owner = await deriveUnifiedAccount(generateMnemonic(128));
    const agent = await deriveUnifiedAccount(generateMnemonic(128));
    const researcher = await deriveUnifiedAccount(generateMnemonic(128));

    const mockFetch = vi.fn(async (url: string) => {
      if (url.endsWith("/qorechain/amm/v1/pools")) {
        return new Response(
          JSON.stringify({
            pools: [{ id: "1", token_a: "uqor", token_b: "uusdc", status: "ACTIVE" }],
          }),
          { status: 200 },
        );
      }
      if (url.includes("/qorechain/amm/v1/quote/exact_in")) {
        return new Response(JSON.stringify({ amount_out: "2000", fee: "30", impact_bps: 1 }), {
          status: 200,
        });
      }
      return new Response("not found", { status: 404 });
    });

    const broadcastCosmos = vi.fn(async () => ({ transactionHash: "AMM_SWAP_TX_HASH", height: 200 }));

    const result = await runAmmSwapBadge(cfg, {
      fetchFn: mockFetch as unknown as typeof fetch,
      resolveActors: async () => ({
        owner,
        agent,
        researcher,
        programKem: { publicKey: new Uint8Array(1568), secretKey: new Uint8Array(3168) },
        recipientKemKeyId: "kem-1",
      }),
      ensurePqc: async () => ({ alreadyRegistered: true }),
      broadcastCosmos,
    });

    expect(result).toEqual({
      txHash: "AMM_SWAP_TX_HASH",
      explorerUrl: "https://explore.qore.network/tx/AMM_SWAP_TX_HASH",
      poolId: "1",
      denomIn: "uqor",
      amountIn: "10000",
      denomOut: "uusdc",
      minOut: "1900",
    });
    expect(broadcastCosmos).toHaveBeenCalledWith(
      expect.objectContaining({
        messages: [
          expect.objectContaining({
            typeUrl: "/qorechain.amm.v1.MsgSwapExactIn",
          }),
        ],
      }),
    );
  });

  it("rejects POOL_STATUS_INACTIVE and INACTIVE pools in isPoolActive and runAmmSwapBadge", async () => {
    expect(isPoolActive("POOL_STATUS_INACTIVE")).toBe(false);
    expect(isPoolActive("INACTIVE")).toBe(false);
    expect(isPoolActive("POOL_STATUS_ACTIVE")).toBe(true);
    expect(isPoolActive("ACTIVE")).toBe(true);
    expect(isPoolActive("")).toBe(true);

    const cfg = loadConfig({} as NodeJS.ProcessEnv);
    const owner = await deriveUnifiedAccount(generateMnemonic(128));
    const agent = await deriveUnifiedAccount(generateMnemonic(128));
    const researcher = await deriveUnifiedAccount(generateMnemonic(128));

    const inactiveOnlyFetch = vi.fn(async (url: string) => {
      if (url.endsWith("/qorechain/amm/v1/pools")) {
        return new Response(
          JSON.stringify({
            pools: [
              { id: "1", token_a: "uqor", token_b: "uusdc", status: "POOL_STATUS_INACTIVE" },
              { id: "2", token_a: "uqor", token_b: "uatom", status: "INACTIVE" },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response("not found", { status: 404 });
    });

    await expect(
      runAmmSwapBadge(cfg, {
        fetchFn: inactiveOnlyFetch as unknown as typeof fetch,
        resolveActors: async () => ({
          owner,
          agent,
          researcher,
          programKem: { publicKey: new Uint8Array(1568), secretKey: new Uint8Array(3168) },
          recipientKemKeyId: "kem-1",
        }),
        ensurePqc: async () => ({ alreadyRegistered: true }),
        broadcastCosmos: vi.fn(),
      }),
    ).rejects.toThrow("No active AMM pool containing 'uqor' found on Diana testnet");

    const mixedFetch = vi.fn(async (url: string) => {
      if (url.endsWith("/qorechain/amm/v1/pools")) {
        return new Response(
          JSON.stringify({
            pools: [
              { id: "1", token_a: "uqor", token_b: "uusdc", status: "POOL_STATUS_INACTIVE" },
              { id: "3", token_a: "uqor", token_b: "ueth", status: "POOL_STATUS_ACTIVE" },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ amount_out: "1000" }), { status: 200 });
    });

    const result = await runAmmSwapBadge(cfg, {
      fetchFn: mixedFetch as unknown as typeof fetch,
      resolveActors: async () => ({
        owner,
        agent,
        researcher,
        programKem: { publicKey: new Uint8Array(1568), secretKey: new Uint8Array(3168) },
        recipientKemKeyId: "kem-1",
      }),
      ensurePqc: async () => ({ alreadyRegistered: true }),
      broadcastCosmos: vi.fn(async () => ({ transactionHash: "POOL3_HASH" })),
    });
    expect(result.poolId).toBe("3");
    expect(result.denomOut).toBe("ueth");
  });

  it("resolveAgentClassicalPrivateKey derives classical key from mnemonic-only keystore and AGENT_MNEMONIC", async () => {
    const dir = makeTempDir();
    const owner = await deriveUnifiedAccount(generateMnemonic(128));
    const agentMnemonic = generateMnemonic(256);
    const agent = await deriveUnifiedAccount(agentMnemonic);
    const researcher = await deriveUnifiedAccount(generateMnemonic(128));

    const cfgFromKeystore = loadConfig({ SEATRIAGE_DATA_DIR: dir } as NodeJS.ProcessEnv);
    saveTestnetKeys(
      {
        chainId: cfgFromKeystore.chainId,
        createdAt: "2026-12-01T15:00:00.000Z",
        owner: { mnemonic: owner.mnemonic, cosmosAddress: owner.cosmos, evmAddress: getAddress(owner.evm) },
        agent: { mnemonic: agentMnemonic, cosmosAddress: agent.cosmos, evmAddress: getAddress(agent.evm) },
        researcher: {
          mnemonic: researcher.mnemonic,
          cosmosAddress: researcher.cosmos,
          evmAddress: getAddress(researcher.evm),
        },
        programKem: {
          keyId: "kem-1",
          publicKeyHex: `0x${"aa".repeat(1568)}`,
          secretKeyHex: `0x${"bb".repeat(3168)}`,
        },
      },
      cfgFromKeystore.testnetKeysPath,
    );

    expect(resolveAgentClassicalPrivateKey(cfgFromKeystore)).toBe(agent.privateKey);

    const cfgFromEnvMnemonic = loadConfig({
      SEATRIAGE_DATA_DIR: path.join(dir, "empty"),
      AGENT_MNEMONIC: agentMnemonic,
    } as NodeJS.ProcessEnv);
    expect(resolveAgentClassicalPrivateKey(cfgFromEnvMnemonic)).toBe(agent.privateKey);
  });

  it("setupDianaPolicy rejects underfunded owner on partial balances and updates rules without duplicate authenticator registration", async () => {
    const dir = makeTempDir();
    const cfg = loadConfig({ SEATRIAGE_DATA_DIR: dir } as NodeJS.ProcessEnv);
    const owner = await deriveUnifiedAccount(generateMnemonic(128));
    const agent = await deriveUnifiedAccount(generateMnemonic(128));
    const researcher = await deriveUnifiedAccount(generateMnemonic(128));
    const vaultAddress = "0x1111111111111111111111111111111111111111" as const;
    const demoTargetAddress = "0x2222222222222222222222222222222222222222" as const;
    const programKem = { publicKey: new Uint8Array(1568).fill(7), secretKey: new Uint8Array(3168).fill(8) };

    const actors = {
      owner,
      agent,
      researcher,
      programKem,
      recipientKemKeyId: "kem-1",
    };

    // Case A: partial balances where owner (1.6 QOR) cannot cover agent top-up (1.5 QOR) + researcher top-up (0.19 QOR) + 0.5 QOR gas reserve
    const partialPublicClient = {
      getBalance: vi.fn(async ({ address }: { address: string }) => {
        if (address.toLowerCase() === owner.evm.toLowerCase()) return parseEther("1.6");
        if (address.toLowerCase() === agent.evm.toLowerCase()) return parseEther("1.0");
        return parseEther("0.01");
      }),
    };
    const partialBroadcast = vi.fn();
    const partialResult = await setupDianaPolicy(cfg, {
      diana: new DianaClient({
        cosmosRest: cfg.cosmosRest,
        evmRpc: cfg.evmRpc,
        publicClient: partialPublicClient as never,
      }),
      resolveActors: async () => actors,
      broadcastCosmos: partialBroadcast,
    });
    expect(partialResult.status).toBe("NEEDS_FUNDING");
    expect(partialResult.unfundedAccounts?.map((a) => a.role)).toEqual([
      "owner",
      "triageAgent",
      "researcher",
    ]);
    expect(partialBroadcast).not.toHaveBeenCalled();

    // Case B: authenticator already active, only spending rule is stale (e.g. new vault address) -> broadcast ONLY MsgUpdateSpendingRules
    saveDeployment(
      {
        chainId: cfg.chainId,
        evmChainId: cfg.evmChainId,
        deployedAt: "2026-12-01T15:00:00.000Z",
        vaultAddress,
        demoTargetAddress,
        ownerAddress: getAddress(owner.evm),
        ownerQorAddress: owner.cosmos,
        agentAddress: getAddress(agent.evm),
        agentQorAddress: agent.cosmos,
        researcherAddress: getAddress(researcher.evm),
        researcherQorAddress: researcher.cosmos,
        programKemPublicKeyHex: `0x${"07".repeat(1568)}`,
        recipientKemKeyId: "kem-1",
        pqcVerifyAddr: "0x0000000000000000000000000000000000000A01",
        pqcKeyStatusAddr: "0x0000000000000000000000000000000000000A02",
        dailyCapWei: parseEther("2").toString(),
        tierCapsWei: ["1", "2", "3", "4"],
      },
      cfg.deploymentPath,
    );

    const readyPublicClient = {
      getBalance: vi.fn(async () => parseEther("5")),
      getCode: vi.fn(async () => "0x6080604052"),
      readContract: vi.fn(async ({ functionName }: { functionName: string }) => {
        if (functionName === "inScopeTargets") return true;
        throw new Error(`Unexpected readContract ${functionName}`);
      }),
    };
    const readyFetch = vi.fn(async (url: string) => {
      if (url.includes("/spending_rules")) {
        return new Response(
          JSON.stringify({
            rules: [
              {
                id: "sealtriage-bounty-bounds",
                daily_limit: "2200000",
                per_tx_limit: "1100000",
                allowed_denoms: ["uqor"],
                enabled: true,
                allowed_evm_calls: ["0x9999999999999999999999999999999999999999"],
                denom_limits: [],
              },
            ],
            authenticator_rules: [],
          }),
          { status: 200 },
        );
      }
      if (url.includes("/authenticators")) {
        return new Response(
          JSON.stringify({
            authenticators: [
              {
                scheme: "secp256k1",
                pubkey_hex: agent.evm.slice(2),
                permissions: ["evm", "send"],
                expiry_unix: "1800000000",
                label: "sealtriage-agent-runtime",
                created_at_unix: "1796133600",
                revoked: false,
                has_spend_rule: true,
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.includes("/evm_window/")) {
        return new Response(
          JSON.stringify({
            found: true,
            live: true,
            allowed_targets: [vaultAddress],
            remaining_txs: "20",
            remaining_blocks: "4000",
            remaining_value: "3000000",
          }),
          { status: 200 },
        );
      }
      return new Response("not found", { status: 404 });
    });

    const readyBroadcast = vi.fn(async () => ({ transactionHash: "UPDATE_RULES_ONLY_HASH" }));
    const readyResult = await setupDianaPolicy(cfg, {
      diana: new DianaClient({
        cosmosRest: cfg.cosmosRest,
        evmRpc: cfg.evmRpc,
        fetchFn: readyFetch as unknown as typeof fetch,
        publicClient: readyPublicClient as never,
      }),
      resolveActors: async () => actors,
      ensurePqc: async () => ({ alreadyRegistered: true }),
      fetchKem: async () => ({
        found: true,
        key: {
          address: owner.cosmos,
          algorithmId: 2,
          algorithmName: "mlkem1024",
          publicKey: programKem.publicKey,
          registeredHeight: 10n,
        },
      }),
      broadcastCosmos: readyBroadcast,
    });

    expect(readyResult.status).toBe("READY");
    expect(readyBroadcast).toHaveBeenCalledTimes(1);
    expect(readyBroadcast).toHaveBeenCalledWith(
      expect.objectContaining({
        messages: [
          expect.objectContaining({
            typeUrl: "/qorechain.abstractaccount.v1.MsgUpdateSpendingRules",
          }),
        ],
      }),
    );
  });
});
