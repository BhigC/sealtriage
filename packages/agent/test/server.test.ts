import { IncomingMessage, ServerResponse } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { afterEach, describe, expect, it, vi } from "vitest";
import { deriveUnifiedAccount, generateMnemonic } from "@qorechain/sdk";
import {
  VulnerabilityClass,
  generateMlDsaKeypair,
  generateMlKemKeypair,
  sealAndSignReport,
  type PqcAuditResult,
  type TriageReceiptRecord,
} from "@sealtriage/shared";
import { bytesToHex, encodeFunctionResult, getAddress, parseEther, toFunctionSelector, type PublicClient } from "viem";
import { loadArtifact, loadConfig, saveDeployment, type DeploymentManifest } from "../src/config.js";
import { TriageStore } from "../src/store.js";
import { DianaClient, QORE_PQC_4TUPLE_ABI } from "../src/chain/diana.js";
import { QoreMcpClient } from "../src/scanner/mcpClient.js";
import { PqcAuditor } from "../src/scanner/pqcAuditor.js";
import { TriageEngine } from "../src/triage/triageEngine.js";
import { AttackLab } from "../src/triage/attackLab.js";
import { createAgentApp } from "../src/server.js";

const VAULT_ADDR = getAddress("0x1111111111111111111111111111111111111111");
const DEMO_TARGET_ADDR = getAddress("0x2222222222222222222222222222222222222222");
const OWNER_ADDR = getAddress("0x3333333333333333333333333333333333333333");
const OWNER_SELECTOR = toFunctionSelector("owner()");
const PQC_KEY_STATUS_SELECTOR = toFunctionSelector("pqcKeyStatus(address)");

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "sealtriage-server-test-"));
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

interface InvokeResponse {
  status: number;
  headers: Record<string, string>;
  text: string;
  json: <T = unknown>() => T;
}

/**
 * Dispatches an in-memory HTTP request directly through the Express middleware pipeline
 * (including cors, express.json, route params, and error handlers) without opening a TCP socket.
 */
function invokeApp(
  app: ReturnType<typeof createAgentApp>,
  opts: {
    method?: string;
    path: string;
    headers?: Record<string, string>;
    body?: unknown;
  },
): Promise<InvokeResponse> {
  return new Promise((resolve, reject) => {
    const reqStream = new PassThrough();
    Object.assign(reqStream, { remoteAddress: "127.0.0.1" });
    const req = new IncomingMessage(reqStream as never);
    req.method = opts.method ?? "GET";
    req.url = opts.path;
    req.headers = {
      host: "localhost:4001",
      ...Object.fromEntries(
        Object.entries(opts.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]),
      ),
    };

    let payload: Buffer | undefined;
    if (opts.body !== undefined) {
      payload = Buffer.from(
        typeof opts.body === "string" ? opts.body : JSON.stringify(opts.body),
      );
      if (!req.headers["content-type"]) {
        req.headers["content-type"] = "application/json";
      }
      if (!req.headers["content-length"]) {
        req.headers["content-length"] = String(payload.length);
      }
    }

    const resStream = new PassThrough();
    const resChunks: Buffer[] = [];
    resStream.on("data", (chunk: Buffer | Uint8Array) => {
      resChunks.push(Buffer.from(chunk));
    });

    const res = new ServerResponse(req);
    res.assignSocket(resStream as never);
    res.on("finish", () => {
      const raw = Buffer.concat(resChunks).toString("utf8");
      const splitIdx = raw.indexOf("\r\n\r\n");
      const rawBody = splitIdx >= 0 ? raw.slice(splitIdx + 4) : raw;
      const outHeaders: Record<string, string> = {};
      for (const [k, v] of Object.entries(res.getHeaders())) {
        if (v !== undefined) {
          outHeaders[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v);
        }
      }
      resolve({
        status: res.statusCode,
        headers: outHeaders,
        text: rawBody,
        json: <T = unknown>() => JSON.parse(rawBody) as T,
      });
    });
    res.on("error", reject);

    app(req as never, res as never);
    if (payload) {
      req.push(payload);
    }
    req.push(null);
  });
}

describe("Express Agent API (createAgentApp)", () => {
  it("serves /api/health, /api/program, /api/scan, /api/receipts, /api/reports, /api/attack-lab/*, /api/kill-switch, and returns 400 on malformed inputs", async () => {
    const dir = makeTempDir();
    const cfg = loadConfig({ SEATRIAGE_DATA_DIR: dir } as NodeJS.ProcessEnv);
    const store = new TriageStore(cfg.triageLogPath);
    const owner = await deriveUnifiedAccount(generateMnemonic(128));
    const agent = await deriveUnifiedAccount(generateMnemonic(128));
    const researcher = await deriveUnifiedAccount(generateMnemonic(128));
    const programKem = await generateMlKemKeypair();
    const researcherDsa = await generateMlDsaKeypair();

    const manifest: DeploymentManifest = {
      chainId: cfg.chainId,
      evmChainId: cfg.evmChainId,
      deployedAt: "2026-12-01T15:00:00.000Z",
      vaultAddress: VAULT_ADDR,
      demoTargetAddress: DEMO_TARGET_ADDR,
      ownerAddress: getAddress(owner.evm),
      ownerQorAddress: owner.cosmos,
      agentAddress: getAddress(agent.evm),
      agentQorAddress: agent.cosmos,
      researcherAddress: getAddress(researcher.evm),
      researcherQorAddress: researcher.cosmos,
      programKemPublicKeyHex: bytesToHex(programKem.publicKey),
      recipientKemKeyId: "kem-1",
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
    saveDeployment(manifest, cfg.deploymentPath);

    const demoArtifact = loadArtifact("VulnerableDemoVault");
    const researcherPubHex = bytesToHex(researcherDsa.publicKey);
    const payoutTxHash = ("0x" + "88".repeat(32)) as `0x${string}`;
    let windowClosed = false;
    const paidFindings = new Set<string>();

    const mockPublicClient = {
      getCode: vi.fn(async () => demoArtifact.deployedBytecode),
      getBalance: vi.fn(async () => parseEther("2.5")),
      getTransactionCount: vi.fn(async () => 1),
      waitForTransactionReceipt: vi.fn(async () => ({ status: "success" })),
      call: vi.fn(async ({ to, data }: { to?: `0x${string}`; data?: `0x${string}` }) => {
        if (
          to?.toLowerCase() === "0x0000000000000000000000000000000000000a02" &&
          data?.toLowerCase().startsWith(PQC_KEY_STATUS_SELECTOR.toLowerCase())
        ) {
          return {
            data: encodeFunctionResult({
              abi: QORE_PQC_4TUPLE_ABI,
              functionName: "pqcKeyStatus",
              result: [true, 1, researcherPubHex, true],
            }),
          };
        }
        if (data?.toLowerCase().startsWith(OWNER_SELECTOR.toLowerCase())) {
          return {
            data: `0x000000000000000000000000${OWNER_ADDR.slice(2).toLowerCase()}` as `0x${string}`,
          };
        }
        return { data: undefined };
      }),
      readContract: vi.fn(
        async ({
          address,
          functionName,
        }: {
          address: string;
          functionName: string;
        }) => {
          if (
            address.toLowerCase() === "0x0000000000000000000000000000000000000a02" &&
            functionName === "pqcKeyStatus"
          ) {
            return [true, 1, researcherPubHex, true];
          }
          switch (functionName) {
            case "owner":
              return manifest.ownerAddress;
            case "triageAgent":
              return manifest.agentAddress;
            case "dailyCap":
              return parseEther("2");
            case "dailySpent":
              return 0n;
            case "currentDay":
              return 20789n;
            case "paused":
              return false;
            case "policyNonce":
              return 1n;
            case "getTierCaps":
              return [
                parseEther("0.1"),
                parseEther("0.3"),
                parseEther("0.7"),
                parseEther("1.0"),
              ] as const;
            case "getReceiptsCount":
              return 0n;
            default:
              throw new Error(`Unexpected readContract: ${functionName}`);
          }
        },
      ),
    } as unknown as PublicClient;

    const mockFetch = vi.fn(async (url: string) => {
      if (url.includes("/evm_window/")) {
        return new Response(
          JSON.stringify({
            found: true,
            live: !windowClosed,
            allowed_targets: [VAULT_ADDR],
            max_txs: "25",
            used_txs: "0",
            remaining_txs: "25",
            remaining_blocks: "4900",
            max_value: "3000000",
            remaining_value: "3000000",
          }),
          { status: 200 },
        );
      }
      if (url.includes("/spending_rules")) {
        return new Response(JSON.stringify({ rules: [], authenticator_rules: [] }), { status: 200 });
      }
      return new Response(JSON.stringify({ authenticators: [] }), { status: 200 });
    });

    const diana = new DianaClient({
      cosmosRest: cfg.cosmosRest,
      evmRpc: cfg.evmRpc,
      publicClient: mockPublicClient,
      fetchFn: mockFetch as unknown as typeof fetch,
    });
    const auditor = new PqcAuditor(diana, new QoreMcpClient({ dianaClient: diana, disableMcp: true }));

    const writeContract = vi.fn(async (params: { functionName: string; value?: bigint; args: unknown[] }) => {
      if (params.functionName === "updatePolicy") {
        throw new Error("execution reverted: custom error InvalidPqcSignature()");
      }
      if (windowClosed) {
        throw new Error("no open EVM authorisation window for agent");
      }
      if ((params.value ?? 0n) > parseEther("1.1")) {
        throw new Error("abstractaccount spending rule per_tx_limit exceeded");
      }
      const key = `${String(params.args[3]).toLowerCase()}:${String(params.args[4])}`;
      if (paidFindings.has(key)) {
        throw new Error("execution reverted: custom error FindingAlreadyPaid()");
      }
      paidFindings.add(key);
      return payoutTxHash;
    });

    const actors = {
      owner,
      agent,
      researcher: { ...researcher, pqc: researcherDsa },
      programKem,
      recipientKemKeyId: "kem-1",
    };

    const triageEngine = new TriageEngine({
      config: cfg,
      store,
      dianaClient: diana,
      auditor,
      vaultAddress: VAULT_ADDR,
      programKemSecretKey: programKem.secretKey,
      recipientKemKeyId: "kem-1",
      resolveActors: async () => actors,
      resolveAgentPrivateKey: () => agent.privateKey as `0x${string}`,
      createWallet: () => ({ account: { address: agent.evm }, chain: {}, writeContract }) as never,
    });

    const attackLab = new AttackLab({
      config: cfg,
      triageEngine,
      dianaClient: diana,
      store,
      resolveActors: async () => actors,
      createWallet: () => ({ account: { address: owner.evm }, chain: {}, writeContract }) as never,
      deployFreshTargetFn: async () => ({
        targetAddress: getAddress("0x7777777777777777777777777777777777777777"),
        deployTxHash: "0x" + "12".repeat(32),
        scopeTxHash: "0x" + "34".repeat(32),
      }),
    });

    const closeEvmWindow = vi.fn(async () => {
      windowClosed = true;
      return { cosmosTxHash: "CLOSE_WINDOW_HASH", pauseTxHash: "0x" + "99".repeat(32), status: "CLOSED" };
    });

    const app = createAgentApp({
      config: cfg,
      store,
      dianaClient: diana,
      auditor,
      triageEngine,
      attackLab,
      closeEvmWindow,
      resolveActors: async () => actors,
    });

    // 1. Health + CORS header check
    const healthRes = await invokeApp(app, {
      method: "GET",
      path: "/api/health",
      headers: { Origin: "http://localhost:3000" },
    });
    expect(healthRes.status).toBe(200);
    expect(healthRes.headers["access-control-allow-origin"]).toBe("http://localhost:3000");
    const healthJson = healthRes.json<{ ok: boolean; vaultAddress: string; llmProvider: string }>();
    expect(healthJson.ok).toBe(true);
    expect(healthJson.vaultAddress).toBe(VAULT_ADDR);
    expect(healthJson.llmProvider).toBe("deterministic");

    // 2. Program telemetry
    const progRes = await invokeApp(app, { method: "GET", path: "/api/program" });
    expect(progRes.status).toBe(200);
    const progJson = progRes.json<{ vaultAddress: string; demoTargetAddress: string }>();
    expect(progJson.vaultAddress).toBe(VAULT_ADDR);
    expect(progJson.demoTargetAddress).toBe(DEMO_TARGET_ADDR);

    // 3. Malformed inputs return 400 without crashing
    const badScanRes = await invokeApp(app, {
      method: "POST",
      path: "/api/scan",
      body: { targetContract: "not-an-evm-address" },
    });
    expect(badScanRes.status).toBe(400);

    const badJsonRes = await invokeApp(app, {
      method: "POST",
      path: "/api/scan",
      body: "{broken-json",
    });
    expect(badJsonRes.status).toBe(400);

    const badSealRes = await invokeApp(app, {
      method: "POST",
      path: "/api/reports/seal-demo",
      body: { targetContract: "0x123", vulnClass: 99, title: "", description: "" },
    });
    expect(badSealRes.status).toBe(400);

    const badReportRes = await invokeApp(app, {
      method: "POST",
      path: "/api/reports",
      body: { envelope: { version: "1" } },
    });
    expect(badReportRes.status).toBe(400);

    // 4. Scan valid address -> 200 PqcAuditResult
    const goodScanRes = await invokeApp(app, {
      method: "POST",
      path: "/api/scan",
      body: { targetContract: DEMO_TARGET_ADDR },
    });
    expect(goodScanRes.status).toBe(200);
    const scanJson = goodScanRes.json<PqcAuditResult>();
    expect(scanJson.isContract).toBe(true);
    expect(scanJson.findings.map((f) => f.vulnClass)).toContain(
      VulnerabilityClass.MISSING_PQC_PRECOMPILE,
    );

    // 5. Seal-demo endpoint -> 200 with SealedEnvelope, then submit via POST /api/reports -> PAID
    const sealRes = await invokeApp(app, {
      method: "POST",
      path: "/api/reports/seal-demo",
      body: {
        targetContract: DEMO_TARGET_ADDR,
        vulnClass: VulnerabilityClass.MISSING_PQC_PRECOMPILE,
        title: "Missing 0x0A01",
        description: "ECDSA-only ownerWithdraw lacks 0x0A01 check.",
      },
    });
    expect(sealRes.status).toBe(200);
    const sealJson = sealRes.json<{ envelope: unknown }>();

    const submitRes = await invokeApp(app, {
      method: "POST",
      path: "/api/reports",
      body: { envelope: sealJson.envelope },
    });
    expect(submitRes.status).toBe(200);
    const submitJson = submitRes.json<TriageReceiptRecord>();
    expect(submitJson.status).toBe("PAID");
    expect(submitJson.txHash).toBe(payoutTxHash);

    // 6. Receipts list
    const receiptsRes = await invokeApp(app, { method: "GET", path: "/api/receipts" });
    expect(receiptsRes.status).toBe(200);
    const receiptsJson = receiptsRes.json<{ receipts: TriageReceiptRecord[] }>();
    expect(receiptsJson.receipts).toHaveLength(1);
    expect(receiptsJson.receipts[0]?.id).toBe(submitJson.id);

    // 7. Attack Lab endpoints
    const duplicateRes = await invokeApp(app, {
      method: "POST",
      path: "/api/attack-lab/duplicate-replay",
      body: {},
    });
    expect(duplicateRes.status).toBe(200);
    expect(duplicateRes.json<TriageReceiptRecord>().status).toBe("REJECTED_CONTRACT");

    const stolenRes = await invokeApp(app, {
      method: "POST",
      path: "/api/attack-lab/stolen-ecdsa",
      body: {},
    });
    expect(stolenRes.status).toBe(200);
    expect(stolenRes.json<TriageReceiptRecord>().revertReason).toContain("InvalidPqcSignature");

    const injRes = await invokeApp(app, {
      method: "POST",
      path: "/api/attack-lab/prompt-injection",
      body: { jailbreakBroadcast: true },
    });
    expect(injRes.status).toBe(200);
    expect(injRes.json<TriageReceiptRecord>().status).toBe("REJECTED_PROTOCOL");

    const deployFreshRes = await invokeApp(app, {
      method: "POST",
      path: "/api/attack-lab/deploy-fresh-target",
      body: {},
    });
    expect(deployFreshRes.status).toBe(200);
    expect(deployFreshRes.json<{ targetAddress: string }>().targetAddress).toBe(
      "0x7777777777777777777777777777777777777777",
    );

    const unknownScenarioRes = await invokeApp(app, {
      method: "POST",
      path: "/api/attack-lab/not-a-scenario",
      body: {},
    });
    expect(unknownScenarioRes.status).toBe(400);

    // 8. Kill-switch closes window, and subsequent report returns structured REJECTED_PROTOCOL without crashing server (Review Focus #5)
    const killRes = await invokeApp(app, {
      method: "POST",
      path: "/api/kill-switch",
      body: { reason: "integration-test-kill-switch" },
    });
    expect(killRes.status).toBe(200);
    const killJson = killRes.json<{ status: string; cosmosTxHash: string }>();
    expect(killJson.status).toBe("CLOSED");
    expect(killJson.cosmosTxHash).toBe("CLOSE_WINDOW_HASH");

    const { envelope: postKillEnvelope } = await sealAndSignReport({
      report: {
        version: "1",
        targetContract: DEMO_TARGET_ADDR,
        vulnClass: VulnerabilityClass.MISSING_PQC_PRECOMPILE,
        title: "Legitimate finding after kill-switch",
        description: "ECDSA-only ownerWithdraw without 0x0A01 guard.",
        expectedPqcCheck: "0x0A01",
        researcherAddress: getAddress(researcher.evm),
        researcherQorAddress: researcher.cosmos,
        timestamp: 1796133700,
        nonce: "post-kill-1",
      },
      chainId: BigInt(cfg.evmChainId),
      vaultAddress: VAULT_ADDR,
      researcherMlDsaSecretKey: researcherDsa.secretKey,
      programKemPublicKey: programKem.publicKey,
      recipientKemKeyId: "kem-1",
    });

    const postKillRes = await invokeApp(app, {
      method: "POST",
      path: "/api/reports",
      body: { envelope: postKillEnvelope },
    });
    expect(postKillRes.status).toBe(200);
    const postKillReceipt = postKillRes.json<TriageReceiptRecord>();
    expect(postKillReceipt.status).toBe("REJECTED_PROTOCOL");
    expect(postKillReceipt.revertReason).toContain("no open EVM authorisation window");

    // Server remains healthy after protocol rejection
    const postKillHealth = await invokeApp(app, { method: "GET", path: "/api/health" });
    expect(postKillHealth.status).toBe(200);
  });

  it("returns 503 on /api/program when deployment manifest is missing", async () => {
    const dir = makeTempDir();
    const cfg = loadConfig({ SEATRIAGE_DATA_DIR: dir } as NodeJS.ProcessEnv);
    const app = createAgentApp({ config: cfg });

    const res = await invokeApp(app, { method: "GET", path: "/api/program" });
    expect(res.status).toBe(503);
    expect(res.json<{ error: string }>().error).toMatch(/not initialized/i);
  });
});
