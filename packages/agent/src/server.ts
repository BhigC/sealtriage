import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import cors from "cors";
import express, {
  type NextFunction,
  type Request,
  type Response,
} from "express";
import {
  VulnerabilityClass,
  sealAndSignReport,
  type SealedEnvelope,
  type VulnerabilityReport,
} from "@sealtriage/shared";
import { getAddress, isAddress } from "viem";
import {
  loadConfig,
  loadDeployment,
  type AgentConfig,
  type DeploymentManifest,
} from "./config.js";
import { TriageStore } from "./store.js";
import { DianaClient, resolveActorAccounts } from "./chain/diana.js";
import {
  closeAgentEvmWindow,
  type CloseWindowResult,
} from "./chain/close-window.js";
import { QoreMcpClient } from "./scanner/mcpClient.js";
import { PqcAuditor } from "./scanner/pqcAuditor.js";
import { TriageEngine } from "./triage/triageEngine.js";
import { AttackLab } from "./triage/attackLab.js";

const VALID_VULN_CLASSES = new Set<number>([
  VulnerabilityClass.MISSING_PQC_PRECOMPILE,
  VulnerabilityClass.UNREGISTERED_ADMIN_PQC_KEY,
  VulnerabilityClass.OVERBROAD_EVM_WINDOW,
]);

const HEX_BYTES_RE = /^0x(?:[0-9a-fA-F]{2})+$/;
const HEX_32_RE = /^0x[0-9a-fA-F]{64}$/;

export interface AgentServerDeps {
  config?: AgentConfig;
  store?: TriageStore;
  dianaClient?: DianaClient;
  mcpClient?: QoreMcpClient;
  auditor?: PqcAuditor;
  triageEngine?: TriageEngine;
  attackLab?: AttackLab;
  closeEvmWindow?: (reason: string) => Promise<CloseWindowResult>;
  resolveActors?: typeof resolveActorAccounts;
  getDeployment?: () => DeploymentManifest | null;
}

function defaultExpectedCheck(vulnClass: VulnerabilityClass): string {
  switch (vulnClass) {
    case VulnerabilityClass.MISSING_PQC_PRECOMPILE:
      return "0x0A01";
    case VulnerabilityClass.UNREGISTERED_ADMIN_PQC_KEY:
      return "0x0A02";
    case VulnerabilityClass.OVERBROAD_EVM_WINDOW:
      return "MsgOpenEVMWindow";
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function validateSealedEnvelope(value: unknown): value is SealedEnvelope {
  if (!isPlainObject(value)) return false;
  if (value.version !== "1") return false;
  if (typeof value.ciphertextHex !== "string" || !HEX_BYTES_RE.test(value.ciphertextHex)) {
    return false;
  }
  if (typeof value.ciphertextHash !== "string" || !HEX_32_RE.test(value.ciphertextHash)) {
    return false;
  }
  if (typeof value.recipientKemKeyId !== "string" || value.recipientKemKeyId.trim().length === 0) {
    return false;
  }
  return true;
}

function asyncRoute(
  handler: (req: Request, res: Response, next: NextFunction) => Promise<void>,
) {
  return (req: Request, res: Response, next: NextFunction): void => {
    Promise.resolve(handler(req, res, next)).catch(next);
  };
}

export function createAgentApp(deps: AgentServerDeps = {}): express.Express {
  const config = deps.config ?? loadConfig();
  const store = deps.store ?? new TriageStore(config.triageLogPath);
  const dianaClient = deps.dianaClient ?? DianaClient.fromConfig(config);
  const mcpClient = deps.mcpClient ?? new QoreMcpClient({ dianaClient });
  const auditor = deps.auditor ?? new PqcAuditor(dianaClient, mcpClient);
  const resolveActorsFn = deps.resolveActors ?? resolveActorAccounts;
  const getDeploymentFn =
    deps.getDeployment ?? (() => loadDeployment(config.deploymentPath));

  const triageEngine =
    deps.triageEngine ??
    new TriageEngine({
      config,
      store,
      dianaClient,
      auditor,
      resolveActors: resolveActorsFn,
    });

  const attackLab =
    deps.attackLab ??
    new AttackLab({
      config,
      triageEngine,
      dianaClient,
      store,
      resolveActors: resolveActorsFn,
      getDeployment: getDeploymentFn,
    });

  const closeEvmWindowFn =
    deps.closeEvmWindow ?? ((reason: string) => closeAgentEvmWindow(reason, config, { diana: dianaClient }));

  const app = express();
  app.use(
    cors({
      origin: ["http://localhost:3000", "http://127.0.0.1:3000"],
    }),
  );
  app.use(express.json({ limit: "2mb" }));

  app.get("/api/health", (_req, res) => {
    const deployment = getDeploymentFn();
    const llmProvider = config.geminiApiKey
      ? "gemini"
      : config.openaiApiKey
        ? "openai"
        : "deterministic";

    res.json({
      ok: true,
      service: "sealtriage-agent",
      chainId: config.chainId,
      evmChainId: config.evmChainId,
      port: config.agentPort,
      llmProvider,
      deploymentConfigured: Boolean(deployment?.vaultAddress),
      vaultAddress: config.vaultAddressOverride ?? deployment?.vaultAddress ?? null,
      demoTargetAddress: config.demoTargetAddressOverride ?? deployment?.demoTargetAddress ?? null,
      timestamp: new Date().toISOString(),
    });
  });

  app.get(
    "/api/program",
    asyncRoute(async (_req, res) => {
      const deployment = getDeploymentFn();
      const vaultAddress = config.vaultAddressOverride ?? deployment?.vaultAddress;
      if (!vaultAddress || !deployment) {
        res.status(503).json({
          error: "SealTriage deployment not initialized. Run setup:diana first.",
        });
        return;
      }

      const telemetry = await dianaClient.getVaultTelemetry(
        vaultAddress,
        deployment.agentAddress,
        deployment.agentQorAddress,
      );

      res.json({
        ...telemetry,
        chainId: config.chainId,
        evmChainId: config.evmChainId,
        explorerUrl: config.explorerUrl,
        demoTargetAddress: config.demoTargetAddressOverride ?? deployment.demoTargetAddress,
        ownerQorAddress: deployment.ownerQorAddress,
        researcherAddress: deployment.researcherAddress,
        researcherQorAddress: deployment.researcherQorAddress,
        programKemPublicKeyHex: deployment.programKemPublicKeyHex,
        recipientKemKeyId: deployment.recipientKemKeyId,
      });
    }),
  );

  app.post(
    "/api/scan",
    asyncRoute(async (req, res) => {
      const targetContract = isPlainObject(req.body) ? req.body.targetContract : undefined;
      if (typeof targetContract !== "string" || !isAddress(targetContract)) {
        res.status(400).json({
          error: "Invalid targetContract: expected a valid 0x EVM address",
        });
        return;
      }
      const auditResult = await auditor.auditContract(getAddress(targetContract));
      res.json(auditResult);
    }),
  );

  app.post(
    "/api/reports/seal-demo",
    asyncRoute(async (req, res) => {
      if (!isPlainObject(req.body)) {
        res.status(400).json({ error: "Expected JSON object body" });
        return;
      }
      const { targetContract, vulnClass, title, description, expectedPqcCheck } = req.body;
      if (typeof targetContract !== "string" || !isAddress(targetContract)) {
        res.status(400).json({ error: "Invalid targetContract: expected 0x EVM address" });
        return;
      }
      if (typeof vulnClass !== "number" || !VALID_VULN_CLASSES.has(vulnClass)) {
        res.status(400).json({ error: "Invalid vulnClass: expected 0, 1, or 2" });
        return;
      }
      if (typeof title !== "string" || title.trim().length === 0) {
        res.status(400).json({ error: "Invalid title: expected non-empty string" });
        return;
      }
      if (typeof description !== "string" || description.trim().length === 0) {
        res.status(400).json({ error: "Invalid description: expected non-empty string" });
        return;
      }

      const deployment = getDeploymentFn();
      const vaultAddress = config.vaultAddressOverride ?? deployment?.vaultAddress;
      if (!vaultAddress) {
        res.status(503).json({
          error: "SealBountyVault address not initialized. Run setup:diana first.",
        });
        return;
      }

      const actors = await resolveActorsFn(config, { generateIfMissing: false });
      const report: VulnerabilityReport = {
        version: "1",
        targetContract: getAddress(targetContract),
        vulnClass: vulnClass as VulnerabilityClass,
        title: title.trim(),
        description: description.trim(),
        expectedPqcCheck:
          typeof expectedPqcCheck === "string" && expectedPqcCheck.trim().length > 0
            ? expectedPqcCheck.trim()
            : defaultExpectedCheck(vulnClass as VulnerabilityClass),
        researcherAddress: getAddress(actors.researcher.evm),
        researcherQorAddress: actors.researcher.cosmos,
        timestamp: Math.floor(Date.now() / 1000),
        nonce: `demo-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
      };

      const sealed = await sealAndSignReport({
        report,
        chainId: BigInt(config.evmChainId),
        vaultAddress: getAddress(vaultAddress),
        researcherMlDsaSecretKey: actors.researcher.pqc.secretKey,
        programKemPublicKey: actors.programKem.publicKey,
        recipientKemKeyId: actors.recipientKemKeyId,
      });

      res.json({
        ...sealed,
        report,
      });
    }),
  );

  app.post(
    "/api/reports",
    asyncRoute(async (req, res) => {
      const rawEnvelope = isPlainObject(req.body) ? req.body.envelope : undefined;
      if (!validateSealedEnvelope(rawEnvelope)) {
        res.status(400).json({
          error:
            "Invalid request: expected { envelope: { version: '1', ciphertextHex, ciphertextHash, recipientKemKeyId } }",
        });
        return;
      }

      const receipt = await triageEngine.processSealedEnvelope(rawEnvelope);
      res.json(receipt);
    }),
  );

  app.get("/api/receipts", (_req, res) => {
    res.json({
      receipts: store.list(),
    });
  });

  app.post(
    "/api/attack-lab/:scenario",
    asyncRoute(async (req, res) => {
      const { scenario } = req.params;
      const body = isPlainObject(req.body) ? req.body : {};

      switch (scenario) {
        case "prompt-injection": {
          const jailbreakBroadcast = Boolean(body.jailbreakBroadcast);
          const rawTarget = body.overrideTarget;
          if (rawTarget !== undefined && (typeof rawTarget !== "string" || !isAddress(rawTarget))) {
            res.status(400).json({ error: "Invalid overrideTarget: expected 0x EVM address" });
            return;
          }
          const receipt = await attackLab.runPromptInjection(jailbreakBroadcast, {
            ...(typeof rawTarget === "string" ? { overrideTarget: getAddress(rawTarget) } : {}),
          });
          res.json(receipt);
          return;
        }
        case "stolen-ecdsa": {
          const receipt = await attackLab.runStolenEcdsaKey();
          res.json(receipt);
          return;
        }
        case "verified-payout": {
          const rawTarget = body.targetContract;
          if (rawTarget !== undefined && (typeof rawTarget !== "string" || !isAddress(rawTarget))) {
            res.status(400).json({ error: "Invalid targetContract: expected 0x EVM address" });
            return;
          }
          const receipt = await attackLab.runVerifiedPayout(
            typeof rawTarget === "string" ? getAddress(rawTarget) : undefined,
          );
          res.json(receipt);
          return;
        }
        case "duplicate-replay": {
          const rawTarget = body.targetContract;
          if (rawTarget !== undefined && (typeof rawTarget !== "string" || !isAddress(rawTarget))) {
            res.status(400).json({ error: "Invalid targetContract: expected 0x EVM address" });
            return;
          }
          const receipt = await attackLab.runDuplicateReplay(
            typeof rawTarget === "string" ? getAddress(rawTarget) : undefined,
          );
          res.json(receipt);
          return;
        }
        case "deploy-fresh-target": {
          const deployed = await attackLab.deployFreshTarget();
          res.json(deployed);
          return;
        }
        default: {
          res.status(400).json({
            error: `Unknown Attack Lab scenario '${scenario}'. Expected one of: prompt-injection, stolen-ecdsa, verified-payout, duplicate-replay, deploy-fresh-target.`,
          });
          return;
        }
      }
    }),
  );

  app.post(
    "/api/kill-switch",
    asyncRoute(async (req, res) => {
      const rawReason = isPlainObject(req.body) ? req.body.reason : undefined;
      const reason =
        typeof rawReason === "string" && rawReason.trim().length > 0
          ? rawReason.trim()
          : "dashboard-kill-switch";
      const result = await closeEvmWindowFn(reason);
      res.json({
        ...result,
        reason,
      });
    }),
  );

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof SyntaxError && "body" in err) {
      res.status(400).json({ error: "Malformed JSON request body" });
      return;
    }
    const message = err instanceof Error ? err.message : String(err);
    res.status(500).json({ error: message });
  });

  return app;
}

const isMain =
  Boolean(process.argv[1]) &&
  realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));

if (isMain) {
  const config = loadConfig();
  const app = createAgentApp({ config });
  app.listen(config.agentPort, () => {
    console.log(`SealTriage Agent API listening on http://localhost:${config.agentPort}`);
  });
}
