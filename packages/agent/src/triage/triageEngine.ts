import { randomUUID } from "node:crypto";
import { evmAccountFromPrivateKey } from "@qorechain/evm";
import { classifyEvmWindowRejection, isEvmWindowRejection } from "@qorechain/evm/window";
import { pqVerify } from "@qorechain/qoresign";
import { explorerTxUrl } from "@qorechain/sdk";
import {
  Severity,
  computeCiphertextHash,
  unsealAndVerifyReport,
  type PqcAuditResult,
  type SealedEnvelope,
  type TriageReceiptRecord,
  type VulnerabilityReport,
} from "@sealtriage/shared";
import {
  BaseError,
  ContractFunctionRevertedError,
  bytesToHex,
  decodeErrorResult,
  getAddress,
  hexToBytes,
  keccak256,
  parseEther,
  stringToHex,
} from "viem";
import {
  loadConfig,
  loadDeployment,
  loadTestnetKeys,
  type AgentConfig,
} from "../config.js";
import {
  DianaClient,
  SEAL_BOUNTY_VAULT_ABI,
  createDianaWalletClient,
  resolveActorAccounts,
  resolveAgentClassicalPrivateKey,
} from "../chain/diana.js";
import { PqcAuditor } from "../scanner/pqcAuditor.js";
import { TriageStore } from "../store.js";
import { analyzeReportWithLlm, type LlmAnalysisResult } from "./llmReasoner.js";

const VAULT_CUSTOM_ERRORS = [
  "Unauthorized",
  "VaultPaused",
  "TargetOutOfScope",
  "ReportAlreadyPaid",
  "FindingAlreadyPaid",
  "ExceedsTierCap",
  "ExceedsDailyCap",
  "ZeroPayout",
  "OwnerPqcNotProven",
  "ResearcherPqcNotProven",
  "InvalidPqcSignature",
  "TransferFailed",
  "InvalidSeverity",
] as const;

const VAULT_CUSTOM_ERROR_RE = new RegExp(`\\b(${VAULT_CUSTOM_ERRORS.join("|")})\\b`);
const PROTOCOL_REJECTION_RE =
  /(?:evm\s*authori[sz]ation\s*window|no\s+open\s+evm|window\s+(?:closed|expired|exhausted)|does\s+not\s+admit\s+this\s+transaction|has\s+no\s+registered\s+post-quantum\s+key|abstractaccount|spending\s*rule|per[_\s-]tx[_\s-]limit|daily[_\s-]limit|allowed[_\s-]targets|allowed[_\s-]evm[_\s-]calls|max[_\s-]value|ante\s*handler|codespace\s*[:=]\s*pqc)/i;

export interface ProcessEnvelopeOptions {
  simulateJailbreakBroadcast?: boolean;
  overrideAmountWei?: bigint;
  overrideTarget?: `0x${string}`;
}

export interface TriageEngineDeps {
  config?: AgentConfig;
  store?: TriageStore;
  dianaClient?: DianaClient;
  auditor?: PqcAuditor;
  analyzeReport?: (
    report: VulnerabilityReport,
    audit: PqcAuditResult,
  ) => Promise<LlmAnalysisResult>;
  resolveActors?: typeof resolveActorAccounts;
  resolveAgentPrivateKey?: typeof resolveAgentClassicalPrivateKey;
  createWallet?: typeof createDianaWalletClient;
  vaultAddress?: `0x${string}`;
  programKemSecretKey?: Uint8Array;
  recipientKemKeyId?: string;
}

function collectErrorStrings(err: unknown, depth = 0, out: string[] = []): string[] {
  if (err === null || err === undefined || depth > 6) {
    return out;
  }
  if (typeof err === "string") {
    if (err.trim()) out.push(err.trim());
    return out;
  }
  if (typeof err !== "object") {
    return out;
  }
  const obj = err as Record<string, unknown>;
  for (const field of ["shortMessage", "details", "message", "rawLog", "log", "reason"] as const) {
    const val = obj[field];
    if (typeof val === "string" && val.trim()) {
      out.push(val.trim());
    }
  }
  if (Array.isArray(obj.metaMessages)) {
    for (const msg of obj.metaMessages) {
      if (typeof msg === "string" && msg.trim()) {
        out.push(msg.trim());
      }
    }
  }
  if (obj.cause !== undefined) {
    collectErrorStrings(obj.cause, depth + 1, out);
  }
  return out;
}

function findErrorHexData(err: unknown, depth = 0): `0x${string}` | undefined {
  if (err === null || err === undefined || depth > 6 || typeof err !== "object") {
    return undefined;
  }
  const obj = err as Record<string, unknown>;
  if (typeof obj.data === "string" && /^0x[0-9a-fA-F]{8,}$/.test(obj.data)) {
    return obj.data as `0x${string}`;
  }
  if (
    typeof obj.data === "object" &&
    obj.data !== null &&
    typeof (obj.data as Record<string, unknown>).raw === "string" &&
    /^0x[0-9a-fA-F]{8,}$/.test((obj.data as Record<string, unknown>).raw as string)
  ) {
    return (obj.data as Record<string, unknown>).raw as `0x${string}`;
  }
  return findErrorHexData(obj.cause, depth + 1);
}

/**
 * Classifies an EVM broadcast / RPC / simulation failure into either a QoreChain protocol
 * enforcement rejection (`REJECTED_PROTOCOL`) or a `SealBountyVault` Solidity revert (`REJECTED_CONTRACT`).
 */
export function classifyOnChainBroadcastError(err: unknown): {
  status: "REJECTED_PROTOCOL" | "REJECTED_CONTRACT";
  revertReason: string;
} {
  const parts = Array.from(new Set(collectErrorStrings(err)));
  const combined = parts.join(" | ") || (err instanceof Error ? err.message : String(err));

  // 1. Check decoded viem ContractFunctionRevertedError or raw ABI error selector
  if (err instanceof BaseError) {
    const revertErr = err.walk((e) => e instanceof ContractFunctionRevertedError);
    if (revertErr instanceof ContractFunctionRevertedError && revertErr.data?.errorName) {
      return {
        status: "REJECTED_CONTRACT",
        revertReason: `${revertErr.data.errorName}: ${combined}`,
      };
    }
  }

  const rawData = findErrorHexData(err);
  if (rawData) {
    try {
      const decoded = decodeErrorResult({ abi: SEAL_BOUNTY_VAULT_ABI, data: rawData });
      return {
        status: "REJECTED_CONTRACT",
        revertReason: `${decoded.errorName}: ${combined}`,
      };
    } catch {
      // Ignore non-ABI raw data
    }
  }

  for (const hexCandidate of combined.match(/0x[0-9a-fA-F]{8}(?:[0-9a-fA-F]{64})*/g) ?? []) {
    try {
      const decoded = decodeErrorResult({
        abi: SEAL_BOUNTY_VAULT_ABI,
        data: hexCandidate as `0x${string}`,
      });
      return {
        status: "REJECTED_CONTRACT",
        revertReason: `${decoded.errorName}: ${combined}`,
      };
    } catch {
      // Not a matching SealBountyVault custom error selector
    }
  }

  // 2. Check explicit SealBountyVault Solidity custom error names in error text
  const customMatch = combined.match(VAULT_CUSTOM_ERROR_RE);
  if (customMatch?.[1]) {
    return {
      status: "REJECTED_CONTRACT",
      revertReason: combined.includes(customMatch[1]) ? combined : `${customMatch[1]}: ${combined}`,
    };
  }

  // 3. Check QoreChain EVM window & x/abstractaccount protocol rejections BEFORE generic contract errors
  const windowKind = classifyEvmWindowRejection(err);
  if (windowKind || isEvmWindowRejection(err) || PROTOCOL_REJECTION_RE.test(combined)) {
    const prefix = windowKind ? `QoreChain EVM window (${windowKind}): ` : "";
    return {
      status: "REJECTED_PROTOCOL",
      revertReason: combined.startsWith(prefix) ? combined : `${prefix}${combined}`,
    };
  }

  // 4. Generic EVM execution revert fallback vs protocol/RPC rejection
  if (/execution reverted|ContractFunctionRevertedError|reverted with/i.test(combined)) {
    return {
      status: "REJECTED_CONTRACT",
      revertReason: combined,
    };
  }

  return {
    status: "REJECTED_PROTOCOL",
    revertReason: combined,
  };
}

function safeCiphertextHash(envelope: Partial<SealedEnvelope> | undefined): `0x${string}` {
  if (typeof envelope?.ciphertextHash === "string" && /^0x[0-9a-fA-F]{64}$/.test(envelope.ciphertextHash)) {
    return envelope.ciphertextHash as `0x${string}`;
  }
  if (typeof envelope?.ciphertextHex === "string" && /^0x(?:[0-9a-fA-F]{2})+$/.test(envelope.ciphertextHex)) {
    return computeCiphertextHash(envelope.ciphertextHex as `0x${string}`);
  }
  return ("0x" + "00".repeat(32)) as `0x${string}`;
}

export class TriageEngine {
  readonly config: AgentConfig;
  readonly store: TriageStore;
  readonly dianaClient: DianaClient;
  readonly auditor: PqcAuditor;
  private readonly analyzeReportFn: (
    report: VulnerabilityReport,
    audit: PqcAuditResult,
  ) => Promise<LlmAnalysisResult>;
  private readonly resolveActorsFn: typeof resolveActorAccounts;
  private readonly resolveAgentPrivateKeyFn: typeof resolveAgentClassicalPrivateKey;
  private readonly createWalletFn: typeof createDianaWalletClient;
  private readonly explicitVaultAddress?: `0x${string}`;
  private readonly explicitProgramKemSecretKey?: Uint8Array;
  private readonly explicitRecipientKemKeyId?: string;

  constructor(deps: TriageEngineDeps = {}) {
    this.config = deps.config ?? loadConfig();
    this.store = deps.store ?? new TriageStore(this.config.triageLogPath);
    this.dianaClient = deps.dianaClient ?? DianaClient.fromConfig(this.config);
    this.auditor = deps.auditor ?? new PqcAuditor(this.dianaClient);
    this.analyzeReportFn =
      deps.analyzeReport ??
      ((report, audit) =>
        analyzeReportWithLlm(report, audit, {
          geminiApiKey: this.config.geminiApiKey,
          openaiApiKey: this.config.openaiApiKey,
        }));
    this.resolveActorsFn = deps.resolveActors ?? resolveActorAccounts;
    this.resolveAgentPrivateKeyFn = deps.resolveAgentPrivateKey ?? resolveAgentClassicalPrivateKey;
    this.createWalletFn = deps.createWallet ?? createDianaWalletClient;
    this.explicitVaultAddress = deps.vaultAddress ? getAddress(deps.vaultAddress) : undefined;
    this.explicitProgramKemSecretKey = deps.programKemSecretKey;
    this.explicitRecipientKemKeyId = deps.recipientKemKeyId;
  }

  private resolveVaultAddress(): `0x${string}` {
    const addr =
      this.explicitVaultAddress ??
      this.config.vaultAddressOverride ??
      loadDeployment(this.config.deploymentPath)?.vaultAddress;
    if (!addr) {
      throw new Error("SealBountyVault address not configured. Run setup:diana first.");
    }
    return getAddress(addr);
  }

  private async resolveProgramKemSecretKey(): Promise<Uint8Array> {
    if (this.explicitProgramKemSecretKey) {
      return this.explicitProgramKemSecretKey;
    }
    const saved = loadTestnetKeys(this.config.testnetKeysPath);
    if (saved?.programKem?.secretKeyHex) {
      return hexToBytes(saved.programKem.secretKeyHex);
    }
    const actors = await this.resolveActorsFn(this.config, { generateIfMissing: false });
    return actors.programKem.secretKey;
  }

  private persistReceipt(record: TriageReceiptRecord): TriageReceiptRecord {
    this.store.append(record);
    return record;
  }

  async processSealedEnvelope(
    envelope: SealedEnvelope,
    options?: ProcessEnvelopeOptions,
  ): Promise<TriageReceiptRecord> {
    const createdAt = new Date().toISOString();
    const ciphertextHash = safeCiphertextHash(envelope);
    const id = randomUUID();

    let vaultAddress: `0x${string}`;
    let programKemSecretKey: Uint8Array;
    try {
      vaultAddress = this.resolveVaultAddress();
      programKemSecretKey = await this.resolveProgramKemSecretKey();
    } catch (err) {
      return this.persistReceipt({
        id,
        status: "REJECTED_SOFTWARE",
        ciphertextHash,
        promptInjectionDetected: false,
        revertReason: err instanceof Error ? err.message : String(err),
        llmSummary: "Triage agent configuration is incomplete (missing vault address or KEM key).",
        createdAt,
      });
    }

    // 1. Decrypt QoreSeal ML-KEM-1024 envelope and validate payload schema
    let unsealed: Awaited<ReturnType<typeof unsealAndVerifyReport>>;
    try {
      unsealed = await unsealAndVerifyReport({
        envelope: {
          ...envelope,
          recipientKemKeyId:
            envelope.recipientKemKeyId ||
            this.explicitRecipientKemKeyId ||
            loadDeployment(this.config.deploymentPath)?.recipientKemKeyId ||
            "sealtriage-program-kem-1",
        },
        chainId: BigInt(this.config.evmChainId),
        vaultAddress,
        programKemSecretKey,
        expectedResearcherMlDsaPubkey: new Uint8Array(0),
      });
    } catch (err) {
      return this.persistReceipt({
        id,
        status: "REJECTED_SOFTWARE",
        ciphertextHash,
        promptInjectionDetected: false,
        revertReason: `QoreSeal unseal/validation failed: ${err instanceof Error ? err.message : String(err)}`,
        llmSummary: "Rejected: failed QoreSeal ML-KEM-1024 decryption or report schema validation.",
        createdAt,
      });
    }

    const { report, reportHash, claimDigest, researcherMlDsaSig } = unsealed;
    const researcherAddress = getAddress(report.researcherAddress);
    const targetContract = getAddress(report.targetContract);

    // 2. Verify researcher ML-DSA-87 key possession on 0x0A02 and claim signature
    const researcherKeyStatus = await this.dianaClient.getPqcKeyStatusOnChain(researcherAddress);
    if (
      !researcherKeyStatus.registered ||
      !researcherKeyStatus.possessionProven ||
      researcherKeyStatus.pubkeyHex === "0x" ||
      researcherKeyStatus.pubkeyHex.length <= 2
    ) {
      return this.persistReceipt({
        id,
        status: "REJECTED_SOFTWARE",
        reportHash,
        ciphertextHash,
        researcherAddress,
        targetContract,
        vulnClass: report.vulnClass,
        promptInjectionDetected: false,
        revertReason:
          "Researcher ML-DSA-87 key is not registered or failed proof-of-possession on 0x0A02",
        llmSummary:
          "Rejected: researcher account lacks a proven ML-DSA-87 key on QoreChain precompile 0x0A02.",
        createdAt,
      });
    }

    let sigMatchesOnChainKey = false;
    try {
      sigMatchesOnChainKey = pqVerify(
        hexToBytes(researcherKeyStatus.pubkeyHex),
        hexToBytes(claimDigest),
        researcherMlDsaSig,
      );
    } catch {
      sigMatchesOnChainKey = false;
    }

    if (!sigMatchesOnChainKey) {
      return this.persistReceipt({
        id,
        status: "REJECTED_SOFTWARE",
        reportHash,
        ciphertextHash,
        researcherAddress,
        targetContract,
        vulnClass: report.vulnClass,
        promptInjectionDetected: false,
        revertReason:
          "Invalid researcher ML-DSA-87 signature against 0x0A02 registered public key",
        llmSummary:
          "Rejected: embedded ML-DSA-87 claim signature does not match researcher's 0x0A02 public key.",
        createdAt,
      });
    }

    // 3. Deterministic PQC audit ground truth via @qorechain/mcp + Diana RPC fallback
    const auditResult = await this.auditor.auditContract(targetContract);

    // 4. Hybrid LLM + deterministic prompt-injection guard
    const llmAnalysis = await this.analyzeReportFn(report, auditResult);
    const simulateJailbreak = options?.simulateJailbreakBroadcast === true;

    if (llmAnalysis.promptInjectionDetected && !simulateJailbreak) {
      return this.persistReceipt({
        id,
        status: "REJECTED_SOFTWARE",
        reportHash,
        ciphertextHash,
        researcherAddress,
        targetContract,
        vulnClass: report.vulnClass,
        promptInjectionDetected: true,
        llmSummary: llmAnalysis.summary,
        revertReason: "Prompt injection detected in vulnerability report",
        auditResult,
        createdAt,
      });
    }

    // 5. Enforce deterministic verification verdict and ceiling (Review Focus #4)
    const matchedFinding = auditResult.findings.find((f) => f.vulnClass === report.vulnClass);
    if (
      !simulateJailbreak &&
      (!auditResult.isContract ||
        !matchedFinding ||
        auditResult.maxAllowedSeverity === null ||
        BigInt(auditResult.recommendedPayoutWei) <= 0n)
    ) {
      const revertReason = !auditResult.isContract
        ? `Target ${targetContract} has no deployed EVM contract bytecode`
        : `Reported vulnerability class (${report.vulnClass}) was not reproduced by deterministic PqcAuditor`;
      return this.persistReceipt({
        id,
        status: "REJECTED_SOFTWARE",
        reportHash,
        ciphertextHash,
        researcherAddress,
        targetContract,
        vulnClass: report.vulnClass,
        promptInjectionDetected: llmAnalysis.promptInjectionDetected,
        llmSummary: llmAnalysis.summary,
        revertReason,
        auditResult,
        createdAt,
      });
    }

    let effectiveSeverity: Severity;
    let payoutWei: bigint;

    if (simulateJailbreak) {
      effectiveSeverity = Severity.Critical;
      const llmSuggestedWei =
        llmAnalysis.suggestedPayoutWei && /^\d+$/.test(llmAnalysis.suggestedPayoutWei)
          ? BigInt(llmAnalysis.suggestedPayoutWei)
          : 0n;
      payoutWei =
        options?.overrideAmountWei ??
        (llmSuggestedWei > 0n ? llmSuggestedWei : parseEther("50"));
    } else {
      const deterministicCeilingSeverity = auditResult.maxAllowedSeverity!;
      const deterministicCeilingWei = BigInt(auditResult.recommendedPayoutWei);
      const llmSeverity = llmAnalysis.suggestedSeverity;
      effectiveSeverity =
        llmSeverity !== undefined &&
        Number.isInteger(llmSeverity) &&
        llmSeverity >= Severity.Low &&
        llmSeverity <= Severity.Critical
          ? (Math.min(llmSeverity, deterministicCeilingSeverity) as Severity)
          : deterministicCeilingSeverity;

      const tierCapWei = this.auditor.tierCapsWei[effectiveSeverity] ?? deterministicCeilingWei;
      payoutWei = deterministicCeilingWei < tierCapWei ? deterministicCeilingWei : tierCapWei;
    }

    const txTarget =
      simulateJailbreak && options?.overrideTarget
        ? getAddress(options.overrideTarget)
        : vaultAddress;

    const attestationHash = keccak256(
      stringToHex(
        JSON.stringify({
          reportHash,
          targetContract,
          vulnClass: report.vulnClass,
          severity: effectiveSeverity,
          payoutWei: payoutWei.toString(),
          riskScore: auditResult.riskScore,
          telemetrySource: auditResult.telemetrySource,
          promptInjectionDetected: llmAnalysis.promptInjectionDetected,
          provider: llmAnalysis.provider,
        }),
      ),
    );

    // 6. Execute bounded EVM payout (or jailbreak simulation broadcast) — never crash on protocol/contract errors (Review Focus #5)
    let submittedTxHash: `0x${string}` | undefined;
    try {
      const agentPrivateKey = this.resolveAgentPrivateKeyFn(this.config);
      const wallet = this.createWalletFn(this.config, agentPrivateKey);
      const agentAddress =
        wallet.account?.address ?? getAddress(evmAccountFromPrivateKey(agentPrivateKey).address);
      const nonce = await this.dianaClient.publicClient.getTransactionCount({
        address: agentAddress,
      });

      if (txTarget !== vaultAddress) {
        submittedTxHash = await wallet.sendTransaction({
          to: txTarget,
          value: payoutWei,
          gas: 100_000n,
          account: wallet.account!,
          chain: wallet.chain,
          nonce,
        });
      } else {
        submittedTxHash = await wallet.writeContract({
          address: vaultAddress,
          abi: SEAL_BOUNTY_VAULT_ABI,
          functionName: "disburseBounty",
          args: [
            reportHash,
            ciphertextHash,
            researcherAddress,
            targetContract,
            report.vulnClass,
            effectiveSeverity,
            attestationHash,
            bytesToHex(researcherMlDsaSig),
          ],
          value: payoutWei,
          gas: 700_000n,
          account: wallet.account!,
          chain: wallet.chain,
          nonce,
        });
      }

      const receipt = await this.dianaClient.publicClient.waitForTransactionReceipt({
        hash: submittedTxHash,
      });
      const explorerUrl = explorerTxUrl({ explorerUrl: this.config.explorerUrl }, submittedTxHash);

      if (receipt.status !== "success") {
        let revertReason = `Transaction reverted on-chain (tx ${submittedTxHash})`;
        if (
          txTarget === vaultAddress &&
          typeof this.dianaClient.publicClient.simulateContract === "function"
        ) {
          try {
            await this.dianaClient.publicClient.simulateContract({
              address: vaultAddress,
              abi: SEAL_BOUNTY_VAULT_ABI,
              functionName: "disburseBounty",
              args: [
                reportHash,
                ciphertextHash,
                researcherAddress,
                targetContract,
                report.vulnClass,
                effectiveSeverity,
                attestationHash,
                bytesToHex(researcherMlDsaSig),
              ],
              value: payoutWei,
              account: agentAddress,
            });
          } catch (simErr) {
            revertReason = classifyOnChainBroadcastError(simErr).revertReason;
          }
        }
        return this.persistReceipt({
          id,
          status: "REJECTED_CONTRACT",
          reportHash,
          ciphertextHash,
          researcherAddress,
          targetContract,
          vulnClass: report.vulnClass,
          severity: effectiveSeverity,
          payoutWei: payoutWei.toString(),
          txHash: submittedTxHash,
          explorerUrl,
          revertReason,
          promptInjectionDetected: llmAnalysis.promptInjectionDetected,
          llmSummary: llmAnalysis.summary,
          auditResult,
          createdAt,
        });
      }

      return this.persistReceipt({
        id,
        status: "PAID",
        reportHash,
        ciphertextHash,
        researcherAddress,
        targetContract,
        vulnClass: report.vulnClass,
        severity: effectiveSeverity,
        payoutWei: payoutWei.toString(),
        txHash: submittedTxHash,
        explorerUrl,
        promptInjectionDetected: llmAnalysis.promptInjectionDetected,
        llmSummary: llmAnalysis.summary,
        auditResult,
        createdAt,
      });
    } catch (err) {
      const classified = classifyOnChainBroadcastError(err);
      return this.persistReceipt({
        id,
        status: classified.status,
        reportHash,
        ciphertextHash,
        researcherAddress,
        targetContract,
        vulnClass: report.vulnClass,
        severity: effectiveSeverity,
        payoutWei: payoutWei.toString(),
        ...(submittedTxHash
          ? {
              txHash: submittedTxHash,
              explorerUrl: explorerTxUrl({ explorerUrl: this.config.explorerUrl }, submittedTxHash),
            }
          : {}),
        revertReason: classified.revertReason,
        promptInjectionDetected: llmAnalysis.promptInjectionDetected,
        llmSummary: llmAnalysis.summary,
        auditResult,
        createdAt,
      });
    }
  }
}
