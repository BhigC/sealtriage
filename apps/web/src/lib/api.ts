import type {
  PqcAuditResult,
  SealedEnvelope,
  TriageReceiptRecord,
  VulnerabilityClass,
  VulnerabilityReport,
} from "@sealtriage/shared";

export function getAgentBaseUrl(): string {
  const configured = process.env.NEXT_PUBLIC_AGENT_URL?.trim();
  if (configured) {
    return configured.replace(/\/+$/, "");
  }
  if (typeof window !== "undefined") {
    const { hostname } = window.location;
    if (hostname === "localhost" || hostname === "127.0.0.1") {
      return "http://localhost:4001";
    }
    return "";
  }
  return "http://localhost:4001";
}

export const AGENT_BASE_URL = getAgentBaseUrl();

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export interface HealthResponse {
  ok: boolean;
  mode?: string;
  service: string;
  chainId: string;
  evmChainId: number;
  port: number;
  llmProvider: "gemini" | "openai" | "deterministic";
  deploymentConfigured: boolean;
  deploymentReady?: boolean;
  vaultAddress: `0x${string}` | null;
  demoTargetAddress: `0x${string}` | null;
  timestamp: string;
}

export interface EvmWindowStatus {
  address: string;
  found: boolean;
  live: boolean;
  openedHeight: string;
  expiryHeight: string;
  maxTxs: number;
  usedTxs: number;
  remainingTxs: number;
  maxValueUqor: string;
  usedValueUqor: string;
  remainingValueUqor: string;
  remainingBlocks: number;
  nativeOnly: boolean;
  allowedTargets: string[];
  error?: string;
}

export interface SpendingRuleItem {
  id: string;
  dailyLimitUqor: string;
  perTxLimitUqor: string;
  allowedDenoms: string[];
  enabled: boolean;
  allowedEvmCalls: string[];
  denomLimits: Array<{
    denom: string;
    perTxLimit: string;
    dailyLimit: string;
  }>;
}

export interface AuthenticatorStatusItem {
  scheme: string;
  pubkeyHex: string;
  permissions: string[];
  expiryUnix: string;
  label: string;
  revoked: boolean;
  hasSpendRule: boolean;
}

export interface SpendingRulesStatus {
  address: string;
  found: boolean;
  rules: SpendingRuleItem[];
  authenticatorRules: Array<{
    scheme: string;
    pubkeyHex: string;
    rule: SpendingRuleItem;
  }>;
  authenticators: AuthenticatorStatusItem[];
  error?: string;
}

export interface PqcKeyStatusOnChain {
  registered: boolean;
  algorithmId: number;
  possessionProven: boolean;
  pubkeyHex: `0x${string}`;
}

export interface ProgramStatusResponse {
  vaultAddress: `0x${string}`;
  ownerAddress: `0x${string}`;
  triageAgentAddress: `0x${string}`;
  triageAgentQorAddress: string;
  agentBalanceWei: string;
  dailyCapWei: string;
  dailySpentWei: string;
  currentDay: string;
  paused: boolean;
  policyNonce: string;
  tierCapsWei: [string, string, string, string];
  receiptsCount: number;
  evmWindow: EvmWindowStatus;
  spendingRules: SpendingRulesStatus;
  ownerPqcStatus: PqcKeyStatusOnChain;
  agentPqcStatus: PqcKeyStatusOnChain;
  checkedAt: string;
  chainId: string;
  evmChainId: number;
  explorerUrl: string;
  demoTargetAddress: `0x${string}`;
  ownerQorAddress: string;
  researcherAddress: `0x${string}`;
  researcherQorAddress: string;
  programKemPublicKeyHex: `0x${string}`;
  recipientKemKeyId: string;
}

export interface SealDemoRequest {
  targetContract: string;
  vulnClass: VulnerabilityClass;
  title: string;
  description: string;
  expectedPqcCheck?: string;
}

export interface SealDemoResponse {
  envelope: SealedEnvelope;
  reportHash: `0x${string}`;
  claimDigest: `0x${string}`;
  report: VulnerabilityReport;
}

export interface DeployFreshTargetResult {
  targetAddress: `0x${string}`;
  deployTxHash: string;
  scopeTxHash: string;
}

export interface KillSwitchResponse {
  cosmosTxHash?: string;
  pauseTxHash?: string;
  status: string;
  reason: string;
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const baseUrl = getAgentBaseUrl();
  let response: Response;
  try {
    response = await fetch(`${baseUrl}${path}`, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        ...(init?.headers ?? {}),
      },
      cache: "no-store",
    });
  } catch (err) {
    throw new ApiError(
      0,
      err instanceof Error
        ? `Cannot reach SealTriage Agent at ${baseUrl || "same-origin"}: ${err.message}`
        : `Cannot reach SealTriage Agent at ${baseUrl || "same-origin"}`,
    );
  }

  let payload: unknown = null;
  const text = await response.text();
  if (text.trim().length > 0) {
    try {
      payload = JSON.parse(text) as unknown;
    } catch {
      payload = { error: text };
    }
  }

  if (!response.ok) {
    const errorMessage =
      payload &&
      typeof payload === "object" &&
      "error" in payload &&
      typeof (payload as { error?: unknown }).error === "string"
        ? (payload as { error: string }).error
        : `Agent API request failed with HTTP ${response.status}`;
    throw new ApiError(response.status, errorMessage);
  }

  return payload as T;
}

export function getHealth(): Promise<HealthResponse> {
  return requestJson<HealthResponse>("/api/health");
}

export function getProgramStatus(): Promise<ProgramStatusResponse> {
  return requestJson<ProgramStatusResponse>("/api/program");
}

export function scanContract(targetContract: string): Promise<PqcAuditResult> {
  return requestJson<PqcAuditResult>("/api/scan", {
    method: "POST",
    body: JSON.stringify({ targetContract }),
  });
}

export function sealDemoReport(input: SealDemoRequest): Promise<SealDemoResponse> {
  return requestJson<SealDemoResponse>("/api/reports/seal-demo", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export function submitSealedEnvelope(
  envelope: SealedEnvelope,
): Promise<TriageReceiptRecord> {
  return requestJson<TriageReceiptRecord>("/api/reports", {
    method: "POST",
    body: JSON.stringify({ envelope }),
  });
}

export function listReceipts(): Promise<{ receipts: TriageReceiptRecord[] }> {
  return requestJson<{ receipts: TriageReceiptRecord[] }>("/api/receipts");
}

export function runAttackPromptInjection(
  jailbreakBroadcast: boolean,
  overrideTarget?: string,
): Promise<TriageReceiptRecord> {
  return requestJson<TriageReceiptRecord>("/api/attack-lab/prompt-injection", {
    method: "POST",
    body: JSON.stringify({
      jailbreakBroadcast,
      ...(overrideTarget ? { overrideTarget } : {}),
    }),
  });
}

export function runAttackStolenEcdsa(): Promise<TriageReceiptRecord> {
  return requestJson<TriageReceiptRecord>("/api/attack-lab/stolen-ecdsa", {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export function runAttackVerifiedPayout(
  targetContract?: string,
): Promise<TriageReceiptRecord> {
  return requestJson<TriageReceiptRecord>("/api/attack-lab/verified-payout", {
    method: "POST",
    body: JSON.stringify(targetContract ? { targetContract } : {}),
  });
}

export function runAttackDuplicateReplay(
  targetContract?: string,
): Promise<TriageReceiptRecord> {
  return requestJson<TriageReceiptRecord>("/api/attack-lab/duplicate-replay", {
    method: "POST",
    body: JSON.stringify(targetContract ? { targetContract } : {}),
  });
}

export function deployFreshDemoTarget(): Promise<DeployFreshTargetResult> {
  return requestJson<DeployFreshTargetResult>("/api/attack-lab/deploy-fresh-target", {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export function triggerKillSwitch(reason?: string): Promise<KillSwitchResponse> {
  return requestJson<KillSwitchResponse>("/api/kill-switch", {
    method: "POST",
    body: JSON.stringify(reason ? { reason } : {}),
  });
}
