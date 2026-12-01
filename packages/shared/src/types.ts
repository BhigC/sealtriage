export enum VulnerabilityClass {
  MISSING_PQC_PRECOMPILE = 0,
  UNREGISTERED_ADMIN_PQC_KEY = 1,
  OVERBROAD_EVM_WINDOW = 2,
}

export enum Severity {
  Low = 0,
  Medium = 1,
  High = 2,
  Critical = 3,
}

export interface VulnerabilityReport {
  version: "1";
  targetContract: `0x${string}`;
  vulnClass: VulnerabilityClass;
  title: string;
  description: string;
  expectedPqcCheck: string;
  researcherAddress: `0x${string}`;
  researcherQorAddress: string;
  timestamp: number;
  nonce: string;
}

export interface SealedEnvelope {
  version: "1";
  ciphertextHex: `0x${string}`;
  ciphertextHash: `0x${string}`;
  recipientKemKeyId: string;
}

export interface AuditFinding {
  vulnClass: VulnerabilityClass;
  severity: Severity;
  title: string;
  description: string;
  evidence: string;
}

export interface PqcAuditResult {
  targetContract: `0x${string}`;
  isContract: boolean;
  bytecodeBytes: number;
  hasPqcVerifyCall: boolean;
  hasPqcKeyStatusCall: boolean;
  detectedOwner?: `0x${string}`;
  ownerPqcRegistered?: boolean;
  ownerPqcPossessionProven?: boolean;
  ownerWindowExposed?: boolean;
  findings: AuditFinding[];
  riskScore: number;
  maxAllowedSeverity: Severity | null;
  recommendedPayoutWei: string;
  telemetrySource: "mcp" | "rpc-fallback";
  checkedAt: string;
}

export interface TriageReceiptRecord {
  id: string;
  status: "PAID" | "REJECTED_SOFTWARE" | "REJECTED_PROTOCOL" | "REJECTED_CONTRACT";
  reportHash?: `0x${string}`;
  ciphertextHash: `0x${string}`;
  researcherAddress?: `0x${string}`;
  targetContract?: `0x${string}`;
  vulnClass?: VulnerabilityClass;
  severity?: Severity;
  payoutWei?: string;
  txHash?: string;
  explorerUrl?: string;
  revertReason?: string;
  promptInjectionDetected: boolean;
  llmSummary: string;
  auditResult?: PqcAuditResult;
  createdAt: string;
}
