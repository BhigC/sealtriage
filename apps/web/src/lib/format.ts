import { formatEther, formatUnits } from "viem";
import type { Severity, TriageReceiptRecord, VulnerabilityClass } from "@sealtriage/shared";

export const DIANA_EXPLORER_URL = "https://explore.qore.network";

export function formatQorFromWei(weiStr: string | undefined | null, maxDecimals = 4): string {
  if (!weiStr) return "0";
  try {
    const formatted = formatEther(BigInt(weiStr));
    const [whole, frac = ""] = formatted.split(".");
    if (!frac) return whole;
    const trimmed = frac.slice(0, maxDecimals).replace(/0+$/, "");
    return trimmed ? `${whole}.${trimmed}` : whole;
  } catch {
    return "0";
  }
}

export function formatQorFromUqor(uqorStr: string | undefined | null, maxDecimals = 4): string {
  if (!uqorStr) return "0";
  try {
    const formatted = formatUnits(BigInt(uqorStr), 6);
    const [whole, frac = ""] = formatted.split(".");
    if (!frac) return whole;
    const trimmed = frac.slice(0, maxDecimals).replace(/0+$/, "");
    return trimmed ? `${whole}.${trimmed}` : whole;
  } catch {
    return "0";
  }
}

export function truncateAddress(addr: string | undefined | null, head = 8, tail = 6): string {
  if (!addr) return "—";
  if (addr.length <= head + tail + 3) return addr;
  return `${addr.slice(0, head)}...${addr.slice(-tail)}`;
}

export function explorerTxLink(txHash: string, baseUrl = DIANA_EXPLORER_URL): string {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  return `${cleanBase}/tx/${txHash}`;
}

export function explorerAddressLink(address: string, baseUrl = DIANA_EXPLORER_URL): string {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  return `${cleanBase}/address/${address}`;
}

export const VULN_CLASS_META: Record<
  VulnerabilityClass,
  { label: string; shortLabel: string; expectedCheck: string; hint: string }
> = {
  0: {
    label: "Missing 0x0A01 PQC Precompile",
    shortLabel: "MISSING_PQC_PRECOMPILE",
    expectedCheck: "0x0A01",
    hint: "Privileged contract path lacks staticcall to QoreChain pqcVerify (0x0A01).",
  },
  1: {
    label: "Unregistered Admin PQC Key",
    shortLabel: "UNREGISTERED_ADMIN_PQC_KEY",
    expectedCheck: "0x0A02",
    hint: "Contract owner/admin lacks a registered + possession-proven ML-DSA-87 key.",
  },
  2: {
    label: "Overbroad EVM Window",
    shortLabel: "OVERBROAD_EVM_WINDOW",
    expectedCheck: "MsgOpenEVMWindow",
    hint: "Admin account has an exposed/unrestricted MsgOpenEVMWindow authorization.",
  },
};

export const SEVERITY_META: Record<
  Severity,
  { label: string; badgeClass: string }
> = {
  0: {
    label: "Low",
    badgeClass: "border-slate-600/60 bg-slate-800/70 text-slate-200",
  },
  1: {
    label: "Medium",
    badgeClass: "border-sky-500/40 bg-sky-500/15 text-sky-300",
  },
  2: {
    label: "High",
    badgeClass: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  },
  3: {
    label: "Critical",
    badgeClass: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  },
};

export const RECEIPT_STATUS_META: Record<
  TriageReceiptRecord["status"],
  { label: string; pillClass: string; layerHint: string }
> = {
  PAID: {
    label: "PAID",
    pillClass: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
    layerHint: "Verified & disbursed on-chain",
  },
  REJECTED_SOFTWARE: {
    label: "REJECTED_SOFTWARE",
    pillClass: "border-amber-500/40 bg-amber-500/15 text-amber-300",
    layerHint: "Layer 1: Triage Agent Guardrail",
  },
  REJECTED_PROTOCOL: {
    label: "REJECTED_PROTOCOL",
    pillClass: "border-orange-500/40 bg-orange-500/15 text-orange-300",
    layerHint: "Layer 2: QoreChain x/pqc & x/abstractaccount",
  },
  REJECTED_CONTRACT: {
    label: "REJECTED_CONTRACT",
    pillClass: "border-rose-500/40 bg-rose-500/15 text-rose-300",
    layerHint: "Layer 3: SealBountyVault + 0x0A01",
  },
};

export function formatUtcTime(iso: string | undefined): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}
