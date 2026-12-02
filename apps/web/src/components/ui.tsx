"use client";

import { useState } from "react";
import type { Severity, TriageReceiptRecord } from "@sealtriage/shared";
import { RECEIPT_STATUS_META, SEVERITY_META } from "@/lib/format";
import { ArrowUpRightIcon, CheckIcon, CopyIcon } from "./Icons";

export type SemanticTone = "neutral" | "cobalt" | "emerald" | "amber" | "crimson";

export const TONE_STYLES: Record<SemanticTone, string> = {
  neutral: "border-[#D1D5DB] bg-white text-[#4B5563]",
  cobalt: "border-[#BFDBFE] bg-[#EFF6FF] text-[#1D4ED8]",
  emerald: "border-[#A7F3D0] bg-[#ECFDF5] text-[#047857]",
  amber: "border-[#FDE68A] bg-[#FFFBEB] text-[#B45309]",
  crimson: "border-[#FECACA] bg-[#FEF2F2] text-[#B91C1C]",
};

const RECEIPT_STATUS_TONE: Record<TriageReceiptRecord["status"], SemanticTone> = {
  PAID: "emerald",
  REJECTED_SOFTWARE: "amber",
  REJECTED_PROTOCOL: "crimson",
  REJECTED_CONTRACT: "crimson",
};

const SEVERITY_TONE: Record<Severity, SemanticTone> = {
  0: "neutral",
  1: "cobalt",
  2: "amber",
  3: "crimson",
};

export function getReceiptStatusTone(status: TriageReceiptRecord["status"]): SemanticTone {
  return RECEIPT_STATUS_TONE[status];
}

export function getSeverityTone(severity: Severity): SemanticTone {
  return SEVERITY_TONE[severity];
}

export function StatusBadge({
  tone,
  children,
  className = "",
}: {
  tone: SemanticTone;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium leading-tight ${TONE_STYLES[tone]} ${className}`}
    >
      {children}
    </span>
  );
}

export function ReceiptStatusPill({ status }: { status: TriageReceiptRecord["status"] }) {
  const meta = RECEIPT_STATUS_META[status];
  return <StatusBadge tone={getReceiptStatusTone(status)}>{meta.label}</StatusBadge>;
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const meta = SEVERITY_META[severity];
  return <StatusBadge tone={getSeverityTone(severity)}>{meta.label}</StatusBadge>;
}

export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard unavailable in restricted context
    }
  }

  return (
    <button
      type="button"
      onClick={() => void handleCopy()}
      aria-label={copied ? `${label} copied` : `Copy ${label}`}
      className="transition-impeccable inline-flex items-center gap-1 rounded border border-[#E5E7EB] bg-white px-2 py-0.5 text-[11px] font-medium text-[#4B5563] hover:border-[#D1D5DB] hover:bg-[#F8F9FB] hover:text-[#0A0E17]"
    >
      {copied ? (
        <>
          <CheckIcon className="h-3 w-3 text-[#047857]" />
          <span className="text-[#047857]">Copied</span>
        </>
      ) : (
        <>
          <CopyIcon className="h-3 w-3" />
          <span>{label}</span>
        </>
      )}
    </button>
  );
}

export function ExplorerLink({
  href,
  children,
  className = "",
}: {
  href: string;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noreferrer"
      className={`transition-impeccable inline-flex items-center gap-1 text-[#1D4ED8] underline decoration-[#1D4ED8]/35 hover:text-[#1E40AF] hover:decoration-[#1E40AF] ${className}`}
    >
      <span>{children}</span>
      <ArrowUpRightIcon className="h-3.5 w-3.5 shrink-0" />
    </a>
  );
}
