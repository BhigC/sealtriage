"use client";

import { useState } from "react";
import type { TriageReceiptRecord } from "@sealtriage/shared";
import {
  DIANA_EXPLORER_URL,
  RECEIPT_STATUS_META,
  VULN_CLASS_META,
  explorerTxLink,
  formatQorFromWei,
  formatUtcTime,
  truncateAddress,
} from "@/lib/format";
import { AlertTriangleIcon, ChevronDownIcon, RefreshIcon } from "./Icons";
import { ExplorerLink, ReceiptStatusPill, SeverityBadge, StatusBadge } from "./ui";

interface TriageFeedProps {
  receipts: TriageReceiptRecord[];
  loading: boolean;
  onRefresh: () => void;
  explorerUrl?: string;
}

export function TriageFeed({
  receipts,
  loading,
  onRefresh,
  explorerUrl = DIANA_EXPLORER_URL,
}: TriageFeedProps) {
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});

  const ordered = [...receipts].sort(
    (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime(),
  );

  function toggleExpanded(id: string) {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="heading-balance text-2xl font-semibold tracking-[-0.03em] text-[#0A0E17] sm:text-[32px]">
            Triage &amp; Settlement Receipts{" "}
            <span className="text-lg font-normal tabular-nums text-[#6B7280]">
              ({ordered.length})
            </span>
          </h1>
          <p className="mt-2 max-w-[68ch] text-[15px] leading-relaxed text-[#4B5563]">
            Chronological cryptographic audit ledger linking QoreSeal ciphertexts, triage
            decisions, and Diana testnet transactions.
          </p>
        </div>

        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="transition-impeccable inline-flex items-center gap-1.5 rounded-md border border-[#E5E7EB] bg-white px-3.5 py-2 text-xs font-medium text-[#0A0E17] hover:border-[#D1D5DB] hover:bg-[#F8F9FB] disabled:cursor-not-allowed disabled:opacity-50"
        >
          <RefreshIcon className={loading ? "h-3.5 w-3.5 animate-spin" : "h-3.5 w-3.5"} />
          <span>{loading ? "Refreshing..." : "Refresh Ledger"}</span>
        </button>
      </div>

      {ordered.length === 0 ? (
        <div className="rounded-lg border border-dashed border-[#D1D5DB] bg-[#F8F9FB] px-6 py-12 text-center text-sm text-[#4B5563]">
          No triage receipts recorded yet. Run a live proof in{" "}
          <strong className="font-semibold text-[#0A0E17]">Attack Lab</strong> or submit an
          encrypted report under{" "}
          <strong className="font-semibold text-[#0A0E17]">Submit Report</strong>.
        </div>
      ) : (
        <div className="divide-y divide-[#E5E7EB] border-y border-[#E5E7EB]">
          {ordered.map((receipt) => {
            const statusMeta = RECEIPT_STATUS_META[receipt.status];
            const txLink = receipt.txHash
              ? receipt.explorerUrl || explorerTxLink(receipt.txHash, explorerUrl)
              : null;
            const isExpanded = Boolean(expandedIds[receipt.id]);

            return (
              <article key={receipt.id} className="py-5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <ReceiptStatusPill status={receipt.status} />
                    <span className="text-xs text-[#4B5563]">{statusMeta.layerHint}</span>
                    {receipt.promptInjectionDetected && (
                      <StatusBadge tone="amber">
                        <AlertTriangleIcon className="h-3 w-3" />
                        <span>Prompt Injection Detected</span>
                      </StatusBadge>
                    )}
                    {receipt.severity !== undefined && (
                      <SeverityBadge severity={receipt.severity} />
                    )}
                    {receipt.vulnClass !== undefined && (
                      <span className="rounded border border-[#E5E7EB] bg-[#F8F9FB] px-2 py-0.5 font-mono text-[11px] text-[#0A0E17]">
                        {VULN_CLASS_META[receipt.vulnClass].shortLabel}
                      </span>
                    )}
                  </div>

                  <time
                    dateTime={receipt.createdAt}
                    className="text-xs tabular-nums text-[#6B7280]"
                  >
                    {formatUtcTime(receipt.createdAt)}
                  </time>
                </div>

                <p className="mt-3 max-w-[75ch] text-sm leading-relaxed text-[#0A0E17]">
                  {receipt.llmSummary}
                </p>

                {receipt.revertReason && (
                  <div className="mt-3 break-words rounded-md border border-[#FECACA] bg-[#FEF2F2] px-3.5 py-2.5 font-mono text-xs text-[#991B1B]">
                    {receipt.revertReason}
                  </div>
                )}

                <div className="mt-3.5 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-[#4B5563]">
                  {receipt.payoutWei && (
                    <span className="tabular-nums">
                      Payout:{" "}
                      <strong className="font-semibold text-[#047857]">
                        {formatQorFromWei(receipt.payoutWei)} QOR
                      </strong>
                    </span>
                  )}
                  {receipt.targetContract && (
                    <span>
                      Target:{" "}
                      <code className="font-mono text-[#0A0E17]">
                        {truncateAddress(receipt.targetContract)}
                      </code>
                    </span>
                  )}
                  {receipt.researcherAddress && (
                    <span>
                      Researcher:{" "}
                      <code className="font-mono text-[#0A0E17]">
                        {truncateAddress(receipt.researcherAddress)}
                      </code>
                    </span>
                  )}
                  <span>
                    Ciphertext:{" "}
                    <code className="font-mono text-[#0A0E17]">
                      {truncateAddress(receipt.ciphertextHash, 10, 8)}
                    </code>
                  </span>

                  <div className="ml-auto flex flex-wrap items-center gap-4">
                    {txLink && receipt.txHash && (
                      <ExplorerLink href={txLink} className="font-mono text-xs">
                        explore.qore.network/tx/{truncateAddress(receipt.txHash, 8, 6)}
                      </ExplorerLink>
                    )}

                    <button
                      type="button"
                      onClick={() => toggleExpanded(receipt.id)}
                      aria-expanded={isExpanded}
                      className="transition-impeccable inline-flex items-center gap-1 text-xs font-medium text-[#4B5563] hover:text-[#0A0E17]"
                    >
                      <span>{isExpanded ? "Hide metadata" : "Technical metadata"}</span>
                      <ChevronDownIcon
                        className={`transition-impeccable h-3.5 w-3.5 ${
                          isExpanded ? "rotate-180" : "rotate-0"
                        }`}
                      />
                    </button>
                  </div>
                </div>

                {isExpanded && (
                  <div className="mt-3.5 rounded-md border border-[#E5E7EB] bg-[#F8F9FB] p-4 text-xs">
                    <dl className="grid grid-cols-1 gap-x-6 gap-y-2 sm:grid-cols-2">
                      <div>
                        <dt className="text-[#6B7280]">Receipt ID</dt>
                        <dd className="mt-0.5 break-all font-mono text-[11px] text-[#0A0E17]">
                          {receipt.id}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-[#6B7280]">Ciphertext Hash</dt>
                        <dd className="mt-0.5 break-all font-mono text-[11px] text-[#0A0E17]">
                          {receipt.ciphertextHash}
                        </dd>
                      </div>
                      {receipt.reportHash && (
                        <div>
                          <dt className="text-[#6B7280]">Report Hash</dt>
                          <dd className="mt-0.5 break-all font-mono text-[11px] text-[#0A0E17]">
                            {receipt.reportHash}
                          </dd>
                        </div>
                      )}
                      {receipt.txHash && (
                        <div>
                          <dt className="text-[#6B7280]">Transaction Hash</dt>
                          <dd className="mt-0.5 break-all font-mono text-[11px] text-[#0A0E17]">
                            {receipt.txHash}
                          </dd>
                        </div>
                      )}
                      {receipt.targetContract && (
                        <div>
                          <dt className="text-[#6B7280]">Target Contract</dt>
                          <dd className="mt-0.5 break-all font-mono text-[11px] text-[#0A0E17]">
                            {receipt.targetContract}
                          </dd>
                        </div>
                      )}
                      {receipt.researcherAddress && (
                        <div>
                          <dt className="text-[#6B7280]">Researcher Address</dt>
                          <dd className="mt-0.5 break-all font-mono text-[11px] text-[#0A0E17]">
                            {receipt.researcherAddress}
                          </dd>
                        </div>
                      )}
                      {receipt.auditResult && (
                        <div className="sm:col-span-2">
                          <dt className="text-[#6B7280]">Embedded PQC Audit Snapshot</dt>
                          <dd className="mt-1 flex flex-wrap gap-x-5 gap-y-1 text-[#0A0E17]">
                            <span>Source: {receipt.auditResult.telemetrySource}</span>
                            <span className="tabular-nums">
                              Risk Score: {receipt.auditResult.riskScore}/100
                            </span>
                            <span>
                              0x0A01:{" "}
                              {receipt.auditResult.hasPqcVerifyCall ? "Detected" : "Missing"}
                            </span>
                            <span>
                              0x0A02:{" "}
                              {receipt.auditResult.hasPqcKeyStatusCall ? "Detected" : "Missing"}
                            </span>
                          </dd>
                        </div>
                      )}
                    </dl>
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
