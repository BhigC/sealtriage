"use client";

import type { TriageReceiptRecord } from "@sealtriage/shared";
import {
  DIANA_EXPLORER_URL,
  RECEIPT_STATUS_META,
  SEVERITY_META,
  VULN_CLASS_META,
  explorerTxLink,
  formatQorFromWei,
  formatUtcTime,
  truncateAddress,
} from "@/lib/format";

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
  const ordered = [...receipts].sort(
    (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime(),
  );

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/75 px-5 py-3.5">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
            Cryptographic Audit Trail
          </p>
          <h2 className="text-base font-semibold text-slate-100">
            Live Triage & Settlement Receipts ({ordered.length})
          </h2>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-400 hover:text-cyan-200 disabled:opacity-50"
        >
          {loading ? "Refreshing..." : "Refresh Feed"}
        </button>
      </div>

      {ordered.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/50 p-8 text-center text-sm text-slate-400">
          No triage receipts recorded yet. Submit a sealed disclosure or run a scenario in the{" "}
          <span className="font-semibold text-slate-200">Attack Lab</span>.
        </div>
      ) : (
        <div className="space-y-3">
          {ordered.map((receipt) => {
            const statusMeta = RECEIPT_STATUS_META[receipt.status];
            const txLink = receipt.txHash
              ? receipt.explorerUrl || explorerTxLink(receipt.txHash, explorerUrl)
              : null;

            return (
              <article
                key={receipt.id}
                className="rounded-xl border border-slate-800 bg-slate-900/75 p-4 shadow-md shadow-black/25"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`rounded-full border px-2.5 py-0.5 text-xs font-bold ${statusMeta.pillClass}`}
                    >
                      {statusMeta.label}
                    </span>
                    <span className="text-[11px] font-medium text-slate-400">
                      {statusMeta.layerHint}
                    </span>
                    {receipt.promptInjectionDetected && (
                      <span className="rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-amber-300">
                        PROMPT INJECTION DETECTED
                      </span>
                    )}
                    {receipt.severity !== undefined && (
                      <span
                        className={`rounded border px-2 py-0.5 text-[11px] font-semibold ${
                          SEVERITY_META[receipt.severity].badgeClass
                        }`}
                      >
                        {SEVERITY_META[receipt.severity].label}
                      </span>
                    )}
                    {receipt.vulnClass !== undefined && (
                      <span className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                        {VULN_CLASS_META[receipt.vulnClass].shortLabel}
                      </span>
                    )}
                  </div>
                  <span className="font-mono text-[11px] text-slate-500">
                    {formatUtcTime(receipt.createdAt)}
                  </span>
                </div>

                <p className="mt-3 text-xs leading-relaxed text-slate-200">
                  {receipt.llmSummary}
                </p>

                {receipt.revertReason && (
                  <div className="mt-2.5 rounded-lg border border-rose-500/30 bg-rose-950/30 px-3 py-2 font-mono text-[11px] text-rose-200 break-words">
                    {receipt.revertReason}
                  </div>
                )}

                <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-1.5 border-t border-slate-800/80 pt-2.5 font-mono text-[11px] text-slate-400">
                  {receipt.payoutWei && (
                    <span>
                      Payout:{" "}
                      <strong className="text-emerald-300">
                        {formatQorFromWei(receipt.payoutWei)} QOR
                      </strong>
                    </span>
                  )}
                  {receipt.targetContract && (
                    <span>Target: {truncateAddress(receipt.targetContract)}</span>
                  )}
                  {receipt.researcherAddress && (
                    <span>Researcher: {truncateAddress(receipt.researcherAddress)}</span>
                  )}
                  <span>Ciphertext: {truncateAddress(receipt.ciphertextHash, 10, 8)}</span>
                  {txLink && receipt.txHash && (
                    <a
                      href={txLink}
                      target="_blank"
                      rel="noreferrer"
                      className="ml-auto text-cyan-300 underline decoration-cyan-500/50 underline-offset-4 hover:text-cyan-200"
                    >
                      https://explore.qore.network/tx/{truncateAddress(receipt.txHash, 10, 8)}
                    </a>
                  )}
                </div>
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
