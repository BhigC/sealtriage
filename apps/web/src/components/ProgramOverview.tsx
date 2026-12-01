"use client";

import { useState } from "react";
import type { ProgramStatusResponse, KillSwitchResponse } from "@/lib/api";
import { triggerKillSwitch } from "@/lib/api";
import {
  DIANA_EXPLORER_URL,
  explorerAddressLink,
  explorerTxLink,
  formatQorFromUqor,
  formatQorFromWei,
  formatUtcTime,
  truncateAddress,
} from "@/lib/format";
import type { UseQoreXResult } from "@/hooks/useQoreX";

interface ProgramOverviewProps {
  program: ProgramStatusResponse | null;
  loading: boolean;
  onRefresh: () => void;
  qorex: UseQoreXResult;
}

const TIER_LABELS = ["Low (Tier 0)", "Medium (Tier 1)", "High (Tier 2)", "Critical (Tier 3)"] as const;

export function ProgramOverview({
  program,
  loading,
  onRefresh,
  qorex,
}: ProgramOverviewProps) {
  const [killSwitchLoading, setKillSwitchLoading] = useState(false);
  const [killSwitchResult, setKillSwitchResult] = useState<KillSwitchResponse | null>(null);
  const [killSwitchError, setKillSwitchError] = useState<string | null>(null);
  const [topUpStatus, setTopUpStatus] = useState<string | null>(null);
  const [topUpError, setTopUpError] = useState<string | null>(null);

  if (loading && !program) {
    return (
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {[1, 2, 3, 4].map((item) => (
          <div
            key={item}
            className="h-44 animate-pulse rounded-xl border border-slate-800/80 bg-slate-900/50 p-5"
          />
        ))}
      </div>
    );
  }

  if (!program) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-sm text-slate-300">
        No live Diana deployment telemetry loaded yet.
      </div>
    );
  }

  const dailyCapBig = BigInt(program.dailyCapWei || "0");
  const dailySpentBig = BigInt(program.dailySpentWei || "0");
  const dailyPct =
    dailyCapBig > 0n
      ? Math.min(100, Number((dailySpentBig * 10000n) / dailyCapBig) / 100)
      : 0;

  const evmWin = program.evmWindow;
  const txPct =
    evmWin.maxTxs > 0
      ? Math.min(100, Math.round((evmWin.usedTxs / evmWin.maxTxs) * 100))
      : 0;
  const maxValBig = BigInt(evmWin.maxValueUqor || "0");
  const usedValBig = BigInt(evmWin.usedValueUqor || "0");
  const valPct =
    maxValBig > 0n
      ? Math.min(100, Number((usedValBig * 10000n) / maxValBig) / 100)
      : 0;

  const explorerBase = program.explorerUrl || DIANA_EXPLORER_URL;

  async function handleKillSwitch() {
    setKillSwitchLoading(true);
    setKillSwitchError(null);
    setKillSwitchResult(null);
    try {
      const res = await triggerKillSwitch("dashboard-kill-switch");
      setKillSwitchResult(res);
      onRefresh();
    } catch (err) {
      setKillSwitchError(err instanceof Error ? err.message : String(err));
    } finally {
      setKillSwitchLoading(false);
    }
  }

  async function handleTopUp() {
    if (!program) return;
    setTopUpError(null);
    setTopUpStatus(null);
    try {
      const res = await qorex.topUpAgentReserve(
        program.triageAgentAddress,
        program.triageAgentQorAddress,
        "0.25",
      );
      setTopUpStatus(`Sent ${res.amountQor} QOR (${truncateAddress(res.txHash)})`);
      onRefresh();
    } catch (err) {
      setTopUpError(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <div className="space-y-5">
      {/* Top Row: Vault & Agent Reserve + Kill Switch */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {/* Vault Card */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/75 p-5 shadow-lg shadow-black/30 lg:col-span-2">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <p className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
                SealBountyVault Policy & Reserve
              </p>
              <div className="mt-1.5 flex flex-wrap items-center gap-2">
                <a
                  href={explorerAddressLink(program.vaultAddress, explorerBase)}
                  target="_blank"
                  rel="noreferrer"
                  className="font-mono text-sm font-medium text-slate-100 underline decoration-slate-700 underline-offset-4 hover:text-cyan-300"
                >
                  {program.vaultAddress}
                </a>
                <span
                  className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${
                    program.paused
                      ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                      : "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      program.paused ? "bg-rose-400" : "bg-emerald-400"
                    }`}
                  />
                  {program.paused ? "PAUSED" : "ACTIVE"}
                </span>
              </div>
            </div>
            <div className="text-right">
              <p className="text-xs text-slate-400">On-Chain Receipts</p>
              <p className="font-mono text-xl font-bold text-slate-100">
                {program.receiptsCount}
              </p>
            </div>
          </div>

          {/* Daily Cap Progress Bar */}
          <div className="mt-5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-medium text-slate-300">
                Daily Disbursement Cap (Epoch Day #{program.currentDay})
              </span>
              <span className="font-mono text-slate-200">
                {formatQorFromWei(program.dailySpentWei)} /{" "}
                {formatQorFromWei(program.dailyCapWei)} QOR ({dailyPct.toFixed(1)}%)
              </span>
            </div>
            <div className="mt-2 h-2.5 w-full overflow-hidden rounded-full bg-slate-800">
              <div
                className={`h-full rounded-full transition-all duration-500 ${
                  dailyPct > 85
                    ? "bg-rose-500"
                    : dailyPct > 50
                      ? "bg-amber-400"
                      : "bg-cyan-400"
                }`}
                style={{ width: `${Math.max(dailyPct, dailySpentBig > 0n ? 3 : 0)}%` }}
              />
            </div>
          </div>

          {/* Tier Caps Grid */}
          <div className="mt-5 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            {program.tierCapsWei.map((capWei, idx) => (
              <div
                key={TIER_LABELS[idx]}
                className="rounded-lg border border-slate-800/90 bg-slate-950/70 px-3 py-2.5"
              >
                <p className="text-[11px] font-medium text-slate-400">
                  {TIER_LABELS[idx]}
                </p>
                <p className="mt-1 font-mono text-sm font-semibold text-slate-100">
                  {formatQorFromWei(capWei)} QOR
                </p>
              </div>
            ))}
          </div>

          {/* PQC Registration Badges */}
          <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-slate-800/80 pt-3.5 text-xs">
            <div className="flex items-center gap-2">
              <span className="text-slate-400">Owner PQC (0x0A02):</span>
              <span
                className={`rounded border px-2 py-0.5 font-mono font-medium ${
                  program.ownerPqcStatus.registered && program.ownerPqcStatus.possessionProven
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                    : "border-rose-500/40 bg-rose-500/10 text-rose-300"
                }`}
              >
                {program.ownerPqcStatus.registered && program.ownerPqcStatus.possessionProven
                  ? `ML-DSA-87 Proven (alg ${program.ownerPqcStatus.algorithmId})`
                  : "Unproven"}
              </span>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-slate-400">Agent PQC:</span>
              <span
                className={`rounded border px-2 py-0.5 font-mono font-medium ${
                  program.agentPqcStatus.registered && program.agentPqcStatus.possessionProven
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                    : "border-amber-500/40 bg-amber-500/10 text-amber-300"
                }`}
              >
                {program.agentPqcStatus.registered && program.agentPqcStatus.possessionProven
                  ? "ML-DSA-87 Proven"
                  : "Not Registered"}
              </span>
            </div>
            <span className="ml-auto font-mono text-[11px] text-slate-500">
              Policy Nonce #{program.policyNonce}
            </span>
          </div>
        </div>

        {/* Agent Wallet & Kill Switch Card */}
        <div className="flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-900/75 p-5 shadow-lg shadow-black/30">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider text-indigo-400">
              Triage Agent Reserve & Kill-Switch
            </p>
            <div className="mt-3 rounded-lg border border-slate-800 bg-slate-950/70 p-3">
              <div className="flex items-baseline justify-between">
                <span className="text-xs text-slate-400">triageAgent Balance</span>
                <span className="font-mono text-lg font-bold text-slate-50">
                  {formatQorFromWei(program.agentBalanceWei)} QOR
                </span>
              </div>
              <p className="mt-1.5 font-mono text-[11px] text-slate-400 break-all">
                EVM: {program.triageAgentAddress}
              </p>
              <p className="mt-0.5 font-mono text-[11px] text-slate-500 break-all">
                QOR: {program.triageAgentQorAddress}
              </p>
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={handleTopUp}
                  disabled={!qorex.isConnected || qorex.isToppingUp}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:cursor-not-allowed disabled:opacity-45"
                >
                  {qorex.isToppingUp ? "Sending 0.25 QOR..." : "Top Up +0.25 QOR (QoreX)"}
                </button>
                {!qorex.isConnected && (
                  <span className="text-[11px] text-slate-500">
                    Connect QoreX in header to fund
                  </span>
                )}
              </div>
              {topUpStatus && (
                <p className="mt-2 font-mono text-[11px] text-emerald-300">{topUpStatus}</p>
              )}
              {topUpError && (
                <p className="mt-2 text-[11px] text-rose-300">{topUpError}</p>
              )}
            </div>
          </div>

          <div className="mt-4 border-t border-slate-800/80 pt-4">
            <button
              type="button"
              onClick={handleKillSwitch}
              disabled={killSwitchLoading}
              className="w-full rounded-lg border border-rose-500/50 bg-rose-600/20 px-4 py-2.5 text-xs font-bold uppercase tracking-wider text-rose-200 transition hover:bg-rose-600/35 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {killSwitchLoading
                ? "Broadcasting MsgCloseEVMWindow + pause()..."
                : "Emergency Kill-Switch (Close Window & Pause)"}
            </button>
            <p className="mt-1.5 text-[11px] text-slate-400">
              Executes <code className="text-slate-300">SealBountyVault.pause()</code> + hybrid
              <code className="text-slate-300"> MsgCloseEVMWindow</code>.
            </p>
            {killSwitchResult && (
              <div className="mt-2.5 rounded-lg border border-rose-500/30 bg-rose-950/30 p-2.5 text-[11px] text-rose-200">
                <p className="font-semibold">Window Status: {killSwitchResult.status}</p>
                {killSwitchResult.cosmosTxHash && (
                  <a
                    href={explorerTxLink(killSwitchResult.cosmosTxHash, explorerBase)}
                    target="_blank"
                    rel="noreferrer"
                    className="mt-1 block font-mono underline hover:text-white"
                  >
                    Cosmos Tx: {truncateAddress(killSwitchResult.cosmosTxHash, 12, 8)}
                  </a>
                )}
                {killSwitchResult.pauseTxHash && (
                  <a
                    href={explorerTxLink(killSwitchResult.pauseTxHash, explorerBase)}
                    target="_blank"
                    rel="noreferrer"
                    className="mt-0.5 block font-mono underline hover:text-white"
                  >
                    Vault Pause Tx: {truncateAddress(killSwitchResult.pauseTxHash, 12, 8)}
                  </a>
                )}
              </div>
            )}
            {killSwitchError && (
              <p className="mt-2 text-xs text-rose-300">{killSwitchError}</p>
            )}
          </div>
        </div>
      </div>

      {/* Bottom Row: MsgOpenEVMWindow + x/abstractaccount Spending Rules */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* MsgOpenEVMWindow Panel */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/75 p-5 shadow-lg shadow-black/30">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-xs font-semibold uppercase tracking-wider text-amber-400">
                Layer 2: MsgOpenEVMWindow Bounds
              </p>
              <h3 className="mt-0.5 text-sm font-semibold text-slate-100">
                Scoped EVM Execution Window
              </h3>
            </div>
            <span
              className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold ${
                evmWin.live
                  ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                  : "border-rose-500/40 bg-rose-500/15 text-rose-300"
              }`}
            >
              {evmWin.live ? "WINDOW LIVE" : evmWin.found ? "EXPIRED / CLOSED" : "NO WINDOW"}
            </span>
          </div>

          <div className="mt-4 space-y-3.5">
            <div>
              <div className="flex justify-between text-xs">
                <span className="text-slate-400">Transactions Used</span>
                <span className="font-mono text-slate-200">
                  {evmWin.usedTxs} / {evmWin.maxTxs} ({evmWin.remainingTxs} left)
                </span>
              </div>
              <div className="mt-1.5 h-2 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className="h-full rounded-full bg-amber-400 transition-all"
                  style={{ width: `${txPct}%` }}
                />
              </div>
            </div>

            <div>
              <div className="flex justify-between text-xs">
                <span className="text-slate-400">Window Value Budget</span>
                <span className="font-mono text-slate-200">
                  {formatQorFromUqor(evmWin.usedValueUqor)} /{" "}
                  {formatQorFromUqor(evmWin.maxValueUqor)} QOR
                </span>
              </div>
              <div className="mt-1.5 h-2 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className="h-full rounded-full bg-cyan-400 transition-all"
                  style={{ width: `${valPct}%` }}
                />
              </div>
            </div>

            <div className="grid grid-cols-3 gap-2 rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs">
              <div>
                <p className="text-slate-500">Remaining Blocks</p>
                <p className="mt-0.5 font-mono font-semibold text-slate-200">
                  {evmWin.remainingBlocks}
                </p>
              </div>
              <div>
                <p className="text-slate-500">Expiry Height</p>
                <p className="mt-0.5 font-mono font-semibold text-slate-200">
                  {evmWin.expiryHeight}
                </p>
              </div>
              <div>
                <p className="text-slate-500">Native Only</p>
                <p className="mt-0.5 font-mono font-semibold text-slate-200">
                  {evmWin.nativeOnly ? "Yes" : "No (Contract)"}
                </p>
              </div>
            </div>

            <div>
              <p className="text-xs font-medium text-slate-400">allowed_targets</p>
              {evmWin.allowedTargets.length > 0 ? (
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {evmWin.allowedTargets.map((target) => (
                    <span
                      key={target}
                      className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 font-mono text-[11px] text-emerald-300"
                    >
                      {target}
                    </span>
                  ))}
                </div>
              ) : (
                <p className="mt-1 font-mono text-xs text-slate-500">
                  {evmWin.live ? "Unrestricted (*)" : "None active"}
                </p>
              )}
            </div>
            {evmWin.error && (
              <p className="text-xs text-amber-300">Window query note: {evmWin.error}</p>
            )}
          </div>
        </div>

        {/* x/abstractaccount Spending Rules Panel */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/75 p-5 shadow-lg shadow-black/30">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-xs font-semibold uppercase tracking-wider text-emerald-400">
                Layer 2: x/abstractaccount Policy
              </p>
              <h3 className="mt-0.5 text-sm font-semibold text-slate-100">
                Spending Rules & Hybrid Authenticators
              </h3>
            </div>
            <span className="font-mono text-[11px] text-slate-500">
              Updated {formatUtcTime(program.checkedAt)}
            </span>
          </div>

          <div className="mt-4 space-y-3">
            {program.spendingRules.rules.length === 0 &&
            program.spendingRules.authenticatorRules.length === 0 ? (
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs text-slate-400">
                No explicit x/abstractaccount spending rules returned for{" "}
                <span className="font-mono text-slate-300">
                  {truncateAddress(program.triageAgentQorAddress)}
                </span>
                .
                {program.spendingRules.error && (
                  <p className="mt-1 text-amber-300">{program.spendingRules.error}</p>
                )}
              </div>
            ) : (
              <>
                {program.spendingRules.rules.map((rule) => (
                  <div
                    key={rule.id}
                    className="rounded-lg border border-slate-800 bg-slate-950/75 p-3 text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-semibold text-slate-200">
                        Rule #{rule.id}
                      </span>
                      <span
                        className={`rounded px-2 py-0.5 font-mono text-[11px] ${
                          rule.enabled
                            ? "bg-emerald-500/15 text-emerald-300"
                            : "bg-slate-800 text-slate-400"
                        }`}
                      >
                        {rule.enabled ? "ENABLED" : "DISABLED"}
                      </span>
                    </div>
                    <div className="mt-2 grid grid-cols-2 gap-2 font-mono text-[11px]">
                      <div>
                        <span className="text-slate-500">Per-Tx Limit: </span>
                        <span className="text-slate-200">
                          {formatQorFromUqor(rule.perTxLimitUqor)} QOR
                        </span>
                      </div>
                      <div>
                        <span className="text-slate-500">Daily Limit: </span>
                        <span className="text-slate-200">
                          {formatQorFromUqor(rule.dailyLimitUqor)} QOR
                        </span>
                      </div>
                    </div>
                    {rule.allowedEvmCalls.length > 0 && (
                      <div className="mt-2 flex flex-wrap gap-1">
                        {rule.allowedEvmCalls.map((call) => (
                          <span
                            key={call}
                            className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300"
                          >
                            {call}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                ))}

                {program.spendingRules.authenticatorRules.map((entry, idx) => (
                  <div
                    key={`${entry.scheme}-${idx}`}
                    className="rounded-lg border border-slate-800 bg-slate-950/75 p-3 text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-semibold text-cyan-300">
                        Authenticator: {entry.scheme}
                      </span>
                      <span className="font-mono text-[11px] text-slate-400">
                        Per-Tx {formatQorFromUqor(entry.rule.perTxLimitUqor)} QOR / Daily{" "}
                        {formatQorFromUqor(entry.rule.dailyLimitUqor)} QOR
                      </span>
                    </div>
                    {entry.rule.allowedEvmCalls.length > 0 && (
                      <div className="mt-1.5 flex flex-wrap gap-1">
                        {entry.rule.allowedEvmCalls.map((call) => (
                          <span
                            key={call}
                            className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                          >
                            {call}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </>
            )}

            {program.spendingRules.authenticators.length > 0 && (
              <div className="rounded-lg border border-slate-800/80 bg-slate-950/50 p-3">
                <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Registered Authenticators ({program.spendingRules.authenticators.length})
                </p>
                <div className="mt-2 space-y-1.5">
                  {program.spendingRules.authenticators.map((auth, idx) => (
                    <div
                      key={`${auth.pubkeyHex}-${idx}`}
                      className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]"
                    >
                      <span className="text-slate-200">
                        {auth.label || auth.scheme}{" "}
                        <span className="text-slate-500">
                          ({truncateAddress(auth.pubkeyHex, 10, 6)})
                        </span>
                      </span>
                      <span
                        className={
                          auth.revoked
                            ? "text-rose-400"
                            : auth.hasSpendRule
                              ? "text-emerald-300"
                              : "text-slate-400"
                        }
                      >
                        {auth.revoked
                          ? "REVOKED"
                          : auth.hasSpendRule
                            ? "Spend-Rule Bound"
                            : "Active"}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
