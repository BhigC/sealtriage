"use client";

import { useState } from "react";
import type { KillSwitchResponse, ProgramStatusResponse } from "@/lib/api";
import type { UseQoreXResult } from "@/hooks/useQoreX";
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
import { AlertTriangleIcon, CheckIcon, WalletIcon } from "./Icons";
import { CopyButton, ExplorerLink, StatusBadge } from "./ui";

interface ProgramOverviewProps {
  program: ProgramStatusResponse | null;
  loading: boolean;
  onRefresh: () => void;
  qorex: UseQoreXResult;
}

const TIER_LABELS = [
  "Low (Tier 0)",
  "Medium (Tier 1)",
  "High (Tier 2)",
  "Critical (Tier 3)",
] as const;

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
      <div className="space-y-8">
        <div className="space-y-3">
          <div className="h-8 w-80 rounded bg-[#F3F4F6]" />
          <div className="h-4 w-full max-w-xl rounded bg-[#F8F9FB]" />
        </div>
        <div className="grid grid-cols-1 border-y border-[#E5E7EB] sm:grid-cols-4 sm:divide-x sm:divide-[#E5E7EB]">
          {[1, 2, 3, 4].map((item) => (
            <div key={item} className="space-y-2 px-4 py-5">
              <div className="h-3 w-20 rounded bg-[#F3F4F6]" />
              <div className="h-6 w-28 rounded bg-[#F8F9FB]" />
            </div>
          ))}
        </div>
      </div>
    );
  }

  if (!program) {
    return (
      <div className="space-y-6">
        <header>
          <h1 className="heading-balance text-2xl font-semibold tracking-[-0.03em] text-[#0A0E17] sm:text-[32px]">
            Post-quantum bug bounties on QoreChain
          </h1>
          <p className="mt-2 max-w-[68ch] text-[15px] leading-relaxed text-[#4B5563]">
            Autonomous ML-KEM-1024 disclosure triage, PQC precompile auditing, and bounded QOR
            bounty settlement enforced on Diana testnet.
          </p>
        </header>
        <div className="rounded-lg border border-dashed border-[#D1D5DB] bg-[#F8F9FB] px-6 py-10 text-sm text-[#4B5563]">
          No live Diana deployment telemetry loaded yet. Click{" "}
          <span className="font-medium text-[#0A0E17]">Sync</span> in the header after starting the
          agent and initializing Diana.
        </div>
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
  const ownerPqcOk =
    program.ownerPqcStatus.registered && program.ownerPqcStatus.possessionProven;
  const agentPqcOk =
    program.agentPqcStatus.registered && program.agentPqcStatus.possessionProven;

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
    <div className="space-y-10">
      {/* Editorial Top Header */}
      <section>
        <h1 className="heading-balance text-2xl font-semibold tracking-[-0.03em] text-[#0A0E17] sm:text-[32px]">
          Post-quantum bug bounties on QoreChain
        </h1>
        <p className="mt-2 max-w-[68ch] text-[15px] leading-relaxed text-[#4B5563]">
          Autonomous ML-KEM-1024 sealed vulnerability triage, precompile verification, and bounded
          QOR settlement enforced across Cosmos and EVM layers.
        </p>

        {/* Live Diana Testnet Deployment Strip */}
        <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-[#4B5563]">
          <span>
            Network{" "}
            <strong className="font-medium text-[#0A0E17]">
              {program.chainId} ({program.evmChainId})
            </strong>
          </span>
          <span className="tabular-nums">
            Epoch Day <strong className="font-medium text-[#0A0E17]">#{program.currentDay}</strong>
          </span>
          <span className="tabular-nums">
            Policy Nonce{" "}
            <strong className="font-medium text-[#0A0E17]">#{program.policyNonce}</strong>
          </span>
          <span className="tabular-nums">
            Receipts{" "}
            <strong className="font-medium text-[#0A0E17]">{program.receiptsCount}</strong>
          </span>
          <span className="tabular-nums text-[#6B7280]">
            Checked {formatUtcTime(program.checkedAt)}
          </span>
        </div>

        {/* Horizontal Hairline Telemetry Ledger */}
        <div className="mt-6 grid grid-cols-1 divide-y divide-[#E5E7EB] border-y border-[#E5E7EB] sm:grid-cols-2 sm:divide-x sm:divide-y-0 lg:grid-cols-4">
          <div className="py-4 sm:pr-5">
            <p className="text-xs font-medium text-[#4B5563]">Reserve (triageAgent)</p>
            <p className="mt-1.5 text-lg font-semibold tracking-[-0.02em] tabular-nums text-[#0A0E17]">
              {formatQorFromWei(program.agentBalanceWei)} QOR
            </p>
            <p className="mt-1 font-mono text-[11px] text-[#6B7280]">
              {truncateAddress(program.triageAgentAddress, 8, 6)}
            </p>
          </div>

          <div className="py-4 sm:px-5">
            <div className="flex items-baseline justify-between gap-2">
              <p className="text-xs font-medium text-[#4B5563]">Daily Spend</p>
              <span className="text-xs font-medium tabular-nums text-[#4B5563]">
                {dailyPct.toFixed(1)}%
              </span>
            </div>
            <p className="mt-1.5 text-lg font-semibold tracking-[-0.02em] tabular-nums text-[#0A0E17]">
              {formatQorFromWei(program.dailySpentWei)}{" "}
              <span className="text-sm font-normal text-[#6B7280]">
                / {formatQorFromWei(program.dailyCapWei)} QOR
              </span>
            </p>
            <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[#E5E7EB]">
              <div
                className={`h-full rounded-full transition-all duration-300 ${
                  dailyPct > 85
                    ? "bg-[#B91C1C]"
                    : dailyPct > 50
                      ? "bg-[#B45309]"
                      : "bg-[#1D4ED8]"
                }`}
                style={{ width: `${Math.max(dailyPct, dailySpentBig > 0n ? 3 : 0)}%` }}
              />
            </div>
          </div>

          <div className="py-4 sm:px-5">
            <div className="flex items-center justify-between gap-2">
              <p className="text-xs font-medium text-[#4B5563]">EVM Window</p>
              <StatusBadge tone={evmWin.live ? "emerald" : "crimson"}>
                {evmWin.live ? "Live" : evmWin.found ? "Closed" : "None"}
              </StatusBadge>
            </div>
            <p className="mt-1.5 text-lg font-semibold tracking-[-0.02em] tabular-nums text-[#0A0E17]">
              {evmWin.usedTxs} / {evmWin.maxTxs}{" "}
              <span className="text-sm font-normal text-[#6B7280]">txs</span>
            </p>
            <p className="mt-1 text-xs tabular-nums text-[#6B7280]">
              {evmWin.remainingBlocks} blocks left
            </p>
          </div>

          <div className="py-4 sm:pl-5">
            <div className="flex items-center justify-between gap-2">
              <p className="text-xs font-medium text-[#4B5563]">Status</p>
              <StatusBadge tone={program.paused ? "crimson" : "emerald"}>
                {program.paused ? "Paused" : "Active"}
              </StatusBadge>
            </div>
            <p className="mt-1.5 text-sm font-semibold text-[#0A0E17]">
              {ownerPqcOk ? "Owner ML-DSA-87 Proven" : "Owner PQC Unproven"}
            </p>
            <p className="mt-1 text-xs text-[#6B7280]">
              Agent PQC: {agentPqcOk ? "ML-DSA-87 Proven" : "Not Registered"}
            </p>
          </div>
        </div>
      </section>

      {/* Asymmetric 7 / 5 Operational Split */}
      <div className="grid grid-cols-1 gap-10 lg:grid-cols-12">
        {/* Left Column: Contracts, Tier Caps, EVM Window, Spending Rules */}
        <div className="space-y-10 lg:col-span-7">
          {/* Deployed Contracts & Identities */}
          <section>
            <h2 className="heading-balance text-lg font-semibold tracking-[-0.02em] text-[#0A0E17]">
              Contracts &amp; On-Chain Authority
            </h2>
            <p className="mt-1 max-w-[65ch] text-sm text-[#4B5563]">
              Live Diana testnet contract addresses, agent accounts, and{" "}
              <code className="font-mono text-xs text-[#0A0E17]">0x0A02</code> key provenance.
            </p>

            <dl className="mt-4 divide-y divide-[#E5E7EB] border-y border-[#E5E7EB] text-sm">
              <div className="flex flex-wrap items-center justify-between gap-3 py-3">
                <dt className="font-medium text-[#4B5563]">SealBountyVault</dt>
                <dd className="flex flex-wrap items-center gap-2">
                  <ExplorerLink
                    href={explorerAddressLink(program.vaultAddress, explorerBase)}
                    className="font-mono text-xs"
                  >
                    {program.vaultAddress}
                  </ExplorerLink>
                  <CopyButton value={program.vaultAddress} label="Copy" />
                </dd>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 py-3">
                <dt className="font-medium text-[#4B5563]">VulnerableDemoVault</dt>
                <dd className="flex flex-wrap items-center gap-2">
                  <ExplorerLink
                    href={explorerAddressLink(program.demoTargetAddress, explorerBase)}
                    className="font-mono text-xs"
                  >
                    {program.demoTargetAddress}
                  </ExplorerLink>
                  <CopyButton value={program.demoTargetAddress} label="Copy" />
                </dd>
              </div>

              <div className="flex flex-wrap items-start justify-between gap-3 py-3">
                <dt className="font-medium text-[#4B5563]">triageAgent Account</dt>
                <dd className="space-y-1 text-right">
                  <div className="flex flex-wrap items-center justify-end gap-2">
                    <span className="font-mono text-xs text-[#0A0E17]">
                      {program.triageAgentAddress}
                    </span>
                    <CopyButton value={program.triageAgentAddress} label="EVM" />
                  </div>
                  <div className="flex flex-wrap items-center justify-end gap-2">
                    <span className="font-mono text-xs text-[#6B7280]">
                      {program.triageAgentQorAddress}
                    </span>
                    <CopyButton value={program.triageAgentQorAddress} label="QOR" />
                  </div>
                </dd>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 py-3">
                <dt className="font-medium text-[#4B5563]">PQC Key Registry (0x0A02)</dt>
                <dd className="flex flex-wrap items-center gap-2">
                  <StatusBadge tone={ownerPqcOk ? "emerald" : "crimson"}>
                    {ownerPqcOk ? <CheckIcon className="h-3 w-3" /> : null}
                    Owner:{" "}
                    {ownerPqcOk
                      ? `ML-DSA-87 (alg ${program.ownerPqcStatus.algorithmId})`
                      : "Unproven"}
                  </StatusBadge>
                  <StatusBadge tone={agentPqcOk ? "emerald" : "amber"}>
                    Agent: {agentPqcOk ? "ML-DSA-87 Proven" : "Not Registered"}
                  </StatusBadge>
                </dd>
              </div>
            </dl>
          </section>

          {/* Severity Tier Caps Table */}
          <section>
            <h2 className="heading-balance text-lg font-semibold tracking-[-0.02em] text-[#0A0E17]">
              Severity Payout Caps
            </h2>
            <p className="mt-1 max-w-[65ch] text-sm text-[#4B5563]">
              Maximum per-finding bounty enforced on-chain by{" "}
              <code className="font-mono text-xs text-[#0A0E17]">SealBountyVault</code>.
            </p>

            <div className="mt-4 overflow-x-auto border-y border-[#E5E7EB]">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-[#E5E7EB] text-xs font-medium text-[#4B5563]">
                    <th className="py-2.5 pr-4">Severity Tier</th>
                    <th className="py-2.5 text-right">Per-Finding Cap</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E5E7EB]">
                  {program.tierCapsWei.map((capWei, idx) => (
                    <tr key={TIER_LABELS[idx]}>
                      <td className="py-2.5 pr-4 font-medium text-[#0A0E17]">
                        {TIER_LABELS[idx]}
                      </td>
                      <td className="py-2.5 text-right font-medium tabular-nums text-[#0A0E17]">
                        {formatQorFromWei(capWei)} QOR
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* MsgOpenEVMWindow Bounds */}
          <section>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="heading-balance text-lg font-semibold tracking-[-0.02em] text-[#0A0E17]">
                Scoped EVM Execution Window
              </h2>
              <StatusBadge tone={evmWin.live ? "emerald" : "crimson"}>
                {evmWin.live ? "WINDOW LIVE" : evmWin.found ? "EXPIRED / CLOSED" : "NO WINDOW"}
              </StatusBadge>
            </div>
            <p className="mt-1 max-w-[65ch] text-sm text-[#4B5563]">
              Cosmos{" "}
              <code className="font-mono text-xs text-[#0A0E17]">MsgOpenEVMWindow</code>{" "}
              constraints governing the agent&apos;s EVM transaction count, value ceiling, block
              horizon, and allowed contract targets.
            </p>

            <div className="mt-4 space-y-4 border-y border-[#E5E7EB] py-4">
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <div className="flex items-baseline justify-between text-xs">
                    <span className="font-medium text-[#4B5563]">Transactions Used</span>
                    <span className="font-medium tabular-nums text-[#0A0E17]">
                      {evmWin.usedTxs} / {evmWin.maxTxs} ({evmWin.remainingTxs} left)
                    </span>
                  </div>
                  <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-[#E5E7EB]">
                    <div
                      className="h-full rounded-full bg-[#B45309] transition-all duration-300"
                      style={{ width: `${txPct}%` }}
                    />
                  </div>
                </div>

                <div>
                  <div className="flex items-baseline justify-between text-xs">
                    <span className="font-medium text-[#4B5563]">Window Value Budget</span>
                    <span className="font-medium tabular-nums text-[#0A0E17]">
                      {formatQorFromUqor(evmWin.usedValueUqor)} /{" "}
                      {formatQorFromUqor(evmWin.maxValueUqor)} QOR
                    </span>
                  </div>
                  <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-[#E5E7EB]">
                    <div
                      className="h-full rounded-full bg-[#1D4ED8] transition-all duration-300"
                      style={{ width: `${valPct}%` }}
                    />
                  </div>
                </div>
              </div>

              <dl className="grid grid-cols-3 gap-4 border-t border-[#E5E7EB] pt-3.5 text-xs">
                <div>
                  <dt className="text-[#4B5563]">Remaining Blocks</dt>
                  <dd className="mt-1 font-semibold tabular-nums text-[#0A0E17]">
                    {evmWin.remainingBlocks}
                  </dd>
                </div>
                <div>
                  <dt className="text-[#4B5563]">Expiry Height</dt>
                  <dd className="mt-1 font-semibold tabular-nums text-[#0A0E17]">
                    {evmWin.expiryHeight}
                  </dd>
                </div>
                <div>
                  <dt className="text-[#4B5563]">Native Only</dt>
                  <dd className="mt-1 font-semibold text-[#0A0E17]">
                    {evmWin.nativeOnly ? "Yes" : "No (Contract)"}
                  </dd>
                </div>
              </dl>

              <div className="border-t border-[#E5E7EB] pt-3.5">
                <p className="text-xs font-medium text-[#4B5563]">
                  <code className="font-mono text-[#0A0E17]">allowed_targets</code>
                </p>
                {evmWin.allowedTargets.length > 0 ? (
                  <div className="mt-2 flex flex-wrap gap-2">
                    {evmWin.allowedTargets.map((target) => (
                      <span
                        key={target}
                        className="rounded border border-[#A7F3D0] bg-[#ECFDF5] px-2 py-0.5 font-mono text-[11px] text-[#047857]"
                      >
                        {target}
                      </span>
                    ))}
                  </div>
                ) : (
                  <p className="mt-1 font-mono text-xs text-[#6B7280]">
                    {evmWin.live ? "Unrestricted (*)" : "None active"}
                  </p>
                )}
              </div>

              {evmWin.error && (
                <p className="text-xs text-[#B45309]">Window query note: {evmWin.error}</p>
              )}
            </div>
          </section>

          {/* x/abstractaccount Spending Rules */}
          <section>
            <h2 className="heading-balance text-lg font-semibold tracking-[-0.02em] text-[#0A0E17]">
              Spending Rules &amp; Hybrid Authenticators
            </h2>
            <p className="mt-1 max-w-[65ch] text-sm text-[#4B5563]">
              Active{" "}
              <code className="font-mono text-xs text-[#0A0E17]">x/abstractaccount</code>{" "}
              per-transaction limits, daily caps, and bound authenticator keys.
            </p>

            <div className="mt-4 space-y-4">
              {program.spendingRules.rules.length === 0 &&
              program.spendingRules.authenticatorRules.length === 0 ? (
                <div className="rounded-lg border border-[#E5E7EB] bg-[#F8F9FB] px-4 py-3 text-xs text-[#4B5563]">
                  No explicit{" "}
                  <code className="font-mono text-[#0A0E17]">x/abstractaccount</code> spending
                  rules returned for{" "}
                  <span className="font-mono text-[#0A0E17]">
                    {truncateAddress(program.triageAgentQorAddress)}
                  </span>
                  .
                  {program.spendingRules.error && (
                    <p className="mt-1 text-[#B45309]">{program.spendingRules.error}</p>
                  )}
                </div>
              ) : (
                <div className="divide-y divide-[#E5E7EB] border-y border-[#E5E7EB]">
                  {program.spendingRules.rules.map((rule) => (
                    <div key={rule.id} className="py-3.5 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-[#0A0E17]">
                          Rule <span className="tabular-nums">#{rule.id}</span>
                        </span>
                        <StatusBadge tone={rule.enabled ? "emerald" : "neutral"}>
                          {rule.enabled ? "Enabled" : "Disabled"}
                        </StatusBadge>
                      </div>
                      <div className="mt-2 flex flex-wrap gap-x-6 gap-y-1 text-[#4B5563]">
                        <span className="tabular-nums">
                          Per-Tx Limit:{" "}
                          <strong className="font-medium text-[#0A0E17]">
                            {formatQorFromUqor(rule.perTxLimitUqor)} QOR
                          </strong>
                        </span>
                        <span className="tabular-nums">
                          Daily Limit:{" "}
                          <strong className="font-medium text-[#0A0E17]">
                            {formatQorFromUqor(rule.dailyLimitUqor)} QOR
                          </strong>
                        </span>
                      </div>
                      {rule.allowedEvmCalls.length > 0 && (
                        <div className="mt-2 flex flex-wrap gap-1.5">
                          {rule.allowedEvmCalls.map((call) => (
                            <span
                              key={call}
                              className="rounded border border-[#E5E7EB] bg-[#F8F9FB] px-2 py-0.5 font-mono text-[11px] text-[#0A0E17]"
                            >
                              {call}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}

                  {program.spendingRules.authenticatorRules.map((entry, idx) => (
                    <div key={`${entry.scheme}-${idx}`} className="py-3.5 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-[#0A0E17]">
                          Authenticator:{" "}
                          <code className="font-mono text-[#1D4ED8]">{entry.scheme}</code>
                        </span>
                        <span className="tabular-nums text-[#4B5563]">
                          Per-Tx {formatQorFromUqor(entry.rule.perTxLimitUqor)} QOR / Daily{" "}
                          {formatQorFromUqor(entry.rule.dailyLimitUqor)} QOR
                        </span>
                      </div>
                      {entry.rule.allowedEvmCalls.length > 0 && (
                        <div className="mt-2 flex flex-wrap gap-1.5">
                          {entry.rule.allowedEvmCalls.map((call) => (
                            <span
                              key={call}
                              className="rounded border border-[#E5E7EB] bg-[#F8F9FB] px-2 py-0.5 font-mono text-[11px] text-[#0A0E17]"
                            >
                              {call}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {program.spendingRules.authenticators.length > 0 && (
                <div className="border-b border-[#E5E7EB] pb-4">
                  <h3 className="text-xs font-semibold text-[#0A0E17]">
                    Registered Authenticators (
                    <span className="tabular-nums">
                      {program.spendingRules.authenticators.length}
                    </span>
                    )
                  </h3>
                  <ul className="mt-2.5 divide-y divide-[#E5E7EB] text-xs">
                    {program.spendingRules.authenticators.map((auth, idx) => (
                      <li
                        key={`${auth.pubkeyHex}-${idx}`}
                        className="flex flex-wrap items-center justify-between gap-2 py-2"
                      >
                        <span className="text-[#0A0E17]">
                          <span className="font-medium">{auth.label || auth.scheme}</span>{" "}
                          <span className="font-mono text-[11px] text-[#6B7280]">
                            ({truncateAddress(auth.pubkeyHex, 10, 6)})
                          </span>
                        </span>
                        <StatusBadge
                          tone={
                            auth.revoked
                              ? "crimson"
                              : auth.hasSpendRule
                                ? "emerald"
                                : "neutral"
                          }
                        >
                          {auth.revoked
                            ? "Revoked"
                            : auth.hasSpendRule
                              ? "Spend-Rule Bound"
                              : "Active"}
                        </StatusBadge>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </section>
        </div>

        {/* Right Rail: Operator Controls (QoreX Top-Up & Kill-Switch) */}
        <aside className="space-y-6 lg:col-span-5">
          {/* QoreX Reserve Top-Up */}
          <section className="rounded-lg border border-[#E5E7EB] bg-[#F8F9FB] p-6">
            <h2 className="heading-balance text-base font-semibold tracking-[-0.02em] text-[#0A0E17]">
              Top Up Agent Reserve
            </h2>
            <p className="mt-1.5 text-xs leading-relaxed text-[#4B5563]">
              Send <span className="font-medium tabular-nums text-[#0A0E17]">0.25 QOR</span> from
              your connected QoreX wallet to replenish{" "}
              <code className="font-mono text-[#0A0E17]">triageAgent</code>.
            </p>

            <dl className="mt-4 space-y-2 border-y border-[#E5E7EB] py-3 text-xs">
              <div className="flex items-baseline justify-between gap-2">
                <dt className="text-[#4B5563]">Current Reserve</dt>
                <dd className="font-semibold tabular-nums text-[#0A0E17]">
                  {formatQorFromWei(program.agentBalanceWei)} QOR
                </dd>
              </div>
              <div className="flex items-baseline justify-between gap-2">
                <dt className="text-[#4B5563]">Recipient (EVM)</dt>
                <dd className="font-mono text-[11px] text-[#0A0E17]">
                  {truncateAddress(program.triageAgentAddress, 10, 8)}
                </dd>
              </div>
            </dl>

            <div className="mt-4">
              <button
                type="button"
                onClick={handleTopUp}
                disabled={!qorex.isConnected || qorex.isToppingUp}
                className="transition-impeccable inline-flex w-full items-center justify-center gap-2 rounded-md bg-[#1D4ED8] px-4 py-2.5 text-xs font-semibold text-white hover:bg-[#1E40AF] disabled:cursor-not-allowed disabled:bg-[#E5E7EB] disabled:text-[#6B7280]"
              >
                <WalletIcon className="h-3.5 w-3.5" />
                <span>
                  {qorex.isToppingUp ? "Sending 0.25 QOR..." : "Top Up +0.25 QOR (QoreX)"}
                </span>
              </button>
              {!qorex.isConnected && (
                <p className="mt-2 text-xs text-[#6B7280]">
                  Connect QoreX in the top bar to authorize a transfer.
                </p>
              )}
              {topUpStatus && (
                <p className="mt-2.5 font-mono text-xs text-[#047857]">{topUpStatus}</p>
              )}
              {topUpError && (
                <p className="mt-2.5 text-xs text-[#B91C1C]">{topUpError}</p>
              )}
            </div>
          </section>

          {/* Emergency Kill-Switch */}
          <section className="rounded-lg border border-[#FECACA] bg-white p-6">
            <div className="flex items-start gap-2.5">
              <AlertTriangleIcon className="mt-0.5 h-4 w-4 shrink-0 text-[#B91C1C]" />
              <div>
                <h2 className="heading-balance text-base font-semibold tracking-[-0.02em] text-[#0A0E17]">
                  Emergency Kill-Switch
                </h2>
                <p className="mt-1.5 text-xs leading-relaxed text-[#4B5563]">
                  Immediately broadcasts hybrid{" "}
                  <code className="font-mono text-[#0A0E17]">MsgCloseEVMWindow</code> and calls{" "}
                  <code className="font-mono text-[#0A0E17]">SealBountyVault.pause()</code> to
                  halt autonomous disbursements.
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={handleKillSwitch}
              disabled={killSwitchLoading}
              className="transition-impeccable mt-4 inline-flex w-full items-center justify-center gap-2 rounded-md bg-[#B91C1C] px-4 py-2.5 text-xs font-semibold text-white hover:bg-[#991B1B] disabled:cursor-not-allowed disabled:opacity-50"
            >
              <AlertTriangleIcon className="h-3.5 w-3.5" />
              <span>
                {killSwitchLoading
                  ? "Broadcasting MsgCloseEVMWindow + pause()..."
                  : "Close Window & Pause Vault"}
              </span>
            </button>

            {killSwitchResult && (
              <div className="mt-4 border-t border-[#FECACA] pt-3.5 text-xs text-[#991B1B]">
                <p className="font-semibold">Window Status: {killSwitchResult.status}</p>
                <div className="mt-2 space-y-1">
                  {killSwitchResult.cosmosTxHash && (
                    <div>
                      <ExplorerLink
                        href={explorerTxLink(killSwitchResult.cosmosTxHash, explorerBase)}
                        className="font-mono text-[11px] text-[#991B1B] decoration-[#991B1B]/40 hover:text-[#7F1D1D]"
                      >
                        Cosmos Tx: {truncateAddress(killSwitchResult.cosmosTxHash, 12, 8)}
                      </ExplorerLink>
                    </div>
                  )}
                  {killSwitchResult.pauseTxHash && (
                    <div>
                      <ExplorerLink
                        href={explorerTxLink(killSwitchResult.pauseTxHash, explorerBase)}
                        className="font-mono text-[11px] text-[#991B1B] decoration-[#991B1B]/40 hover:text-[#7F1D1D]"
                      >
                        Vault Pause Tx: {truncateAddress(killSwitchResult.pauseTxHash, 12, 8)}
                      </ExplorerLink>
                    </div>
                  )}
                </div>
              </div>
            )}

            {killSwitchError && (
              <p className="mt-3 text-xs text-[#B91C1C]">{killSwitchError}</p>
            )}
          </section>
        </aside>
      </div>
    </div>
  );
}
