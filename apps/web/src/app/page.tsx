"use client";

import { useCallback, useEffect, useState } from "react";
import { QoreChainProvider } from "@qorechain/react";
import type { TriageReceiptRecord } from "@sealtriage/shared";
import {
  ApiError,
  getHealth,
  getProgramStatus,
  listReceipts,
  type HealthResponse,
  type ProgramStatusResponse,
} from "@/lib/api";
import { DIANA_EXPLORER_URL, truncateAddress } from "@/lib/format";
import { useQoreX } from "@/hooks/useQoreX";
import { ProgramOverview } from "@/components/ProgramOverview";
import {
  EcosystemScanner,
  type DisclosureDraftPrefill,
} from "@/components/EcosystemScanner";
import { SealedDisclosureForm } from "@/components/SealedDisclosureForm";
import { TriageFeed } from "@/components/TriageFeed";
import { AttackLab } from "@/components/AttackLab";

type TabId = "overview" | "scanner" | "disclosure" | "feed" | "attack-lab";

const TABS: ReadonlyArray<{ id: TabId; label: string }> = [
  { id: "overview", label: "Program Overview" },
  { id: "scanner", label: "Ecosystem PQC Scanner" },
  { id: "disclosure", label: "Sealed Disclosure" },
  { id: "feed", label: "Triage Feed" },
  { id: "attack-lab", label: "Attack Lab" },
];

export default function HomePage() {
  return (
    <QoreChainProvider
      config={{
        network: "testnet",
        chainId: "qorechain-diana",
      }}
    >
      <SealTriageConsole />
    </QoreChainProvider>
  );
}

function SealTriageConsole() {
  const qorex = useQoreX();
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [program, setProgram] = useState<ProgramStatusResponse | null>(null);
  const [receipts, setReceipts] = useState<TriageReceiptRecord[]>([]);
  const [loadingProgram, setLoadingProgram] = useState(true);
  const [loadingReceipts, setLoadingReceipts] = useState(true);
  const [notInitializedBanner, setNotInitializedBanner] = useState(false);
  const [agentOfflineError, setAgentOfflineError] = useState<string | null>(null);
  const [draftPrefill, setDraftPrefill] = useState<DisclosureDraftPrefill | null>(null);
  const [demoTargetOverride, setDemoTargetOverride] = useState<string | null>(null);

  const refreshReceipts = useCallback(async () => {
    setLoadingReceipts(true);
    try {
      const res = await listReceipts();
      setReceipts(res.receipts);
    } catch {
      // Handled by health/program error banner if agent is offline
    } finally {
      setLoadingReceipts(false);
    }
  }, []);

  const refreshAll = useCallback(async () => {
    setLoadingProgram(true);
    setAgentOfflineError(null);

    try {
      const healthData = await getHealth();
      setHealth(healthData);
    } catch (err) {
      setHealth(null);
      setProgram(null);
      setNotInitializedBanner(false);
      setAgentOfflineError(
        err instanceof Error
          ? err.message
          : "Cannot reach SealTriage Agent API on http://localhost:4001",
      );
      setLoadingProgram(false);
      setLoadingReceipts(false);
      return;
    }

    try {
      const programData = await getProgramStatus();
      setProgram(programData);
      setNotInitializedBanner(false);
    } catch (err) {
      setProgram(null);
      if (err instanceof ApiError && err.status === 503) {
        setNotInitializedBanner(true);
      } else if (err instanceof ApiError && err.status === 0) {
        setAgentOfflineError(err.message);
      }
    } finally {
      setLoadingProgram(false);
    }

    await refreshReceipts();
  }, [refreshReceipts]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const effectiveDemoTarget =
    demoTargetOverride ??
    program?.demoTargetAddress ??
    health?.demoTargetAddress ??
    null;

  const effectiveVaultAddress =
    program?.vaultAddress ?? health?.vaultAddress ?? null;

  const explorerUrl = program?.explorerUrl || DIANA_EXPLORER_URL;

  function handleDraftDisclosure(draft: DisclosureDraftPrefill) {
    setDraftPrefill(draft);
    setActiveTab("disclosure");
  }

  function handleReceiptCreated(receipt: TriageReceiptRecord) {
    setReceipts((prev) => {
      const filtered = prev.filter((item) => item.id !== receipt.id);
      return [receipt, ...filtered];
    });
    void refreshAll();
  }

  function handleTargetDeployed(targetAddress: `0x${string}`) {
    setDemoTargetOverride(targetAddress);
    void refreshAll();
  }

  return (
    <div className="min-h-screen bg-[radial-gradient(ellipse_at_top,_rgba(6,182,212,0.09),_transparent_55%)]">
      {/* Top Security Console Bar */}
      <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-[#06080d]/90 backdrop-blur-md">
        <div className="mx-auto max-w-7xl px-4 sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-3 py-3.5">
            {/* Brand + Diana Live Indicator */}
            <div className="flex flex-wrap items-center gap-3">
              <div className="flex items-center gap-2.5">
                <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/40 bg-cyan-500/15 font-mono text-sm font-bold text-cyan-300 shadow-inner shadow-cyan-500/20">
                  ST
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <h1 className="text-base font-bold tracking-tight text-slate-50">
                      SealTriage
                    </h1>
                    <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] font-medium text-slate-300">
                      PQC-BOUNDED
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400">
                    Post-Quantum Zero-Day Triage &amp; Bounty Console
                  </p>
                </div>
              </div>

              {/* Diana Testnet Live Pill */}
              <div className="flex items-center gap-2 rounded-full border border-slate-800 bg-slate-900/90 px-3 py-1 text-xs">
                <span
                  className={`h-2 w-2 rounded-full ${
                    health?.ok
                      ? notInitializedBanner
                        ? "bg-amber-400"
                        : "bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.8)]"
                      : "bg-rose-400"
                  }`}
                />
                <span className="font-medium text-slate-200">
                  Diana Testnet
                </span>
                <span className="font-mono text-[11px] text-slate-400">
                  {health ? `${health.chainId} (${health.evmChainId})` : "qorechain-diana"}
                </span>
                {health && (
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                    {health.llmProvider}
                  </span>
                )}
              </div>
            </div>

            {/* QoreX Connect Pill */}
            <div className="flex flex-wrap items-center gap-2">
              {qorex.isConnected ? (
                <div className="flex flex-wrap items-center gap-2 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-3 py-1.5 text-xs">
                  <span className="h-2 w-2 rounded-full bg-emerald-400" />
                  <span className="font-semibold text-emerald-200">
                    {qorex.qorexDetected ? "QoreX" : "Wallet"}
                  </span>
                  {qorex.qorAddress && (
                    <span className="font-mono text-[11px] text-slate-200">
                      {truncateAddress(qorex.qorAddress, 7, 5)}
                    </span>
                  )}
                  {qorex.evmAddress && (
                    <span className="font-mono text-[11px] text-slate-400">
                      ({truncateAddress(qorex.evmAddress, 6, 4)})
                    </span>
                  )}
                  {qorex.balanceQor !== null && (
                    <span className="rounded bg-slate-900/80 px-1.5 py-0.5 font-mono text-[11px] text-cyan-300">
                      {qorex.balanceQor} QOR
                    </span>
                  )}
                  <span
                    className={`rounded px-1.5 py-0.5 font-mono text-[10px] ${
                      qorex.pqcRegistered
                        ? "bg-emerald-500/20 text-emerald-300"
                        : "bg-slate-800 text-slate-400"
                    }`}
                  >
                    {qorex.pqcLoading
                      ? "PQC..."
                      : qorex.pqcRegistered
                        ? "ML-DSA-87"
                        : "No PQC"}
                  </span>
                  <button
                    type="button"
                    onClick={qorex.disconnect}
                    className="ml-1 rounded-full border border-slate-700 bg-slate-900 px-2 py-0.5 text-[11px] text-slate-300 hover:border-rose-500/50 hover:text-rose-200"
                  >
                    Disconnect
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => void qorex.connect()}
                  disabled={qorex.isConnecting}
                  className="inline-flex items-center gap-2 rounded-full border border-cyan-500/45 bg-cyan-500/15 px-4 py-1.5 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-50"
                >
                  <span className="h-2 w-2 rounded-full bg-cyan-400" />
                  {qorex.isConnecting
                    ? "Connecting QoreX..."
                    : qorex.providerKind === "none"
                      ? "Connect QoreX (Demo Mode)"
                      : "Connect QoreX"}
                </button>
              )}

              <button
                type="button"
                onClick={() => void refreshAll()}
                className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-slate-600 hover:text-white"
              >
                Sync
              </button>
            </div>
          </div>

          {/* 5 Navigation Tabs */}
          <nav className="-mb-px flex gap-1 overflow-x-auto" aria-label="SealTriage Console Tabs">
            {TABS.map((tab) => {
              const isActive = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  className={`whitespace-nowrap border-b-2 px-4 py-2.5 text-xs font-semibold transition ${
                    isActive
                      ? "border-cyan-400 text-cyan-300"
                      : "border-transparent text-slate-400 hover:border-slate-700 hover:text-slate-200"
                  }`}
                >
                  {tab.label}
                  {tab.id === "feed" && receipts.length > 0 && (
                    <span className="ml-2 rounded-full bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                      {receipts.length}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto max-w-7xl space-y-5 px-4 py-6 sm:px-6">
        {/* QoreX non-installed / connection note */}
        {(qorex.statusMessage || qorex.error) && (
          <div
            className={`rounded-xl border px-4 py-2.5 text-xs ${
              qorex.error
                ? "border-rose-500/40 bg-rose-950/30 text-rose-200"
                : "border-slate-700/80 bg-slate-900/80 text-slate-300"
            }`}
          >
            {qorex.error || qorex.statusMessage}
          </div>
        )}

        {/* Agent Offline Banner */}
        {agentOfflineError && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 px-4 py-3 text-xs text-rose-200">
            <p className="font-semibold">SealTriage Agent API Offline</p>
            <p className="mt-1 text-rose-300/90">{agentOfflineError}</p>
            <p className="mt-1.5 font-mono text-[11px] text-slate-300">
              Start the agent with <code className="text-cyan-300">npm run dev</code> or{" "}
              <code className="text-cyan-300">npm --workspace packages/agent run dev</code>.
            </p>
          </div>
        )}

        {/* 503 Uninitialized Deployment Banner */}
        {notInitializedBanner && (
          <div className="rounded-xl border border-amber-500/45 bg-amber-500/10 px-5 py-4 text-sm text-amber-100">
            <p className="font-semibold text-amber-200">
              Diana deployment not yet initialized — run{" "}
              <code className="rounded bg-slate-950/90 px-2 py-0.5 font-mono text-xs text-cyan-300">
                npm --workspace packages/agent run setup:diana
              </code>
            </p>
            <p className="mt-1 text-xs text-amber-200/80">
              The Agent API is online, but no deployed SealBountyVault manifest was found yet. Run{" "}
              <code className="font-mono">setup:diana</code> to deploy contracts, register PQC keys,
              configure <code className="font-mono">x/abstractaccount</code> rules, and open the
              agent&apos;s <code className="font-mono">MsgOpenEVMWindow</code>.
            </p>
          </div>
        )}

        {/* Active Tab View */}
        {activeTab === "overview" && (
          <ProgramOverview
            program={program}
            loading={loadingProgram}
            onRefresh={() => void refreshAll()}
            qorex={qorex}
          />
        )}

        {activeTab === "scanner" && (
          <EcosystemScanner
            demoTargetAddress={effectiveDemoTarget}
            vaultAddress={effectiveVaultAddress}
            onDraftDisclosure={handleDraftDisclosure}
          />
        )}

        {activeTab === "disclosure" && (
          <SealedDisclosureForm
            demoTargetAddress={effectiveDemoTarget}
            draftPrefill={draftPrefill}
            onReceiptCreated={handleReceiptCreated}
          />
        )}

        {activeTab === "feed" && (
          <TriageFeed
            receipts={receipts}
            loading={loadingReceipts}
            onRefresh={() => void refreshReceipts()}
            explorerUrl={explorerUrl}
          />
        )}

        {activeTab === "attack-lab" && (
          <AttackLab
            demoTargetAddress={effectiveDemoTarget}
            explorerUrl={explorerUrl}
            onReceiptCreated={handleReceiptCreated}
            onTargetDeployed={handleTargetDeployed}
          />
        )}
      </main>
    </div>
  );
}
