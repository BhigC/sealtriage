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
import {
  AlertTriangleIcon,
  RefreshIcon,
  ShieldIcon,
  WalletIcon,
} from "@/components/Icons";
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
  { id: "overview", label: "Overview" },
  { id: "scanner", label: "PQC Scanner" },
  { id: "disclosure", label: "Submit Report" },
  { id: "feed", label: "Receipts" },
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

  const dianaDotColor = health?.ok
    ? notInitializedBanner
      ? "bg-[#B45309]"
      : "bg-[#047857]"
    : "bg-[#B91C1C]";

  const isSyncing = loadingProgram || loadingReceipts;

  return (
    <div className="min-h-screen bg-white text-[#0A0E17]">
      {/* Sticky Pure-White Header */}
      <header className="sticky top-0 z-30 border-b border-[#E5E7EB] bg-white">
        <div className="mx-auto max-w-6xl px-4 sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-3 py-3.5">
            {/* Wordmark + Live Diana Status */}
            <div className="flex flex-wrap items-center gap-4">
              <div className="flex items-center gap-2.5">
                <ShieldIcon className="h-5 w-5 text-[#1D4ED8]" />
                <span className="text-[15px] font-semibold tracking-[-0.02em] text-[#0A0E17]">
                  SealTriage
                </span>
              </div>

              <div className="hidden h-4 w-px bg-[#E5E7EB] sm:block" aria-hidden="true" />

              <div className="flex items-center gap-2 text-xs text-[#4B5563]">
                <span className={`h-2 w-2 rounded-full ${dianaDotColor}`} aria-hidden="true" />
                <span className="font-medium text-[#0A0E17]">Diana</span>
                <span className="text-[11px] tabular-nums text-[#6B7280]">
                  {health ? `${health.chainId} · ${health.evmChainId}` : "qorechain-diana"}
                </span>
                {health && (
                  <span className="rounded border border-[#E5E7EB] bg-[#F8F9FB] px-1.5 py-0.5 text-[11px] font-medium text-[#4B5563]">
                    {health.llmProvider}
                  </span>
                )}
              </div>
            </div>

            {/* Sync & QoreX Wallet Controls */}
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void refreshAll()}
                disabled={isSyncing}
                className="transition-impeccable inline-flex items-center gap-1.5 rounded-md border border-[#E5E7EB] bg-white px-3 py-1.5 text-xs font-medium text-[#0A0E17] hover:border-[#D1D5DB] hover:bg-[#F8F9FB] disabled:cursor-not-allowed disabled:opacity-50"
              >
                <RefreshIcon className={isSyncing ? "h-3.5 w-3.5 animate-spin" : "h-3.5 w-3.5"} />
                <span>Sync</span>
              </button>

              {qorex.isConnected ? (
                <div className="flex flex-wrap items-center gap-2 rounded-md border border-[#E5E7EB] bg-[#F8F9FB] px-3 py-1 text-xs">
                  <span className="h-2 w-2 rounded-full bg-[#047857]" aria-hidden="true" />
                  <span className="font-medium text-[#0A0E17]">
                    {qorex.qorexDetected ? "QoreX" : "Wallet"}
                  </span>
                  {qorex.qorAddress && (
                    <span className="font-mono text-[11px] text-[#4B5563]">
                      {truncateAddress(qorex.qorAddress, 7, 5)}
                    </span>
                  )}
                  {qorex.evmAddress && (
                    <span className="font-mono text-[11px] text-[#4B5563]">
                      ({truncateAddress(qorex.evmAddress, 6, 4)})
                    </span>
                  )}
                  {qorex.balanceQor !== null && (
                    <span className="font-medium tabular-nums text-[#0A0E17]">
                      {qorex.balanceQor} QOR
                    </span>
                  )}
                  <span
                    className={`rounded border px-1.5 py-0.5 text-[11px] font-medium ${
                      qorex.pqcRegistered
                        ? "border-[#A7F3D0] bg-[#ECFDF5] text-[#047857]"
                        : "border-[#E5E7EB] bg-white text-[#4B5563]"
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
                    className="transition-impeccable ml-1 text-[11px] font-medium text-[#4B5563] underline decoration-[#D1D5DB] hover:text-[#B91C1C] hover:decoration-[#B91C1C]"
                  >
                    Disconnect
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => void qorex.connect()}
                  disabled={qorex.isConnecting}
                  className="transition-impeccable inline-flex items-center gap-1.5 rounded-md bg-[#1D4ED8] px-3.5 py-1.5 text-xs font-medium text-white hover:bg-[#1E40AF] disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <WalletIcon className="h-3.5 w-3.5" />
                  <span>
                    {qorex.isConnecting
                      ? "Connecting QoreX..."
                      : qorex.providerKind === "none"
                        ? "Connect QoreX (Demo Mode)"
                        : "Connect QoreX"}
                  </span>
                </button>
              )}
            </div>
          </div>

          {/* Horizontal Underline Navigation */}
          <nav className="-mb-px flex gap-6 overflow-x-auto" aria-label="SealTriage Navigation">
            {TABS.map((tab) => {
              const isActive = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  aria-current={isActive ? "page" : undefined}
                  className={`transition-impeccable inline-flex items-center gap-2 whitespace-nowrap border-b-2 py-2.5 text-[13px] ${
                    isActive
                      ? "border-[#1D4ED8] font-semibold text-[#0A0E17]"
                      : "border-transparent font-medium text-[#4B5563] hover:border-[#D1D5DB] hover:text-[#0A0E17]"
                  }`}
                >
                  <span>{tab.label}</span>
                  {tab.id === "feed" && receipts.length > 0 && (
                    <span
                      className={`rounded-full px-1.5 py-0.5 text-[11px] font-medium tabular-nums ${
                        isActive
                          ? "bg-[#EFF6FF] text-[#1D4ED8]"
                          : "bg-[#F3F4F6] text-[#4B5563]"
                      }`}
                    >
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
      <main className="mx-auto max-w-6xl space-y-6 px-4 py-8 sm:px-6">
        {(qorex.statusMessage || qorex.error) && (
          <div
            role={qorex.error ? "alert" : "status"}
            className={`rounded-lg border px-4 py-3 text-xs leading-relaxed ${
              qorex.error
                ? "border-[#FECACA] bg-[#FEF2F2] text-[#991B1B]"
                : "border-[#BFDBFE] bg-[#EFF6FF] text-[#1E40AF]"
            }`}
          >
            {qorex.error || qorex.statusMessage}
          </div>
        )}

        {agentOfflineError && (
          <div
            role="alert"
            className="flex items-start gap-3 rounded-lg border border-[#FECACA] bg-[#FEF2F2] px-4 py-3.5 text-xs text-[#991B1B]"
          >
            <AlertTriangleIcon className="mt-0.5 h-4 w-4 shrink-0 text-[#B91C1C]" />
            <div>
              <p className="font-semibold text-[#7F1D1D]">SealTriage Agent API Offline</p>
              <p className="mt-1 leading-relaxed">{agentOfflineError}</p>
              <p className="mt-2">
                Start the local agent with{" "}
                <code className="rounded border border-[#FECACA] bg-white px-1.5 py-0.5 font-mono text-[11px] text-[#991B1B]">
                  npm run dev
                </code>{" "}
                or{" "}
                <code className="rounded border border-[#FECACA] bg-white px-1.5 py-0.5 font-mono text-[11px] text-[#991B1B]">
                  npm --workspace packages/agent run dev
                </code>
                .
              </p>
            </div>
          </div>
        )}

        {notInitializedBanner && (
          <div
            role="status"
            className="flex items-start gap-3 rounded-lg border border-[#FDE68A] bg-[#FFFBEB] px-4 py-3.5 text-xs text-[#92400E]"
          >
            <AlertTriangleIcon className="mt-0.5 h-4 w-4 shrink-0 text-[#B45309]" />
            <div>
              <p className="text-sm font-semibold text-[#78350F]">
                Diana deployment not yet initialized
              </p>
              <p className="mt-1 max-w-[75ch] leading-relaxed">
                The Agent API is online, but no deployed{" "}
                <code className="font-mono text-[11px]">SealBountyVault</code> manifest was found.
                Run{" "}
                <code className="rounded border border-[#FDE68A] bg-white px-1.5 py-0.5 font-mono text-[11px] text-[#78350F]">
                  npm --workspace packages/agent run setup:diana
                </code>{" "}
                to deploy contracts, register PQC keys, configure{" "}
                <code className="font-mono text-[11px]">x/abstractaccount</code> rules, and open
                the agent&apos;s{" "}
                <code className="font-mono text-[11px]">MsgOpenEVMWindow</code>.
              </p>
            </div>
          </div>
        )}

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
