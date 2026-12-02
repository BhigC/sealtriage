"use client";

import { useEffect, useRef, useState } from "react";
import type { PqcAuditResult, VulnerabilityClass } from "@sealtriage/shared";
import { scanContract } from "@/lib/api";
import {
  SEVERITY_META,
  VULN_CLASS_META,
  formatQorFromWei,
  formatUtcTime,
} from "@/lib/format";

export interface DisclosureDraftPrefill {
  targetContract: string;
  vulnClass: VulnerabilityClass;
  title: string;
  description: string;
  expectedPqcCheck: string;
}

interface EcosystemScannerProps {
  demoTargetAddress: string | null;
  vaultAddress: string | null;
  onDraftDisclosure: (draft: DisclosureDraftPrefill) => void;
}

export function EcosystemScanner({
  demoTargetAddress,
  vaultAddress,
  onDraftDisclosure,
}: EcosystemScannerProps) {
  const [address, setAddress] = useState(demoTargetAddress || "");
  const lastAutoFilledDemoRef = useRef<string | null>(demoTargetAddress);
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState<PqcAuditResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!demoTargetAddress) return;
    const previousAutoFill = lastAutoFilledDemoRef.current;
    if (previousAutoFill !== demoTargetAddress) {
      lastAutoFilledDemoRef.current = demoTargetAddress;
      setAddress((prev) =>
        prev === "" || prev === previousAutoFill ? demoTargetAddress : prev,
      );
    }
  }, [demoTargetAddress]);

  async function runScan(targetOverride?: string) {
    const target = (targetOverride ?? address).trim();
    if (!target) {
      setError("Enter a Diana testnet 0x contract address.");
      return;
    }
    setAddress(target);
    setScanning(true);
    setError(null);
    try {
      const audit = await scanContract(target);
      setResult(audit);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setResult(null);
    } finally {
      setScanning(false);
    }
  }

  function handleDraftFromFinding(index = 0) {
    if (!result) return;
    const finding = result.findings[index];
    if (finding) {
      onDraftDisclosure({
        targetContract: result.targetContract,
        vulnClass: finding.vulnClass,
        title: finding.title,
        description: `${finding.description}\n\nEvidence: ${finding.evidence}`,
        expectedPqcCheck: VULN_CLASS_META[finding.vulnClass].expectedCheck,
      });
      return;
    }

    onDraftDisclosure({
      targetContract: result.targetContract,
      vulnClass: 0,
      title: `PQC posture verification for ${result.targetContract}`,
      description: `Scanned contract ${result.targetContract} (${result.bytecodeBytes} bytes, riskScore=${result.riskScore}/100).`,
      expectedPqcCheck: "0x0A01",
    });
  }

  return (
    <div className="space-y-5">
      {/* Scanner Input Card */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/75 p-5 shadow-lg shadow-black/30">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
              @qorechain/mcp + EVM Bytecode Precompile Inspector
            </p>
            <h2 className="mt-0.5 text-base font-semibold text-slate-100">
              Ecosystem PQC Risk Scanner
            </h2>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {demoTargetAddress && (
              <button
                type="button"
                onClick={() => runScan(demoTargetAddress)}
                className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 font-mono text-xs text-amber-200 transition hover:bg-amber-500/20"
              >
                VulnerableDemoVault
              </button>
            )}
            {vaultAddress && (
              <button
                type="button"
                onClick={() => runScan(vaultAddress)}
                className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 font-mono text-xs text-emerald-200 transition hover:bg-emerald-500/20"
              >
                SealBountyVault
              </button>
            )}
          </div>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void runScan();
          }}
          className="mt-4 flex flex-col gap-3 sm:flex-row"
        >
          <input
            type="text"
            value={address}
            onChange={(e) => setAddress(e.target.value)}
            placeholder="0x... Diana Testnet Contract Address"
            className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2.5 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
          />
          <button
            type="submit"
            disabled={scanning}
            className="rounded-lg bg-cyan-500 px-5 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {scanning ? "Auditing Diana..." : "Run PQC Audit"}
          </button>
        </form>

        {error && (
          <div className="mt-3 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200">
            {error}
          </div>
        )}
      </div>

      {/* Scorecard Output */}
      {result && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/75 p-5 shadow-lg shadow-black/30">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-sm font-semibold text-slate-100">
                  {result.targetContract}
                </span>
                <span
                  className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                    result.telemetrySource === "mcp"
                      ? "border-cyan-500/40 bg-cyan-500/15 text-cyan-300"
                      : "border-slate-600 bg-slate-800 text-slate-300"
                  }`}
                >
                  Source: {result.telemetrySource}
                </span>
                <span className="rounded border border-slate-700 bg-slate-800/80 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                  {result.isContract ? `${result.bytecodeBytes} bytes` : "EOA / No Code"}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Checked {formatUtcTime(result.checkedAt)}
              </p>
            </div>

            <div className="flex items-center gap-4">
              <div className="text-right">
                <p className="text-[11px] uppercase tracking-wider text-slate-400">
                  PQC Risk Score
                </p>
                <p
                  className={`font-mono text-2xl font-bold ${
                    result.riskScore >= 70
                      ? "text-rose-400"
                      : result.riskScore >= 35
                        ? "text-amber-300"
                        : "text-emerald-400"
                  }`}
                >
                  {result.riskScore}
                  <span className="text-sm text-slate-500">/100</span>
                </p>
              </div>
              <button
                type="button"
                onClick={() => handleDraftFromFinding(0)}
                className="rounded-lg border border-indigo-400/50 bg-indigo-500/20 px-4 py-2 text-xs font-semibold text-indigo-200 transition hover:bg-indigo-500/30"
              >
                Draft Sealed Disclosure →
              </button>
            </div>
          </div>

          {/* Precompile & Owner Signal Matrix */}
          <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <SignalCell
              label="0x0A01 pqcVerify Call"
              ok={result.hasPqcVerifyCall}
              okText="Detected"
              badText="Missing"
            />
            <SignalCell
              label="0x0A02 pqcKeyStatus Call"
              ok={result.hasPqcKeyStatusCall}
              okText="Detected"
              badText="Not Found"
            />
            <SignalCell
              label="Owner ML-DSA-87 Key"
              ok={Boolean(result.ownerPqcRegistered && result.ownerPqcPossessionProven)}
              okText="Proven On-Chain"
              badText={result.detectedOwner ? "Unregistered / Unproven" : "No Owner Detected"}
            />
            <SignalCell
              label="Owner EVM Window"
              ok={!result.ownerWindowExposed}
              okText="Contained / Closed"
              badText="Exposed"
            />
          </div>

          <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/70 px-4 py-3 text-xs">
            <div>
              <span className="text-slate-400">Detected Admin/Owner: </span>
              <span className="font-mono text-slate-200">
                {result.detectedOwner ?? "None detected"}
              </span>
            </div>
            <div className="flex items-center gap-4">
              <div>
                <span className="text-slate-400">Max Allowed Severity: </span>
                {result.maxAllowedSeverity !== null ? (
                  <span
                    className={`rounded border px-2 py-0.5 font-semibold ${
                      SEVERITY_META[result.maxAllowedSeverity].badgeClass
                    }`}
                  >
                    {SEVERITY_META[result.maxAllowedSeverity].label}
                  </span>
                ) : (
                  <span className="font-mono text-slate-300">None</span>
                )}
              </div>
              <div>
                <span className="text-slate-400">Recommended Bounty: </span>
                <span className="font-mono font-semibold text-emerald-300">
                  {formatQorFromWei(result.recommendedPayoutWei)} QOR
                </span>
              </div>
            </div>
          </div>

          {/* Findings List */}
          <div className="mt-5 space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Audit Findings ({result.findings.length})
            </h3>
            {result.findings.length === 0 ? (
              <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-4 text-xs text-emerald-200">
                No post-quantum vulnerabilities flagged for this contract.
              </div>
            ) : (
              result.findings.map((finding, idx) => (
                <div
                  key={`${finding.vulnClass}-${idx}`}
                  className="rounded-lg border border-slate-800 bg-slate-950/80 p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded border px-2 py-0.5 text-[11px] font-semibold ${
                          SEVERITY_META[finding.severity].badgeClass
                        }`}
                      >
                        {SEVERITY_META[finding.severity].label}
                      </span>
                      <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                        {VULN_CLASS_META[finding.vulnClass].shortLabel}
                      </span>
                      <h4 className="text-sm font-semibold text-slate-100">
                        {finding.title}
                      </h4>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleDraftFromFinding(idx)}
                      className="rounded border border-slate-700 bg-slate-800 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:border-indigo-400 hover:text-indigo-200"
                    >
                      Prefill Disclosure
                    </button>
                  </div>
                  <p className="mt-2 text-xs leading-relaxed text-slate-300">
                    {finding.description}
                  </p>
                  <p className="mt-2 rounded bg-slate-900 px-2.5 py-1.5 font-mono text-[11px] text-slate-400">
                    Evidence: {finding.evidence}
                  </p>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function SignalCell({
  label,
  ok,
  okText,
  badText,
}: {
  label: string;
  ok: boolean;
  okText: string;
  badText: string;
}) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950/75 p-3">
      <p className="text-[11px] text-slate-400">{label}</p>
      <p
        className={`mt-1 font-mono text-xs font-semibold ${
          ok ? "text-emerald-300" : "text-rose-300"
        }`}
      >
        {ok ? `✓ ${okText}` : `✕ ${badText}`}
      </p>
    </div>
  );
}
