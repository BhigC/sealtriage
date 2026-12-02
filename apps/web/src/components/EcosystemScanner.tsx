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
import { ArrowUpRightIcon, CheckIcon, ScanIcon, XIcon } from "./Icons";
import { CopyButton, SeverityBadge, StatusBadge } from "./ui";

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
    <div className="space-y-8">
      {/* Search-Bar-First Audit Form */}
      <section>
        <h1 className="heading-balance text-2xl font-semibold tracking-[-0.03em] text-[#0A0E17] sm:text-[32px]">
          Ecosystem PQC Risk Scanner
        </h1>
        <p className="mt-2 max-w-[68ch] text-[15px] leading-relaxed text-[#4B5563]">
          Inspect any live Diana contract via{" "}
          <code className="font-mono text-xs text-[#0A0E17]">@qorechain/mcp</code> and EVM bytecode
          analysis for <code className="font-mono text-xs text-[#0A0E17]">0x0A01</code> /{" "}
          <code className="font-mono text-xs text-[#0A0E17]">0x0A02</code> guards and exposed
          execution windows.
        </p>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void runScan();
          }}
          className="mt-5 flex flex-col gap-3 sm:flex-row"
        >
          <input
            type="text"
            value={address}
            onChange={(e) => setAddress(e.target.value)}
            placeholder="0x... Diana Testnet Contract Address"
            aria-label="Target Diana Testnet Contract Address"
            className="transition-impeccable flex-1 rounded-md border border-[#D1D5DB] bg-[#F8F9FB] px-3.5 py-2.5 font-mono text-sm text-[#0A0E17] placeholder:text-[#6B7280] focus:border-[#1D4ED8] focus:bg-white"
          />
          <button
            type="submit"
            disabled={scanning}
            className="transition-impeccable inline-flex items-center justify-center gap-2 rounded-md bg-[#1D4ED8] px-5 py-2.5 text-sm font-semibold text-white hover:bg-[#1E40AF] disabled:cursor-not-allowed disabled:opacity-50"
          >
            <ScanIcon className="h-4 w-4" />
            <span>{scanning ? "Auditing Diana..." : "Run PQC Audit"}</span>
          </button>
        </form>

        {/* Quick-Fill Contract Pills */}
        {(demoTargetAddress || vaultAddress) && (
          <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
            <span className="text-[#6B7280]">Quick scan:</span>
            {demoTargetAddress && (
              <button
                type="button"
                onClick={() => void runScan(demoTargetAddress)}
                className="transition-impeccable rounded-md border border-[#FDE68A] bg-[#FFFBEB] px-2.5 py-1 font-medium text-[#B45309] hover:bg-[#FEF3C7]"
              >
                VulnerableDemoVault
              </button>
            )}
            {vaultAddress && (
              <button
                type="button"
                onClick={() => void runScan(vaultAddress)}
                className="transition-impeccable rounded-md border border-[#A7F3D0] bg-[#ECFDF5] px-2.5 py-1 font-medium text-[#047857] hover:bg-[#D1FAE5]"
              >
                SealBountyVault
              </button>
            )}
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="mt-4 rounded-lg border border-[#FECACA] bg-[#FEF2F2] px-4 py-3 text-xs text-[#991B1B]"
          >
            {error}
          </div>
        )}
      </section>

      {/* Audit Report */}
      {result && (
        <section className="space-y-6 border-t border-[#E5E7EB] pt-8">
          {/* Report Header */}
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="font-mono text-sm font-semibold text-[#0A0E17]">
                  {result.targetContract}
                </span>
                <CopyButton value={result.targetContract} label="Copy" />
                <StatusBadge tone={result.telemetrySource === "mcp" ? "cobalt" : "neutral"}>
                  Source: {result.telemetrySource}
                </StatusBadge>
                <span className="rounded border border-[#E5E7EB] bg-[#F8F9FB] px-2 py-0.5 text-xs tabular-nums text-[#4B5563]">
                  {result.isContract ? `${result.bytecodeBytes} bytes` : "EOA / No Code"}
                </span>
              </div>
              <p className="text-xs tabular-nums text-[#6B7280]">
                Checked {formatUtcTime(result.checkedAt)}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-5">
              <div className="text-right">
                <p className="text-xs font-medium text-[#4B5563]">PQC Risk Score</p>
                <p
                  className={`mt-0.5 text-2xl font-semibold tracking-[-0.02em] tabular-nums ${
                    result.riskScore >= 70
                      ? "text-[#B91C1C]"
                      : result.riskScore >= 35
                        ? "text-[#B45309]"
                        : "text-[#047857]"
                  }`}
                >
                  {result.riskScore}
                  <span className="text-sm font-normal text-[#6B7280]">/100</span>
                </p>
              </div>
              <button
                type="button"
                onClick={() => handleDraftFromFinding(0)}
                className="transition-impeccable inline-flex items-center gap-1.5 rounded-md border border-[#1D4ED8] bg-white px-3.5 py-2 text-xs font-semibold text-[#1D4ED8] hover:bg-[#EFF6FF]"
              >
                <span>Draft Sealed Disclosure</span>
                <ArrowUpRightIcon className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          {/* Precompile & Owner Signal Strip */}
          <div className="grid grid-cols-1 divide-y divide-[#E5E7EB] border-y border-[#E5E7EB] sm:grid-cols-2 sm:divide-x sm:divide-y-0 lg:grid-cols-4">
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

          {/* Owner & Payout Summary Row */}
          <div className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-[#E5E7EB] bg-[#F8F9FB] px-4 py-3 text-xs">
            <div>
              <span className="text-[#4B5563]">Detected Admin/Owner: </span>
              <span className="font-mono font-medium text-[#0A0E17]">
                {result.detectedOwner ?? "None detected"}
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-5">
              <div className="flex items-center gap-2">
                <span className="text-[#4B5563]">Max Allowed Severity:</span>
                {result.maxAllowedSeverity !== null ? (
                  <SeverityBadge severity={result.maxAllowedSeverity} />
                ) : (
                  <span className="font-medium text-[#4B5563]">None</span>
                )}
              </div>
              <div>
                <span className="text-[#4B5563]">Recommended Bounty: </span>
                <span className="font-semibold tabular-nums text-[#047857]">
                  {formatQorFromWei(result.recommendedPayoutWei)} QOR
                </span>
              </div>
            </div>
          </div>

          {/* Audit Findings Table */}
          <div className="space-y-3">
            <h2 className="heading-balance text-base font-semibold tracking-[-0.02em] text-[#0A0E17]">
              Audit Findings (<span className="tabular-nums">{result.findings.length}</span>)
            </h2>

            {result.findings.length === 0 ? (
              <div className="flex items-center gap-2.5 rounded-lg border border-[#A7F3D0] bg-[#ECFDF5] px-4 py-3.5 text-xs font-medium text-[#047857]">
                <CheckIcon className="h-4 w-4 shrink-0" />
                <span>No post-quantum vulnerabilities flagged for this contract.</span>
              </div>
            ) : (
              <div className="divide-y divide-[#E5E7EB] border-y border-[#E5E7EB]">
                {result.findings.map((finding, idx) => (
                  <div key={`${finding.vulnClass}-${idx}`} className="py-5">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <h3 className="text-sm font-semibold text-[#0A0E17]">
                          {finding.title}
                        </h3>
                        <SeverityBadge severity={finding.severity} />
                        <span className="rounded border border-[#E5E7EB] bg-[#F8F9FB] px-2 py-0.5 font-mono text-[11px] text-[#0A0E17]">
                          {VULN_CLASS_META[finding.vulnClass].shortLabel}
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleDraftFromFinding(idx)}
                        className="transition-impeccable rounded-md border border-[#E5E7EB] bg-white px-3 py-1 text-xs font-medium text-[#0A0E17] hover:border-[#1D4ED8] hover:text-[#1D4ED8]"
                      >
                        Prefill Disclosure
                      </button>
                    </div>
                    <p className="mt-2 max-w-[75ch] text-sm leading-relaxed text-[#4B5563]">
                      {finding.description}
                    </p>
                    <p className="mt-2.5 rounded-md border border-[#E5E7EB] bg-[#F8F9FB] px-3 py-2 font-mono text-xs text-[#4B5563]">
                      Evidence: {finding.evidence}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>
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
    <div className="px-0 py-3.5 sm:px-4 first:sm:pl-0 last:sm:pr-0">
      <p className="text-xs font-medium text-[#4B5563]">{label}</p>
      <p
        className={`mt-1.5 inline-flex items-center gap-1.5 text-xs font-semibold ${
          ok ? "text-[#047857]" : "text-[#B91C1C]"
        }`}
      >
        {ok ? <CheckIcon className="h-3.5 w-3.5" /> : <XIcon className="h-3.5 w-3.5" />}
        <span>{ok ? okText : badText}</span>
      </p>
    </div>
  );
}
