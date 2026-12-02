"use client";

import { useEffect, useRef, useState } from "react";
import type { TriageReceiptRecord, VulnerabilityClass } from "@sealtriage/shared";
import {
  sealDemoReport,
  submitSealedEnvelope,
  type SealDemoResponse,
} from "@/lib/api";
import {
  DIANA_EXPLORER_URL,
  RECEIPT_STATUS_META,
  VULN_CLASS_META,
  explorerTxLink,
  formatQorFromWei,
} from "@/lib/format";
import type { DisclosureDraftPrefill } from "./EcosystemScanner";

interface SealedDisclosureFormProps {
  demoTargetAddress: string | null;
  draftPrefill: DisclosureDraftPrefill | null;
  onReceiptCreated: (receipt: TriageReceiptRecord) => void;
}

export function SealedDisclosureForm({
  demoTargetAddress,
  draftPrefill,
  onReceiptCreated,
}: SealedDisclosureFormProps) {
  const [targetContract, setTargetContract] = useState(demoTargetAddress || "");
  const lastAutoFilledDemoRef = useRef<string | null>(demoTargetAddress);
  const [vulnClass, setVulnClass] = useState<VulnerabilityClass>(0);
  const [title, setTitle] = useState(
    "Missing 0x0A01 ML-DSA-87 precompile guard in privileged withdraw",
  );
  const [description, setDescription] = useState(
    "Target contract authorizes ownerWithdraw() with classical ECDSA msg.sender only and never issues a staticcall to QoreChain precompile 0x0A01 (pqcVerify).",
  );
  const [expectedPqcCheck, setExpectedPqcCheck] = useState("0x0A01");

  const [sealing, setSealing] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [sealed, setSealed] = useState<SealDemoResponse | null>(null);
  const [receipt, setReceipt] = useState<TriageReceiptRecord | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!demoTargetAddress) return;
    const previousAutoFill = lastAutoFilledDemoRef.current;
    if (previousAutoFill !== demoTargetAddress) {
      lastAutoFilledDemoRef.current = demoTargetAddress;
      setTargetContract((prev) =>
        prev === "" || prev === previousAutoFill ? demoTargetAddress : prev,
      );
    }
  }, [demoTargetAddress]);

  useEffect(() => {
    if (!draftPrefill) return;
    setTargetContract(draftPrefill.targetContract);
    setVulnClass(draftPrefill.vulnClass);
    setTitle(draftPrefill.title);
    setDescription(draftPrefill.description);
    setExpectedPqcCheck(draftPrefill.expectedPqcCheck);
    setSealed(null);
    setReceipt(null);
    setError(null);
  }, [draftPrefill]);

  function handleVulnClassChange(nextClass: VulnerabilityClass) {
    setVulnClass(nextClass);
    setExpectedPqcCheck(VULN_CLASS_META[nextClass].expectedCheck);
    setSealed(null);
  }

  async function handleSealAndSign(e: React.FormEvent) {
    e.preventDefault();
    setSealing(true);
    setError(null);
    setReceipt(null);
    try {
      const res = await sealDemoReport({
        targetContract: targetContract.trim(),
        vulnClass,
        title: title.trim(),
        description: description.trim(),
        expectedPqcCheck: expectedPqcCheck.trim(),
      });
      setSealed(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setSealed(null);
    } finally {
      setSealing(false);
    }
  }

  async function handleSubmitToAgent() {
    if (!sealed) return;
    setSubmitting(true);
    setError(null);
    try {
      const result = await submitSealedEnvelope(sealed.envelope);
      setReceipt(result);
      onReceiptCreated(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
      {/* Left: Report Authoring Form */}
      <form
        onSubmit={handleSealAndSign}
        className="rounded-xl border border-slate-800 bg-slate-900/75 p-5 shadow-lg shadow-black/30"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
              Sign-Then-Encrypt (ML-DSA-87 + ML-KEM-1024 QoreSeal)
            </p>
            <h2 className="mt-0.5 text-base font-semibold text-slate-100">
              Sealed Zero-Day Disclosure
            </h2>
          </div>
          {demoTargetAddress && (
            <button
              type="button"
              onClick={() => {
                setTargetContract(demoTargetAddress);
                setSealed(null);
              }}
              className="rounded border border-slate-700 bg-slate-800 px-2.5 py-1 font-mono text-[11px] text-slate-300 hover:border-cyan-400 hover:text-cyan-200"
            >
              Use Demo Target
            </button>
          )}
        </div>

        <div className="mt-4 space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300">
              Target Contract (Diana Testnet)
            </label>
            <input
              type="text"
              required
              value={targetContract}
              onChange={(e) => {
                setTargetContract(e.target.value);
                setSealed(null);
              }}
              placeholder="0x..."
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="sm:col-span-2">
              <label className="block text-xs font-medium text-slate-300">
                Vulnerability Class
              </label>
              <select
                value={vulnClass}
                onChange={(e) =>
                  handleVulnClassChange(Number(e.target.value) as VulnerabilityClass)
                }
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-400 focus:outline-none"
              >
                <option value={0}>0 — Missing 0x0A01 PQC Precompile</option>
                <option value={1}>1 — Unregistered Admin PQC Key</option>
                <option value={2}>2 — Overbroad MsgOpenEVMWindow</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300">
                Expected Check
              </label>
              <input
                type="text"
                value={expectedPqcCheck}
                onChange={(e) => {
                  setExpectedPqcCheck(e.target.value);
                  setSealed(null);
                }}
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 focus:border-cyan-400 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300">
              Finding Title
            </label>
            <input
              type="text"
              required
              value={title}
              onChange={(e) => {
                setTitle(e.target.value);
                setSealed(null);
              }}
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300">
              Technical Description & Reproduction Notes
            </label>
            <textarea
              rows={4}
              required
              value={description}
              onChange={(e) => {
                setDescription(e.target.value);
                setSealed(null);
              }}
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={sealing}
            className="w-full rounded-lg bg-cyan-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {sealing
              ? "Signing ML-DSA-87 & Sealing ML-KEM-1024..."
              : "1. Seal & Sign Report"}
          </button>

          {error && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
              {error}
            </div>
          )}
        </div>
      </form>

      {/* Right: QoreSeal Envelope & Submission Result */}
      <div className="space-y-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/75 p-5 shadow-lg shadow-black/30">
          <p className="text-xs font-semibold uppercase tracking-wider text-indigo-400">
            QoreSeal Ciphertext Envelope
          </p>

          {!sealed ? (
            <div className="mt-4 rounded-lg border border-dashed border-slate-700 bg-slate-950/60 p-6 text-center text-xs text-slate-400">
              Click <span className="font-semibold text-slate-200">1. Seal & Sign Report</span>{" "}
              to compute the researcher&apos;s ML-DSA-87 signature over{" "}
              <code className="text-cyan-300">claimDigest</code> and encrypt the payload to the
              program&apos;s ML-KEM-1024 key.
            </div>
          ) : (
            <div className="mt-4 space-y-3">
              <div className="grid grid-cols-1 gap-2 rounded-lg border border-slate-800 bg-slate-950/80 p-3 font-mono text-[11px]">
                <div>
                  <span className="text-slate-500">recipientKemKeyId: </span>
                  <span className="text-cyan-300">{sealed.envelope.recipientKemKeyId}</span>
                </div>
                <div className="break-all">
                  <span className="text-slate-500">ciphertextHash: </span>
                  <span className="text-emerald-300">{sealed.envelope.ciphertextHash}</span>
                </div>
                <div className="break-all">
                  <span className="text-slate-500">reportHash: </span>
                  <span className="text-slate-200">{sealed.reportHash}</span>
                </div>
                <div className="break-all">
                  <span className="text-slate-500">claimDigest: </span>
                  <span className="text-slate-200">{sealed.claimDigest}</span>
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-300">
                    QoreSeal Ciphertext Hex Preview
                  </span>
                  <span className="font-mono text-[11px] text-slate-400">
                    {(sealed.envelope.ciphertextHex.length - 2) / 2} bytes
                  </span>
                </div>
                <div className="mt-1.5 max-h-36 overflow-y-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-indigo-300 break-all">
                  {sealed.envelope.ciphertextHex.slice(0, 560)}
                  {sealed.envelope.ciphertextHex.length > 560 ? "..." : ""}
                </div>
              </div>

              <button
                type="button"
                onClick={handleSubmitToAgent}
                disabled={submitting}
                className="w-full rounded-lg border border-emerald-400/50 bg-emerald-500/20 px-4 py-2.5 text-sm font-semibold text-emerald-200 transition hover:bg-emerald-500/30 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {submitting
                  ? "Unsealing, Verifying & Settling on Diana..."
                  : "2. Submit Sealed Envelope to Triage Agent"}
              </button>
            </div>
          )}
        </div>

        {/* Live Receipt Preview */}
        {receipt && (
          <div className="rounded-xl border border-slate-800 bg-slate-900/75 p-5 shadow-lg shadow-black/30">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span
                className={`rounded-full border px-2.5 py-0.5 text-xs font-bold ${
                  RECEIPT_STATUS_META[receipt.status].pillClass
                }`}
              >
                {receipt.status}
              </span>
              {receipt.promptInjectionDetected && (
                <span className="rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-amber-300">
                  PROMPT INJECTION DETECTED
                </span>
              )}
            </div>
            <p className="mt-3 text-xs leading-relaxed text-slate-200">
              {receipt.llmSummary}
            </p>
            <div className="mt-3 space-y-1 font-mono text-[11px] text-slate-400">
              {receipt.payoutWei && (
                <p>
                  Payout:{" "}
                  <span className="text-emerald-300">
                    {formatQorFromWei(receipt.payoutWei)} QOR
                  </span>
                </p>
              )}
              {receipt.revertReason && (
                <p className="text-rose-300">Reason: {receipt.revertReason}</p>
              )}
              {receipt.txHash && (
                <a
                  href={receipt.explorerUrl || explorerTxLink(receipt.txHash, DIANA_EXPLORER_URL)}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-block text-cyan-300 underline hover:text-cyan-200"
                >
                  View Diana Tx: {receipt.txHash}
                </a>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
