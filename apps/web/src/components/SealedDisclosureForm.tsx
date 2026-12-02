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
  VULN_CLASS_META,
  explorerTxLink,
  formatQorFromWei,
} from "@/lib/format";
import type { DisclosureDraftPrefill } from "./EcosystemScanner";
import { AlertTriangleIcon, CheckIcon, LockIcon, ShieldIcon } from "./Icons";
import { CopyButton, ExplorerLink, ReceiptStatusPill, StatusBadge } from "./ui";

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

  const ciphertextBytes = sealed ? (sealed.envelope.ciphertextHex.length - 2) / 2 : 0;

  return (
    <div className="space-y-8">
      <header>
        <h1 className="heading-balance text-2xl font-semibold tracking-[-0.03em] text-[#0A0E17] sm:text-[32px]">
          Sealed Zero-Day Disclosure
        </h1>
        <p className="mt-2 max-w-[68ch] text-[15px] leading-relaxed text-[#4B5563]">
          Sign your vulnerability report with the researcher&apos;s ML-DSA-87 key and encrypt the
          payload under the program&apos;s ML-KEM-1024 QoreSeal key before submission.
        </p>
      </header>

      <div className="grid grid-cols-1 gap-10 border-t border-[#E5E7EB] pt-8 lg:grid-cols-12">
        {/* Left: Disclosure Authoring Form */}
        <form onSubmit={handleSealAndSign} className="space-y-5 lg:col-span-6">
          <div>
            <div className="flex items-center justify-between gap-2">
              <label
                htmlFor="disclosure-target"
                className="block text-xs font-semibold text-[#0A0E17]"
              >
                Target Contract (Diana Testnet)
              </label>
              {demoTargetAddress && (
                <button
                  type="button"
                  onClick={() => {
                    setTargetContract(demoTargetAddress);
                    setSealed(null);
                  }}
                  className="transition-impeccable text-xs font-medium text-[#1D4ED8] underline decoration-[#1D4ED8]/35 hover:text-[#1E40AF]"
                >
                  Use Demo Target
                </button>
              )}
            </div>
            <input
              id="disclosure-target"
              type="text"
              required
              value={targetContract}
              onChange={(e) => {
                setTargetContract(e.target.value);
                setSealed(null);
              }}
              placeholder="0x..."
              className="transition-impeccable mt-1.5 w-full rounded-md border border-[#D1D5DB] bg-[#F8F9FB] px-3 py-2 font-mono text-sm text-[#0A0E17] placeholder:text-[#6B7280] focus:border-[#1D4ED8] focus:bg-white"
            />
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div className="sm:col-span-2">
              <label
                htmlFor="disclosure-class"
                className="block text-xs font-semibold text-[#0A0E17]"
              >
                Vulnerability Class
              </label>
              <select
                id="disclosure-class"
                value={vulnClass}
                onChange={(e) =>
                  handleVulnClassChange(Number(e.target.value) as VulnerabilityClass)
                }
                className="transition-impeccable mt-1.5 w-full rounded-md border border-[#D1D5DB] bg-[#F8F9FB] px-3 py-2 text-sm text-[#0A0E17] focus:border-[#1D4ED8] focus:bg-white"
              >
                <option value={0}>0 — Missing 0x0A01 PQC Precompile</option>
                <option value={1}>1 — Unregistered Admin PQC Key</option>
                <option value={2}>2 — Overbroad MsgOpenEVMWindow</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="disclosure-check"
                className="block text-xs font-semibold text-[#0A0E17]"
              >
                Expected Check
              </label>
              <input
                id="disclosure-check"
                type="text"
                value={expectedPqcCheck}
                onChange={(e) => {
                  setExpectedPqcCheck(e.target.value);
                  setSealed(null);
                }}
                className="transition-impeccable mt-1.5 w-full rounded-md border border-[#D1D5DB] bg-[#F8F9FB] px-3 py-2 font-mono text-sm text-[#0A0E17] focus:border-[#1D4ED8] focus:bg-white"
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="disclosure-title"
              className="block text-xs font-semibold text-[#0A0E17]"
            >
              Finding Title
            </label>
            <input
              id="disclosure-title"
              type="text"
              required
              value={title}
              onChange={(e) => {
                setTitle(e.target.value);
                setSealed(null);
              }}
              className="transition-impeccable mt-1.5 w-full rounded-md border border-[#D1D5DB] bg-[#F8F9FB] px-3 py-2 text-sm text-[#0A0E17] focus:border-[#1D4ED8] focus:bg-white"
            />
          </div>

          <div>
            <label
              htmlFor="disclosure-description"
              className="block text-xs font-semibold text-[#0A0E17]"
            >
              Technical Description &amp; Reproduction Notes
            </label>
            <textarea
              id="disclosure-description"
              rows={5}
              required
              value={description}
              onChange={(e) => {
                setDescription(e.target.value);
                setSealed(null);
              }}
              className="transition-impeccable mt-1.5 w-full rounded-md border border-[#D1D5DB] bg-[#F8F9FB] px-3 py-2 text-sm leading-relaxed text-[#0A0E17] focus:border-[#1D4ED8] focus:bg-white"
            />
          </div>

          <div className="flex flex-col gap-3 pt-1 sm:flex-row">
            <button
              type="submit"
              disabled={sealing}
              className="transition-impeccable inline-flex flex-1 items-center justify-center gap-2 rounded-md bg-[#1D4ED8] px-4 py-2.5 text-sm font-semibold text-white hover:bg-[#1E40AF] disabled:cursor-not-allowed disabled:opacity-50"
            >
              <LockIcon className="h-4 w-4" />
              <span>{sealing ? "Sealing & Signing..." : "Seal & Sign"}</span>
            </button>

            <button
              type="button"
              onClick={() => void handleSubmitToAgent()}
              disabled={!sealed || submitting}
              className="transition-impeccable inline-flex flex-1 items-center justify-center gap-2 rounded-md border border-[#047857] bg-[#047857] px-4 py-2.5 text-sm font-semibold text-white hover:bg-[#065F46] disabled:cursor-not-allowed disabled:border-[#E5E7EB] disabled:bg-[#F8F9FB] disabled:text-[#6B7280]"
            >
              <ShieldIcon className="h-4 w-4" />
              <span>
                {submitting ? "Verifying & Settling..." : "Submit to Agent"}
              </span>
            </button>
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] px-4 py-3 text-xs text-[#991B1B]"
            >
              {error}
            </div>
          )}
        </form>

        {/* Right: Live Cryptographic Preview & Triage Receipt */}
        <div className="space-y-6 lg:col-span-6">
          <section className="rounded-lg border border-[#E5E7EB] bg-[#F8F9FB] p-6">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="heading-balance text-base font-semibold tracking-[-0.02em] text-[#0A0E17]">
                Live Cryptographic Preview
              </h2>
              <StatusBadge tone={sealed ? "emerald" : "neutral"}>
                {sealed ? <CheckIcon className="h-3 w-3" /> : <LockIcon className="h-3 w-3" />}
                <span>
                  {sealed
                    ? "Sign-then-Encrypt Verified"
                    : "Awaiting Seal & Sign"}
                </span>
              </StatusBadge>
            </div>

            {!sealed ? (
              <p className="mt-4 text-xs leading-relaxed text-[#4B5563]">
                Run <strong className="font-semibold text-[#0A0E17]">Seal &amp; Sign</strong> to
                sign the canonical <code className="font-mono text-[#0A0E17]">claimDigest</code>{" "}
                with ML-DSA-87 and encapsulate the payload for the program&apos;s{" "}
                <code className="font-mono text-[#0A0E17]">ML-KEM-1024</code> public key. Zero
                plaintext leaves the sealed envelope.
              </p>
            ) : (
              <div className="mt-4 space-y-4">
                <dl className="divide-y divide-[#E5E7EB] border-y border-[#E5E7EB] text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                    <dt className="font-medium text-[#4B5563]">Scheme</dt>
                    <dd className="font-medium text-[#047857]">
                      ML-DSA-87 + ML-KEM-1024 (QoreSeal v1)
                    </dd>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                    <dt className="font-medium text-[#4B5563]">recipientKemKeyId</dt>
                    <dd className="font-mono text-[#0A0E17]">
                      {sealed.envelope.recipientKemKeyId}
                    </dd>
                  </div>
                  <div className="space-y-1 py-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <dt className="font-medium text-[#4B5563]">reportHash</dt>
                      <CopyButton value={sealed.reportHash} label="Copy" />
                    </div>
                    <dd className="break-all font-mono text-[11px] text-[#0A0E17]">
                      {sealed.reportHash}
                    </dd>
                  </div>
                  <div className="space-y-1 py-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <dt className="font-medium text-[#4B5563]">ciphertextHash</dt>
                      <CopyButton value={sealed.envelope.ciphertextHash} label="Copy" />
                    </div>
                    <dd className="break-all font-mono text-[11px] text-[#047857]">
                      {sealed.envelope.ciphertextHash}
                    </dd>
                  </div>
                  <div className="space-y-1 py-2.5">
                    <dt className="font-medium text-[#4B5563]">claimDigest</dt>
                    <dd className="break-all font-mono text-[11px] text-[#4B5563]">
                      {sealed.claimDigest}
                    </dd>
                  </div>
                </dl>

                <div>
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-[#0A0E17]">
                      ML-KEM-1024 Ciphertext Hex
                    </span>
                    <span className="tabular-nums text-[#4B5563]">
                      {ciphertextBytes} bytes
                    </span>
                  </div>
                  <pre className="mt-1.5 max-h-44 overflow-y-auto whitespace-pre-wrap break-all rounded-md border border-[#E5E7EB] bg-white p-3 font-mono text-[11px] leading-relaxed text-[#0A0E17]">
                    {sealed.envelope.ciphertextHex.slice(0, 680)}
                    {sealed.envelope.ciphertextHex.length > 680 ? "..." : ""}
                  </pre>
                </div>
              </div>
            )}
          </section>

          {receipt && (
            <section className="rounded-lg border border-[#E5E7EB] bg-white p-6">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <ReceiptStatusPill status={receipt.status} />
                {receipt.promptInjectionDetected && (
                  <StatusBadge tone="amber">
                    <AlertTriangleIcon className="h-3 w-3" />
                    <span>Prompt Injection Detected</span>
                  </StatusBadge>
                )}
              </div>

              <p className="mt-3 max-w-[70ch] text-sm leading-relaxed text-[#0A0E17]">
                {receipt.llmSummary}
              </p>

              <div className="mt-4 space-y-2 border-t border-[#E5E7EB] pt-3 text-xs">
                {receipt.payoutWei && (
                  <p className="tabular-nums text-[#4B5563]">
                    Payout:{" "}
                    <strong className="font-semibold text-[#047857]">
                      {formatQorFromWei(receipt.payoutWei)} QOR
                    </strong>
                  </p>
                )}
                {receipt.revertReason && (
                  <p className="break-words rounded border border-[#FECACA] bg-[#FEF2F2] px-3 py-2 font-mono text-[11px] text-[#991B1B]">
                    Reason: {receipt.revertReason}
                  </p>
                )}
                {receipt.txHash && (
                  <div>
                    <ExplorerLink
                      href={
                        receipt.explorerUrl || explorerTxLink(receipt.txHash, DIANA_EXPLORER_URL)
                      }
                      className="font-mono text-[11px]"
                    >
                      Diana Tx: {receipt.txHash}
                    </ExplorerLink>
                  </div>
                )}
              </div>
            </section>
          )}
        </div>
      </div>
    </div>
  );
}
