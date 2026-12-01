import { mldsa87, mlkem1024 } from "@qorechain/pqc";
import { pqSign, pqVerify } from "@qorechain/qoresign";
import {
  ML_KEM_1024_PUBLIC_KEY_LENGTH,
  ML_KEM_1024_SECRET_KEY_LENGTH,
  SEED_LENGTH,
  X25519_KEY_LENGTH,
  open,
  seal,
  validateMlkemPublicKey,
  type SealKeyPair,
} from "@qorechain/qoreseal";
import { bytesToHex, hexToBytes, isAddress } from "viem";
import { computeCiphertextHash, computeClaimDigest, computeReportHash } from "./digests.js";
import { VulnerabilityClass, type SealedEnvelope, type VulnerabilityReport } from "./types.js";

export const QORESEAL_REPORT_PURPOSE = "sealtriage-report-v1";

// FIPS 203 ML-KEM-1024 decapsulation key layout: dk_PKE (4 * 384 = 1536) || ek_PKE (1568) || H(ek) (32) || z (32).
const MLKEM_1024_DK_PKE_OFFSET = 1536;

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });
const HEX_BYTES_RE = /^0x(?:[0-9a-fA-F]{2})+$/;
const VALID_VULN_CLASSES = new Set<number>([
  VulnerabilityClass.MISSING_PQC_PRECOMPILE,
  VulnerabilityClass.UNREGISTERED_ADMIN_PQC_KEY,
  VulnerabilityClass.OVERBROAD_EVM_WINDOW,
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertValidSealedPayload(value: unknown): asserts value is SealedReportPayload {
  if (!isPlainObject(value)) {
    throw new Error("Malformed sealed report payload: expected JSON object");
  }
  const { report, researcherMlDsaSigHex } = value;
  if (typeof researcherMlDsaSigHex !== "string" || !HEX_BYTES_RE.test(researcherMlDsaSigHex)) {
    throw new Error("Malformed sealed report payload: invalid researcherMlDsaSigHex");
  }
  if (!isPlainObject(report)) {
    throw new Error("Malformed sealed report payload: missing report object");
  }
  if (report.version !== "1") {
    throw new Error("Malformed sealed report payload: unsupported report version");
  }
  if (typeof report.targetContract !== "string" || !isAddress(report.targetContract)) {
    throw new Error("Malformed sealed report payload: invalid targetContract");
  }
  if (typeof report.vulnClass !== "number" || !VALID_VULN_CLASSES.has(report.vulnClass)) {
    throw new Error("Malformed sealed report payload: invalid vulnClass");
  }
  for (const field of [
    "title",
    "description",
    "expectedPqcCheck",
    "researcherQorAddress",
    "nonce",
  ] as const) {
    if (typeof report[field] !== "string") {
      throw new Error(`Malformed sealed report payload: invalid ${field}`);
    }
  }
  if (typeof report.researcherAddress !== "string" || !isAddress(report.researcherAddress)) {
    throw new Error("Malformed sealed report payload: invalid researcherAddress");
  }
  if (typeof report.timestamp !== "number" || !Number.isFinite(report.timestamp)) {
    throw new Error("Malformed sealed report payload: invalid timestamp");
  }
}

export interface MlKeypair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export interface SealAndSignReportParams {
  report: VulnerabilityReport;
  chainId: bigint;
  vaultAddress: `0x${string}`;
  researcherMlDsaSecretKey: Uint8Array;
  programKemPublicKey: Uint8Array;
  recipientKemKeyId: string;
}

export interface SealAndSignReportResult {
  envelope: SealedEnvelope;
  reportHash: `0x${string}`;
  claimDigest: `0x${string}`;
}

export interface UnsealAndVerifyReportParams {
  envelope: SealedEnvelope;
  chainId: bigint;
  vaultAddress: `0x${string}`;
  programKemSecretKey: Uint8Array;
  expectedResearcherMlDsaPubkey: Uint8Array;
}

export interface UnsealAndVerifyReportResult {
  report: VulnerabilityReport;
  researcherMlDsaSig: Uint8Array;
  reportHash: `0x${string}`;
  claimDigest: `0x${string}`;
  signatureValid: boolean;
}

interface SealedReportPayload {
  report: VulnerabilityReport;
  researcherMlDsaSigHex: `0x${string}`;
}

function buildReportAad(vaultAddress: `0x${string}`, recipientKemKeyId: string): Uint8Array {
  return utf8Encoder.encode(`${vaultAddress.toLowerCase()}|${recipientKemKeyId}`);
}

/** Generates a FIPS-204 ML-DSA-87 keypair via `@qorechain/pqc`. */
export async function generateMlDsaKeypair(seed?: Uint8Array): Promise<MlKeypair> {
  return mldsa87.keygen(seed);
}

/** Generates a FIPS-203 ML-KEM-1024 keypair via `@qorechain/pqc`. */
export async function generateMlKemKeypair(seed?: Uint8Array): Promise<MlKeypair> {
  return mlkem1024.keygen(seed);
}

/**
 * Sign-then-Encrypt: signs the domain-separated `claimDigest` (which excludes `ciphertextHash`)
 * with the researcher's ML-DSA-87 key via `@qorechain/qoresign`, then seals `{ report, signature }`
 * to the program's ML-KEM-1024 public key via `@qorechain/qoreseal`.
 */
export async function sealAndSignReport(
  params: SealAndSignReportParams,
): Promise<SealAndSignReportResult> {
  if (!params.recipientKemKeyId) {
    throw new Error("recipientKemKeyId must be a non-empty string");
  }
  validateMlkemPublicKey(params.programKemPublicKey);

  const reportHash = computeReportHash(params.report);
  const claimDigest = computeClaimDigest({
    chainId: params.chainId,
    vaultAddress: params.vaultAddress,
    reportHash,
    researcher: params.report.researcherAddress,
    targetContract: params.report.targetContract,
    vulnClass: params.report.vulnClass,
  });

  const researcherMlDsaSig = pqSign(params.researcherMlDsaSecretKey, hexToBytes(claimDigest));
  const payload: SealedReportPayload = {
    report: params.report,
    researcherMlDsaSigHex: bytesToHex(researcherMlDsaSig),
  };
  const plaintext = utf8Encoder.encode(JSON.stringify(payload));

  const sealedBytes = seal({
    chainId: params.chainId.toString(),
    purpose: QORESEAL_REPORT_PURPOSE,
    mode: "mlkem",
    recipients: [{ mlkemPublicKey: params.programKemPublicKey }],
    plaintext,
    aad: buildReportAad(params.vaultAddress, params.recipientKemKeyId),
  });

  const ciphertextHex = bytesToHex(sealedBytes);
  const ciphertextHash = computeCiphertextHash(ciphertextHex);

  return {
    envelope: {
      version: "1",
      ciphertextHex,
      ciphertextHash,
      recipientKemKeyId: params.recipientKemKeyId,
    },
    reportHash,
    claimDigest,
  };
}

/**
 * Verifies envelope commitment, decrypts QoreSeal ML-KEM-1024 ciphertext, and verifies the
 * researcher's embedded ML-DSA-87 signature against `expectedResearcherMlDsaPubkey`.
 */
export async function unsealAndVerifyReport(
  params: UnsealAndVerifyReportParams,
): Promise<UnsealAndVerifyReportResult> {
  const { envelope } = params;
  if (envelope.version !== "1") {
    throw new Error(`Unsupported envelope version: ${String(envelope.version)}`);
  }
  if (typeof envelope.ciphertextHex !== "string" || !HEX_BYTES_RE.test(envelope.ciphertextHex)) {
    throw new Error("Malformed SealedEnvelope ciphertextHex");
  }
  if (computeCiphertextHash(envelope.ciphertextHex) !== envelope.ciphertextHash) {
    throw new Error("SealedEnvelope ciphertextHash mismatch");
  }
  if (
    !(params.programKemSecretKey instanceof Uint8Array) ||
    params.programKemSecretKey.length !== ML_KEM_1024_SECRET_KEY_LENGTH
  ) {
    throw new Error(
      `programKemSecretKey must be ${ML_KEM_1024_SECRET_KEY_LENGTH} bytes`,
    );
  }

  // QoreSeal's `open()` requires a `SealKeyPair` even for `mode: "mlkem"`; extract embedded `ek_PKE`.
  const mlkemPublicKey = params.programKemSecretKey.subarray(
    MLKEM_1024_DK_PKE_OFFSET,
    MLKEM_1024_DK_PKE_OFFSET + ML_KEM_1024_PUBLIC_KEY_LENGTH,
  );
  const keys: SealKeyPair = {
    seed: new Uint8Array(SEED_LENGTH),
    mlkemPublicKey,
    mlkemSecretKey: params.programKemSecretKey,
    x25519PublicKey: new Uint8Array(X25519_KEY_LENGTH),
    x25519SecretKey: new Uint8Array(X25519_KEY_LENGTH),
  };

  const plaintext = open({
    chainId: params.chainId.toString(),
    purpose: QORESEAL_REPORT_PURPOSE,
    envelope: hexToBytes(envelope.ciphertextHex),
    keys,
    aad: buildReportAad(params.vaultAddress, envelope.recipientKemKeyId),
  });

  let parsed: unknown;
  try {
    parsed = JSON.parse(utf8Decoder.decode(plaintext));
  } catch {
    throw new Error("Malformed sealed report payload: invalid JSON");
  }
  assertValidSealedPayload(parsed);

  const researcherMlDsaSig = hexToBytes(parsed.researcherMlDsaSigHex);
  const reportHash = computeReportHash(parsed.report);
  const claimDigest = computeClaimDigest({
    chainId: params.chainId,
    vaultAddress: params.vaultAddress,
    reportHash,
    researcher: parsed.report.researcherAddress,
    targetContract: parsed.report.targetContract,
    vulnClass: parsed.report.vulnClass,
  });

  const signatureValid = pqVerify(
    params.expectedResearcherMlDsaPubkey,
    hexToBytes(claimDigest),
    researcherMlDsaSig,
  );

  return {
    report: parsed.report,
    researcherMlDsaSig,
    reportHash,
    claimDigest,
    signatureValid,
  };
}
