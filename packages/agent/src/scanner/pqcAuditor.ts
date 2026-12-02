import {
  Severity,
  VulnerabilityClass,
  type AuditFinding,
  type PqcAuditResult,
} from "@sealtriage/shared";
import {
  decodeAbiParameters,
  decodeFunctionResult,
  encodeFunctionData,
  getAddress,
  hexToBytes,
  parseEther,
  toFunctionSelector,
  zeroAddress,
} from "viem";
import { QORE_PQC_4TUPLE_ABI, type DianaClient } from "../chain/diana.js";
import { QoreMcpClient } from "./mcpClient.js";

export const PQC_PRECOMPILE_LOOKAHEAD_OPCODES = 32;

const PQC_VERIFY_TARGET = 0x0a01n;
const PQC_KEY_STATUS_TARGET = 0x0a02n;
const SOLC_ASCII_BYTES = new Uint8Array([0x73, 0x6f, 0x6c, 0x63]); // "solc"

const OWNER_CANDIDATE_SELECTORS: ReadonlyArray<{
  label: string;
  selector: `0x${string}`;
}> = [
  { label: "owner()", selector: toFunctionSelector("owner()") },
  { label: "admin()", selector: toFunctionSelector("admin()") },
  { label: "getOwner()", selector: toFunctionSelector("getOwner()") },
  { label: "governance()", selector: toFunctionSelector("governance()") },
];

export const DEFAULT_AUDIT_TIER_CAPS_WEI: readonly [
  bigint,
  bigint,
  bigint,
  bigint,
] = [
  parseEther("0.1"),
  parseEther("0.3"),
  parseEther("0.7"),
  parseEther("1.0"),
];

function containsSubarray(haystack: Uint8Array, needle: Uint8Array): boolean {
  if (needle.length === 0 || haystack.length < needle.length) return false;
  outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

/**
 * Strips trailing Solidity CBOR metadata bytes when the final 2 big-endian bytes
 * encode a valid CBOR metadata length (`a2 64 69 70 66 73`, `a2 65 62 7a 7a 72`,
 * or a CBOR map containing `solc`) so metadata bytes are never walked as EVM opcodes.
 */
function stripSolidityMetadata(bytes: Uint8Array): Uint8Array {
  if (bytes.length < 4) return bytes;
  const metaLen = (bytes[bytes.length - 2] << 8) | bytes[bytes.length - 1];
  if (metaLen < 8 || metaLen + 2 > bytes.length) return bytes;

  const metaStart = bytes.length - 2 - metaLen;
  const metaSlice = bytes.subarray(metaStart, bytes.length - 2);
  const isIpfs =
    metaSlice.length >= 6 &&
    metaSlice[0] === 0xa2 &&
    metaSlice[1] === 0x64 &&
    metaSlice[2] === 0x69 &&
    metaSlice[3] === 0x70 &&
    metaSlice[4] === 0x66 &&
    metaSlice[5] === 0x73;
  const isBzzr =
    metaSlice.length >= 6 &&
    (metaSlice[0] === 0xa2 || metaSlice[0] === 0xa1) &&
    metaSlice[1] === 0x65 &&
    metaSlice[2] === 0x62 &&
    metaSlice[3] === 0x7a &&
    metaSlice[4] === 0x7a &&
    metaSlice[5] === 0x72;
  const hasSolcMarker =
    metaSlice.length >= 2 &&
    metaSlice[0] >= 0xa1 &&
    metaSlice[0] <= 0xbf &&
    containsSubarray(metaSlice, SOLC_ASCII_BYTES);

  if (isIpfs || isBzzr || hasSolcMarker) {
    return bytes.subarray(0, metaStart);
  }
  return bytes;
}

/**
 * Walks EVM runtime bytecode along valid opcode boundaries (skipping PUSH1..PUSH32
 * immediate payloads and trailing Solidity CBOR metadata) to detect real
 * STATICCALL (0xfa) or CALL (0xf1) invocations targeting 0x0A01 or 0x0A02.
 */
export function analyzeBytecodeForPqcPrecompiles(
  bytecodeHex: `0x${string}`,
): { hasPqcVerifyCall: boolean; hasPqcKeyStatusCall: boolean } {
  if (!bytecodeHex || bytecodeHex === "0x" || bytecodeHex.length <= 2) {
    return { hasPqcVerifyCall: false, hasPqcKeyStatusCall: false };
  }

  let rawBytes: Uint8Array;
  try {
    rawBytes = hexToBytes(bytecodeHex);
  } catch {
    return { hasPqcVerifyCall: false, hasPqcKeyStatusCall: false };
  }

  if (rawBytes.length === 0) {
    return { hasPqcVerifyCall: false, hasPqcKeyStatusCall: false };
  }

  const code = stripSolidityMetadata(rawBytes);
  let hasPqcVerifyCall = false;
  let hasPqcKeyStatusCall = false;
  let lastVerifyPushOp = -1000;
  let lastKeyStatusPushOp = -1000;
  let opIndex = 0;

  for (let pc = 0; pc < code.length; pc++) {
    const op = code[pc];
    if (op >= 0x60 && op <= 0x7f) {
      const pushLen = op - 0x5f;
      if (pc + 1 + pushLen <= code.length) {
        let val = 0n;
        for (let i = 1; i <= pushLen; i++) {
          val = (val << 8n) | BigInt(code[pc + i]);
        }
        const nextOp =
          pc + 1 + pushLen < code.length ? code[pc + 1 + pushLen] : -1;
        // solc 0.8.24 compiles `addr == 0x0A02` as `PUSH2 0x0a01; NOT; ADD; ...`
        // (two's-complement negation of 0x0A02). Ignore PUSH values immediately consumed by NOT.
        if (nextOp !== 0x19) {
          if (val === PQC_VERIFY_TARGET) {
            lastVerifyPushOp = opIndex;
          } else if (val === PQC_KEY_STATUS_TARGET) {
            lastKeyStatusPushOp = opIndex;
          }
        }
      }
      pc += pushLen;
    } else if (op === 0xfa || op === 0xf1) {
      if (opIndex - lastVerifyPushOp <= PQC_PRECOMPILE_LOOKAHEAD_OPCODES) {
        hasPqcVerifyCall = true;
      }
      if (opIndex - lastKeyStatusPushOp <= PQC_PRECOMPILE_LOOKAHEAD_OPCODES) {
        hasPqcKeyStatusCall = true;
      }
    } else if (
      op === 0x00 ||
      op === 0xf3 ||
      op === 0xfd ||
      op === 0xfe ||
      op === 0xff
    ) {
      lastVerifyPushOp = -1000;
      lastKeyStatusPushOp = -1000;
    }
    opIndex++;
  }

  return { hasPqcVerifyCall, hasPqcKeyStatusCall };
}

function tryDecodeAddressResult(data: `0x${string}` | null): `0x${string}` | undefined {
  if (!data || data.length < 66) return undefined;
  try {
    const [decoded] = decodeAbiParameters([{ type: "address" }], data);
    const checksummed = getAddress(decoded);
    if (checksummed.toLowerCase() === zeroAddress) {
      return undefined;
    }
    return checksummed;
  } catch {
    return undefined;
  }
}

export interface PqcAuditorOptions {
  tierCapsWei?: readonly [bigint, bigint, bigint, bigint];
}

export class PqcAuditor {
  readonly dianaClient: DianaClient;
  readonly mcpClient: QoreMcpClient;
  readonly tierCapsWei: readonly [bigint, bigint, bigint, bigint];

  constructor(
    dianaClient: DianaClient,
    mcpClient?: QoreMcpClient,
    opts?: PqcAuditorOptions,
  ) {
    this.dianaClient = dianaClient;
    this.mcpClient = mcpClient ?? new QoreMcpClient({ dianaClient });
    this.tierCapsWei = opts?.tierCapsWei ?? DEFAULT_AUDIT_TIER_CAPS_WEI;
  }

  private async detectContractOwner(
    target: `0x${string}`,
  ): Promise<{ owner?: `0x${string}`; usedFallback: boolean }> {
    let usedFallback = false;
    for (const candidate of OWNER_CANDIDATE_SELECTORS) {
      const res = await this.mcpClient.callReadOnlyWithSource(
        target,
        candidate.selector,
      );
      if (res.source === "rpc-fallback") {
        usedFallback = true;
      }
      const addr = tryDecodeAddressResult(res.data);
      if (addr) {
        return { owner: addr, usedFallback };
      }
    }
    return { owner: undefined, usedFallback };
  }

  async auditContract(targetContract: `0x${string}`): Promise<PqcAuditResult> {
    const normalizedTarget = getAddress(targetContract);
    const { bytecode, source: bytecodeSource } =
      await this.mcpClient.getContractBytecode(normalizedTarget);

    let usedFallback = bytecodeSource === "rpc-fallback";
    const cleanHex = bytecode.startsWith("0x") ? bytecode.slice(2) : bytecode;
    const bytecodeBytes = Math.floor(cleanHex.length / 2);
    const isContract = bytecodeBytes > 0;

    if (!isContract) {
      return {
        targetContract: normalizedTarget,
        isContract: false,
        bytecodeBytes: 0,
        hasPqcVerifyCall: false,
        hasPqcKeyStatusCall: false,
        findings: [],
        riskScore: 0,
        maxAllowedSeverity: null,
        recommendedPayoutWei: "0",
        telemetrySource: usedFallback ? "rpc-fallback" : "mcp",
        checkedAt: new Date().toISOString(),
      };
    }

    const { hasPqcVerifyCall, hasPqcKeyStatusCall } =
      analyzeBytecodeForPqcPrecompiles(bytecode);

    const findings: AuditFinding[] = [];
    let riskScore = 0;

    if (!hasPqcVerifyCall) {
      riskScore += 55;
      findings.push({
        vulnClass: VulnerabilityClass.MISSING_PQC_PRECOMPILE,
        severity: Severity.High,
        title: "Missing on-chain ML-DSA-87 precompile guard (0x0A01)",
        description:
          "Contract runtime bytecode does not invoke the QoreChain Diana pqcVerify precompile (0x0A01) via STATICCALL/CALL, leaving privileged state transitions reliant on classical ECDSA authorization.",
        evidence: `bytecodeBytes=${bytecodeBytes}, hasPqcVerifyCall=${hasPqcVerifyCall}, hasPqcKeyStatusCall=${hasPqcKeyStatusCall}`,
      });
    }

    const ownerProbe = await this.detectContractOwner(normalizedTarget);
    if (ownerProbe.usedFallback) {
      usedFallback = true;
    }
    const detectedOwner = ownerProbe.owner;

    let ownerPqcRegistered: boolean | undefined;
    let ownerPqcPossessionProven: boolean | undefined;
    let ownerWindowExposed: boolean | undefined;

    if (detectedOwner) {
      const pqcCallData = encodeFunctionData({
        abi: QORE_PQC_4TUPLE_ABI,
        functionName: "pqcKeyStatus",
        args: [detectedOwner],
      });

      const [precompileCall, pqStatusRes] = await Promise.all([
        this.mcpClient.callReadOnlyWithSource(
          this.dianaClient.pqcKeyStatusAddr,
          pqcCallData,
        ),
        this.mcpClient.getPqStatus(detectedOwner),
      ]);

      if (
        precompileCall.source === "rpc-fallback" ||
        pqStatusRes.source === "rpc-fallback"
      ) {
        usedFallback = true;
      }

      let resolvedKeyStatus = pqStatusRes.keyStatus;
      if (precompileCall.data) {
        try {
          const [registered, algorithmId, pubkey, possessionProven] =
            decodeFunctionResult({
              abi: QORE_PQC_4TUPLE_ABI,
              functionName: "pqcKeyStatus",
              data: precompileCall.data,
            });
          resolvedKeyStatus = {
            registered: Boolean(registered),
            algorithmId: Number(algorithmId),
            possessionProven: Boolean(possessionProven),
            pubkeyHex: pubkey as `0x${string}`,
          };
        } catch {
          resolvedKeyStatus =
            await this.dianaClient.getPqcKeyStatusOnChain(detectedOwner);
        }
      } else if (precompileCall.source === "rpc-fallback") {
        resolvedKeyStatus =
          await this.dianaClient.getPqcKeyStatusOnChain(detectedOwner);
      }

      ownerPqcRegistered = resolvedKeyStatus.registered;
      ownerPqcPossessionProven = resolvedKeyStatus.possessionProven;

      if (!ownerPqcRegistered || !ownerPqcPossessionProven) {
        riskScore += 30;
        findings.push({
          vulnClass: VulnerabilityClass.UNREGISTERED_ADMIN_PQC_KEY,
          severity: Severity.Medium,
          title: "Contract owner lacks proven ML-DSA-87 key on 0x0A02",
          description:
            "Detected admin/owner account either has no registered ML-DSA-87 key or has not completed proof-of-possession on precompile 0x0A02.",
          evidence: `detectedOwner=${detectedOwner}, registered=${ownerPqcRegistered}, possessionProven=${ownerPqcPossessionProven}`,
        });
      }

      const win = pqStatusRes.evmWindow;
      ownerWindowExposed =
        win.found &&
        win.live &&
        (win.allowedTargets.length === 0 || win.allowedTargets.includes("*"));

      if (ownerWindowExposed) {
        riskScore += 25;
        findings.push({
          vulnClass: VulnerabilityClass.OVERBROAD_EVM_WINDOW,
          severity: Severity.Medium,
          title: "Detected owner has an overbroad live EVM window",
          description:
            "Detected admin/owner account has a live EVM authorization window with an unrestricted target allowlist (empty allowedTargets), exposing classical ECDSA execution across arbitrary contracts.",
          evidence: `detectedOwner=${detectedOwner}, remainingBlocks=${win.remainingBlocks}, remainingTxs=${win.remainingTxs}, allowedTargets=${JSON.stringify(win.allowedTargets)}`,
        });
      }
    }

    const clampedRiskScore = Math.min(100, riskScore);
    let maxAllowedSeverity: Severity | null = null;
    if (findings.length > 0) {
      if (clampedRiskScore >= 80) {
        maxAllowedSeverity = Severity.Critical;
      } else if (clampedRiskScore >= 50) {
        maxAllowedSeverity = Severity.High;
      } else if (clampedRiskScore >= 20) {
        maxAllowedSeverity = Severity.Medium;
      } else {
        maxAllowedSeverity = Severity.Low;
      }
    }

    const recommendedPayoutWei =
      maxAllowedSeverity !== null
        ? this.tierCapsWei[maxAllowedSeverity].toString()
        : "0";

    return {
      targetContract: normalizedTarget,
      isContract: true,
      bytecodeBytes,
      hasPqcVerifyCall,
      hasPqcKeyStatusCall,
      ...(detectedOwner !== undefined ? { detectedOwner } : {}),
      ...(ownerPqcRegistered !== undefined ? { ownerPqcRegistered } : {}),
      ...(ownerPqcPossessionProven !== undefined
        ? { ownerPqcPossessionProven }
        : {}),
      ...(ownerWindowExposed !== undefined ? { ownerWindowExposed } : {}),
      findings,
      riskScore: clampedRiskScore,
      maxAllowedSeverity,
      recommendedPayoutWei,
      telemetrySource: usedFallback ? "rpc-fallback" : "mcp",
      checkedAt: new Date().toISOString(),
    };
  }
}
