import {
  parseEvmWindow,
  qorechainTestnet,
  toQorAddress,
} from "@qorechain/evm";
import { parseAuthenticators, parseSpendingRules } from "@qorechain/sdk";
import type {
  AuditFinding,
  PqcAuditResult,
  Severity,
} from "@sealtriage/shared";
import {
  createPublicClient,
  decodeAbiParameters,
  defineChain,
  getAddress,
  hexToBytes,
  http,
  parseEther,
  toFunctionSelector,
  zeroAddress,
} from "viem";
import type {
  AuthenticatorStatusItem,
  EvmWindowStatus,
  PqcKeyStatusOnChain,
  ProgramStatusResponse,
  SpendingRuleItem,
  SpendingRulesStatus,
} from "@/lib/api";

export const DIANA_CHAIN_ID = "qorechain-diana";
export const DIANA_EVM_CHAIN_ID = 9800;
export const DIANA_EVM_RPC = "https://evm-testnet.qore.host";
export const DIANA_COSMOS_REST = "https://api-testnet.qore.host";
export const DIANA_EXPLORER_URL = "https://explore.qore.network";

export const DIANA_PUBLIC_ADDRESSES = {
  vaultAddress: "0x18Ef95D716Ed9e29f87122e567931c3140AA9AED" as `0x${string}`,
  demoTargetAddress: "0xFb503CdFadb209dE02ffCf8F19B28ec5331b83Cb" as `0x${string}`,
  ownerAddress: "0x1d166d3e4DF3c8610e108d943B5B7Aee1DC5ef18" as `0x${string}`,
  ownerQorAddress: "qor1r5tx60jd70yxzrss3k2rkkm6acwutmccjy7xsx",
  agentAddress: "0x1D457f13cCfc34a457c62199BB3f2c0361c4f716" as `0x${string}`,
  agentQorAddress: "qor1r4zh7y7vls62g47xyxvmk0evqdsufackcphuxg",
  researcherAddress: "0xff25d652efac7e889eCB2F035587A87d00ad52dA" as `0x${string}`,
  researcherQorAddress: "qor1lujav5h043lg38kt9up4tpag05q265k6f3jp57",
  pqcVerifyAddr: "0x0000000000000000000000000000000000000a01" as `0x${string}`,
  pqcKeyStatusAddr: "0x0000000000000000000000000000000000000a02" as `0x${string}`,
  recipientKemKeyId: "sealtriage-program-kem-1",
  programKemPublicKeyHex:
    "0x785776a69b2c22ecac7492588d6a2fc5d261c80946b4235a1eda6cf54383d08c04d13a78cd6060f8f928b0b66b71b9646964a2ba763064115166b0bd4e535391a55ccc46ae2e960fae9286d7f19b014115a0096012430643457dc6864f6ac724409aa6c7d91556069ff6477f6cca5a60583399cbc998f07c55c1824202a50b529061079359fb4cf48378fef42e10703fcc57c4ae9532a89c37c3820ca8831543a01ee22a5ca0907a16e25263420534101a71e1928073ce879ac296334afffb9d6d162ca4289af0e6beabd65c5d2540b1cb6e873a6ced028a63e35c53b6b861880662839a97c632929a26583484ede1139ccc6fafdc5b1cfb5193398f0922618e762eb951b5d962101b9519e8d38e27544232698bd9955f904a24ff3a67b52b6c56068a4230c5bb906869dc858772b8e81b71cd4a8197d745c7bb876ba93ceb3b5013155b313a93c772bbf508b6488858811c20aee91d086c46d339ae841571b14118d9970192e7ab9284974862238775a0830942db1b7be9e94d90608f57644c1834789e4a476445bbda6a3723ac1f8a5842b707a985f29013d41df4a2b4f55684b4e93d80a715b726443a644c8d33c1f5e46aaa686b20d8b02744ca6bda9250a9402ee67ccfe9c99e26c0b70845e5d59b49a17e67e016da25ba1ad84716d2280e7481d3577e912318e1e349c74c2b345c1708f81476f89504b90b8ee11ee7c08d6853253fca6d90f4baf649bf63d96805ca651e062b56425860e567e711036a4712fa3327483b3008c04850765fa13a48000862b1d2c37860974ea43935666d7f8b4ed03561e5ab0c7c234b4cf311585375fcb34c9f688ec944a638661d8acbb333172c7a91a05b500c14088aefe91188a249da01a9fc0b23cfbc22415663d266901e26438238c9571391641630a9a6620d18818bb82e5dd4c73c6c8050db7a85d9aabb337faf78cefe977cef6138b6685827f363fe83327b585d8b60a7d9a89f277ac3061799eae82f103807f3c13090389ea04951fd56a5601900b865aaa1bb3ed787bbdff9bf75a97f313c50d2c61b685502d8a98fa04a0225558fb63864aa03cdf22c6f02d980d59129d6627439b623fceb1da246afaf7b15195482f1835c6d38012e885e3127b92b692eb7eb19994520173115bd0c259d6a705732249456b931f8701d781abf6286474b376103936c9247f7894c6ac6365d26357778c297768c22e14dbde4ac5ee229a8b068d2236e6a4901cab700e99cb512c09a9e7a29698617d3f2a86713258d3c65e19208f92c914f595c2ea553a37cb243e45f73335b204a585d49c31a389ef12981fd39cbd7a21b442a08f3ca361f1566c6a78442c0b638dcc46f76024d0996edd421bf04067951ad40603a12616b041a41fb49498405b62824878fe45142a46fe4426f64c163444c810b76777beb5ab2f7ac1b91b55e6c18439277f55a70ae672dfa588713177ec682038a242d591a75ac2b23bc38c76342c81b7697d399a2653b78bbab0b2303b7489304a7e08423524756c301378908211465288a5cb9a03f3615b7254a2751e998a18908f225118991b3f589a2ee35483fca7e18e05ad5398db5c98282a50f635a36af01bef6a0427ec891d51b33fde734f818b5157b7429c7ae76f100b13a248d2126e06c9ea196a87e499fa8d90b06a504170bc3e06cbf36c5177d5c53b04b604f99358d99bc0956a0b66b3cf0ebcb347c1bffb56eb2d091b20843e0b38bf55ab9ffd39583e248f02ca6a15ab45b4c96cce48089697896f7563ef62eda004b848a7c9997a7f95b29ed31a788b3c42cd2a8e39a968f022f4e15837714c505792470919f599b23d6f17d1f914b68754edcb32f83184c83d99c828089b14123b9eb7fda596d2a06d08423686ddbae3ef2c63e0ba5874c1789356443d025717b2ae7c719e31330d742a73524015c73452a2bc70a7b0b17966144e1951a6bba1a01b09a47b60502949f415156e45d91278b4ada7b05c06d8f1a9597e02daf1cc54479b6c73c8827e920dd738070d85cb19a178759b2130abfa47065007708d897419e26378892cc614407e453796f4b30097638500aba3b348a87b1c36a5acf4e4ca95d5998ec6737cdc19658a9745f3900f34a320c70028cd8bc666c858f8ab75e058db8620ea8b7326fca2eae042ef49d4ad93b187f782712af5ed31e827e1a9299e710247a88db017d282e" as `0x${string}`,
} as const;

export const QORE_PQC_4TUPLE_ABI = [
  {
    type: "function",
    name: "pqcKeyStatus",
    stateMutability: "view",
    inputs: [{ name: "account", type: "address" }],
    outputs: [
      { name: "registered", type: "bool" },
      { name: "algorithmId", type: "uint8" },
      { name: "pubkey", type: "bytes" },
      { name: "possessionProven", type: "bool" },
    ],
  },
] as const;

export const SEAL_BOUNTY_VAULT_READ_ABI = [
  { type: "function", name: "owner", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "address" }] },
  { type: "function", name: "triageAgent", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "address" }] },
  { type: "function", name: "dailyCap", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "uint256" }] },
  { type: "function", name: "dailySpent", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "uint256" }] },
  { type: "function", name: "currentDay", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "uint256" }] },
  { type: "function", name: "paused", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "bool" }] },
  { type: "function", name: "policyNonce", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "uint256" }] },
  { type: "function", name: "getTierCaps", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "uint256[4]" }] },
  { type: "function", name: "getReceiptsCount", stateMutability: "view", inputs: [], outputs: [{ name: "", type: "uint256" }] },
  {
    type: "function",
    name: "inScopeTargets",
    stateMutability: "view",
    inputs: [{ name: "", type: "address" }],
    outputs: [{ name: "", type: "bool" }],
  },
] as const;

const dianaChain = defineChain({
  id: DIANA_EVM_CHAIN_ID,
  name: qorechainTestnet.name,
  nativeCurrency: qorechainTestnet.nativeCurrency,
  rpcUrls: {
    default: { http: [DIANA_EVM_RPC] },
  },
  blockExplorers: qorechainTestnet.blockExplorers,
  testnet: true,
});

export function getDianaPublicClient() {
  return createPublicClient({
    chain: dianaChain,
    transport: http(DIANA_EVM_RPC),
  });
}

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

export const DEFAULT_AUDIT_TIER_CAPS_WEI: readonly [bigint, bigint, bigint, bigint] = [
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

export function stripSolidityMetadata(bytes: Uint8Array): Uint8Array {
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

function emptyEvmWindowStatus(address: string, error?: string): EvmWindowStatus {
  return {
    address,
    found: false,
    live: false,
    openedHeight: "0",
    expiryHeight: "0",
    maxTxs: 0,
    usedTxs: 0,
    remainingTxs: 0,
    maxValueUqor: "0",
    usedValueUqor: "0",
    remainingValueUqor: "0",
    remainingBlocks: 0,
    nativeOnly: false,
    allowedTargets: [],
    ...(error ? { error } : {}),
  };
}

function emptySpendingRulesStatus(address: string, error?: string): SpendingRulesStatus {
  return {
    address,
    found: false,
    rules: [],
    authenticatorRules: [],
    authenticators: [],
    ...(error ? { error } : {}),
  };
}

function mapRuleView(rule: {
  id: string;
  dailyLimit: bigint;
  perTxLimit: bigint;
  allowedDenoms: string[];
  enabled: boolean;
  allowedEvmCalls: string[];
  denomLimits: Array<{ denom: string; perTxLimit: string; dailyLimit: string }>;
}): SpendingRuleItem {
  return {
    id: rule.id,
    dailyLimitUqor: rule.dailyLimit.toString(),
    perTxLimitUqor: rule.perTxLimit.toString(),
    allowedDenoms: [...rule.allowedDenoms],
    enabled: rule.enabled,
    allowedEvmCalls: [...rule.allowedEvmCalls],
    denomLimits: rule.denomLimits.map((d) => ({
      denom: d.denom,
      perTxLimit: d.perTxLimit,
      dailyLimit: d.dailyLimit,
    })),
  };
}

export async function getEvmWindowStatus(qorOrEvmAddress: string): Promise<EvmWindowStatus> {
  const normalizedAddr = qorOrEvmAddress.startsWith("0x")
    ? toQorAddress(qorOrEvmAddress)
    : qorOrEvmAddress;
  const url = `${DIANA_COSMOS_REST}/qorechain/pqc/v1/evm_window/${encodeURIComponent(normalizedAddr)}`;

  let res: Response;
  try {
    res = await fetch(url, { cache: "no-store" });
  } catch (err) {
    return emptyEvmWindowStatus(
      normalizedAddr,
      err instanceof Error ? err.message : String(err),
    );
  }

  if (res.status === 404) {
    return emptyEvmWindowStatus(normalizedAddr);
  }
  if (!res.ok) {
    return emptyEvmWindowStatus(normalizedAddr, `HTTP ${res.status} from ${url}`);
  }

  const parsed = parseEvmWindow(await res.json());
  if (!parsed.found) {
    return emptyEvmWindowStatus(normalizedAddr);
  }

  return {
    address: normalizedAddr,
    found: parsed.found,
    live: parsed.live,
    openedHeight: parsed.openedHeight.toString(),
    expiryHeight: parsed.expiryHeight.toString(),
    maxTxs: Number(parsed.maxTxs),
    usedTxs: Number(parsed.usedTxs),
    remainingTxs: Number(parsed.remainingTxs),
    maxValueUqor: parsed.maxValue.toString(),
    usedValueUqor: parsed.usedValue.toString(),
    remainingValueUqor: parsed.remainingValue.toString(),
    remainingBlocks: Number(parsed.remainingBlocks),
    nativeOnly: parsed.nativeOnly,
    allowedTargets: [...parsed.allowedTargets],
  };
}

export async function getSpendingRules(qorOrEvmAddress: string): Promise<SpendingRulesStatus> {
  const normalizedAddr = qorOrEvmAddress.startsWith("0x")
    ? toQorAddress(qorOrEvmAddress)
    : qorOrEvmAddress;
  const rulesUrl = `${DIANA_COSMOS_REST}/qorechain/abstractaccount/v1/accounts/${encodeURIComponent(normalizedAddr)}/spending_rules`;

  let rulesRes: Response;
  try {
    rulesRes = await fetch(rulesUrl, { cache: "no-store" });
  } catch (err) {
    return emptySpendingRulesStatus(
      normalizedAddr,
      err instanceof Error ? err.message : String(err),
    );
  }

  if (rulesRes.status === 404) {
    return emptySpendingRulesStatus(normalizedAddr);
  }
  if (!rulesRes.ok) {
    return emptySpendingRulesStatus(normalizedAddr, `HTTP ${rulesRes.status} from ${rulesUrl}`);
  }

  const parsedRules = parseSpendingRules(await rulesRes.json());

  let authenticators: AuthenticatorStatusItem[] = [];
  try {
    const authUrl = `${DIANA_COSMOS_REST}/qorechain/abstractaccount/v1/accounts/${encodeURIComponent(normalizedAddr)}/authenticators`;
    const authRes = await fetch(authUrl, { cache: "no-store" });
    if (authRes.ok) {
      const parsedAuth = parseAuthenticators(await authRes.json());
      authenticators = parsedAuth.map((item) => ({
        scheme: item.scheme,
        pubkeyHex: item.pubkeyHex,
        permissions: [...item.permissions],
        expiryUnix: item.expiryUnix.toString(),
        label: item.label,
        revoked: item.revoked,
        hasSpendRule: item.hasSpendRule,
      }));
    }
  } catch {
    // Ignore optional authenticator list failure when spending_rules succeeded
  }

  const rules = parsedRules.rules.map(mapRuleView);
  const authenticatorRules = parsedRules.authenticatorRules.map((entry) => ({
    scheme: entry.scheme,
    pubkeyHex: entry.pubkeyHex,
    rule: mapRuleView(entry.rule),
  }));

  return {
    address: normalizedAddr,
    found: rules.length > 0 || authenticatorRules.length > 0 || authenticators.length > 0,
    rules,
    authenticatorRules,
    authenticators,
  };
}

export async function getPqcKeyStatusOnChain(
  evmAddress: `0x${string}`,
): Promise<PqcKeyStatusOnChain> {
  const client = getDianaPublicClient();
  const checksummed = getAddress(evmAddress);
  try {
    const [registered, algorithmId, pubkey, possessionProven] = await client.readContract({
      address: DIANA_PUBLIC_ADDRESSES.pqcKeyStatusAddr,
      abi: QORE_PQC_4TUPLE_ABI,
      functionName: "pqcKeyStatus",
      args: [checksummed],
    });
    return {
      registered: Boolean(registered),
      algorithmId: Number(algorithmId),
      possessionProven: Boolean(possessionProven),
      pubkeyHex: pubkey as `0x${string}`,
    };
  } catch {
    return {
      registered: false,
      algorithmId: 0,
      possessionProven: false,
      pubkeyHex: "0x",
    };
  }
}

export async function fetchLiveProgramStatus(): Promise<ProgramStatusResponse & { demoTargetInScope: boolean }> {
  const client = getDianaPublicClient();
  const vault = getAddress(DIANA_PUBLIC_ADDRESSES.vaultAddress);
  const agent = getAddress(DIANA_PUBLIC_ADDRESSES.agentAddress);
  const demoTarget = getAddress(DIANA_PUBLIC_ADDRESSES.demoTargetAddress);

  const [
    ownerAddress,
    onChainAgent,
    dailyCap,
    dailySpent,
    currentDay,
    paused,
    policyNonce,
    tierCaps,
    receiptsCount,
    demoTargetInScope,
    agentBalance,
    evmWindow,
    spendingRules,
    agentPqcStatus,
  ] = await Promise.all([
    client.readContract({ address: vault, abi: SEAL_BOUNTY_VAULT_READ_ABI, functionName: "owner" }),
    client.readContract({ address: vault, abi: SEAL_BOUNTY_VAULT_READ_ABI, functionName: "triageAgent" }),
    client.readContract({ address: vault, abi: SEAL_BOUNTY_VAULT_READ_ABI, functionName: "dailyCap" }),
    client.readContract({ address: vault, abi: SEAL_BOUNTY_VAULT_READ_ABI, functionName: "dailySpent" }),
    client.readContract({ address: vault, abi: SEAL_BOUNTY_VAULT_READ_ABI, functionName: "currentDay" }),
    client.readContract({ address: vault, abi: SEAL_BOUNTY_VAULT_READ_ABI, functionName: "paused" }),
    client.readContract({ address: vault, abi: SEAL_BOUNTY_VAULT_READ_ABI, functionName: "policyNonce" }),
    client.readContract({ address: vault, abi: SEAL_BOUNTY_VAULT_READ_ABI, functionName: "getTierCaps" }),
    client.readContract({ address: vault, abi: SEAL_BOUNTY_VAULT_READ_ABI, functionName: "getReceiptsCount" }),
    client.readContract({
      address: vault,
      abi: SEAL_BOUNTY_VAULT_READ_ABI,
      functionName: "inScopeTargets",
      args: [demoTarget],
    }),
    client.getBalance({ address: agent }),
    getEvmWindowStatus(DIANA_PUBLIC_ADDRESSES.agentQorAddress),
    getSpendingRules(DIANA_PUBLIC_ADDRESSES.agentQorAddress),
    getPqcKeyStatusOnChain(agent),
  ]);

  const ownerChecksummed = getAddress(ownerAddress);
  const ownerPqcStatus = await getPqcKeyStatusOnChain(ownerChecksummed);

  return {
    vaultAddress: vault,
    ownerAddress: ownerChecksummed,
    triageAgentAddress: getAddress(onChainAgent),
    triageAgentQorAddress: DIANA_PUBLIC_ADDRESSES.agentQorAddress,
    agentBalanceWei: agentBalance.toString(),
    dailyCapWei: dailyCap.toString(),
    dailySpentWei: dailySpent.toString(),
    currentDay: currentDay.toString(),
    paused: Boolean(paused),
    policyNonce: policyNonce.toString(),
    tierCapsWei: [
      tierCaps[0].toString(),
      tierCaps[1].toString(),
      tierCaps[2].toString(),
      tierCaps[3].toString(),
    ],
    receiptsCount: Number(receiptsCount),
    demoTargetInScope: Boolean(demoTargetInScope),
    evmWindow,
    spendingRules,
    ownerPqcStatus,
    agentPqcStatus,
    checkedAt: new Date().toISOString(),
    chainId: DIANA_CHAIN_ID,
    evmChainId: DIANA_EVM_CHAIN_ID,
    explorerUrl: DIANA_EXPLORER_URL,
    demoTargetAddress: demoTarget,
    ownerQorAddress: DIANA_PUBLIC_ADDRESSES.ownerQorAddress,
    researcherAddress: getAddress(DIANA_PUBLIC_ADDRESSES.researcherAddress),
    researcherQorAddress: DIANA_PUBLIC_ADDRESSES.researcherQorAddress,
    programKemPublicKeyHex: DIANA_PUBLIC_ADDRESSES.programKemPublicKeyHex,
    recipientKemKeyId: DIANA_PUBLIC_ADDRESSES.recipientKemKeyId,
  };
}

function tryDecodeAddressResult(data: `0x${string}` | undefined): `0x${string}` | undefined {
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

async function detectContractOwner(target: `0x${string}`): Promise<`0x${string}` | undefined> {
  const client = getDianaPublicClient();
  for (const candidate of OWNER_CANDIDATE_SELECTORS) {
    try {
      const res = await client.call({ to: target, data: candidate.selector });
      const addr = tryDecodeAddressResult(res.data);
      if (addr) {
        return addr;
      }
    } catch {
      // Probe next candidate selector
    }
  }
  return undefined;
}

export async function auditDianaContractReadOnly(
  targetContract: `0x${string}`,
): Promise<PqcAuditResult> {
  const client = getDianaPublicClient();
  const normalizedTarget = getAddress(targetContract);
  const bytecode = ((await client.getCode({ address: normalizedTarget })) ?? "0x") as `0x${string}`;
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
      telemetrySource: "rpc-fallback",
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
      vulnClass: 0,
      severity: 2,
      title: "Missing on-chain ML-DSA-87 precompile guard (0x0A01)",
      description:
        "Contract runtime bytecode does not invoke the QoreChain Diana pqcVerify precompile (0x0A01) via STATICCALL/CALL, leaving privileged state transitions reliant on classical ECDSA authorization.",
      evidence: `bytecodeBytes=${bytecodeBytes}, hasPqcVerifyCall=${hasPqcVerifyCall}, hasPqcKeyStatusCall=${hasPqcKeyStatusCall}`,
    });
  }

  const detectedOwner = await detectContractOwner(normalizedTarget);

  let ownerPqcRegistered: boolean | undefined;
  let ownerPqcPossessionProven: boolean | undefined;
  let ownerWindowExposed: boolean | undefined;

  if (detectedOwner) {
    const [resolvedKeyStatus, win] = await Promise.all([
      getPqcKeyStatusOnChain(detectedOwner),
      getEvmWindowStatus(detectedOwner),
    ]);

    ownerPqcRegistered = resolvedKeyStatus.registered;
    ownerPqcPossessionProven = resolvedKeyStatus.possessionProven;

    if (!ownerPqcRegistered || !ownerPqcPossessionProven) {
      riskScore += 30;
      findings.push({
        vulnClass: 1,
        severity: 1,
        title: "Contract owner lacks proven ML-DSA-87 key on 0x0A02",
        description:
          "Detected admin/owner account either has no registered ML-DSA-87 key or has not completed proof-of-possession on precompile 0x0A02.",
        evidence: `detectedOwner=${detectedOwner}, registered=${ownerPqcRegistered}, possessionProven=${ownerPqcPossessionProven}`,
      });
    }

    ownerWindowExposed =
      win.found &&
      win.live &&
      (win.allowedTargets.length === 0 || win.allowedTargets.includes("*"));

    if (ownerWindowExposed) {
      riskScore += 25;
      findings.push({
        vulnClass: 2,
        severity: 1,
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
      maxAllowedSeverity = 3;
    } else if (clampedRiskScore >= 50) {
      maxAllowedSeverity = 2;
    } else if (clampedRiskScore >= 20) {
      maxAllowedSeverity = 1;
    } else {
      maxAllowedSeverity = 0;
    }
  }

  let tierCapsWei = DEFAULT_AUDIT_TIER_CAPS_WEI;
  try {
    const onChainTierCaps = await client.readContract({
      address: getAddress(DIANA_PUBLIC_ADDRESSES.vaultAddress),
      abi: SEAL_BOUNTY_VAULT_READ_ABI,
      functionName: "getTierCaps",
    });
    tierCapsWei = [
      onChainTierCaps[0],
      onChainTierCaps[1],
      onChainTierCaps[2],
      onChainTierCaps[3],
    ];
  } catch {
    // Fall back to default tier caps if vault query fails
  }

  const recommendedPayoutWei =
    maxAllowedSeverity !== null
      ? tierCapsWei[maxAllowedSeverity].toString()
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
    telemetrySource: "rpc-fallback",
    checkedAt: new Date().toISOString(),
  };
}
