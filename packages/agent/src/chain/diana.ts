import {
  evmAccountFromPrivateKey,
  parseEvmWindow,
  qorechainTestnet,
  toQorAddress,
  type OpenEvmWindowParams,
} from "@qorechain/evm";
import { broadcastTx, simulateTx } from "@qorechain/qoresign/network";
import { pqSign } from "@qorechain/qoresign";
import { generateMlKemKeypair, type MlKeypair } from "@sealtriage/shared";
import {
  buildRegisterPqcKeyMsg,
  calculateFee,
  clearPqcStatusCache,
  DEFAULT_GAS_PRICE,
  deriveUnifiedAccount,
  EthNativeSigner,
  fetchPqcStatus,
  generateMnemonic,
  generatePqcRecoveryCode,
  isRegisteredPqcKey,
  openEvmWindowMsg,
  parseAuthenticators,
  parseSpendingRules,
  PqcKeyMismatchError,
  pqcStatusPublicKey,
  recommendedGasPriceUqor,
  RestClient,
  signProofOfPossession,
  unifiedAccountFromSeed,
  waitForTx,
  type EncodeObject,
  type EthBroadcaster,
  type UnifiedAccount,
} from "@qorechain/sdk";
import {
  bytesToHex,
  createPublicClient,
  createWalletClient,
  defineChain,
  getAddress,
  hexToBytes,
  http,
  type Chain,
  type Hex,
  type PublicClient,
  type WalletClient,
} from "viem";
import { mnemonicToAccount } from "viem/accounts";
import {
  CANONICAL_PQC_KEY_STATUS,
  CANONICAL_PQC_VERIFY,
  loadTestnetKeys,
  saveTestnetKeys,
  type AgentConfig,
  type StoredAccountKeyMaterial,
  type TestnetKeysFile,
} from "../config.js";

export const SCOPED_WINDOW_MAX_BLOCKS = 5000;
export const SCOPED_WINDOW_MAX_TXS = 25;
/** 3 QOR in base `uqor` units (1 QOR = 10^6 uqor). */
export const SCOPED_WINDOW_MAX_VALUE_UQOR = "3000000";

export const QORE_PQC_4TUPLE_ABI = [
  {
    type: "function",
    name: "pqcKeyStatus",
    stateMutability: "view",
    inputs: [{ name: "account", type: "address" }],
    outputs: [
      { name: "registered", type: "bool" },
      { name: "algorithmId", type: "uint8" },
      { name: "possessionProven", type: "bool" },
      { name: "pubkey", type: "bytes" },
    ],
  },
] as const;

export const SEAL_BOUNTY_VAULT_ABI = [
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
  {
    type: "function",
    name: "paidReports",
    stateMutability: "view",
    inputs: [{ name: "", type: "bytes32" }],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "paidFindings",
    stateMutability: "view",
    inputs: [{ name: "", type: "bytes32" }],
    outputs: [{ name: "", type: "bool" }],
  },
  { type: "function", name: "pause", stateMutability: "nonpayable", inputs: [], outputs: [] },
  {
    type: "function",
    name: "unpause",
    stateMutability: "nonpayable",
    inputs: [{ name: "mlDsaSig", type: "bytes" }],
    outputs: [],
  },
  {
    type: "function",
    name: "setTargetScope",
    stateMutability: "nonpayable",
    inputs: [
      { name: "target", type: "address" },
      { name: "allowed", type: "bool" },
      { name: "mlDsaSig", type: "bytes" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "updatePolicy",
    stateMutability: "nonpayable",
    inputs: [
      { name: "newAgent", type: "address" },
      { name: "newDailyCap", type: "uint256" },
      { name: "newTierCaps", type: "uint256[4]" },
      { name: "mlDsaSig", type: "bytes" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "disburseBounty",
    stateMutability: "payable",
    inputs: [
      { name: "reportHash", type: "bytes32" },
      { name: "ciphertextHash", type: "bytes32" },
      { name: "researcher", type: "address" },
      { name: "targetContract", type: "address" },
      { name: "vulnClass", type: "uint8" },
      { name: "severity", type: "uint8" },
      { name: "attestationHash", type: "bytes32" },
      { name: "researcherMlDsaSig", type: "bytes" },
    ],
    outputs: [],
  },
  { type: "error", name: "Unauthorized", inputs: [] },
  { type: "error", name: "VaultPaused", inputs: [] },
  { type: "error", name: "TargetOutOfScope", inputs: [] },
  { type: "error", name: "ReportAlreadyPaid", inputs: [] },
  { type: "error", name: "FindingAlreadyPaid", inputs: [] },
  { type: "error", name: "ExceedsTierCap", inputs: [] },
  { type: "error", name: "ExceedsDailyCap", inputs: [] },
  { type: "error", name: "ZeroPayout", inputs: [] },
  { type: "error", name: "OwnerPqcNotProven", inputs: [] },
  { type: "error", name: "ResearcherPqcNotProven", inputs: [] },
  { type: "error", name: "InvalidPqcSignature", inputs: [] },
  { type: "error", name: "TransferFailed", inputs: [] },
  { type: "error", name: "InvalidSeverity", inputs: [] },
] as const;

export interface EvmWindowStatus {
  address: string;
  found: boolean;
  live: boolean;
  openedHeight: string;
  expiryHeight: string;
  maxTxs: number;
  usedTxs: number;
  remainingTxs: number;
  maxValueUqor: string;
  usedValueUqor: string;
  remainingValueUqor: string;
  remainingBlocks: number;
  nativeOnly: boolean;
  allowedTargets: string[];
  error?: string;
}

export interface SpendingRuleItem {
  id: string;
  dailyLimitUqor: string;
  perTxLimitUqor: string;
  allowedDenoms: string[];
  enabled: boolean;
  allowedEvmCalls: string[];
  denomLimits: Array<{
    denom: string;
    perTxLimit: string;
    dailyLimit: string;
  }>;
}

export interface AuthenticatorStatusItem {
  scheme: string;
  pubkeyHex: string;
  permissions: string[];
  expiryUnix: string;
  label: string;
  revoked: boolean;
  hasSpendRule: boolean;
}

export interface SpendingRulesStatus {
  address: string;
  found: boolean;
  rules: SpendingRuleItem[];
  authenticatorRules: Array<{
    scheme: string;
    pubkeyHex: string;
    rule: SpendingRuleItem;
  }>;
  authenticators: AuthenticatorStatusItem[];
  error?: string;
}

export interface PqcKeyStatusOnChain {
  registered: boolean;
  algorithmId: number;
  possessionProven: boolean;
  pubkeyHex: `0x${string}`;
}

export interface ProgramTelemetry {
  vaultAddress: `0x${string}`;
  ownerAddress: `0x${string}`;
  triageAgentAddress: `0x${string}`;
  triageAgentQorAddress: string;
  agentBalanceWei: string;
  dailyCapWei: string;
  dailySpentWei: string;
  currentDay: string;
  paused: boolean;
  policyNonce: string;
  tierCapsWei: [string, string, string, string];
  receiptsCount: number;
  evmWindow: EvmWindowStatus;
  spendingRules: SpendingRulesStatus;
  ownerPqcStatus: PqcKeyStatusOnChain;
  agentPqcStatus: PqcKeyStatusOnChain;
  checkedAt: string;
}

export interface ScopedWindowParams extends OpenEvmWindowParams {
  sender: string;
  blocks: number;
  maxTxs: number;
  maxValue: string;
  nativeOnly: false;
  allowedTargets: [`0x${string}`];
}

export interface DianaClientOptions {
  cosmosRest: string;
  evmRpc: string;
  evmChainId?: number;
  pqcVerifyAddr?: `0x${string}`;
  pqcKeyStatusAddr?: `0x${string}`;
  fetchFn?: typeof fetch;
  publicClient?: PublicClient;
}

/**
 * Builds tightly-bounded EVM window parameters for the triage agent:
 * pinned to `allowedTargets = [vaultAddress]`, `maxTxs <= 25`, `maxValue <= 3 QOR`, `blocks <= 5000`.
 */
export function buildScopedWindowParams(
  vaultAddress: `0x${string}`,
  senderQorAddress: string = "",
): ScopedWindowParams {
  const checksummedVault = getAddress(vaultAddress);
  return {
    sender: senderQorAddress,
    blocks: SCOPED_WINDOW_MAX_BLOCKS,
    maxTxs: SCOPED_WINDOW_MAX_TXS,
    maxValue: SCOPED_WINDOW_MAX_VALUE_UQOR,
    nativeOnly: false,
    allowedTargets: [checksummedVault],
  };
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

export function buildDianaChain(
  evmRpc: string,
  evmChainId: number = qorechainTestnet.id,
): Chain {
  return defineChain({
    id: evmChainId,
    name: qorechainTestnet.name,
    nativeCurrency: qorechainTestnet.nativeCurrency,
    rpcUrls: {
      default: { http: [evmRpc] },
    },
    blockExplorers: qorechainTestnet.blockExplorers,
    testnet: true,
  });
}

export function createDianaPublicClient(
  evmRpc: string,
  evmChainId: number = qorechainTestnet.id,
): PublicClient {
  return createPublicClient({
    chain: buildDianaChain(evmRpc, evmChainId),
    transport: http(evmRpc),
  });
}

export function createDianaWalletClient(
  config: Pick<AgentConfig, "evmRpc" | "evmChainId">,
  privateKey: `0x${string}`,
): WalletClient {
  const account = evmAccountFromPrivateKey(privateKey);
  return createWalletClient({
    account,
    chain: buildDianaChain(config.evmRpc, config.evmChainId),
    transport: http(config.evmRpc),
  });
}

export class DianaClient {
  readonly restUrl: string;
  readonly evmRpc: string;
  readonly pqcVerifyAddr: `0x${string}`;
  readonly pqcKeyStatusAddr: `0x${string}`;
  readonly fetchFn: typeof fetch;
  readonly publicClient: PublicClient;

  constructor(opts: DianaClientOptions) {
    this.restUrl = opts.cosmosRest.replace(/\/+$/, "");
    this.evmRpc = opts.evmRpc.replace(/\/+$/, "");
    this.pqcVerifyAddr = opts.pqcVerifyAddr ?? CANONICAL_PQC_VERIFY;
    this.pqcKeyStatusAddr = opts.pqcKeyStatusAddr ?? CANONICAL_PQC_KEY_STATUS;
    this.fetchFn = opts.fetchFn ?? globalThis.fetch;
    this.publicClient =
      opts.publicClient ?? createDianaPublicClient(this.evmRpc, opts.evmChainId ?? qorechainTestnet.id);
  }

  static fromConfig(config: AgentConfig, fetchFn?: typeof fetch): DianaClient {
    return new DianaClient({
      cosmosRest: config.cosmosRest,
      evmRpc: config.evmRpc,
      evmChainId: config.evmChainId,
      fetchFn,
    });
  }

  async getEvmWindowStatus(qorAddress: string): Promise<EvmWindowStatus> {
    const normalizedAddr = qorAddress.startsWith("0x") ? toQorAddress(qorAddress) : qorAddress;
    const url = `${this.restUrl}/qorechain/pqc/v1/evm_window/${encodeURIComponent(normalizedAddr)}`;

    let res: Response;
    try {
      res = await this.fetchFn(url);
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

    const json = (await res.json()) as unknown;
    const parsed = parseEvmWindow(json);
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

  async getSpendingRules(qorAddress: string): Promise<SpendingRulesStatus> {
    const normalizedAddr = qorAddress.startsWith("0x") ? toQorAddress(qorAddress) : qorAddress;
    const rulesUrl = `${this.restUrl}/qorechain/abstractaccount/v1/accounts/${encodeURIComponent(normalizedAddr)}/spending_rules`;

    let rulesRes: Response;
    try {
      rulesRes = await this.fetchFn(rulesUrl);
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
      const authUrl = `${this.restUrl}/qorechain/abstractaccount/v1/accounts/${encodeURIComponent(normalizedAddr)}/authenticators`;
      const authRes = await this.fetchFn(authUrl);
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

  async getPqcKeyStatusOnChain(evmAddress: `0x${string}`): Promise<PqcKeyStatusOnChain> {
    const checksummed = getAddress(evmAddress);
    try {
      const [registered, algorithmId, possessionProven, pubkey] = await this.publicClient.readContract({
        address: this.pqcKeyStatusAddr,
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

  async getVaultTelemetry(
    vaultAddress: `0x${string}`,
    agentAddress: `0x${string}`,
    agentQorAddress: string,
  ): Promise<ProgramTelemetry> {
    const vault = getAddress(vaultAddress);
    const agent = getAddress(agentAddress);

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
      agentBalance,
      evmWindow,
      spendingRules,
      agentPqcStatus,
    ] = await Promise.all([
      this.publicClient.readContract({ address: vault, abi: SEAL_BOUNTY_VAULT_ABI, functionName: "owner" }),
      this.publicClient.readContract({ address: vault, abi: SEAL_BOUNTY_VAULT_ABI, functionName: "triageAgent" }),
      this.publicClient.readContract({ address: vault, abi: SEAL_BOUNTY_VAULT_ABI, functionName: "dailyCap" }),
      this.publicClient.readContract({ address: vault, abi: SEAL_BOUNTY_VAULT_ABI, functionName: "dailySpent" }),
      this.publicClient.readContract({ address: vault, abi: SEAL_BOUNTY_VAULT_ABI, functionName: "currentDay" }),
      this.publicClient.readContract({ address: vault, abi: SEAL_BOUNTY_VAULT_ABI, functionName: "paused" }),
      this.publicClient.readContract({ address: vault, abi: SEAL_BOUNTY_VAULT_ABI, functionName: "policyNonce" }),
      this.publicClient.readContract({ address: vault, abi: SEAL_BOUNTY_VAULT_ABI, functionName: "getTierCaps" }),
      this.publicClient.readContract({ address: vault, abi: SEAL_BOUNTY_VAULT_ABI, functionName: "getReceiptsCount" }),
      this.publicClient.getBalance({ address: agent }),
      this.getEvmWindowStatus(agentQorAddress),
      this.getSpendingRules(agentQorAddress),
      this.getPqcKeyStatusOnChain(agent),
    ]);

    const ownerChecksummed = getAddress(ownerAddress);
    const ownerPqcStatus = await this.getPqcKeyStatusOnChain(ownerChecksummed);

    return {
      vaultAddress: vault,
      ownerAddress: ownerChecksummed,
      triageAgentAddress: getAddress(onChainAgent),
      triageAgentQorAddress: agentQorAddress,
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
      evmWindow,
      spendingRules,
      ownerPqcStatus,
      agentPqcStatus,
      checkedAt: new Date().toISOString(),
    };
  }
}

export async function resolveUnifiedAccountFromInputs(input: {
  mnemonic?: string;
  privateKey?: `0x${string}`;
  saved?: StoredAccountKeyMaterial;
  recoveryCode?: string;
}): Promise<UnifiedAccount> {
  if (input.mnemonic) {
    return deriveUnifiedAccount(input.mnemonic);
  }
  if (input.privateKey) {
    const recoveryCode = input.recoveryCode ?? input.saved?.pqcRecoveryCode;
    if (!recoveryCode) {
      throw new Error(
        "Private-key-only account requires a recoveryCode (or stored pqcRecoveryCode in testnet-keys.json)",
      );
    }
    return unifiedAccountFromSeed(hexToBytes(input.privateKey), { recoveryCode });
  }
  if (input.saved?.mnemonic) {
    return deriveUnifiedAccount(input.saved.mnemonic);
  }
  if (input.saved?.privateKey && input.saved.pqcRecoveryCode) {
    return unifiedAccountFromSeed(hexToBytes(input.saved.privateKey), {
      recoveryCode: input.saved.pqcRecoveryCode,
    });
  }
  throw new Error("No mnemonic or private key available to reconstruct account");
}

export async function fetchAccountSequence(
  restUrl: string,
  qorAddress: string,
  fetchFn: typeof fetch = globalThis.fetch,
): Promise<{ accountNumber: bigint; sequence: bigint }> {
  const url = `${restUrl.replace(/\/+$/, "")}/cosmos/auth/v1beta1/accounts/${encodeURIComponent(qorAddress)}`;
  let lastErrorText = "";
  let lastStatus = 0;

  for (let attempt = 0; attempt < 3; attempt++) {
    const res = await fetchFn(url);
    if (res.ok) {
      const body = (await res.json()) as {
        account?: {
          account_number?: string;
          sequence?: string;
          base_account?: {
            account_number?: string;
            sequence?: string;
          };
        };
      };
      const base = body.account?.base_account ?? body.account;
      if (!base) {
        throw new Error(`Unexpected account auth response for ${qorAddress}`);
      }
      return {
        accountNumber: BigInt(base.account_number ?? "0"),
        sequence: BigInt(base.sequence ?? "0"),
      };
    }
    lastStatus = res.status;
    lastErrorText = await res.text().catch(() => "");
    if (res.status !== 404 && res.status < 500) {
      break;
    }
    await new Promise((resolve) => setTimeout(resolve, 1_000));
  }

  throw new Error(`Account auth query failed (${lastStatus}) for ${qorAddress}: ${lastErrorText}`);
}

export function createRestEthBroadcaster(
  restUrl: string,
  fetchFn: typeof fetch = globalThis.fetch,
): EthBroadcaster {
  const restClient = new RestClient(restUrl, { fetch: fetchFn });
  return {
    async broadcastTx(txBytes: Uint8Array) {
      const syncRes = await broadcastTx({ rest: restUrl, txBytes, fetch: fetchFn });
      if (syncRes.code !== 0) {
        return {
          transactionHash: syncRes.txhash,
          code: syncRes.code,
          codespace: syncRes.codespace,
          rawLog: syncRes.log,
        };
      }
      const included = await waitForTx(restClient, syncRes.txhash, {
        timeoutMs: 60_000,
        pollIntervalMs: 1_500,
      });
      return {
        transactionHash: included.txHash,
        code: included.code,
        height: included.height,
        gasUsed: included.gasUsed,
        gasWanted: included.gasWanted,
        rawLog: included.rawLog,
      };
    },
  };
}

export async function broadcastCosmosMessages(opts: {
  config: AgentConfig;
  account: UnifiedAccount;
  messages: readonly EncodeObject[];
  signMode?: "hybrid" | "classical";
  memo?: string;
  defaultGasLimit?: number;
  fetchFn?: typeof fetch;
}): Promise<{ transactionHash: string; height?: number }> {
  const { config, account, messages, signMode = "hybrid", memo = "", defaultGasLimit = 450_000 } = opts;
  const fetchFn = opts.fetchFn ?? globalThis.fetch;

  const { accountNumber, sequence } = await fetchAccountSequence(config.cosmosRest, account.cosmos, fetchFn);

  let gasPriceStr = DEFAULT_GAS_PRICE;
  try {
    const recPrice = await recommendedGasPriceUqor({ rest: config.cosmosRest, fetch: fetchFn });
    gasPriceStr = `${recPrice}uqor`;
  } catch {
    gasPriceStr = DEFAULT_GAS_PRICE;
  }

  const signer = new EthNativeSigner(account, {
    rest: config.cosmosRest,
    signMode,
    fetch: fetchFn,
  });

  let gasLimit = defaultGasLimit;
  try {
    const signBytesVersion =
      signMode === "hybrid" ? await signer.resolveSignBytesVersion(config.chainId) : undefined;
    const probeSigned = signer.sign({
      chainId: config.chainId,
      accountNumber,
      sequence,
      messages,
      fee: calculateFee(defaultGasLimit, gasPriceStr),
      memo,
      signBytesVersion,
    });
    const sim = await simulateTx({
      rest: config.cosmosRest,
      txBytes: probeSigned.txRawBytes,
      fetch: fetchFn,
    });
    gasLimit = Math.max(Number(sim.suggestedGasLimit), 220_000);
  } catch (err) {
    const msgText = err instanceof Error ? err.message : String(err);
    // The Cosmos REST simulate gateway throws an Any-resolution error for some custom Msg*Responses
    // (such as MsgOpenEVMWindowResponse); in that case fall back to defaultGasLimit.
    if (!/unable to resolve type URL|MarshalJSON|no concrete type|NETWORK_UNAVAILABLE/i.test(msgText)) {
      throw err;
    }
  }

  const fee = calculateFee(gasLimit, gasPriceStr);
  const broadcaster = createRestEthBroadcaster(config.cosmosRest, fetchFn);
  const result = await signer.signAndBroadcast(broadcaster, {
    chainId: config.chainId,
    accountNumber,
    sequence,
    messages,
    fee,
    memo,
  });
  return {
    transactionHash: result.transactionHash,
    height: result.height,
  };
}

export async function ensureAccountPqcRegistered(
  config: AgentConfig,
  account: UnifiedAccount,
): Promise<{ alreadyRegistered: boolean; txHash?: string }> {
  clearPqcStatusCache();
  const status = await fetchPqcStatus({ rest: config.cosmosRest, address: account.cosmos });
  if (status.registered) {
    const matches = isRegisteredPqcKey(status, account.pqc.publicKey);
    if (matches === false) {
      throw new PqcKeyMismatchError(
        account.cosmos,
        pqcStatusPublicKey(status) ?? new Uint8Array(0),
        account.pqc.publicKey,
      );
    }
    return { alreadyRegistered: true };
  }

  const proofOfPossession = signProofOfPossession({
    chainId: config.chainId,
    account: account.cosmos,
    keypair: account.pqc,
  });
  const registerMsg = buildRegisterPqcKeyMsg(account.cosmos, {
    pqcKeypair: account.pqc,
    ecdsaPubkey: hexToBytes(account.publicKey as Hex),
    keyType: "hybrid",
    proofOfPossession,
  });

  const res = await broadcastCosmosMessages({
    config,
    account,
    messages: [registerMsg],
    signMode: "classical",
    memo: "sealtriage:register-pqc",
    defaultGasLimit: 350_000,
  });

  return { alreadyRegistered: false, txHash: res.transactionHash };
}

export async function ensureOwnerEvmWindow(opts: {
  config: AgentConfig;
  ownerAccount: UnifiedAccount;
  requireDeployCapability: boolean;
  targetVault?: `0x${string}`;
}): Promise<{ opened: boolean; txHash?: string }> {
  const { config, ownerAccount, requireDeployCapability, targetVault } = opts;
  const diana = DianaClient.fromConfig(config);
  const current = await diana.getEvmWindowStatus(ownerAccount.cosmos);

  const targetMatches =
    !requireDeployCapability &&
    targetVault !== undefined &&
    (current.allowedTargets.length === 0 ||
      current.allowedTargets.some((t) => t.toLowerCase() === targetVault.toLowerCase()));

  const deployOk =
    requireDeployCapability && current.allowedTargets.length === 0 && !current.nativeOnly;

  if (
    current.live &&
    !current.nativeOnly &&
    current.remainingTxs >= (requireDeployCapability ? 3 : 1) &&
    current.remainingBlocks >= 15 &&
    BigInt(current.remainingValueUqor) >= 500_000n &&
    (deployOk || targetMatches || (!requireDeployCapability && !targetVault && current.allowedTargets.length === 0))
  ) {
    return { opened: false };
  }

  const allowedTargets =
    !requireDeployCapability && targetVault ? [getAddress(targetVault)] : [];

  const msg = openEvmWindowMsg({
    sender: ownerAccount.cosmos,
    blocks: 600,
    maxTxs: 10,
    maxValue: "5000000",
    nativeOnly: false,
    allowedTargets,
  });

  const res = await broadcastCosmosMessages({
    config,
    account: ownerAccount,
    messages: [msg],
    signMode: "hybrid",
    memo: "sealtriage:owner-evm-window",
    defaultGasLimit: 350_000,
  });

  return { opened: true, txHash: res.transactionHash };
}

export function signDigestWithMlDsa(secretKey: Uint8Array, digestHex: `0x${string}`): `0x${string}` {
  const sig = pqSign(secretKey, hexToBytes(digestHex));
  return bytesToHex(sig);
}

export interface ResolvedActorAccounts {
  owner: UnifiedAccount;
  agent: UnifiedAccount;
  researcher: UnifiedAccount;
  programKem: MlKeypair;
  recipientKemKeyId: string;
}

async function resolveSingleRole(opts: {
  role: "owner" | "agent" | "researcher";
  mnemonic?: string;
  privateKey?: `0x${string}`;
  saved?: StoredAccountKeyMaterial;
  generateIfMissing: boolean;
}): Promise<{ account: UnifiedAccount; stored: StoredAccountKeyMaterial; changed: boolean }> {
  const { role, mnemonic, privateKey, saved, generateIfMissing } = opts;
  if (mnemonic) {
    const account = await deriveUnifiedAccount(mnemonic);
    const stored: StoredAccountKeyMaterial = {
      mnemonic,
      cosmosAddress: account.cosmos,
      evmAddress: getAddress(account.evm),
    };
    const changed = !saved || saved.mnemonic !== mnemonic || saved.cosmosAddress !== account.cosmos;
    return { account, stored, changed };
  }

  if (privateKey) {
    const evmFromPriv = getAddress(evmAccountFromPrivateKey(privateKey).address);
    if (saved?.mnemonic) {
      const fromSavedMnemonic = await deriveUnifiedAccount(saved.mnemonic);
      if (getAddress(fromSavedMnemonic.evm).toLowerCase() === evmFromPriv.toLowerCase()) {
        return { account: fromSavedMnemonic, stored: saved, changed: false };
      }
    }
    const existingCode =
      saved?.pqcRecoveryCode && saved.evmAddress?.toLowerCase() === evmFromPriv.toLowerCase()
        ? saved.pqcRecoveryCode
        : undefined;
    const recoveryCode = existingCode ?? (generateIfMissing ? generatePqcRecoveryCode() : undefined);
    if (!recoveryCode) {
      throw new Error(
        `Account '${role}' only has PRIVATE_KEY set; run setup:diana first to initialize its recovery code.`,
      );
    }
    const account = unifiedAccountFromSeed(hexToBytes(privateKey), { recoveryCode });
    const stored: StoredAccountKeyMaterial = {
      privateKey,
      pqcRecoveryCode: recoveryCode,
      cosmosAddress: account.cosmos,
      evmAddress: getAddress(account.evm),
    };
    const changed =
      !saved ||
      saved.privateKey !== privateKey ||
      saved.pqcRecoveryCode !== recoveryCode ||
      saved.cosmosAddress !== account.cosmos;
    return { account, stored, changed };
  }

  if (saved) {
    const account = await resolveUnifiedAccountFromInputs({ saved });
    return { account, stored: saved, changed: false };
  }

  if (!generateIfMissing) {
    throw new Error(
      `Missing testnet key material for '${role}'. Run 'npm --workspace packages/agent run setup:diana' or set .env keys.`,
    );
  }

  const generatedMnemonic = generateMnemonic(256);
  const account = await deriveUnifiedAccount(generatedMnemonic);
  return {
    account,
    stored: {
      mnemonic: generatedMnemonic,
      cosmosAddress: account.cosmos,
      evmAddress: getAddress(account.evm),
    },
    changed: true,
  };
}

export async function resolveActorAccounts(
  config: AgentConfig,
  opts: { generateIfMissing?: boolean } = {},
): Promise<ResolvedActorAccounts> {
  const generateIfMissing = opts.generateIfMissing ?? false;
  const saved = loadTestnetKeys(config.testnetKeysPath);

  const [ownerRes, agentRes, researcherRes] = await Promise.all([
    resolveSingleRole({
      role: "owner",
      mnemonic: config.ownerMnemonic,
      privateKey: config.ownerPrivateKey,
      saved: saved?.owner,
      generateIfMissing,
    }),
    resolveSingleRole({
      role: "agent",
      mnemonic: config.agentMnemonic,
      privateKey: config.agentPrivateKey,
      saved: saved?.agent,
      generateIfMissing,
    }),
    resolveSingleRole({
      role: "researcher",
      mnemonic: config.researcherMnemonic,
      privateKey: config.researcherPrivateKey,
      saved: saved?.researcher,
      generateIfMissing,
    }),
  ]);

  let programKem: MlKeypair;
  let recipientKemKeyId = saved?.programKem?.keyId ?? "sealtriage-program-kem-1";
  let kemChanged = false;

  if (saved?.programKem?.publicKeyHex && saved.programKem.secretKeyHex) {
    programKem = {
      publicKey: hexToBytes(saved.programKem.publicKeyHex),
      secretKey: hexToBytes(saved.programKem.secretKeyHex),
    };
  } else if (generateIfMissing) {
    programKem = await generateMlKemKeypair();
    kemChanged = true;
  } else {
    throw new Error(
      "Missing program ML-KEM-1024 keypair. Run 'npm --workspace packages/agent run setup:diana' first.",
    );
  }

  if (!saved || ownerRes.changed || agentRes.changed || researcherRes.changed || kemChanged) {
    const nextKeys: TestnetKeysFile = {
      chainId: config.chainId,
      createdAt: saved?.createdAt ?? new Date().toISOString(),
      owner: ownerRes.stored,
      agent: agentRes.stored,
      researcher: researcherRes.stored,
      programKem: {
        keyId: recipientKemKeyId,
        publicKeyHex: bytesToHex(programKem.publicKey),
        secretKeyHex: bytesToHex(programKem.secretKey),
      },
    };
    saveTestnetKeys(nextKeys, config.testnetKeysPath);
  }

  return {
    owner: ownerRes.account,
    agent: agentRes.account,
    researcher: researcherRes.account,
    programKem,
    recipientKemKeyId,
  };
}

function deriveClassicalPrivateKeyFromMnemonic(mnemonic: string): `0x${string}` {
  const hdKey = mnemonicToAccount(mnemonic).getHdKey();
  if (!hdKey.privateKey) {
    throw new Error("Failed to derive classical secp256k1 private key from agent mnemonic");
  }
  return bytesToHex(hdKey.privateKey);
}

/**
 * Returns only the triage agent's delegated classical ECDSA private key for runtime use.
 * Derives `m/44'/60'/0'/0/0` when a mnemonic is configured without deriving or exposing `pqc`.
 */
export function resolveAgentClassicalPrivateKey(config: AgentConfig): `0x${string}` {
  if (config.agentPrivateKey) {
    return config.agentPrivateKey;
  }
  if (config.agentMnemonic) {
    return deriveClassicalPrivateKeyFromMnemonic(config.agentMnemonic);
  }
  const saved = loadTestnetKeys(config.testnetKeysPath);
  if (saved?.agent?.privateKey) {
    return saved.agent.privateKey;
  }
  if (saved?.agent?.mnemonic) {
    return deriveClassicalPrivateKeyFromMnemonic(saved.agent.mnemonic);
  }
  throw new Error(
    "Missing AGENT_PRIVATE_KEY, AGENT_MNEMONIC, or saved agent key. Run setup:diana or configure .env.",
  );
}
