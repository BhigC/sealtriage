import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { weiToUqorCeil } from "@qorechain/evm/window";
import { computeScopeDigest } from "@sealtriage/shared";
import {
  KEM_ALGORITHM_ML_KEM_1024,
  RestClient,
  explorerAddressUrl,
  explorerTxUrl,
  fetchKemKey,
  linkAuthenticatorMsgs,
  msg,
  openEvmWindowMsg,
  signAuthenticatorLinkEip191,
  type UnifiedAccount,
} from "@qorechain/sdk";
import { bytesToHex, formatEther, getAddress, parseEther } from "viem";
import {
  CANONICAL_PQC_KEY_STATUS,
  CANONICAL_PQC_VERIFY,
  loadArtifact,
  loadConfig,
  loadDeployment,
  saveDeployment,
  type AgentConfig,
  type DeploymentManifest,
  type DeploymentTxHashes,
} from "../config.js";
import {
  DianaClient,
  SEAL_BOUNTY_VAULT_ABI,
  broadcastCosmosMessages,
  buildScopedWindowParams,
  createDianaWalletClient,
  ensureAccountPqcRegistered,
  ensureOwnerEvmWindow,
  resolveActorAccounts,
  signDigestWithMlDsa,
} from "./diana.js";

const DEFAULT_DAILY_CAP_WEI = parseEther("2.0");
const DEFAULT_TIER_CAPS_WEI: readonly [bigint, bigint, bigint, bigint] = [
  parseEther("0.1"),
  parseEther("0.3"),
  parseEther("0.7"),
  parseEther("1.0"),
];
const TARGET_AGENT_RESERVE_WEI = parseEther("2.5");
const MIN_AGENT_RESERVE_WEI = parseEther("2.0");
const MIN_OWNER_GAS_WEI = parseEther("0.5");
const TARGET_RESEARCHER_GAS_WEI = parseEther("0.2");
const MIN_RESEARCHER_GAS_WEI = parseEther("0.05");

export interface SetupPolicyResult {
  status: "READY" | "NEEDS_FUNDING";
  manifest?: DeploymentManifest;
  unfundedAccounts?: Array<{ role: string; cosmosAddress: string; evmAddress: string; balanceQor: string }>;
}

export interface SetupPolicyDeps {
  diana?: DianaClient;
  resolveActors?: typeof resolveActorAccounts;
  ensurePqc?: typeof ensureAccountPqcRegistered;
  broadcastCosmos?: typeof broadcastCosmosMessages;
  ensureOwnerWindow?: typeof ensureOwnerEvmWindow;
  createWallet?: typeof createDianaWalletClient;
  fetchKem?: typeof fetchKemKey;
  getAaConfig?: (restUrl: string) => Promise<{ config?: { default_session_ttl?: string } }>;
}

export interface FundingPlan {
  agentTopUpWei: bigint;
  researcherTopUpWei: bigint;
  requiredOwnerWei: bigint;
  needsFunding: boolean;
}

export function computeSetupFundingPlan(balances: {
  ownerBalance: bigint;
  agentBalance: bigint;
  researcherBalance: bigint;
}): FundingPlan {
  const agentTopUpWei =
    balances.agentBalance < MIN_AGENT_RESERVE_WEI
      ? TARGET_AGENT_RESERVE_WEI - balances.agentBalance
      : 0n;
  const researcherTopUpWei =
    balances.researcherBalance < MIN_RESEARCHER_GAS_WEI
      ? TARGET_RESEARCHER_GAS_WEI - balances.researcherBalance
      : 0n;
  const requiredOwnerWei = MIN_OWNER_GAS_WEI + agentTopUpWei + researcherTopUpWei;
  return {
    agentTopUpWei,
    researcherTopUpWei,
    requiredOwnerWei,
    needsFunding: balances.ownerBalance < requiredOwnerWei,
  };
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

function printFaucetInstructions(
  unfunded: Array<{ role: string; cosmosAddress: string; evmAddress: string; balanceQor: string }>,
): void {
  console.log("\n=== Diana Testnet Faucet Funding Required ===");
  console.log("Fund the following Diana testnet accounts at https://dashboard.qorechain.io/faucet");
  for (const item of unfunded) {
    console.log(
      `  - ${item.role}: cosmos=${item.cosmosAddress} | evm=${item.evmAddress} | balance=${item.balanceQor} QOR`,
    );
  }
  console.log("Re-run `npm --workspace packages/agent run setup:diana` after funding.\n");
}

async function deployContractViaOwner(opts: {
  config: AgentConfig;
  owner: UnifiedAccount;
  contractName: "SealBountyVault" | "VulnerableDemoVault";
  args?: readonly unknown[];
  value?: bigint;
  diana: DianaClient;
  ensureOwnerWindowFn: typeof ensureOwnerEvmWindow;
  createWalletFn: typeof createDianaWalletClient;
}): Promise<{ address: `0x${string}`; txHash: `0x${string}` }> {
  const {
    config,
    owner,
    contractName,
    args = [],
    value = 0n,
    diana,
    ensureOwnerWindowFn,
    createWalletFn,
  } = opts;
  await ensureOwnerWindowFn({ config, ownerAccount: owner, requireDeployCapability: true });

  const artifact = loadArtifact(contractName, config.artifactsDir);
  const wallet = createWalletFn(config, owner.privateKey as `0x${string}`);
  const nonce = await diana.publicClient.getTransactionCount({ address: owner.evm as `0x${string}` });

  const txHash = await wallet.deployContract({
    abi: artifact.abi,
    bytecode: artifact.bytecode,
    args: [...args],
    account: wallet.account!,
    chain: wallet.chain,
    nonce,
    ...(value > 0n ? { value } : {}),
  });

  const receipt = await diana.publicClient.waitForTransactionReceipt({ hash: txHash });
  if (receipt.status !== "success" || !receipt.contractAddress) {
    throw new Error(`${contractName} deployment failed (tx ${txHash})`);
  }
  return { address: getAddress(receipt.contractAddress), txHash };
}

export async function setupDianaPolicy(
  config: AgentConfig = loadConfig(),
  deps: SetupPolicyDeps = {},
): Promise<SetupPolicyResult> {
  const diana = deps.diana ?? DianaClient.fromConfig(config);
  const resolveActorsFn = deps.resolveActors ?? resolveActorAccounts;
  const ensurePqcFn = deps.ensurePqc ?? ensureAccountPqcRegistered;
  const broadcastCosmosFn = deps.broadcastCosmos ?? broadcastCosmosMessages;
  const ensureOwnerWindowFn = deps.ensureOwnerWindow ?? ensureOwnerEvmWindow;
  const createWalletFn = deps.createWallet ?? createDianaWalletClient;
  const fetchKemFn = deps.fetchKem ?? fetchKemKey;
  const getAaConfigFn =
    deps.getAaConfig ?? ((restUrl: string) => new RestClient(restUrl).getAbstractAccountConfig());

  const actors = await resolveActorsFn(config, { generateIfMissing: true });
  const { owner, agent, researcher, programKem, recipientKemKeyId } = actors;

  const ownerEvm = getAddress(owner.evm);
  const agentEvm = getAddress(agent.evm);
  const researcherEvm = getAddress(researcher.evm);

  const [ownerBalance, agentBalance, researcherBalance] = await Promise.all([
    diana.publicClient.getBalance({ address: ownerEvm }),
    diana.publicClient.getBalance({ address: agentEvm }),
    diana.publicClient.getBalance({ address: researcherEvm }),
  ]);

  const fundingPlan = computeSetupFundingPlan({
    ownerBalance,
    agentBalance,
    researcherBalance,
  });

  if (fundingPlan.needsFunding) {
    const unfunded: Array<{ role: string; cosmosAddress: string; evmAddress: string; balanceQor: string }> = [
      {
        role: "owner",
        cosmosAddress: owner.cosmos,
        evmAddress: ownerEvm,
        balanceQor: `${formatEther(ownerBalance)} (needs >= ${formatEther(fundingPlan.requiredOwnerWei)})`,
      },
    ];
    if (fundingPlan.agentTopUpWei > 0n) {
      unfunded.push({
        role: "triageAgent",
        cosmosAddress: agent.cosmos,
        evmAddress: agentEvm,
        balanceQor: formatEther(agentBalance),
      });
    }
    if (fundingPlan.researcherTopUpWei > 0n) {
      unfunded.push({
        role: "researcher",
        cosmosAddress: researcher.cosmos,
        evmAddress: researcherEvm,
        balanceQor: formatEther(researcherBalance),
      });
    }
    printFaucetInstructions(unfunded);
    return { status: "NEEDS_FUNDING", unfundedAccounts: unfunded };
  }

  const txHashes: DeploymentTxHashes = {};

  // 1. Register Owner PQC key first so Owner can fund agent/researcher if needed.
  const ownerPqc = await ensurePqcFn(config, owner);
  if (ownerPqc.txHash) txHashes.ownerPqcReg = ownerPqc.txHash;

  // Top up researcher / agent reserves from Owner if below configured thresholds.
  if (fundingPlan.researcherTopUpWei > 0n) {
    const topUpUqor = weiToUqorCeil(fundingPlan.researcherTopUpWei);
    const topUpRes = await broadcastCosmosFn({
      config,
      account: owner,
      messages: [
        msg.bank.send({
          fromAddress: owner.cosmos,
          toAddress: researcher.cosmos,
          amount: [{ denom: "uqor", amount: topUpUqor.toString() }],
        }),
      ],
      signMode: "hybrid",
      memo: "sealtriage:fund-researcher-gas",
      defaultGasLimit: 250_000,
    });
    console.log(`Funded researcher gas: ${topUpRes.transactionHash}`);
  }

  if (fundingPlan.agentTopUpWei > 0n) {
    const deficitUqor = weiToUqorCeil(fundingPlan.agentTopUpWei);
    const fundRes = await broadcastCosmosFn({
      config,
      account: owner,
      messages: [
        msg.bank.send({
          fromAddress: owner.cosmos,
          toAddress: agent.cosmos,
          amount: [{ denom: "uqor", amount: deficitUqor.toString() }],
        }),
      ],
      signMode: "hybrid",
      memo: "sealtriage:fund-agent-reserve",
      defaultGasLimit: 250_000,
    });
    txHashes.agentFunding = fundRes.transactionHash;
  }

  // 2. Register PQC ML-DSA-87 keys with Proof of Possession for triageAgent & researcher.
  const agentPqc = await ensurePqcFn(config, agent);
  if (agentPqc.txHash) txHashes.agentPqcReg = agentPqc.txHash;

  const researcherPqc = await ensurePqcFn(config, researcher);
  if (researcherPqc.txHash) txHashes.researcherPqcReg = researcherPqc.txHash;

  // 3. Register Program ML-KEM-1024 QoreSeal encryption key on Owner's x/pqc registry.
  const existingKem = await fetchKemFn({ rest: config.cosmosRest, address: owner.cosmos }).catch(() => ({
    found: false,
    key: undefined,
  }));
  if (!existingKem.found || !existingKem.key || !bytesEqual(existingKem.key.publicKey, programKem.publicKey)) {
    const kemRes = await broadcastCosmosFn({
      config,
      account: owner,
      messages: [
        msg.pqc.registerKemKey({
          sender: owner.cosmos,
          algorithmId: KEM_ALGORITHM_ML_KEM_1024,
          publicKey: programKem.publicKey,
        }),
      ],
      signMode: "hybrid",
      memo: "sealtriage:register-kem-key",
      defaultGasLimit: 350_000,
    });
    txHashes.kemKeyReg = kemRes.transactionHash;
  }

  // 4. Deploy SealBountyVault (hardcoded canonical 0x0A01/0x0A02) and VulnerableDemoVault if absent.
  const existingManifest = loadDeployment(config.deploymentPath);
  const candidateVault = config.vaultAddressOverride ?? existingManifest?.vaultAddress;
  let vaultAddress: `0x${string}` | undefined;

  if (candidateVault) {
    const code = await diana.publicClient.getCode({ address: candidateVault });
    if (code && code !== "0x") {
      vaultAddress = getAddress(candidateVault);
    }
  }

  if (!vaultAddress) {
    const deployedVault = await deployContractViaOwner({
      config,
      owner,
      contractName: "SealBountyVault",
      args: [
        ownerEvm,
        agentEvm,
        DEFAULT_DAILY_CAP_WEI,
        [...DEFAULT_TIER_CAPS_WEI],
        CANONICAL_PQC_VERIFY,
        CANONICAL_PQC_KEY_STATUS,
      ],
      diana,
      ensureOwnerWindowFn,
      createWalletFn,
    });
    vaultAddress = deployedVault.address;
    txHashes.vaultDeploy = deployedVault.txHash;
  }

  const candidateDemo = config.demoTargetAddressOverride ?? existingManifest?.demoTargetAddress;
  let demoTargetAddress: `0x${string}` | undefined;

  if (candidateDemo) {
    const code = await diana.publicClient.getCode({ address: candidateDemo });
    if (code && code !== "0x") {
      demoTargetAddress = getAddress(candidateDemo);
    }
  }

  if (!demoTargetAddress) {
    const deployedDemo = await deployContractViaOwner({
      config,
      owner,
      contractName: "VulnerableDemoVault",
      value: parseEther("0.01"),
      diana,
      ensureOwnerWindowFn,
      createWalletFn,
    });
    demoTargetAddress = deployedDemo.address;
    txHashes.demoTargetDeploy = deployedDemo.txHash;
  }

  // 5. Scope VulnerableDemoVault in SealBountyVault using Owner's ML-DSA-87 signature.
  const alreadyScoped = await diana.publicClient.readContract({
    address: vaultAddress,
    abi: SEAL_BOUNTY_VAULT_ABI,
    functionName: "inScopeTargets",
    args: [demoTargetAddress],
  });

  if (!alreadyScoped) {
    await ensureOwnerWindowFn({
      config,
      ownerAccount: owner,
      requireDeployCapability: false,
      targetVault: vaultAddress,
    });
    const policyNonce = await diana.publicClient.readContract({
      address: vaultAddress,
      abi: SEAL_BOUNTY_VAULT_ABI,
      functionName: "policyNonce",
    });
    const scopeDigest = computeScopeDigest({
      chainId: BigInt(config.evmChainId),
      vaultAddress,
      target: demoTargetAddress,
      allowed: true,
      nonce: policyNonce,
    });
    const mlDsaSig = signDigestWithMlDsa(owner.pqc.secretKey, scopeDigest);
    const ownerWallet = createWalletFn(config, owner.privateKey as `0x${string}`);
    const nonce = await diana.publicClient.getTransactionCount({ address: ownerEvm });

    const scopeTxHash = await ownerWallet.writeContract({
      address: vaultAddress,
      abi: SEAL_BOUNTY_VAULT_ABI,
      functionName: "setTargetScope",
      args: [demoTargetAddress, true, mlDsaSig],
      account: ownerWallet.account!,
      chain: ownerWallet.chain,
      nonce,
    });
    const scopeReceipt = await diana.publicClient.waitForTransactionReceipt({ hash: scopeTxHash });
    if (scopeReceipt.status !== "success") {
      throw new Error(`setTargetScope failed (tx ${scopeTxHash})`);
    }
    txHashes.scopeDemoTarget = scopeTxHash;
  }

  // 6. Configure x/abstractaccount authenticator + spending rules on triageAgent (Owner-controlled ML-DSA root).
  const currentRules = await diana.getSpendingRules(agent.cosmos);
  const hasActiveAuth = currentRules.authenticators.some(
    (auth) =>
      !auth.revoked &&
      auth.label === "sealtriage-agent-runtime" &&
      auth.pubkeyHex.replace(/^0x/i, "").toLowerCase() === agentEvm.slice(2).toLowerCase(),
  );
  const hasActiveRule = currentRules.rules.some(
    (rule) =>
      rule.enabled &&
      rule.id === "sealtriage-bounty-bounds" &&
      rule.allowedEvmCalls.some((target) => target.toLowerCase() === vaultAddress.toLowerCase()),
  );

  const bountySpendingRule = {
    id: "sealtriage-bounty-bounds",
    perTxLimit: "1100000",
    dailyLimit: "2200000",
    allowedDenoms: ["uqor"],
    enabled: true,
    allowedEvmCalls: [vaultAddress],
  };

  if (!hasActiveAuth) {
    let defaultTtlSec = 86_400;
    try {
      const aaConfig = await getAaConfigFn(config.cosmosRest);
      const parsedTtl = Number(aaConfig.config?.default_session_ttl ?? 86_400);
      if (Number.isFinite(parsedTtl) && parsedTtl > 0) {
        defaultTtlSec = Math.min(parsedTtl, 7 * 24 * 3600);
      }
    } catch {
      defaultTtlSec = 86_400;
    }

    const expiryUnix = BigInt(Math.floor(Date.now() / 1000) + defaultTtlSec);
    const linkProof = signAuthenticatorLinkEip191({
      chainId: config.chainId,
      account: agent.cosmos,
      privateKey: agent.privateKey,
    });

    const aaMsgs = linkAuthenticatorMsgs({
      owner: agent.cosmos,
      account: agent.cosmos,
      chainId: config.chainId,
      scheme: linkProof.scheme,
      pubkey: linkProof.pubkey,
      permissions: ["evm", "send"],
      expiryUnix,
      label: "sealtriage-agent-runtime",
      possessionProof: linkProof.possessionProof,
      spendingRule: bountySpendingRule,
    });

    const aaRes = await broadcastCosmosFn({
      config,
      account: agent,
      messages: aaMsgs,
      signMode: "hybrid",
      memo: "sealtriage:abstract-account",
      defaultGasLimit: 450_000,
    });
    txHashes.abstractAccountSetup = aaRes.transactionHash;
  } else if (!hasActiveRule) {
    const updateRulesMsg = msg.abstractaccount.updateSpendingRules({
      owner: agent.cosmos,
      accountAddress: agent.cosmos,
      rules: [bountySpendingRule],
    });
    const aaRes = await broadcastCosmosFn({
      config,
      account: agent,
      messages: [updateRulesMsg],
      signMode: "hybrid",
      memo: "sealtriage:update-spending-rules",
      defaultGasLimit: 350_000,
    });
    txHashes.abstractAccountSetup = aaRes.transactionHash;
  }

  // 7. Open tightly scoped MsgOpenEVMWindow on triageAgent targeting ONLY SealBountyVault.
  const currentAgentWin = await diana.getEvmWindowStatus(agent.cosmos);
  const windowMatches =
    currentAgentWin.live &&
    !currentAgentWin.nativeOnly &&
    currentAgentWin.allowedTargets.length === 1 &&
    currentAgentWin.allowedTargets[0]?.toLowerCase() === vaultAddress.toLowerCase() &&
    currentAgentWin.remainingTxs >= 10 &&
    currentAgentWin.remainingBlocks >= 500 &&
    BigInt(currentAgentWin.remainingValueUqor) >= 1_500_000n;

  if (!windowMatches) {
    const windowMsg = openEvmWindowMsg(buildScopedWindowParams(vaultAddress, agent.cosmos));
    const winRes = await broadcastCosmosFn({
      config,
      account: agent,
      messages: [windowMsg],
      signMode: "hybrid",
      memo: "sealtriage:open-agent-window",
      defaultGasLimit: 350_000,
    });
    txHashes.agentWindowOpen = winRes.transactionHash;
  }

  // 8. Persist deployment manifest.
  const manifest: DeploymentManifest = {
    chainId: config.chainId,
    evmChainId: config.evmChainId,
    deployedAt: existingManifest?.deployedAt ?? new Date().toISOString(),
    vaultAddress,
    demoTargetAddress,
    ownerAddress: ownerEvm,
    ownerQorAddress: owner.cosmos,
    agentAddress: agentEvm,
    agentQorAddress: agent.cosmos,
    researcherAddress: researcherEvm,
    researcherQorAddress: researcher.cosmos,
    programKemPublicKeyHex: bytesToHex(programKem.publicKey),
    recipientKemKeyId,
    pqcVerifyAddr: CANONICAL_PQC_VERIFY,
    pqcKeyStatusAddr: CANONICAL_PQC_KEY_STATUS,
    dailyCapWei: DEFAULT_DAILY_CAP_WEI.toString(),
    tierCapsWei: [
      DEFAULT_TIER_CAPS_WEI[0].toString(),
      DEFAULT_TIER_CAPS_WEI[1].toString(),
      DEFAULT_TIER_CAPS_WEI[2].toString(),
      DEFAULT_TIER_CAPS_WEI[3].toString(),
    ],
    txHashes: {
      ...(existingManifest?.txHashes ?? {}),
      ...txHashes,
    },
  };

  saveDeployment(manifest, config.deploymentPath);

  console.log("\n=== SealTriage Diana Deployment Ready ===");
  console.log(`SealBountyVault:     ${manifest.vaultAddress} (${explorerAddressUrl({ explorerUrl: config.explorerUrl }, manifest.vaultAddress)})`);
  console.log(`VulnerableDemoVault: ${manifest.demoTargetAddress} (${explorerAddressUrl({ explorerUrl: config.explorerUrl }, manifest.demoTargetAddress)})`);
  console.log(`triageAgent:         ${manifest.agentQorAddress} / ${manifest.agentAddress}`);
  for (const [label, hash] of Object.entries(txHashes)) {
    if (hash) {
      console.log(`  ${label}: ${hash} (${explorerTxUrl({ explorerUrl: config.explorerUrl }, hash)})`);
    }
  }

  return { status: "READY", manifest };
}

const isMain =
  Boolean(process.argv[1]) &&
  realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));

if (isMain) {
  setupDianaPolicy()
    .then((result) => {
      if (result.status === "NEEDS_FUNDING") {
        process.exitCode = 2;
      }
    })
    .catch((err) => {
      console.error("setup:diana failed:", err);
      process.exit(1);
    });
}
