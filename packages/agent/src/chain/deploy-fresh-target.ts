import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { computeScopeDigest } from "@sealtriage/shared";
import { getAddress, parseEther } from "viem";
import {
  loadArtifact,
  loadConfig,
  loadDeployment,
  saveDeployment,
  type AgentConfig,
} from "../config.js";
import {
  DianaClient,
  SEAL_BOUNTY_VAULT_ABI,
  createDianaWalletClient,
  ensureOwnerEvmWindow,
  resolveActorAccounts,
  signDigestWithMlDsa,
} from "./diana.js";

export interface DeployFreshTargetResult {
  targetAddress: `0x${string}`;
  deployTxHash: string;
  scopeTxHash: string;
}

export interface DeployFreshTargetDeps {
  diana?: DianaClient;
  resolveActors?: typeof resolveActorAccounts;
  ensureOwnerWindow?: typeof ensureOwnerEvmWindow;
  createWallet?: typeof createDianaWalletClient;
}

/**
 * Deploys a fresh `VulnerableDemoVault` instance on Diana testnet and scopes it in
 * `SealBountyVault` using an Owner ML-DSA-87 signature over `computeScopeDigest`.
 */
export async function deployAndScopeFreshTarget(
  config: AgentConfig = loadConfig(),
  deps: DeployFreshTargetDeps = {},
): Promise<DeployFreshTargetResult> {
  const deployment = loadDeployment(config.deploymentPath);
  const vaultAddress = config.vaultAddressOverride ?? deployment?.vaultAddress;
  if (!vaultAddress) {
    throw new Error("SealBountyVault address not found. Run setup:diana before deploying a fresh target.");
  }

  const resolveActorsFn = deps.resolveActors ?? resolveActorAccounts;
  const ensureOwnerWindowFn = deps.ensureOwnerWindow ?? ensureOwnerEvmWindow;
  const createWalletFn = deps.createWallet ?? createDianaWalletClient;
  const diana = deps.diana ?? DianaClient.fromConfig(config);

  const actors = await resolveActorsFn(config, { generateIfMissing: false });
  const owner = actors.owner;

  await ensureOwnerWindowFn({
    config,
    ownerAccount: owner,
    requireDeployCapability: true,
  });

  const demoArtifact = loadArtifact("VulnerableDemoVault", config.artifactsDir);
  const wallet = createWalletFn(config, owner.privateKey as `0x${string}`);
  const deployNonce = await diana.publicClient.getTransactionCount({
    address: owner.evm as `0x${string}`,
  });

  const deployTxHash = await wallet.deployContract({
    abi: demoArtifact.abi,
    bytecode: demoArtifact.bytecode,
    args: [],
    value: parseEther("0.01"),
    account: wallet.account!,
    chain: wallet.chain,
    nonce: deployNonce,
  });

  const deployReceipt = await diana.publicClient.waitForTransactionReceipt({ hash: deployTxHash });
  if (deployReceipt.status !== "success" || !deployReceipt.contractAddress) {
    throw new Error(`VulnerableDemoVault deployment failed (tx ${deployTxHash})`);
  }
  const targetAddress = getAddress(deployReceipt.contractAddress);

  const policyNonce = await diana.publicClient.readContract({
    address: vaultAddress,
    abi: SEAL_BOUNTY_VAULT_ABI,
    functionName: "policyNonce",
  });
  const scopeDigest = computeScopeDigest({
    chainId: BigInt(config.evmChainId),
    vaultAddress,
    target: targetAddress,
    allowed: true,
    nonce: policyNonce,
  });
  const mlDsaSig = signDigestWithMlDsa(owner.pqc.secretKey, scopeDigest);

  const scopeNonce = await diana.publicClient.getTransactionCount({
    address: owner.evm as `0x${string}`,
  });
  const scopeTxHash = await wallet.writeContract({
    address: vaultAddress,
    abi: SEAL_BOUNTY_VAULT_ABI,
    functionName: "setTargetScope",
    args: [targetAddress, true, mlDsaSig],
    account: wallet.account!,
    chain: wallet.chain,
    nonce: scopeNonce,
  });

  const scopeReceipt = await diana.publicClient.waitForTransactionReceipt({ hash: scopeTxHash });
  if (scopeReceipt.status !== "success") {
    throw new Error(`setTargetScope failed for ${targetAddress} (tx ${scopeTxHash})`);
  }

  if (deployment) {
    saveDeployment(
      {
        ...deployment,
        demoTargetAddress: targetAddress,
      },
      config.deploymentPath,
    );
  }

  return {
    targetAddress,
    deployTxHash,
    scopeTxHash,
  };
}

const isMain =
  Boolean(process.argv[1]) &&
  realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));

if (isMain) {
  deployAndScopeFreshTarget()
    .then((result) => {
      console.log(JSON.stringify(result, null, 2));
    })
    .catch((err) => {
      console.error("deploy:target failed:", err);
      process.exit(1);
    });
}
