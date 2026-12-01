import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { closeEvmWindowMsg } from "@qorechain/sdk";
import { loadConfig, loadDeployment, type AgentConfig } from "../config.js";
import {
  DianaClient,
  SEAL_BOUNTY_VAULT_ABI,
  broadcastCosmosMessages,
  createDianaWalletClient,
  resolveActorAccounts,
} from "./diana.js";

export interface CloseWindowResult {
  cosmosTxHash?: string;
  pauseTxHash?: string;
  status: string;
}

export interface CloseWindowDeps {
  diana?: DianaClient;
  resolveActors?: typeof resolveActorAccounts;
  broadcastCosmos?: typeof broadcastCosmosMessages;
  createWallet?: typeof createDianaWalletClient;
}

/**
 * Emergency kill-switch: pauses SealBountyVault on the EVM lane (if an active window allows)
 * and broadcasts an Owner-controlled hybrid-signed `MsgCloseEVMWindow` for `triageAgent`.
 */
export async function closeAgentEvmWindow(
  reason: string,
  config: AgentConfig = loadConfig(),
  deps: CloseWindowDeps = {},
): Promise<CloseWindowResult> {
  const deployment = loadDeployment(config.deploymentPath);
  const resolveActorsFn = deps.resolveActors ?? resolveActorAccounts;
  const broadcastCosmosFn = deps.broadcastCosmos ?? broadcastCosmosMessages;
  const createWalletFn = deps.createWallet ?? createDianaWalletClient;
  const diana = deps.diana ?? DianaClient.fromConfig(config);

  const actors = await resolveActorsFn(config, { generateIfMissing: false });

  let pauseTxHash: string | undefined;

  if (deployment?.vaultAddress) {
    try {
      const isPaused = await diana.publicClient.readContract({
        address: deployment.vaultAddress,
        abi: SEAL_BOUNTY_VAULT_ABI,
        functionName: "paused",
      });

      if (!isPaused) {
        const [agentWindow, ownerWindow] = await Promise.all([
          diana.getEvmWindowStatus(actors.agent.cosmos),
          diana.getEvmWindowStatus(actors.owner.cosmos),
        ]);

        const canAgentPause =
          agentWindow.live &&
          (agentWindow.allowedTargets.length === 0 ||
            agentWindow.allowedTargets.some(
              (t) => t.toLowerCase() === deployment.vaultAddress.toLowerCase(),
            ));

        const canOwnerPause =
          ownerWindow.live &&
          (ownerWindow.allowedTargets.length === 0 ||
            ownerWindow.allowedTargets.some(
              (t) => t.toLowerCase() === deployment.vaultAddress.toLowerCase(),
            ));

        const pauser = canAgentPause ? actors.agent : canOwnerPause ? actors.owner : undefined;
        if (pauser) {
          const wallet = createWalletFn(config, pauser.privateKey as `0x${string}`);
          const nonce = await diana.publicClient.getTransactionCount({
            address: pauser.evm as `0x${string}`,
          });
          const hash = await wallet.writeContract({
            address: deployment.vaultAddress,
            abi: SEAL_BOUNTY_VAULT_ABI,
            functionName: "pause",
            args: [],
            account: wallet.account!,
            chain: wallet.chain,
            nonce,
          });
          await diana.publicClient.waitForTransactionReceipt({ hash });
          pauseTxHash = hash;
        }
      }
    } catch (err) {
      console.warn(
        `Vault pause skipped (${reason}): ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  const closeMsg = closeEvmWindowMsg(actors.agent.cosmos);
  const cosmosRes = await broadcastCosmosFn({
    config,
    account: actors.agent,
    messages: [closeMsg],
    signMode: "hybrid",
    memo: `sealtriage:kill-switch:${reason.slice(0, 64)}`,
    defaultGasLimit: 280_000,
  });

  return {
    cosmosTxHash: cosmosRes.transactionHash,
    ...(pauseTxHash ? { pauseTxHash } : {}),
    status: "CLOSED",
  };
}

const isMain =
  Boolean(process.argv[1]) &&
  realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));

if (isMain) {
  const reasonIdx = process.argv.indexOf("--reason");
  const reason =
    reasonIdx >= 0 && process.argv[reasonIdx + 1]
      ? process.argv[reasonIdx + 1]!
      : "cli-emergency-kill-switch";

  closeAgentEvmWindow(reason)
    .then((result) => {
      console.log(JSON.stringify(result, null, 2));
    })
    .catch((err) => {
      console.error("kill-switch failed:", err);
      process.exit(1);
    });
}
