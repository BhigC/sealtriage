import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { explorerTxUrl, msg } from "@qorechain/sdk";
import { loadConfig, type AgentConfig } from "../config.js";
import {
  broadcastCosmosMessages,
  ensureAccountPqcRegistered,
  resolveActorAccounts,
} from "./diana.js";

interface RestPoolItem {
  id?: string;
  token_a?: string;
  token_b?: string;
  tokenA?: string;
  tokenB?: string;
  status?: string;
}

export function isPoolActive(status?: string): boolean {
  const normalized = (status ?? "").trim().toLowerCase();
  if (normalized === "") return true;
  if (normalized.includes("inactive")) return false;
  return normalized === "active" || normalized === "pool_status_active" || normalized.includes("active");
}

export interface AmmSwapBadgeResult {
  txHash: string;
  explorerUrl: string;
  poolId: string;
  denomIn: string;
  amountIn: string;
  denomOut: string;
  minOut: string;
}

export interface AmmSwapBadgeDeps {
  fetchFn?: typeof fetch;
  resolveActors?: typeof resolveActorAccounts;
  ensurePqc?: typeof ensureAccountPqcRegistered;
  broadcastCosmos?: typeof broadcastCosmosMessages;
}

/**
 * Executes a tiny native `x/amm` swap (`MsgSwapExactIn`) from the project Owner account
 * on QoreChain Diana testnet so all 4 Ship Weeks badges can be verified.
 */
export async function runAmmSwapBadge(
  config: AgentConfig = loadConfig(),
  deps: AmmSwapBadgeDeps = {},
): Promise<AmmSwapBadgeResult> {
  const fetchFn = deps.fetchFn ?? globalThis.fetch;
  const resolveActorsFn = deps.resolveActors ?? resolveActorAccounts;
  const ensurePqcFn = deps.ensurePqc ?? ensureAccountPqcRegistered;
  const broadcastCosmosFn = deps.broadcastCosmos ?? broadcastCosmosMessages;

  const actors = await resolveActorsFn(config, { generateIfMissing: false });
  const signer = actors.owner;
  await ensurePqcFn(config, signer);

  const poolsUrl = `${config.cosmosRest}/qorechain/amm/v1/pools`;
  const poolsRes = await fetchFn(poolsUrl);
  if (!poolsRes.ok) {
    throw new Error(`AMM pools query failed (${poolsRes.status}) from ${poolsUrl}`);
  }
  const poolsBody = (await poolsRes.json()) as { pools?: RestPoolItem[] };
  const pools = poolsBody.pools ?? [];

  const activePool = pools.find((pool) => {
    const tokenA = pool.token_a ?? pool.tokenA ?? "";
    const tokenB = pool.token_b ?? pool.tokenB ?? "";
    return isPoolActive(pool.status) && (tokenA === "uqor" || tokenB === "uqor");
  });

  if (!activePool?.id) {
    throw new Error("No active AMM pool containing 'uqor' found on Diana testnet");
  }

  const poolId = String(activePool.id);
  const tokenA = activePool.token_a ?? activePool.tokenA ?? "";
  const tokenB = activePool.token_b ?? activePool.tokenB ?? "";
  const denomIn = "uqor";
  const amountIn = "10000";
  const denomOut = tokenA === denomIn ? tokenB : tokenA;

  let minOut = "1";
  try {
    const quoteUrl = `${config.cosmosRest}/qorechain/amm/v1/quote/exact_in?pool_id=${encodeURIComponent(poolId)}&denom_in=${encodeURIComponent(denomIn)}&amount_in=${encodeURIComponent(amountIn)}`;
    const quoteRes = await fetchFn(quoteUrl);
    if (quoteRes.ok) {
      const quoteBody = (await quoteRes.json()) as { amount_out?: string; amountOut?: string };
      const quoted = BigInt(quoteBody.amount_out ?? quoteBody.amountOut ?? "1");
      const slippage = (quoted * 95n) / 100n;
      minOut = (slippage > 1n ? slippage : 1n).toString();
    }
  } catch {
    minOut = "1";
  }

  const swapMsg = msg.amm.swapExactIn({
    sender: signer.cosmos,
    poolId,
    tokenIn: { denom: denomIn, amount: amountIn },
    denomOut,
    minOut,
  });

  const res = await broadcastCosmosFn({
    config,
    account: signer,
    messages: [swapMsg],
    signMode: "hybrid",
    memo: "sealtriage:amm-swap-badge",
    defaultGasLimit: 350_000,
  });

  return {
    txHash: res.transactionHash,
    explorerUrl: explorerTxUrl({ explorerUrl: config.explorerUrl }, res.transactionHash),
    poolId,
    denomIn,
    amountIn,
    denomOut,
    minOut,
  };
}

const isMain =
  Boolean(process.argv[1]) &&
  realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));

if (isMain) {
  runAmmSwapBadge()
    .then((result) => {
      console.log(JSON.stringify(result, null, 2));
    })
    .catch((err) => {
      console.error("badge:amm-swap failed:", err);
      process.exit(1);
    });
}
