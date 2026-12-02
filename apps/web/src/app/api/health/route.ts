import { NextResponse } from "next/server";
import {
  DIANA_CHAIN_ID,
  DIANA_EVM_CHAIN_ID,
  DIANA_PUBLIC_ADDRESSES,
} from "../_lib/dianaRead";

export const dynamic = "force-dynamic";

export async function GET() {
  return NextResponse.json({
    ok: true,
    mode: "vercel-readonly",
    service: "sealtriage-web-readonly",
    chainId: DIANA_CHAIN_ID,
    evmChainId: DIANA_EVM_CHAIN_ID,
    port: 0,
    llmProvider: "deterministic",
    deploymentConfigured: true,
    deploymentReady: true,
    vaultAddress: DIANA_PUBLIC_ADDRESSES.vaultAddress,
    demoTargetAddress: DIANA_PUBLIC_ADDRESSES.demoTargetAddress,
    timestamp: new Date().toISOString(),
  });
}
