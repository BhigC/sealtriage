import { NextResponse } from "next/server";
import { fetchLiveProgramStatus } from "../_lib/dianaRead";

export const dynamic = "force-dynamic";

export async function GET() {
  try {
    const status = await fetchLiveProgramStatus();
    return NextResponse.json(status);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return NextResponse.json(
      { error: `Failed to query live Diana Testnet telemetry: ${message}` },
      { status: 502 },
    );
  }
}
