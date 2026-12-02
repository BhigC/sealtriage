import { NextResponse } from "next/server";
import { getAddress, isAddress } from "viem";
import { auditDianaContractReadOnly } from "../_lib/dianaRead";

export const dynamic = "force-dynamic";

export async function POST(req: Request) {
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Malformed JSON request body" }, { status: 400 });
  }

  const targetContract =
    typeof body === "object" && body !== null && !Array.isArray(body)
      ? (body as { targetContract?: unknown }).targetContract
      : undefined;

  if (typeof targetContract !== "string" || !isAddress(targetContract)) {
    return NextResponse.json(
      { error: "Invalid targetContract: expected a valid 0x EVM address" },
      { status: 400 },
    );
  }

  try {
    const auditResult = await auditDianaContractReadOnly(getAddress(targetContract));
    return NextResponse.json(auditResult);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return NextResponse.json(
      { error: `Diana PQC scan failed: ${message}` },
      { status: 502 },
    );
  }
}
