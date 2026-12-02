import { NextResponse } from "next/server";

export const READ_ONLY_GUARD_MESSAGE =
  "Hosted public demo runs in read-only mode (no private keys stored on Vercel). Run `npm run dev` locally to execute live Attack Lab broadcasts and signed disclosures.";

export function readOnlyForbiddenResponse() {
  return NextResponse.json(
    { error: READ_ONLY_GUARD_MESSAGE },
    { status: 403 },
  );
}
