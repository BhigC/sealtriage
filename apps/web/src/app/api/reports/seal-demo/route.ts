import { readOnlyForbiddenResponse } from "../../_lib/readOnlyGuard";

export const dynamic = "force-dynamic";

export async function POST() {
  return readOnlyForbiddenResponse();
}
