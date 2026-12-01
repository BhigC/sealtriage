import { existsSync, readFileSync } from "node:fs";
import type { TriageReceiptRecord } from "@sealtriage/shared";
import { atomicWriteJson, loadConfig } from "./config.js";

/**
 * Atomic JSON file persistence for SealTriage evaluation & payout receipts.
 */
export class TriageStore {
  readonly filePath: string;

  constructor(filePath: string = loadConfig().triageLogPath) {
    this.filePath = filePath;
  }

  list(): TriageReceiptRecord[] {
    if (!existsSync(this.filePath)) {
      return [];
    }
    const raw = readFileSync(this.filePath, "utf8").trim();
    if (!raw) {
      return [];
    }
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      throw new Error(`Corrupted triage store at ${this.filePath}: expected JSON array`);
    }
    return [...(parsed as TriageReceiptRecord[])];
  }

  append(record: TriageReceiptRecord): void {
    const records = this.list();
    records.push(record);
    atomicWriteJson(this.filePath, records);
  }

  getById(id: string): TriageReceiptRecord | undefined {
    return this.list().find((entry) => entry.id === id);
  }
}
