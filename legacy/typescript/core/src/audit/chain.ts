/**
 * Hash-chained audit log — tamper-evident append-only decision trail.
 */

import { createHash } from "crypto";
import { AuditEvent } from "../types";

export interface ChainedAuditRecord {
  seq: number;
  prev_hash: string;
  hash: string;
  event: AuditEvent;
}

export class AuditChain {
  private records: ChainedAuditRecord[] = [];
  private lastHash = "GENESIS";

  append(event: AuditEvent): ChainedAuditRecord {
    const seq = this.records.length;
    const payload = JSON.stringify({ seq, prev: this.lastHash, event });
    const hash = createHash("sha256").update(payload).digest("hex");
    const record: ChainedAuditRecord = {
      seq,
      prev_hash: this.lastHash,
      hash,
      event,
    };
    this.records.push(record);
    this.lastHash = hash;
    if (this.records.length > 100_000) {
      this.records.shift();
    }
    return record;
  }

  verify(): { ok: boolean; broken_at?: number } {
    let prev = "GENESIS";
    for (const rec of this.records) {
      if (rec.prev_hash !== prev) return { ok: false, broken_at: rec.seq };
      const payload = JSON.stringify({ seq: rec.seq, prev, event: rec.event });
      const hash = createHash("sha256").update(payload).digest("hex");
      if (hash !== rec.hash) return { ok: false, broken_at: rec.seq };
      prev = rec.hash;
    }
    return { ok: true };
  }

  tip(): string {
    return this.lastHash;
  }

  list(limit = 100): ChainedAuditRecord[] {
    return this.records.slice(-limit);
  }

  length(): number {
    return this.records.length;
  }
}
