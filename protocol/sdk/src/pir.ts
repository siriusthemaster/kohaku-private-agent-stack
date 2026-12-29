/**
 * 2-server information-theoretic XOR-PIR over 256 fixed-size view-tag buckets.
 *
 * Database: D[0..255], one bucket per ERC-5564 view tag, every bucket padded to the same
 * byte length so response size leaks nothing about bucket contents.
 *
 * Query for bucket i:
 *   r  <- uniform random 256-bit mask
 *   q0 = r
 *   q1 = r XOR e_i
 *   server b returns A_b = XOR of D[j] for every j whose bit is set in q_b
 *   client computes A_0 XOR A_1 = D[i]
 *
 * Each q_b is uniformly distributed and independent of i. A single server that sees only its
 * own query learns nothing about i, even with unbounded computation, provided the two servers
 * do not collude and serve identical snapshots.
 *
 * Full receipt discovery queries all 256 bucket indexes in index order, because a view tag is
 * derived per announcement and the recipient cannot know in advance which buckets hold its
 * payments. The query set is therefore fixed and independent of the recipient.
 */
import { randomBytes } from "node:crypto";
import { bytesToHex, hexToBytes, type Hex } from "./bytes.ts";

export const VIEW_TAG_BUCKETS = 256;
export const MASK_BYTES = VIEW_TAG_BUCKETS / 8;
export const RECORD_SIZE = 96;

export type PirRecord = {
  stealthAddress: Hex;
  announcementPubKey: Hex; // 33 bytes compressed
  blockNumber: number;
  amount: bigint;
  requestId: Hex;
};

function bit(mask: Uint8Array, j: number): boolean {
  return ((mask[j >> 3]! >> (j & 7)) & 1) === 1;
}

function setBit(mask: Uint8Array, j: number): void {
  mask[j >> 3] = mask[j >> 3]! | (1 << (j & 7));
}

export function xorInto(out: Uint8Array, src: Uint8Array): void {
  if (out.length !== src.length) throw new Error("xor length mismatch");
  for (let i = 0; i < out.length; i++) out[i] = out[i]! ^ src[i]!;
}

export function generateBitmaskPair(target: number, n = VIEW_TAG_BUCKETS, randomMask?: Uint8Array): { server0: Uint8Array; server1: Uint8Array } {
  if (!Number.isInteger(target) || target < 0 || target >= n) throw new Error("target out of range");
  const len = Math.ceil(n / 8);
  const r = randomMask ? randomMask.slice() : new Uint8Array(randomBytes(len));
  if (r.length !== len) throw new Error("bad mask length");
  const q1 = r.slice();
  q1[target >> 3] = q1[target >> 3]! ^ (1 << (target & 7));
  return { server0: r, server1: q1 };
}

function putUint(out: Uint8Array, off: number, v: bigint, len: number): void {
  for (let i = len - 1; i >= 0; i--) {
    out[off + i] = Number(v & 0xffn);
    v >>= 8n;
  }
  if (v !== 0n) throw new Error("field overflow");
}

function getUint(b: Uint8Array, off: number, len: number): bigint {
  let v = 0n;
  for (let i = 0; i < len; i++) v = (v << 8n) | BigInt(b[off + i]!);
  return v;
}

/** Record layout: [0]=occupied, [1..20]=stealth, [21..53]=pubkey, [54..61]=block, [62..93]=requestId, amount is not stored (read from chain by the recipient). */
export function encodeRecord(r: PirRecord): Uint8Array {
  const out = new Uint8Array(RECORD_SIZE);
  out[0] = 1;
  out.set(hexToBytes(r.stealthAddress), 1);
  const pk = hexToBytes(r.announcementPubKey);
  if (pk.length !== 33) throw new Error("bad announcement key");
  out.set(pk, 21);
  putUint(out, 54, BigInt(r.blockNumber), 8);
  out.set(hexToBytes(r.requestId), 62);
  return out;
}

/**
 * Decodes one reconstructed bucket. The 4-byte record count header is bounded by the number of
 * records that fit in the bucket, so a malformed or altered header cannot drive the loop past
 * the bucket bytes.
 */
export function decodeBucket(bucket: Uint8Array): PirRecord[] {
  if (bucket.length < 4) throw new Error("pir: bucket shorter than its header");
  const count = Number(getUint(bucket, 0, 4));
  const capacity = Math.floor((bucket.length - 4) / RECORD_SIZE);
  if (count > capacity) throw new Error("pir: record count " + count + " exceeds bucket capacity " + capacity);
  const out: PirRecord[] = [];
  for (let i = 0; i < count; i++) {
    const rec = bucket.slice(4 + i * RECORD_SIZE, 4 + (i + 1) * RECORD_SIZE);
    if (rec[0] !== 1) continue;
    out.push({
      stealthAddress: bytesToHex(rec.slice(1, 21)),
      announcementPubKey: bytesToHex(rec.slice(21, 54)),
      blockNumber: Number(getUint(rec, 54, 8)),
      amount: 0n,
      requestId: bytesToHex(rec.slice(62, 94)),
    });
  }
  return out;
}

/** Builds 256 equal-length buckets keyed by view tag. */
export function buildBuckets(items: { viewTag: number; record: PirRecord }[]): Uint8Array[] {
  const groups: PirRecord[][] = Array.from({ length: VIEW_TAG_BUCKETS }, () => []);
  for (const it of items) {
    if (!Number.isInteger(it.viewTag) || it.viewTag < 0 || it.viewTag > 255) throw new Error("bad view tag");
    groups[it.viewTag]!.push(it.record);
  }
  const capacity = Math.max(1, ...groups.map((g) => g.length));
  const size = 4 + capacity * RECORD_SIZE;
  return groups.map((g) => {
    const b = new Uint8Array(size);
    putUint(b, 0, BigInt(g.length), 4);
    g.forEach((r, i) => b.set(encodeRecord(r), 4 + i * RECORD_SIZE));
    return b;
  });
}

export type QueryLogEntry = { server: 0 | 1; masks: string[] };

export class XorPirServer {
  readonly id: 0 | 1;
  private buckets: Uint8Array[];
  readonly log: QueryLogEntry[] = [];

  constructor(id: 0 | 1, buckets: Uint8Array[]) {
    if (buckets.length !== VIEW_TAG_BUCKETS) throw new Error("expected 256 buckets");
    this.id = id;
    this.buckets = buckets;
  }

  get bucketSize(): number {
    return this.buckets[0]!.length;
  }

  answerBatch(masks: readonly Uint8Array[]): Uint8Array {
    this.log.push({ server: this.id, masks: masks.map((m) => bytesToHex(m)) });
    const out = new Uint8Array(masks.length * this.bucketSize);
    masks.forEach((m, k) => {
      if (m.length !== MASK_BYTES) throw new Error("bad mask length");
      const acc = out.subarray(k * this.bucketSize, (k + 1) * this.bucketSize);
      for (let j = 0; j < VIEW_TAG_BUCKETS; j++) if (bit(m, j)) xorInto(acc, this.buckets[j]!);
    });
    return out;
  }
}

export class XorPirClient {
  /** Query every bucket index in index order. */
  queryAll(): { targets: number[]; server0: Uint8Array[]; server1: Uint8Array[] } {
    const server0: Uint8Array[] = [];
    const server1: Uint8Array[] = [];
    const targets: number[] = [];
    for (let i = 0; i < VIEW_TAG_BUCKETS; i++) {
      const p = generateBitmaskPair(i);
      server0.push(p.server0);
      server1.push(p.server1);
      targets.push(i);
    }
    return { targets, server0, server1 };
  }

  reconstructBatch(a0: Uint8Array, a1: Uint8Array, size: number): Uint8Array[] {
    if (a0.length !== a1.length || a0.length % size !== 0) throw new Error("bad answer batch");
    const out: Uint8Array[] = [];
    for (let o = 0; o < a0.length; o += size) {
      const x = a0.slice(o, o + size);
      xorInto(x, a1.slice(o, o + size));
      out.push(x);
    }
    return out;
  }
}

/** Agent B receipt scan: fetch all buckets from two non-colluding servers, decode locally. */
export function scanReceiptsPir(s0: XorPirServer, s1: XorPirServer): { buckets: Uint8Array[]; records: (PirRecord & { viewTag: number })[] } {
  const client = new XorPirClient();
  const q = client.queryAll();
  const a0 = s0.answerBatch(q.server0);
  const a1 = s1.answerBatch(q.server1);
  if (s0.bucketSize !== s1.bucketSize) throw new Error("PIR servers hold different snapshots");
  const buckets = client.reconstructBatch(a0, a1, s0.bucketSize);
  const records: (PirRecord & { viewTag: number })[] = [];
  buckets.forEach((b, viewTag) => {
    for (const r of decodeBucket(b)) records.push({ ...r, viewTag });
  });
  return { buckets, records };
}

export { setBit };
