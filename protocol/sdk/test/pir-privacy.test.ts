import { test } from "node:test";
import assert from "node:assert/strict";
import { buildBuckets, decodeBucket, generateBitmaskPair, scanReceiptsPir, XorPirServer, VIEW_TAG_BUCKETS, type PirRecord } from "../src/pir.ts";
import type { Hex } from "../src/bytes.ts";

function rec(i: number): PirRecord {
  return {
    stealthAddress: ("0x" + (i + 1).toString(16).padStart(40, "0")) as Hex,
    announcementPubKey: ("0x02" + "ab".repeat(32)) as Hex,
    blockNumber: 100 + i,
    amount: 0n,
    requestId: ("0x" + i.toString(16).padStart(64, "0")) as Hex,
  };
}

test("PIR reconstruction returns exactly the requested bucket for every index", () => {
  const items = Array.from({ length: 60 }, (_, i) => ({ viewTag: (i * 11) % 256, record: rec(i) }));
  const buckets = buildBuckets(items);
  const s0 = new XorPirServer(0, buckets);
  const s1 = new XorPirServer(1, buckets);
  const scan = scanReceiptsPir(s0, s1);
  assert.equal(scan.buckets.length, VIEW_TAG_BUCKETS);
  for (let i = 0; i < VIEW_TAG_BUCKETS; i++) assert.deepEqual(scan.buckets[i], buckets[i]);
  const total = scan.records.length;
  assert.equal(total, 60);
  for (const r of scan.records) {
    const src = items.find((it) => it.record.stealthAddress === r.stealthAddress)!;
    assert.equal(src.viewTag, r.viewTag);
  }
});

test("all buckets have identical byte length", () => {
  const buckets = buildBuckets(Array.from({ length: 30 }, (_, i) => ({ viewTag: i % 3, record: rec(i) })));
  assert.equal(new Set(buckets.map((b) => b.length)).size, 1);
  assert.equal(decodeBucket(buckets[5]!).length, 0);
});

test("single-server query is information-theoretically uniform: exhaustive over all masks", () => {
  // Small universe of n = 8 records, 8-bit masks. For each target i and each server b, the map
  // r -> q_b(r, i) is a bijection on {0,1}^8, so when r is uniform every mask is observed for
  // exactly one r, identically for every target. The server's view is independent of i.
  const n = 8;
  for (const server of [0, 1] as const) {
    let reference: string | null = null;
    for (let target = 0; target < n; target++) {
      const counts = new Map<number, number>();
      for (let r = 0; r < 1 << n; r++) {
        const pair = generateBitmaskPair(target, n, new Uint8Array([r]));
        const m = (server === 0 ? pair.server0 : pair.server1)[0]!;
        counts.set(m, (counts.get(m) ?? 0) + 1);
      }
      assert.equal(counts.size, 1 << n, "every mask reachable");
      for (const c of counts.values()) assert.equal(c, 1, "each mask observed equally often");
      const fingerprint = [...counts.entries()].sort((a, b) => a[0] - b[0]).map(([m, c]) => m + ":" + c).join(",");
      if (reference === null) reference = fingerprint;
      assert.equal(fingerprint, reference, "distribution identical across targets");
    }
  }
});

test("256-bucket masks: each server mask alone is independent of the target bit positions", () => {
  // For the real 256-bit masks, q0 XOR q1 = e_i. Given only one side, the other side is fixed by
  // the unknown r, so the marginal of each side is uniform. Check that q0 equals the raw randomness
  // and that flipping the target only changes q1.
  const r = new Uint8Array(32).fill(0x5a);
  const a = generateBitmaskPair(3, 256, r);
  const b = generateBitmaskPair(200, 256, r);
  assert.deepEqual(a.server0, r);
  assert.deepEqual(b.server0, r);
  const diff = a.server1.map((x, i) => x ^ b.server1[i]!).filter((x) => x !== 0);
  assert.equal(diff.length, 2);
});

test("colluding servers can recover the target, which is the documented non-collusion assumption", () => {
  const p = generateBitmaskPair(77);
  const x = p.server0.map((v, i) => v ^ p.server1[i]!);
  let idx = -1;
  let bits = 0;
  x.forEach((byte, i) => {
    for (let j = 0; j < 8; j++) if ((byte >> j) & 1) { idx = i * 8 + j; bits++; }
  });
  assert.equal(bits, 1);
  assert.equal(idx, 77);
});

test("full scan query set is fixed: every server receives exactly 256 masks regardless of recipient", () => {
  const buckets = buildBuckets([{ viewTag: 9, record: rec(1) }]);
  const s0 = new XorPirServer(0, buckets);
  const s1 = new XorPirServer(1, buckets);
  scanReceiptsPir(s0, s1);
  scanReceiptsPir(s0, s1);
  assert.equal(s0.log.length, 2);
  for (const e of [...s0.log, ...s1.log]) assert.equal(e.masks.length, 256);
  // No request carries an address or a bucket id: masks are 32 opaque bytes.
  for (const e of s0.log) for (const m of e.masks) assert.equal(m.length, 66);
});
