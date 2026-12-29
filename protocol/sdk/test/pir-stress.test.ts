import { test } from "node:test";
import assert from "node:assert/strict";
import {
  buildBuckets,
  decodeBucket,
  generateBitmaskPair,
  scanReceiptsPir,
  XorPirClient,
  XorPirServer,
  MASK_BYTES,
  VIEW_TAG_BUCKETS,
  type PirRecord,
} from "../src/pir.ts";
import { bytesToHex, type Hex } from "../src/bytes.ts";
import { decodeMetaAddress, deriveStealthAddress, encodeMetaAddress, metaOf, providerKeysFromSeed } from "../src/stealth.ts";

// Local deterministic stress and uniformity tests for the 2-server XOR-PIR. No network, no RPC.

function rec(i: number): PirRecord {
  return {
    stealthAddress: ("0x" + (i + 1).toString(16).padStart(40, "0")) as Hex,
    announcementPubKey: ("0x02" + "cd".repeat(32)) as Hex,
    blockNumber: 1000 + i,
    amount: 0n,
    requestId: ("0x" + i.toString(16).padStart(64, "0")) as Hex,
  };
}

/** Deterministic xorshift32 so failures reproduce. */
function prng(seed: number): () => number {
  let s = seed >>> 0 || 1;
  return () => {
    s ^= s << 13; s >>>= 0;
    s ^= s >>> 17;
    s ^= s << 5; s >>>= 0;
    return s;
  };
}

function maskBytes(next: () => number, len = MASK_BYTES): Uint8Array {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = next() & 0xff;
  return out;
}

function fixture(count: number) {
  const items = Array.from({ length: count }, (_, i) => ({ viewTag: (i * 37 + 5) % 256, record: rec(i) }));
  const buckets = buildBuckets(items);
  return { items, buckets, s0: new XorPirServer(0, buckets), s1: new XorPirServer(1, buckets) };
}

test("batch sizes 1 to 16 reconstruct exactly the targeted buckets", () => {
  const { buckets, s0, s1 } = fixture(90);
  const client = new XorPirClient();
  const next = prng(0xc0ffee);
  for (let batch = 1; batch <= 16; batch++) {
    const targets = Array.from({ length: batch }, () => next() % VIEW_TAG_BUCKETS);
    const m0: Uint8Array[] = [];
    const m1: Uint8Array[] = [];
    for (const t of targets) {
      const p = generateBitmaskPair(t, VIEW_TAG_BUCKETS, maskBytes(next));
      m0.push(p.server0);
      m1.push(p.server1);
    }
    const a0 = s0.answerBatch(m0);
    const a1 = s1.answerBatch(m1);
    assert.equal(a0.length, batch * s0.bucketSize, "answer length scales with batch only");
    const got = client.reconstructBatch(a0, a1, s0.bucketSize);
    assert.equal(got.length, batch);
    got.forEach((g, k) => assert.deepEqual(g, buckets[targets[k]!], "batch " + batch + " item " + k));
  }
});

test("batch order is preserved, duplicates in a batch each reconstruct", () => {
  const { buckets, s0, s1 } = fixture(40);
  const client = new XorPirClient();
  const next = prng(7);
  const targets = [5, 5, 200, 5, 0, 255, 200];
  const pairs = targets.map((t) => generateBitmaskPair(t, VIEW_TAG_BUCKETS, maskBytes(next)));
  const got = client.reconstructBatch(
    s0.answerBatch(pairs.map((p) => p.server0)),
    s1.answerBatch(pairs.map((p) => p.server1)),
    s0.bucketSize,
  );
  got.forEach((g, k) => assert.deepEqual(g, buckets[targets[k]!]));
  // Same target twice must use different masks (fresh randomness) so the server cannot link them.
  assert.notEqual(bytesToHex(pairs[0]!.server0), bytesToHex(pairs[1]!.server0));
});

test("every one of the 256 targets reconstructs under 3 independent random seeds", () => {
  const { buckets, s0, s1 } = fixture(120);
  const client = new XorPirClient();
  for (const seed of [1, 2, 3]) {
    const next = prng(seed * 7919);
    const pairs = Array.from({ length: VIEW_TAG_BUCKETS }, (_, t) => generateBitmaskPair(t, VIEW_TAG_BUCKETS, maskBytes(next)));
    const got = client.reconstructBatch(
      s0.answerBatch(pairs.map((p) => p.server0)),
      s1.answerBatch(pairs.map((p) => p.server1)),
      s0.bucketSize,
    );
    got.forEach((g, t) => assert.deepEqual(g, buckets[t], "seed " + seed + " target " + t));
  }
});

test("empty batch is a no-op and an oversized record load stays equal length", () => {
  const { s0, s1 } = fixture(10);
  assert.equal(s0.answerBatch([]).length, 0);
  assert.equal(s1.answerBatch([]).length, 0);
  const heavy = buildBuckets(Array.from({ length: 300 }, (_, i) => ({ viewTag: 42, record: rec(i) })));
  assert.equal(new Set(heavy.map((b) => b.length)).size, 1);
  assert.equal(decodeBucket(heavy[42]!).length, 300);
  const scan = scanReceiptsPir(new XorPirServer(0, heavy), new XorPirServer(1, heavy));
  assert.equal(scan.records.length, 300);
  assert.ok(scan.records.every((r) => r.viewTag === 42));
});

test("uniformity: single-server mask bit frequencies are flat and target independent (deterministic chi-square)", () => {
  // Fixed-seed PRNG masks, 4096 samples per target class. Each of 256 bit positions is a Bernoulli(1/2)
  // under both servers. Chi-square on per-bit counts, 255 dof, loose deterministic bound.
  const samples = 4096;
  for (const server of [0, 1] as const) {
    for (const target of [0, 77, 255]) {
      const next = prng(0xabcdef + target);
      const ones = new Array<number>(VIEW_TAG_BUCKETS).fill(0);
      for (let s = 0; s < samples; s++) {
        const p = generateBitmaskPair(target, VIEW_TAG_BUCKETS, maskBytes(next));
        const m = server === 0 ? p.server0 : p.server1;
        for (let j = 0; j < VIEW_TAG_BUCKETS; j++) if ((m[j >> 3]! >> (j & 7)) & 1) ones[j]!++;
      }
      let chi = 0;
      for (const c of ones) chi += ((c - samples / 2) ** 2) / (samples / 4);
      // E[chi] = 256, sd ~ 22.6. 400 is about 6 sd, so the bound never flakes under a fixed seed.
      assert.ok(chi < 400, "server " + server + " target " + target + " chi " + chi.toFixed(1));
    }
  }
});

test("uniformity: exhaustive n=8 bijection holds for every target and both servers", () => {
  const n = 8;
  for (const server of [0, 1] as const) {
    for (let target = 0; target < n; target++) {
      const seen = new Set<number>();
      for (let r = 0; r < 256; r++) {
        const p = generateBitmaskPair(target, n, new Uint8Array([r]));
        seen.add((server === 0 ? p.server0 : p.server1)[0]!);
      }
      assert.equal(seen.size, 256);
    }
  }
});

test("pair invariant: server0 XOR server1 is exactly the unit vector e_target for all 256 targets", () => {
  const next = prng(99);
  for (let t = 0; t < VIEW_TAG_BUCKETS; t++) {
    const p = generateBitmaskPair(t, VIEW_TAG_BUCKETS, maskBytes(next));
    const x = p.server0.map((v, i) => v ^ p.server1[i]!);
    const expect = new Uint8Array(MASK_BYTES);
    expect[t >> 3] = 1 << (t & 7);
    assert.deepEqual(x, expect);
  }
});

test("malformed bucket negatives: server and client reject bad shapes", () => {
  const { buckets } = fixture(20);
  assert.throws(() => new XorPirServer(0, buckets.slice(0, 255)), /256 buckets/);
  assert.throws(() => new XorPirServer(0, [...buckets, buckets[0]!]), /256 buckets/);
  assert.throws(() => new XorPirServer(0, []), /256 buckets/);

  const s = new XorPirServer(0, buckets);
  assert.throws(() => s.answerBatch([new Uint8Array(MASK_BYTES - 1)]), /bad mask length/);
  assert.throws(() => s.answerBatch([new Uint8Array(MASK_BYTES + 1)]), /bad mask length/);
  assert.throws(() => s.answerBatch([new Uint8Array(0)]), /bad mask length/);

  // Unequal bucket lengths make the XOR fail loudly rather than silently truncate.
  const ragged = buckets.map((b, i) => (i === 3 ? b.slice(0, b.length - 1) : b));
  const sr = new XorPirServer(0, ragged);
  const all = new Uint8Array(MASK_BYTES).fill(0xff);
  assert.throws(() => sr.answerBatch([all]), /xor length mismatch/);

  const c = new XorPirClient();
  const a = new Uint8Array(buckets[0]!.length * 2);
  assert.throws(() => c.reconstructBatch(a, new Uint8Array(a.length - 1), buckets[0]!.length), /bad answer batch/);
  assert.throws(() => c.reconstructBatch(new Uint8Array(buckets[0]!.length + 1), new Uint8Array(buckets[0]!.length + 1), buckets[0]!.length), /bad answer batch/);
});

test("malformed bucket negatives: target and mask validation", () => {
  for (const bad of [-1, 256, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    assert.throws(() => generateBitmaskPair(bad), /target out of range/);
  }
  assert.throws(() => generateBitmaskPair(1, 256, new Uint8Array(31)), /bad mask length/);
  assert.throws(() => generateBitmaskPair(1, 256, new Uint8Array(33)), /bad mask length/);
});

test("malformed bucket negatives: builder and encoder reject bad records", () => {
  for (const viewTag of [-1, 256, 0.5, Number.NaN]) {
    assert.throws(() => buildBuckets([{ viewTag, record: rec(0) }]), /bad view tag/);
  }
  assert.throws(() => buildBuckets([{ viewTag: 1, record: { ...rec(0), announcementPubKey: ("0x02" + "ab".repeat(31)) as Hex } }]), /bad announcement key/);
});

test("malformed bucket negatives: corrupted answer yields a different bucket, never a silent match", () => {
  const { buckets, s0, s1 } = fixture(50);
  const client = new XorPirClient();
  const t = buildBucketTarget(buckets);
  const next = prng(31337);
  const p = generateBitmaskPair(t, VIEW_TAG_BUCKETS, maskBytes(next));
  const a0 = s0.answerBatch([p.server0]);
  const a1 = s1.answerBatch([p.server1]);
  const good = client.reconstructBatch(a0, a1, s0.bucketSize)[0]!;
  assert.deepEqual(good, buckets[t]);
  for (const pos of [0, 5, a1.length - 1]) {
    const bad = a1.slice();
    bad[pos] = bad[pos]! ^ 0x01;
    const out = client.reconstructBatch(a0, bad, s0.bucketSize)[0]!;
    assert.notDeepEqual(out, buckets[t], "flip at " + pos + " must change the result");
  }
});

function buildBucketTarget(buckets: Uint8Array[]): number {
  return buckets.findIndex((b) => decodeBucket(b).length > 0);
}

test("mismatched server snapshots are rejected by the scan", () => {
  const a = buildBuckets([{ viewTag: 1, record: rec(1) }]);
  const b = buildBuckets([{ viewTag: 1, record: rec(1) }, { viewTag: 1, record: rec(2) }]);
  assert.throws(() => scanReceiptsPir(new XorPirServer(0, a), new XorPirServer(1, b)), /different snapshots|xor length mismatch/);
});

test("decodeBucket ignores unoccupied slots and tolerates a zero-count bucket", () => {
  const buckets = buildBuckets([{ viewTag: 2, record: rec(1) }]);
  const zeroed = buckets[2]!.slice();
  zeroed[4] = 0; // clear the occupied flag of slot 0
  assert.equal(decodeBucket(zeroed).length, 0);
  assert.equal(decodeBucket(buckets[9]!).length, 0);
});

test("0-outbound-call regression: PIR scan and derivation touch no network, storage or clipboard", () => {
  const g = globalThis as Record<string, unknown>;
  const calls: string[] = [];
  const names = ["fetch", "XMLHttpRequest", "WebSocket", "indexedDB", "localStorage", "sessionStorage", "navigator"];
  const saved = new Map<string, PropertyDescriptor | undefined>();
  const trap = (n: string) =>
    new Proxy(function () {}, {
      get: (_t, k) => { calls.push(n + "." + String(k)); return undefined; },
      apply: () => { calls.push(n + "()"); throw new Error(n + " blocked"); },
      construct: () => { calls.push("new " + n); throw new Error(n + " blocked"); },
    });
  for (const n of names) {
    saved.set(n, Object.getOwnPropertyDescriptor(g, n));
    Object.defineProperty(g, n, { value: trap(n), configurable: true, writable: true });
  }
  let records = 0;
  let derived = 0;
  try {
    const { s0, s1 } = fixture(64);
    records = scanReceiptsPir(s0, s1).records.length;
    const keys = providerKeysFromSeed(new TextEncoder().encode("pir-stress"));
    const meta = decodeMetaAddress(encodeMetaAddress(metaOf(keys)));
    for (let i = 0; i < 16; i++) { deriveStealthAddress(meta); derived++; }
  } finally {
    for (const [k, d] of saved) {
      if (d) Object.defineProperty(g, k, d);
      else delete g[k];
    }
  }
  assert.equal(records, 64);
  assert.equal(derived, 16);
  assert.deepEqual(calls, []);
});
