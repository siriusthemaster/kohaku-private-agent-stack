// Regression tests for statement binding, statement word canonicality, PIR decoding bounds and
// challenge amount range. Deterministic, no network.
import { test } from "node:test";
import assert from "node:assert/strict";
import { bytesToHex, type Hex } from "../src/bytes.ts";
import { word, type SweepAuth } from "../src/abi.ts";
import { contextHashOf, nullifierOf, statementOf, sweepDigest } from "../src/innocence.ts";
import { checkAnnouncement, providerKeysFromSeed, recoverCompressed, signDigest } from "../src/stealth.ts";
import { buildBuckets, decodeBucket, XorPirServer, RECORD_SIZE, VIEW_TAG_BUCKETS, type PirRecord } from "../src/pir.ts";
import { validateChallenge } from "../src/challenge.ts";

const BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const UINT256_MAX = (1n << 256n) - 1n;

// Vectors produced by contracts/test/BindingRegression.t.sol test_parityVectors (chain id 31337).
const IMPL = "0x2e234dae75c793f67a35089c9d99245e1c58470b" as Hex;
const VERIFIER = "0x5615deb798bb3e4dfa0139dfa1b3d433cc23b72f" as Hex;
const AUTH: SweepAuth = {
  stealth: "0xe05fcc23807536bee418f142d19fa0d21bb0cff7",
  asset: "0x0000000000000000000000000000000000000000",
  treasury: "0x00000000000000000000000000000000000007ea",
  sponsor: "0x0000000000000000000000000000000000000b0b",
  amount: 10n ** 18n,
  fee: 10n ** 16n,
  maxFee: 10n ** 16n,
  nonce: 0n,
  deadline: 1_800_000_600n,
  requestId: "0x5adac62d109fffbdb33383f3d0e94a5d119de8413f1c5db806cc8eae3b857f5e",
};

test("parity: nullifier, context hash and EIP-712 digest match Solidity", () => {
  assert.equal(nullifierOf(AUTH.stealth, AUTH.requestId), PARITY.nullifier);
  assert.equal(contextHashOf(31337, IMPL, VERIFIER, AUTH), PARITY.context);
  assert.equal(bytesToHex(sweepDigest(31337, IMPL, AUTH)), PARITY.digest);
});

test("statement binds the implementation and the verifier address", () => {
  const other = "0x00000000000000000000000000000000000000aa" as Hex;
  const base = statementOf(31337, IMPL, VERIFIER, 111n, 222n, AUTH);
  const otherImpl = statementOf(31337, other, VERIFIER, 111n, 222n, AUTH);
  const otherVerifier = statementOf(31337, IMPL, other, 111n, 222n, AUTH);
  assert.notEqual(base[4], otherImpl[4]);
  assert.notEqual(base[4], otherVerifier[4]);
  assert.notEqual(otherImpl[4], otherVerifier[4]);
  assert.deepEqual(base.slice(0, 4), otherImpl.slice(0, 4));
});

test("statement words are canonical BN254 scalar field elements", () => {
  for (let i = 0; i < 256; i++) {
    const a = { ...AUTH, requestId: ("0x" + i.toString(16).padStart(64, "0")) as Hex, nonce: BigInt(i) };
    for (const x of statementOf(31337, IMPL, VERIFIER, 111n, 222n, a)) assert.ok(x < BN254_R);
  }
});

test("statementOf rejects an amount or root that is not a canonical field element", () => {
  assert.throws(() => statementOf(31337, IMPL, VERIFIER, 111n, 222n, { ...AUTH, amount: BN254_R }), /field/);
  assert.throws(() => statementOf(31337, IMPL, VERIFIER, BN254_R, 222n, AUTH), /field/);
  assert.throws(() => statementOf(31337, IMPL, VERIFIER, 111n, BN254_R + 1n, AUTH), /field/);
  assert.equal(statementOf(31337, IMPL, VERIFIER, 111n, 222n, { ...AUTH, amount: BN254_R - 1n })[3], BN254_R - 1n);
});

test("SDK recovery rejects v in {0,1}, which the contract normalises and accepts", () => {
  const digest = sweepDigest(31337, IMPL, AUTH);
  const key = new Uint8Array(32);
  key[31] = 7;
  const sig = signDigest(digest, key);
  assert.ok(recoverCompressed(digest, sig) !== null);
  const raw = sig.slice();
  raw[64] = raw[64]! - 27;
  assert.equal(recoverCompressed(digest, raw), null);
});

test("announcement parsing: malformed keys return null instead of throwing", () => {
  const keys = providerKeysFromSeed(new TextEncoder().encode("announcement-parse"));
  assert.equal(checkAnnouncement(keys, "0x02" + "ff".repeat(32)), null, "x >= field prime");
  assert.equal(checkAnnouncement(keys, "0x04" + "11".repeat(32)), null, "uncompressed prefix with 33 bytes");
  assert.equal(checkAnnouncement(keys, "0x02" + "11".repeat(31)), null, "short key");
  assert.equal(checkAnnouncement(keys, "zz"), null, "not hex");
  assert.equal(checkAnnouncement(keys, "0x"), null, "empty");
});

function rec(i: number): PirRecord {
  return {
    stealthAddress: ("0x" + (i + 1).toString(16).padStart(40, "0")) as Hex,
    announcementPubKey: ("0x02" + "ab".repeat(32)) as Hex,
    blockNumber: 1,
    amount: 0n,
    requestId: ("0x" + "00".repeat(32)) as Hex,
  };
}

test("decodeBucket rejects a record count above the bucket capacity", () => {
  const b = new Uint8Array(4 + RECORD_SIZE);
  b.set([0x00, 0x0f, 0x42, 0x40], 0); // claims 1_000_000 records in a one-record bucket
  assert.throws(() => decodeBucket(b), /capacity/);
  b.set([0x00, 0x00, 0x00, 0x02], 0);
  assert.throws(() => decodeBucket(b), /capacity/);
  b.set([0xff, 0xff, 0xff, 0xff], 0);
  assert.throws(() => decodeBucket(b), /capacity/);
  assert.throws(() => decodeBucket(new Uint8Array(3)), /bucket/);
});

test("decodeBucket accepts a count equal to the capacity", () => {
  const buckets = buildBuckets([0, 1, 2].map((i) => ({ viewTag: 9, record: rec(i) })));
  assert.equal(decodeBucket(buckets[9]!).length, 3);
  assert.equal(decodeBucket(buckets[0]!).length, 0);
  assert.equal(decodeBucket(new Uint8Array(4)).length, 0);
});

test("spec note: a full PIR scan transfers the whole database from each server", () => {
  const buckets = buildBuckets(Array.from({ length: 20 }, (_, i) => ({ viewTag: i, record: rec(i) })));
  const s0 = new XorPirServer(0, buckets);
  const a = s0.answerBatch(new Array(VIEW_TAG_BUCKETS).fill(new Uint8Array(32)));
  const dbBytes = buckets.reduce((n, b) => n + b.length, 0);
  assert.equal(a.length, dbBytes);
});

function challengeWith(amount: string) {
  return {
    version: 1,
    scheme: "exact-stealth",
    requestId: "0x" + "11".repeat(32),
    resource: "/r",
    stealthMetaAddress:
      "st:eth:0x" +
      bytesToHex(providerKeysFromSeed(new TextEncoder().encode("x")).spendingPub).slice(2) +
      bytesToHex(providerKeysFromSeed(new TextEncoder().encode("y")).viewingPub).slice(2),
    chainId: 31337,
    asset: "0x0000000000000000000000000000000000000000",
    amount,
    expiry: 1,
    settlement: "0x0000000000000000000000000000000000000001",
  };
}

test("challenge amount is bounded by 2^256 - 1", () => {
  assert.throws(() => validateChallenge(challengeWith("9".repeat(78))), /amount/);
  assert.throws(() => validateChallenge(challengeWith((UINT256_MAX + 1n).toString())), /amount/);
  validateChallenge(challengeWith(UINT256_MAX.toString()));
  validateChallenge(challengeWith("1"));
});

test("word() range checks bigint input", () => {
  assert.throws(() => word(1n << 256n), /overflow/);
  assert.equal(word(UINT256_MAX), "f".repeat(64));
  assert.throws(() => word("0x" + "1".repeat(65)));
});

const PARITY = {
  nullifier: 0x1c03ae681df33479c9176e8d06893654a5707bb0e611b7d4124b095e0fce369fn,
  context: 0x137f41a46062c01c3c55e4c91a8dc86030eaf449a3a8d76bbfd114bc9cd1c5f3n,
  digest: "0x0fd9ad0c1745fa9a3d9217c1f51973846161946caa4b22d2bf83dcce2fcd0fcb",
};
