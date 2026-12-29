// Provider-side payment ledger used by the HTTP 402 demo service. Deterministic, no network.
import { test } from "node:test";
import assert from "node:assert/strict";
import type { Hex } from "../src/bytes.ts";
import { buildChallenge } from "../src/challenge.ts";
import { encodeMetaAddress, metaOf, providerKeysFromSeed } from "../src/stealth.ts";
import { decodePaymentProof, encodePaymentProof, PaymentLedger } from "../src/ledger.ts";

const NATIVE = "0x0000000000000000000000000000000000000000" as Hex;
const STEALTH = "0x00000000000000000000000000000000000abcde" as Hex;
const RID = ("0x" + "a1".repeat(32)) as Hex;
const OTHER_RID = ("0x" + "b2".repeat(32)) as Hex;

function ledgerWith(amount: bigint): PaymentLedger {
  const l = new PaymentLedger();
  l.issue(
    buildChallenge({
      resource: "/v1/inference",
      stealthMetaAddress: encodeMetaAddress(metaOf(providerKeysFromSeed(new TextEncoder().encode("ledger")))),
      chainId: 31337,
      asset: NATIVE,
      amount: amount.toString(),
      expiry: 1_900_000_000,
      settlement: "0x0000000000000000000000000000000000000001",
      requestId: RID,
    }),
  );
  return l;
}

const proof = encodePaymentProof({ stealthAddress: STEALTH, requestId: RID });

test("ledger: exact payment for the requestId redeems once", () => {
  const l = ledgerWith(100n);
  l.observe({ stealthAddress: STEALTH, asset: NATIVE, amount: 100n, requestId: RID });
  assert.deepEqual(l.redeem(proof), { ok: true });
  assert.deepEqual(l.redeem(proof), { ok: false, reason: "payment proof already used" });
});

test("ledger: case variants of a used proof are the same proof", () => {
  const l = ledgerWith(100n);
  l.observe({ stealthAddress: STEALTH, asset: NATIVE, amount: 100n, requestId: RID });
  assert.ok(l.redeem(proof.toUpperCase().replaceAll("0X", "0x")).ok);
  assert.equal(l.redeem(proof).ok, false);
  assert.equal(l.redeem(" " + proof + " ").ok, false);
});

test("ledger: underpayment is rejected and does not consume the request", () => {
  const l = ledgerWith(100n);
  l.observe({ stealthAddress: STEALTH, asset: NATIVE, amount: 99n, requestId: RID });
  assert.deepEqual(l.redeem(proof), { ok: false, reason: "payment not found" });
  l.observe({ stealthAddress: STEALTH, asset: NATIVE, amount: 100n, requestId: RID });
  assert.ok(l.redeem(proof).ok);
});

test("ledger: payment for another requestId or asset is rejected", () => {
  const l = ledgerWith(100n);
  l.observe({ stealthAddress: STEALTH, asset: NATIVE, amount: 1000n, requestId: OTHER_RID });
  l.observe({ stealthAddress: STEALTH, asset: "0x00000000000000000000000000000000000e2c20", amount: 1000n, requestId: RID });
  assert.equal(l.redeem(proof).ok, false);
  assert.deepEqual(l.redeem(encodePaymentProof({ stealthAddress: STEALTH, requestId: OTHER_RID })), { ok: false, reason: "unknown request" });
});

test("ledger: a bare stealth address or malformed header is not a proof", () => {
  const l = ledgerWith(100n);
  l.observe({ stealthAddress: STEALTH, asset: NATIVE, amount: 100n, requestId: RID });
  assert.equal(l.redeem(STEALTH).ok, false);
  assert.equal(l.redeem(undefined).ok, false);
  assert.equal(l.redeem(STEALTH + ":" + RID.slice(0, 40)).ok, false);
  assert.equal(decodePaymentProof(STEALTH + ":" + RID + "00"), null);
});

test("ledger: payment at another stealth address does not satisfy the proof", () => {
  const l = ledgerWith(100n);
  l.observe({ stealthAddress: "0x00000000000000000000000000000000000fffff", asset: NATIVE, amount: 100n, requestId: RID });
  assert.equal(l.redeem(proof).ok, false);
});
