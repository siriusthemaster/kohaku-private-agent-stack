import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import type { ChildProcess } from "node:child_process";
import { runE2E, startAnvil, type E2EResult } from "../src/e2e.ts";

const root = fileURLToPath(new URL("../..", import.meta.url)).replace(/\/$/, "");
const PORT = 18545;
let anvil: ChildProcess;
let result: E2EResult;

before(async () => {
  anvil = await startAnvil(PORT);
  result = await runE2E({ root, port: PORT });
});

after(() => {
  anvil?.kill();
});

test("e2e: unpaid request receives HTTP 402 with meta-address, amount, expiry and nonce", () => {
  assert.equal(result.firstStatus, 402);
  assert.match(result.challenge.stealthMetaAddress, /^st:eth:0x[0-9a-f]{132}$/);
  assert.equal(result.challenge.amount, (10n ** 17n).toString());
  assert.ok(result.challenge.expiry > 0);
  assert.match(result.challenge.requestId, /^0x[0-9a-f]{64}$/);
});

test("e2e: payment lands on a fresh stealth address with its announcement", () => {
  assert.ok(result.announcementSeen);
  assert.notEqual(result.stealthAddress, result.payerAddress);
});

test("e2e: Agent B discovers the payment through 2-server XOR-PIR", () => {
  assert.ok(result.pirRecovered);
  assert.equal(result.singleServerMasks, 256, "full scan sends 256 masks to each server");
  assert.ok(result.pirRecords >= 41);
});

test("e2e: innocence-checked sponsored EIP-7702 sweep moves funds and stealth ends empty", () => {
  assert.equal(result.stealthCode, "0xef0100" + result.stack.slice(2));
  assert.ok(result.treasuryIsEoaOrDelegated, "delegated stealth account is still classified as EOA-or-7702");
  const fee = 10n ** 15n;
  assert.equal(result.treasuryBalance, 10000n * 10n ** 18n + 10n ** 17n - fee);
  assert.equal(result.stealthBalanceAfter, 0n);
  // Sponsor paid gas and received the fee.
  assert.ok(result.sponsorBalanceAfter > result.sponsorBalanceBefore - fee, "sponsor reimbursed by signed fee");
});

test("e2e: retry with payment proof returns 200 and replay is rejected", () => {
  assert.equal(result.finalStatus, 200);
  assert.equal(result.replayStatus, 402);
});

test("e2e: replay with a case variant of the used proof is rejected", () => {
  assert.equal(result.caseReplayStatus, 402);
});

test("e2e: the public stealth address alone, or with another requestId, is not a payment proof", () => {
  assert.equal(result.stealthOnlyProofStatus, 402);
  assert.equal(result.wrongRequestProofStatus, 402);
});
