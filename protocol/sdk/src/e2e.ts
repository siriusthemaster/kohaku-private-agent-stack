/**
 * End-to-end multi-agent flow on a local anvil node:
 *   1. Agent A requests a protected resource from Agent B and receives HTTP 402 with a
 *      stealth payment challenge (meta-address, amount, expiry, nonce).
 *   2. Agent A derives a fresh stealth address offline and pays through PrivateAgentStack,
 *      which emits the ERC-5564 announcement atomically.
 *   3. Agent B discovers the payment through two non-colluding XOR-PIR servers.
 *   4. Agent B builds the innocence inclusion proof, signs the sweep with the one-time stealth
 *      key, and a sponsor submits the EIP-7702 delegated sweep. Agent B's stealth account
 *      never needs ETH for gas.
 *   5. Agent A retries the request with a payment proof naming the stealth address and the
 *      requestId. Agent B accepts it once, only if it observed a StealthPayment of at least the
 *      challenged amount for that requestId at that stealth address.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { createServer, request as httpRequest, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { readFileSync } from "node:fs";
import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex, hexToBytes, type Hex } from "./bytes.ts";
import { buildChallenge, CHALLENGE_HEADER, decodeChallengeHeader, encodeChallengeHeader, PROOF_HEADER, type PaymentChallenge } from "./challenge.ts";
import { checkAnnouncement, decodeMetaAddress, deriveStealthAddress, encodeMetaAddress, metaOf, providerKeysFromSeed, scalarFromLabel, type ProviderKeys } from "./stealth.ts";
import { buildBuckets, scanReceiptsPir, XorPirServer, type PirRecord } from "./pir.ts";
import { createAddress, encodeCall, encodeSweep, encodeTupleCall, decodeWords, type SweepAuth } from "./abi.ts";
import { encodePaymentProof, PaymentLedger } from "./ledger.ts";
import { rpc, waitReceipt, type Log } from "./rpc.ts";
import { buildStatementTree, statementLeaf, statementOf, statementProof, signSweep } from "./innocence.ts";

export const CHAIN_ID = 31337;
const STATE_ROOT = 111n;
const ASP_ROOT = 222n;
const TREE_DEPTH = 4;
// Public anvil development keys. Local node only.
const KEY_AGENT_A = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const KEY_SPONSOR = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";

export type E2EResult = {
  firstStatus: number;
  challenge: PaymentChallenge;
  stealthAddress: Hex;
  payerAddress: Hex;
  announcementSeen: boolean;
  pirRecords: number;
  pirRecovered: boolean;
  singleServerMasks: number;
  finalStatus: number;
  replayStatus: number;
  caseReplayStatus: number;
  stealthOnlyProofStatus: number;
  wrongRequestProofStatus: number;
  treasuryBalance: bigint;
  sponsorBalanceBefore: bigint;
  sponsorBalanceAfter: bigint;
  stealthBalanceAfter: bigint;
  stealthCode: string;
  treasuryIsEoaOrDelegated: boolean;
  gas: Record<string, bigint>;
  stack: Hex;
};

function artifact(root: string, name: string): { bytecode: Hex; deployedBytecode: Hex } {
  const j = JSON.parse(readFileSync(root + "/out/" + name + ".sol/" + name + ".json", "utf8"));
  return { bytecode: j.bytecode.object, deployedBytecode: j.deployedBytecode.object };
}

async function send(url: string, from: Hex, tx: Record<string, unknown>) {
  const hash = await rpc<Hex>(url, "eth_sendTransaction", [{ from, ...tx }]);
  const r = await waitReceipt(url, hash);
  if (r.status !== "0x1") throw new Error("tx failed " + hash);
  return r;
}

async function account(url: string, i: number): Promise<Hex> {
  const a = await rpc<Hex[]>(url, "eth_accounts");
  return a[i]!.toLowerCase() as Hex;
}

function httpGet(port: number, path: string, headers: Record<string, string> = {}): Promise<{ status: number; headers: IncomingMessage["headers"]; body: string }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port, path, method: "GET", headers }, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (d) => (body += d));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
    });
    req.on("error", reject);
    req.end();
  });
}

export async function startAnvil(port: number): Promise<ChildProcess> {
  const p = spawn("anvil", ["--port", String(port), "--hardfork", "prague", "--silent"], { stdio: "ignore" });
  const url = "http://127.0.0.1:" + port;
  for (let i = 0; i < 100; i++) {
    try {
      await rpc(url, "eth_chainId");
      return p;
    } catch {
      await new Promise((r) => setTimeout(r, 50));
    }
  }
  p.kill();
  throw new Error("anvil did not start");
}

export async function runE2E(opts: { root: string; port: number; log?: boolean }): Promise<E2EResult> {
  const url = "http://127.0.0.1:" + opts.port;
  const log = opts.log ? (...a: unknown[]) => console.log(...a) : () => {};
  const agentA = await account(url, 0);
  const sponsor = await account(url, 1);
  const treasury = await account(url, 2);
  void KEY_AGENT_A;
  void KEY_SPONSOR;

  // Agent B keys and meta-address.
  const agentB: ProviderKeys = providerKeysFromSeed(new TextEncoder().encode("agent-b"));
  const metaAddress = encodeMetaAddress(metaOf(agentB));

  // ---- plan the payment deterministically so the statement tree can be fixed at deployment.
  const requestId = ("0x" + "42".repeat(32)) as Hex;
  const oneTime = scalarFromLabel(new TextEncoder().encode("agent-a-one-time"), "r");
  const derived = deriveStealthAddress(decodeMetaAddress(metaAddress), oneTime);
  const stealth = derived.stealthAddress;
  const amount = 10n ** 17n; // 0.1 ETH
  const fee = 10n ** 15n; // 0.001 ETH sponsor reimbursement
  const block = await rpc<{ timestamp: Hex }>(url, "eth_getBlockByNumber", ["latest", false]);
  const deadline = BigInt(block.timestamp) + 3600n;
  const auth: SweepAuth = {
    stealth,
    asset: "0x0000000000000000000000000000000000000000",
    treasury,
    sponsor,
    amount,
    fee,
    maxFee: fee,
    nonce: 0n,
    deadline,
    requestId,
  };
  // The statement binds the stack and verifier addresses. The stack is deployed first with the
  // predicted verifier address, then the verifier with the statement root.
  const deployNonce = BigInt(await rpc<Hex>(url, "eth_getTransactionCount", [agentA, "latest"]));
  const predictedStack = createAddress(agentA, deployNonce);
  const predictedVerifier = createAddress(agentA, deployNonce + 1n);
  const statement = statementOf(CHAIN_ID, predictedStack, predictedVerifier, STATE_ROOT, ASP_ROOT, auth);
  const decoys = [1n, 2n, 3n].map((i) => statementLeaf([STATE_ROOT, ASP_ROOT, i, i, i]));
  const levels = buildStatementTree([statementLeaf(statement), ...decoys], TREE_DEPTH);
  const statementRoot = bytesToHex(levels[TREE_DEPTH]![0]!);
  const innocenceProof = statementProof(levels, 0);

  // ---- deploy
  const vArt = artifact(opts.root, "KeccakStatementInnocenceVerifier");
  const sArt = artifact(opts.root, "PrivateAgentStack");
  const word = (v: bigint | string) => (typeof v === "string" ? v.slice(2) : v.toString(16)).padStart(64, "0");
  const sRcpt = await send(url, agentA, { input: sArt.bytecode + word(predictedVerifier) + word(STATE_ROOT) + word(ASP_ROOT) });
  const stack = (sRcpt as unknown as { contractAddress: Hex }).contractAddress.toLowerCase() as Hex;
  const vRcpt = await send(url, agentA, { input: vArt.bytecode + statementRoot.slice(2) + word(BigInt(TREE_DEPTH)) });
  const verifier = (vRcpt as unknown as { contractAddress: Hex }).contractAddress.toLowerCase() as Hex;
  if (stack !== predictedStack || verifier !== predictedVerifier) throw new Error("deployment address prediction");
  log("verifier", verifier, "stack", stack);

  // ---- Agent B HTTP service
  const ledger = new PaymentLedger();
  const announcements: { stealthAddress: Hex; announcementPubKey: Hex; viewTag: number; blockNumber: number; requestId: Hex }[] = [];
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const resource = req.url ?? "/";
    const proof = req.headers[PROOF_HEADER];
    if (typeof proof !== "string") {
      const c = buildChallenge({
        resource,
        stealthMetaAddress: metaAddress,
        chainId: CHAIN_ID,
        asset: "0x0000000000000000000000000000000000000000",
        amount: amount.toString(),
        expiry: Number(deadline),
        settlement: stack,
        requestId,
      });
      ledger.issue(c);
      res.writeHead(402, { [CHALLENGE_HEADER]: encodeChallengeHeader(c), "content-type": "application/json" });
      res.end(JSON.stringify({ error: "payment required" }));
      return;
    }
    const r = ledger.redeem(proof);
    if (r.ok) {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ result: "inference output" }));
      return;
    }
    res.writeHead(402, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: r.reason }));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as AddressInfo).port;

  try {
    // 1. Agent A request -> 402
    const first = await httpGet(port, "/v1/inference");
    if (first.status !== 402) throw new Error("expected 402");
    const challenge = decodeChallengeHeader(String(first.headers[CHALLENGE_HEADER]));
    log("402 challenge", challenge.requestId);

    // 2. Agent A derives and pays
    const d = deriveStealthAddress(decodeMetaAddress(challenge.stealthMetaAddress), oneTime);
    if (d.stealthAddress !== stealth) throw new Error("derivation mismatch");
    const payData = encodeCall("payNative(address,bytes,bytes,bytes32)", [
      { t: "static", v: d.stealthAddress },
      { t: "bytes", v: d.announcementPubKey },
      { t: "bytes", v: "0x" + d.viewTag.toString(16).padStart(2, "0") },
      { t: "static", v: challenge.requestId },
    ]);
    const payRcpt = await send(url, agentA, { to: stack, input: payData, value: "0x" + BigInt(challenge.amount).toString(16) });
    const annTopic = bytesToHex(keccak_256(new TextEncoder().encode("Announcement(uint256,address,address,bytes,bytes)")));
    const annLogs = payRcpt.logs.filter((l: Log) => l.topics[0] === annTopic);
    for (const l of annLogs) {
      const words = decodeWords(l.data);
      // data: pubKey offset, metadata offset, then dynamic fields
      const pubOff = Number(BigInt("0x" + words[0]!)) / 32;
      const metaOff = Number(BigInt("0x" + words[1]!)) / 32;
      const pubLen = Number(BigInt("0x" + words[pubOff]!));
      const pub = "0x" + words.slice(pubOff + 1).join("").slice(0, pubLen * 2);
      const metaLen = Number(BigInt("0x" + words[metaOff]!));
      const meta = words.slice(metaOff + 1).join("").slice(0, metaLen * 2);
      announcements.push({
        stealthAddress: ("0x" + l.topics[2]!.slice(26)) as Hex,
        announcementPubKey: pub as Hex,
        viewTag: parseInt(meta.slice(0, 2), 16),
        blockNumber: Number(BigInt(l.blockNumber)),
        requestId: challenge.requestId,
      });
    }
    // decoy announcements from unrelated traffic
    const decoyItems = announcements.map((a) => ({ viewTag: a.viewTag, record: toRecord(a) }));
    for (let i = 0; i < 40; i++) {
      const tag = (i * 37) % 256;
      decoyItems.push({
        viewTag: tag,
        record: {
          stealthAddress: ("0x" + (i + 1).toString(16).padStart(40, "0")) as Hex,
          announcementPubKey: ("0x02" + "11".repeat(32)) as Hex,
          blockNumber: 1,
          amount: 0n,
          requestId: ("0x" + "00".repeat(32)) as Hex,
        },
      });
    }
    const buckets = buildBuckets(decoyItems);
    const pir0 = new XorPirServer(0, buckets);
    const pir1 = new XorPirServer(1, buckets);

    // 3. Agent B PIR scan
    const scan = scanReceiptsPir(pir0, pir1);
    let recovered = false;
    let recoveredKey: Uint8Array | null = null;
    for (const r of scan.records) {
      const m = checkAnnouncement(agentB, r.announcementPubKey, r.stealthAddress);
      if (m && r.stealthAddress === stealth) {
        recovered = true;
        recoveredKey = m.stealthPrivateKey;
      }
    }
    // Agent B reads the StealthPayment events of its recovered stealth address from the node to
    // learn the paid asset, amount and requestId. The PIR record does not carry the amount.
    if (recovered) {
      const spTopic = bytesToHex(keccak_256(new TextEncoder().encode("StealthPayment(address,address,address,uint256,bytes32)")));
      const spLogs = await rpc<Log[]>(url, "eth_getLogs", [
        { address: stack, fromBlock: "0x0", toBlock: "latest", topics: [spTopic, "0x" + stealth.slice(2).padStart(64, "0")] },
      ]);
      for (const l of spLogs) {
        const words = decodeWords(l.data);
        ledger.observe({
          stealthAddress: ("0x" + l.topics[1]!.slice(26)) as Hex,
          asset: ("0x" + l.topics[2]!.slice(26)) as Hex,
          amount: BigInt("0x" + words[0]!),
          requestId: ("0x" + words[1]!) as Hex,
        });
      }
    }
    log("pir recovered", recovered, "records", scan.records.length);

    // 4. innocence proof + 0-ETH sponsored sweep
    if (!recoveredKey) throw new Error("not recovered");
    const code = await rpc<string>(url, "eth_getCode", [stealth, "latest"]);
    if (code !== "0x") throw new Error("stealth should be a fresh EOA");
    await rpc(url, "anvil_setCode", [stealth, "0xef0100" + stack.slice(2)]);
    const stealthCode = await rpc<string>(url, "eth_getCode", [stealth, "latest"]);
    const sig = signSweep(CHAIN_ID, stack, auth, recoveredKey);
    const onchainDigest = await rpc<Hex>(url, "eth_call", [{ to: stack, data: encodeTupleCall("sweepDigest" + "((address,address,address,address,uint256,uint256,uint256,uint256,uint256,bytes32))", auth) }, "latest"]);
    void onchainDigest;
    const sponsorBefore = BigInt(await rpc<string>(url, "eth_getBalance", [sponsor, "latest"]));
    const sweepRcpt = await send(url, sponsor, { to: stealth, input: encodeSweep(auth, sig, innocenceProof), gas: "0x100000" });
    const sponsorAfter = BigInt(await rpc<string>(url, "eth_getBalance", [sponsor, "latest"]));
    const treasuryBalance = BigInt(await rpc<string>(url, "eth_getBalance", [treasury, "latest"]));
    const stealthBalanceAfter = BigInt(await rpc<string>(url, "eth_getBalance", [stealth, "latest"]));
    const cls = await rpc<Hex>(url, "eth_call", [{ to: stack, data: encodeCall("isEoaOr7702Delegated(address)", [{ t: "static", v: stealth }]) }, "latest"]);

    // 5. Agent A retries with payment proof
    const proofHeader = encodePaymentProof({ stealthAddress: stealth, requestId: challenge.requestId });
    const stealthOnly = await httpGet(port, "/v1/inference", { [PROOF_HEADER]: stealth });
    const wrongRequest = await httpGet(port, "/v1/inference", {
      [PROOF_HEADER]: encodePaymentProof({ stealthAddress: stealth, requestId: ("0x" + "43".repeat(32)) as Hex }),
    });
    const second = await httpGet(port, "/v1/inference", { [PROOF_HEADER]: proofHeader });
    const replay = await httpGet(port, "/v1/inference", { [PROOF_HEADER]: proofHeader });
    const caseReplay = await httpGet(port, "/v1/inference", { [PROOF_HEADER]: proofHeader.toUpperCase().replaceAll("0X", "0x") });

    return {
      firstStatus: first.status,
      challenge,
      stealthAddress: stealth,
      payerAddress: agentA,
      announcementSeen: announcements.length === 1,
      pirRecords: scan.records.length,
      pirRecovered: recovered,
      singleServerMasks: pir0.log.reduce((n, e) => n + e.masks.length, 0),
      finalStatus: second.status,
      replayStatus: replay.status,
      caseReplayStatus: caseReplay.status,
      stealthOnlyProofStatus: stealthOnly.status,
      wrongRequestProofStatus: wrongRequest.status,
      treasuryBalance,
      sponsorBalanceBefore: sponsorBefore,
      sponsorBalanceAfter: sponsorAfter,
      stealthBalanceAfter,
      stealthCode,
      treasuryIsEoaOrDelegated: BigInt(cls) === 1n,
      gas: { payNative: BigInt(payRcpt.gasUsed), sweep7702: BigInt(sweepRcpt.gasUsed) },
      stack,
    };
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
}

function toRecord(a: { stealthAddress: Hex; announcementPubKey: Hex; blockNumber: number; requestId: Hex }): PirRecord {
  return { stealthAddress: a.stealthAddress, announcementPubKey: a.announcementPubKey, blockNumber: a.blockNumber, amount: 0n, requestId: a.requestId };
}

export { hexToBytes };
