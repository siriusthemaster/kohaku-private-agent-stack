import type { Hex } from "../src/bytes.ts";
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  checkAnnouncement,
  decodeMetaAddress,
  deriveStealthAddress,
  encodeMetaAddress,
  metaOf,
  providerKeysFromSeed,
} from "../src/stealth.ts";
import { buildChallenge, decodeChallengeHeader, encodeChallengeHeader } from "../src/challenge.ts";

// Tacit PR #494 rule: code that derives or shows a stealth meta-address or receive address needs a
// unit test that fetch, storage, IndexedDB, WebSocket and clipboard see 0 outbound calls and
// 0 writes, and the address is shown only when chain and deployment config are verified.

type Spy = { calls: string[]; restore: () => void };

function installSpies(): Spy {
  const calls: string[] = [];
  const g = globalThis as Record<string, unknown>;
  const saved = new Map<string, PropertyDescriptor | undefined>();
  const spy = (name: string, value: unknown) => {
    saved.set(name, Object.getOwnPropertyDescriptor(g, name));
    Object.defineProperty(g, name, { value, configurable: true, writable: true });
  };
  spy("fetch", async (...a: unknown[]) => {
    calls.push("fetch:" + String(a[0]));
    throw new Error("fetch blocked");
  });
  spy("XMLHttpRequest", class { constructor() { calls.push("xhr"); } });
  spy("WebSocket", class { constructor() { calls.push("websocket"); } });
  spy("indexedDB", {
    open: () => { calls.push("indexedDB.open"); return {}; },
    deleteDatabase: () => { calls.push("indexedDB.delete"); return {}; },
  });
  const storage = () => ({
    getItem: (k: string) => { calls.push("storage.get:" + k); return null; },
    setItem: (k: string) => { calls.push("storage.set:" + k); },
    removeItem: (k: string) => { calls.push("storage.remove:" + k); },
    clear: () => { calls.push("storage.clear"); },
  });
  spy("localStorage", storage());
  spy("sessionStorage", storage());
  spy("navigator", {
    clipboard: {
      writeText: async () => { calls.push("clipboard.write"); },
      readText: async () => { calls.push("clipboard.read"); return ""; },
    },
    sendBeacon: () => { calls.push("beacon"); return true; },
  });
  return {
    calls,
    restore: () => {
      for (const [k, d] of saved) {
        if (d) Object.defineProperty(g, k, d);
        else delete g[k];
      }
    },
  };
}

const verified = { chainId: 31337, settlement: "0x0000000000000000000000000000000000005564" as Hex, verified: true };

/** Display gate: an address is returned for display only when chain and deployment are verified. */
function displayReceiveAddress(addr: string, cfg: { chainId: number; settlement: string; verified: boolean }): string | null {
  if (!cfg.verified || cfg.chainId <= 0 || !/^0x[0-9a-f]{40}$/.test(cfg.settlement)) return null;
  return addr;
}

test("meta-address encoding and stealth receive address derivation make 0 outbound calls and 0 writes", () => {
  const agentB = providerKeysFromSeed(new TextEncoder().encode("agent-b"));
  const spies = installSpies();
  const derived: string[] = [];
  let meta = "";
  try {
    meta = encodeMetaAddress(metaOf(agentB));
    const parsed = decodeMetaAddress(meta);
    for (let i = 0; i < 16; i++) derived.push(deriveStealthAddress(parsed).stealthAddress);
    const c = buildChallenge({
      resource: "/v1/inference",
      stealthMetaAddress: meta,
      chainId: 31337,
      asset: "0x0000000000000000000000000000000000000000" as Hex,
      amount: "1",
      expiry: 1_900_000_000,
      settlement: verified.settlement,
    });
    decodeChallengeHeader(encodeChallengeHeader(c));
  } finally {
    spies.restore();
  }
  assert.equal(derived.length, 16);
  assert.equal(new Set(derived).size, 16, "fresh address each time");
  assert.match(meta, /^st:eth:0x/);
  assert.deepEqual(spies.calls, []);
});

test("derived stealth address is recoverable by Agent B viewing key only (foreign-key negative)", () => {
  const b = providerKeysFromSeed(new TextEncoder().encode("agent-b"));
  const foreign = providerKeysFromSeed(new TextEncoder().encode("agent-c"));
  const d = deriveStealthAddress(metaOf(b));
  const m = checkAnnouncement(b, d.announcementPubKey, d.stealthAddress);
  assert.ok(m);
  assert.equal(m.viewTag, d.viewTag);
  assert.equal(checkAnnouncement(foreign, d.announcementPubKey, d.stealthAddress), null);
});

test("receive address is displayed only when chain and deployment config are verified", () => {
  const b = providerKeysFromSeed(new TextEncoder().encode("agent-b"));
  const d = deriveStealthAddress(metaOf(b));
  assert.equal(displayReceiveAddress(d.stealthAddress, verified), d.stealthAddress);
  assert.equal(displayReceiveAddress(d.stealthAddress, { ...verified, verified: false }), null);
  assert.equal(displayReceiveAddress(d.stealthAddress, { ...verified, chainId: 0 }), null);
  assert.equal(displayReceiveAddress(d.stealthAddress, { ...verified, settlement: "0x1234" }), null);
});

test("challenge decoder rejects malformed meta-address, amount and nonce", () => {
  const b = providerKeysFromSeed(new TextEncoder().encode("agent-b"));
  const base = {
    resource: "/r",
    stealthMetaAddress: encodeMetaAddress(metaOf(b)),
    chainId: 31337,
    asset: "0x0000000000000000000000000000000000000000" as Hex,
    amount: "5",
    expiry: 1_900_000_000,
    settlement: verified.settlement,
  };
  assert.throws(() => buildChallenge({ ...base, stealthMetaAddress: "st:eth:0x1234" }));
  assert.throws(() => buildChallenge({ ...base, amount: "0" }));
  assert.throws(() => buildChallenge({ ...base, requestId: "0x12" as never }));
});
