/** Minimal ABI encoding/decoding for the calls used by the demo. Pure. */
import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex, concatBytes, hexToBytes, utf8, type Hex } from "./bytes.ts";

export function selector(sig: string): Hex {
  return bytesToHex(keccak_256(utf8(sig)).slice(0, 4));
}

export function word(v: bigint | number | string): string {
  if (typeof v === "string") {
    const s = v.startsWith("0x") ? v.slice(2) : v;
    if (s.length > 64) throw new Error("word overflow");
    return s.toLowerCase().padStart(64, "0");
  }
  const n = BigInt(v);
  if (n < 0n) throw new Error("negative");
  if (n >> 256n !== 0n) throw new Error("word overflow");
  return n.toString(16).padStart(64, "0");
}

function dynBytes(hex: string): string {
  const s = hex.startsWith("0x") ? hex.slice(2) : hex;
  const len = s.length / 2;
  const padded = s.padEnd(Math.ceil(len / 32) * 64, "0");
  return word(len) + padded;
}

/** Encode a call with static head words and dynamic bytes arguments given by head position. */
export function encodeCall(sig: string, args: ({ t: "static"; v: bigint | number | string } | { t: "bytes"; v: string })[]): Hex {
  const headWords = args.length;
  let head = "";
  let tail = "";
  let offset = headWords * 32;
  for (const a of args) {
    if (a.t === "static") {
      head += word(a.v);
    } else {
      const enc = dynBytes(a.v);
      head += word(offset);
      tail += enc;
      offset += enc.length / 2;
    }
  }
  return (selector(sig) + head + tail) as Hex;
}

export type SweepAuth = {
  stealth: Hex;
  asset: Hex;
  treasury: Hex;
  sponsor: Hex;
  amount: bigint;
  fee: bigint;
  maxFee: bigint;
  nonce: bigint;
  deadline: bigint;
  requestId: Hex;
};

export const SWEEP_TUPLE = "(address,address,address,address,uint256,uint256,uint256,uint256,uint256,bytes32)";

export function sweepTupleWords(a: SweepAuth): string {
  return (
    word(a.stealth) +
    word(a.asset) +
    word(a.treasury) +
    word(a.sponsor) +
    word(a.amount) +
    word(a.fee) +
    word(a.maxFee) +
    word(a.nonce) +
    word(a.deadline) +
    word(a.requestId)
  );
}

/** sweepDigest((...)) and statementOf((...)): static tuple argument. */
export function encodeTupleCall(sig: string, a: SweepAuth): Hex {
  return (selector(sig) + sweepTupleWords(a)) as Hex;
}

/** sweep7702(tuple, bytes signature, bytes proof) */
export function encodeSweep(a: SweepAuth, signature: string, proof: string): Hex {
  const tuple = sweepTupleWords(a);
  const tupleLen = tuple.length / 2; // 320
  const sigEnc = dynBytes(signature);
  const proofEnc = dynBytes(proof);
  const sigOff = tupleLen + 64;
  const proofOff = sigOff + sigEnc.length / 2;
  return (selector("sweep7702(" + SWEEP_TUPLE + ",bytes,bytes)") + tuple + word(sigOff) + word(proofOff) + sigEnc + proofEnc) as Hex;
}

export function decodeWords(hex: string): string[] {
  const s = hex.startsWith("0x") ? hex.slice(2) : hex;
  const out: string[] = [];
  for (let i = 0; i + 64 <= s.length; i += 64) out.push(s.slice(i, i + 64));
  return out;
}

export function keccakHex(hex: string): Hex {
  return bytesToHex(keccak_256(hexToBytes(hex)));
}

export { concatBytes };

/** Address of the contract created by deployer with the given account nonce (CREATE). */
export function createAddress(deployer: Hex, nonce: number | bigint): Hex {
  const n = BigInt(nonce);
  if (n < 0n || n >= 1n << 64n) throw new Error("nonce out of range");
  let nonceRlp: Uint8Array;
  if (n === 0n) nonceRlp = new Uint8Array([0x80]);
  else if (n < 0x80n) nonceRlp = new Uint8Array([Number(n)]);
  else {
    const b = hexToBytes("0x" + (n.toString(16).length % 2 ? "0" : "") + n.toString(16));
    nonceRlp = concatBytes(new Uint8Array([0x80 + b.length]), b);
  }
  const addr = hexToBytes(deployer);
  if (addr.length !== 20) throw new Error("bad deployer");
  const payload = concatBytes(new Uint8Array([0x94]), addr, nonceRlp);
  const rlp = concatBytes(new Uint8Array([0xc0 + payload.length]), payload);
  return bytesToHex(keccak_256(rlp).slice(12));
}
