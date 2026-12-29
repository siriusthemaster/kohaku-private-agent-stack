/**
 * Off-chain builder for the Keccak statement tree used by KeccakStatementInnocenceVerifier,
 * and EIP-712 signing of SweepAuthorization with the one-time stealth key.
 *
 * The proof is a transparent inclusion proof, not a zero-knowledge proof. See README.
 */
import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex, concatBytes, hexToBytes, utf8, type Hex } from "./bytes.ts";
import { signDigest } from "./stealth.ts";
import { sweepTupleWords, word, type SweepAuth } from "./abi.ts";

const k = (...parts: Uint8Array[]) => keccak_256(concatBytes(...parts));
const STATEMENT_DOMAIN = keccak_256(utf8("KeccakStatementInnocenceVerifier.statement.v1"));
const CONTEXT_DOMAIN = keccak_256(utf8("PrivateAgentStack.context.v2"));
const NULLIFIER_DOMAIN = keccak_256(utf8("PrivateAgentStack.nullifier.v1"));

const w = (v: bigint | string) => hexToBytes("0x" + word(v));

/** BN254 scalar field modulus. Every statement word is a canonical element below it. */
export const SNARK_SCALAR_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

const toField = (h: Uint8Array): bigint => BigInt(bytesToHex(h)) % SNARK_SCALAR_FIELD;

function requireField(name: string, v: bigint): bigint {
  if (v < 0n || v >= SNARK_SCALAR_FIELD) throw new Error(name + " is not a canonical BN254 scalar field element");
  return v;
}

export function statementLeaf(s: bigint[]): Uint8Array {
  if (s.length !== 5) throw new Error("statement must have 5 fields");
  return k(new Uint8Array([0]), STATEMENT_DOMAIN, ...s.map((x) => w(x)));
}

export function treeNode(l: Uint8Array, r: Uint8Array): Uint8Array {
  return k(new Uint8Array([1]), l, r);
}

/** Build a full binary tree of given depth from leaves (padded with keccak256("pad"||i)). */
export function buildStatementTree(leaves: Uint8Array[], depth: number): Uint8Array[][] {
  const size = 1 << depth;
  if (leaves.length > size) throw new Error("too many leaves");
  const level0: Uint8Array[] = leaves.slice();
  for (let i = leaves.length; i < size; i++) level0.push(keccak_256(concatBytes(utf8("pad"), w(BigInt(i)))));
  const levels = [level0];
  for (let d = 0; d < depth; d++) {
    const prev = levels[d]!;
    const next: Uint8Array[] = [];
    for (let i = 0; i < prev.length; i += 2) next.push(treeNode(prev[i]!, prev[i + 1]!));
    levels.push(next);
  }
  return levels;
}

export function statementProof(levels: Uint8Array[][], index: number): Hex {
  let proof = word(index);
  let idx = index;
  for (let d = 0; d < levels.length - 1; d++) {
    proof += bytesToHex(levels[d]![idx ^ 1]!).slice(2);
    idx >>= 1;
  }
  return ("0x" + proof) as Hex;
}

/** Mirrors PrivateAgentStack.nullifierOf: keccak256(domain, stealth, requestId) mod r. */
export function nullifierOf(stealth: Hex, requestId: Hex): bigint {
  return toField(k(NULLIFIER_DOMAIN, hexToBytes(stealth), hexToBytes(requestId)));
}

/**
 * Mirrors PrivateAgentStack.contextHashOf. Binds the chain id, the implementation address and
 * the verifier address of the deployment, so a statement made for one deployment never matches
 * another deployment's statement.
 */
export function contextHashOf(chainId: number, implementation: Hex, verifier: Hex, a: SweepAuth): bigint {
  return toField(
    k(
      CONTEXT_DOMAIN,
      w(BigInt(chainId)),
      w(implementation),
      w(verifier),
      w(a.stealth),
      w(a.asset),
      w(a.treasury),
      w(a.sponsor),
      w(a.fee),
      w(a.nonce),
    ),
  );
}

/** Mirrors PrivateAgentStack.statementOf. Throws if a root or the amount is not a canonical field element. */
export function statementOf(chainId: number, implementation: Hex, verifier: Hex, stateRoot: bigint, aspRoot: bigint, a: SweepAuth): bigint[] {
  return [
    requireField("stateRoot", stateRoot),
    requireField("aspRoot", aspRoot),
    nullifierOf(a.stealth, a.requestId),
    requireField("amount", a.amount),
    contextHashOf(chainId, implementation, verifier, a),
  ];
}

export function sweepDigest(chainId: number, implementation: Hex, a: SweepAuth): Uint8Array {
  const domain = k(
    keccak_256(utf8("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")),
    keccak_256(utf8("PrivateAgentStack")),
    keccak_256(utf8("1")),
    w(BigInt(chainId)),
    w(implementation),
  );
  const typehash = keccak_256(
    utf8(
      "SweepAuthorization(address stealth,address asset,address treasury,address sponsor,uint256 amount,uint256 fee,uint256 maxFee,uint256 nonce,uint256 deadline,bytes32 requestId)",
    ),
  );
  const structHash = k(typehash, hexToBytes("0x" + sweepTupleWords(a)));
  return k(new Uint8Array([0x19, 0x01]), domain, structHash);
}

export function signSweep(chainId: number, implementation: Hex, a: SweepAuth, stealthKey: Uint8Array): Hex {
  return bytesToHex(signDigest(sweepDigest(chainId, implementation, a), stealthKey));
}
