/**
 * Provider-side payment ledger for the HTTP 402 demo service.
 *
 * The provider issues a challenge per request, records the StealthPayment events it observes
 * for stealth addresses it owns, and redeems a payment proof at most once per requestId. A
 * proof names the stealth address and the requestId it paid; the ledger accepts it only if a
 * payment for exactly that requestId, asset and at least the challenged amount was observed at
 * that stealth address. Addresses and requestIds are normalised to lowercase, so case variants
 * of a used proof are the same proof.
 */
import type { Hex } from "./bytes.ts";
import type { PaymentChallenge } from "./challenge.ts";

export type PaymentProof = { stealthAddress: Hex; requestId: Hex };

export type ObservedPayment = { stealthAddress: Hex; asset: Hex; amount: bigint; requestId: Hex };

export type RedeemResult = { ok: true } | { ok: false; reason: string };

const PROOF_RE = /^(0x[0-9a-fA-F]{40}):(0x[0-9a-fA-F]{64})$/;
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const WORD_RE = /^0x[0-9a-fA-F]{64}$/;

export function encodePaymentProof(p: PaymentProof): string {
  return p.stealthAddress.toLowerCase() + ":" + p.requestId.toLowerCase();
}

export function decodePaymentProof(header: unknown): PaymentProof | null {
  if (typeof header !== "string" || header.length > 200) return null;
  const m = PROOF_RE.exec(header.trim());
  if (!m) return null;
  return { stealthAddress: m[1]!.toLowerCase() as Hex, requestId: m[2]!.toLowerCase() as Hex };
}

export class PaymentLedger {
  private readonly issued = new Map<string, { asset: Hex; amount: bigint }>();
  private readonly payments = new Map<string, ObservedPayment[]>();
  private readonly redeemed = new Set<string>();

  issue(c: PaymentChallenge): void {
    this.issued.set(c.requestId.toLowerCase(), { asset: c.asset.toLowerCase() as Hex, amount: BigInt(c.amount) });
  }

  observe(p: ObservedPayment): void {
    if (!ADDRESS_RE.test(p.stealthAddress) || !ADDRESS_RE.test(p.asset) || !WORD_RE.test(p.requestId)) {
      throw new Error("ledger: malformed payment");
    }
    const key = p.stealthAddress.toLowerCase();
    const list = this.payments.get(key) ?? [];
    list.push({
      stealthAddress: key as Hex,
      asset: p.asset.toLowerCase() as Hex,
      amount: p.amount,
      requestId: p.requestId.toLowerCase() as Hex,
    });
    this.payments.set(key, list);
  }

  redeem(header: unknown): RedeemResult {
    const proof = decodePaymentProof(header);
    if (!proof) return { ok: false, reason: "malformed payment proof" };
    const challenge = this.issued.get(proof.requestId);
    if (!challenge) return { ok: false, reason: "unknown request" };
    if (this.redeemed.has(proof.requestId)) return { ok: false, reason: "payment proof already used" };
    const paid = (this.payments.get(proof.stealthAddress) ?? []).some(
      (p) => p.requestId === proof.requestId && p.asset === challenge.asset && p.amount >= challenge.amount,
    );
    if (!paid) return { ok: false, reason: "payment not found" };
    this.redeemed.add(proof.requestId);
    return { ok: true };
  }
}
