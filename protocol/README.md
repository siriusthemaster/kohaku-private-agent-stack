# kohaku-private-agent-stack: protocol layer

Local, end-to-end reference for private AI agent payments:

1. Agent A requests a protected resource from Agent B and receives an HTTP `402 Payment Required` challenge. The challenge carries Agent B's ERC-6538 stealth meta-address, the amount, an expiry and a nonce (`requestId`).
2. Agent A derives a fresh ERC-5564 scheme 1 stealth address offline, then pays through `PrivateAgentStack.payNative` / `payERC20`, which moves the asset and emits the ERC-5564 `Announcement` in one call.
3. Agent B discovers the payment with 2-server information-theoretic XOR-PIR over 256 fixed-size view-tag buckets. Each server sees 256 uniformly random masks and learns nothing about which announcements Agent B can spend.
4. Agent B builds a clean-funds inclusion proof for the immutable `IInnocenceVerifier`, signs a `SweepAuthorization` with the one-time stealth key, and a sponsor submits the EIP-7702 delegated `sweep7702`. The stealth account never needs its own ETH for gas; the sponsor is reimbursed the signed fee.

## #build quickstart

```sh
# 1. install TypeScript dependencies
npm ci
# 2. compile the contracts
forge build
# 3. run the Foundry unit, fuzz and invariant suites
forge test -vv
# 4. run the TypeScript end-to-end, PIR privacy and 0-outbound-call tests (starts a local anvil)
npm test
```

Optional: `npm run demo` prints the end-to-end result. `sh scripts/fuzz-commit-seeded.sh` reruns Foundry with the fuzz seed derived from the commit SHA.

## Layout

| Path | Contents |
| --- | --- |
| `contracts/src/PrivateAgentStack.sol` | Atomic stealth payment + announcement, EIP-7702 sweep with innocence check, global nullifier, `0xef0100`-preserving account classification |
| `contracts/src/interfaces/IInnocenceVerifier.sol` | Proof-system-agnostic verifier interface, statement `[stateRoot, aspRoot, nullifierHash, withdrawnValue, contextHash]` |
| `contracts/src/verifiers/KeccakStatementInnocenceVerifier.sol` | Hash-only verifier: Keccak-256 Merkle inclusion of the statement in an immutable statement tree |
| `contracts/test/` | Unit, fuzz, gas and stateful invariant tests |
| `sdk/src/` | Challenge codec, ERC-5564 scheme 1, XOR-PIR, EIP-712 sweep signing, statement builder mirroring the contract, provider payment ledger, anvil end-to-end runner |
| `sdk/test/` | End-to-end flow on local anvil, PIR privacy, Tacit PR #494 0-outbound-call test |

## Invariants

- A payment and its announcement are emitted together or not at all.
- A sweep executes only in an account whose code is the EIP-7702 designator `0xef0100 || implementation` pointing at this implementation.
- A sweep executes only with the stealth key's EIP-712 signature over the exact authorization, a fresh nonce, an unexpired deadline, a fee within the signed cap, and an accepted innocence proof for the statement derived from that authorization.
- The statement context hash binds the chain id, the implementation address and the verifier address, so a statement and proof made for one deployment are rejected by any other deployment.
- Every statement word is a canonical BN254 scalar field element: the nullifier and context hash are reduced mod r, roots and amounts at or above r are rejected, and the bundled verifier rejects non-canonical words.
- Nullifiers are global and derived from the calling delegated account, so one delegated account cannot consume another account's nullifier.
- `isEoaOr7702Delegated` returns true for plain EOAs and for `0xef0100` delegated EOAs, and false for ordinary contracts.
- Value conservation: every wei paid to a stealth account is still there or has been swept to the signed treasury and sponsor; the implementation holds nothing.

## What proofs and tests do not cover

- The bundled `KeccakStatementInnocenceVerifier` is transparent, not zero-knowledge. It proves that the exact public statement is a leaf of a statement tree fixed at deployment. It does not prove knowledge of a deposit secret or association-set membership by itself; the statement set is curated off chain. It shows the sweep is bound to a proof-system-agnostic interface that a Groth16 or future STARK verifier can also implement.
- The statement tree in the demo and tests is built locally for the planned sweep. There is no on-chain association-set update path.
- EIP-7702 delegation is simulated with `anvil_setCode` / `vm.etch` writing the `0xef0100` designator. No signed type-4 authorization transaction is broadcast, so authorization-list validation, nonce binding of the authorization tuple and delegation gas costs are not exercised.
- The PIR servers run in process. The privacy test proves single-server query uniformity exhaustively for 8-record masks and checks the 256-bit construction; it does not model network metadata such as IP addresses, timing or traffic analysis. Privacy requires the two servers not to collude and to serve identical snapshots.
- PIR records carry the view tag bucket, stealth address, announcement key, block number and request id. Payment amounts are not stored in the bucket.
- The HTTP service accepts a payment proof `stealthAddress:requestId` once per requestId, only after the local PIR scan recovers the stealth address and a StealthPayment event shows at least the challenged amount of the challenged asset for that requestId. The proof names public on-chain data, so it is a demo of the ledger checks, not an authentication of the caller. Challenge expiry is carried in the challenge but the demo service does not enforce it on redemption.
- The PIR client bounds each bucket's record count by the bucket size. XOR-PIR answers carry no integrity check of their own.
- Foundry tests use a local EVM (Prague). Nothing is deployed to a public network, and no external audit has been performed.
- Gas figures are local measurements and exclude the EIP-7702 per-authorization intrinsic cost.
