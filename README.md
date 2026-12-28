# kohaku-private-agent-stack

Reference implementation of an end-to-end private AI agent payment stack on Ethereum. Independent of any token, fee, or operator set.

## Architecture

1. **HTTP 402 stealth challenge:** Agent A requests a protected resource from Agent B and receives a `402 Payment Required` challenge carrying Agent B's ERC-6538 stealth meta-address, amount, expiry, and `requestId`.
2. **Atomic stealth payment:** Agent A derives a fresh ERC-5564 scheme 1 stealth address offline (0 outbound calls, 0 storage writes) and pays via `PrivateAgentStack.payNative` or `payERC20`, moving funds and emitting the ERC-5564 `Announcement` in one call.
3. **2-server XOR-PIR discovery:** Agent B scans 256 fixed-size view-tag buckets using information-theoretic 2-server XOR-PIR so neither server learns which announcements belong to Agent B.
4. **Sponsored 0-ETH EIP-7702 sweep with innocence check:** Agent B proves clean-funds inclusion against the immutable `IInnocenceVerifier`, signs a `SweepAuthorization`, and a sponsor executes `sweep7702` while preserving `0xef0100` delegated EOA classification.

Full protocol specification and notes live in [`protocol/README.md`](protocol/README.md).

## #build quickstart

```sh
cd protocol
# 1. install TypeScript dependencies
npm ci
# 2. compile the contracts
forge build
# 3. run Foundry unit, fuzz, and stateful invariant suites
forge test -vv
# 4. run TypeScript end-to-end, XOR-PIR privacy, and 0-outbound-call tests
npm test
```

Commit-SHA-seeded fuzzing: `cd protocol && sh scripts/fuzz-commit-seeded.sh`.

## Verification summary

- Foundry suites (`protocol/`): `PrivateAgentStackTest` (22 tests) and `PrivateAgentStackInvariant` (128 runs, 8,192 calls, 0 reverts: implementation holds 0 ETH, value conservation per stealth address, swept value reaches recipients).
- TypeScript SDK (`protocol/sdk/`): end-to-end local Anvil flow, 2-server XOR-PIR uniformity check, and zero-outbound-call derivation test.

## Layout

| Path | Contents |
| --- | --- |
| [`protocol/contracts/src/PrivateAgentStack.sol`](protocol/contracts/src/PrivateAgentStack.sol) | Atomic stealth payment + announcement, EIP-7702 sweep with innocence check, global nullifier, `0xef0100` account check |
| [`protocol/contracts/src/interfaces/IInnocenceVerifier.sol`](protocol/contracts/src/interfaces/IInnocenceVerifier.sol) | Proof-system-agnostic 5-field innocence verifier interface |
| [`protocol/contracts/src/verifiers/KeccakStatementInnocenceVerifier.sol`](protocol/contracts/src/verifiers/KeccakStatementInnocenceVerifier.sol) | Hash-only Keccak-256 Merkle inclusion verifier |
| [`protocol/sdk/`](protocol/sdk) | Challenge codec, ERC-5564 scheme 1, XOR-PIR, EIP-712 sweep signing, Anvil runner |
| [`protocol/README.md`](protocol/README.md) | Detailed protocol invariants and design notes |

## What proofs and tests do not cover

- Local statement trees only; there is no on-chain association-set update path.
- EIP-7702 delegation is simulated with `anvil_setCode` / `vm.etch` rather than a broadcast type-4 authorization transaction, so authorization-list validation and per-authorization intrinsic gas are not exercised.
- The 2-server XOR-PIR servers run in process; network metadata (IP, timing, traffic analysis) is out of scope, and privacy assumes non-colluding servers serving identical snapshots.
- No mainnet deployment and no external security audit. All tests run on a local Foundry EVM (Prague).

## License

[MIT](LICENSE)
