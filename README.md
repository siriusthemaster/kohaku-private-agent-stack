# kohaku-private-agent-stack

Reference implementation of an end-to-end private AI agent payment stack.

- `protocol/`: the protocol layer. HTTP 402 stealth payment challenge, atomic stealth payment and ERC-5564 announcement, 2-server XOR-PIR receipt discovery, clean-funds check through `IInnocenceVerifier`, and a sponsored 0-ETH EIP-7702 sweep. Start with [`protocol/README.md`](protocol/README.md) and [`protocol/llms.txt`](protocol/llms.txt).

Nothing in this repository is deployed. All runs use a local anvil node or the Foundry EVM.
