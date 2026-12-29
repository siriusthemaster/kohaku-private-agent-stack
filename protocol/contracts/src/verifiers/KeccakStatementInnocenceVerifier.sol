// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IInnocenceVerifier} from "../interfaces/IInnocenceVerifier.sol";

/// @title KeccakStatementInnocenceVerifier
/// @notice Hash-only IInnocenceVerifier. Verifies a Keccak-256 Merkle inclusion proof that the
///         exact 5-field public statement [stateRoot, aspRoot, nullifierHash, withdrawnValue,
///         contextHash] is a leaf of an immutable statement tree fixed at deployment.
/// @dev Uses no elliptic curve, pairing or BN254 precompile, so the sweep path does not depend
///      on BN254. It is transparent: the statement set is curated off chain by the deployer
///      (for example from statements already checked by an association-set provider), and the
///      proof is not zero-knowledge. It demonstrates that the sweep is bound to a
///      proof-system-agnostic interface, it does not by itself hide anything.
///
///      Leaf: keccak256(abi.encodePacked(0x00, STATEMENT_DOMAIN, s0, s1, s2, s3, s4))
///      Node: keccak256(abi.encodePacked(0x01, left, right))
///      Proof: 32 + 32 * TREE_DEPTH bytes = leaf index || siblings from the leaf upward.
///      Statement words must be canonical BN254 scalar field elements, as for a SNARK verifier
///      behind the same interface, so a word w and its alias w + r are never both accepted.
contract KeccakStatementInnocenceVerifier is IInnocenceVerifier {
    bytes1 public constant LEAF_DOMAIN = 0x00;
    bytes1 public constant NODE_DOMAIN = 0x01;
    bytes32 public constant STATEMENT_DOMAIN = keccak256("KeccakStatementInnocenceVerifier.statement.v1");
    uint256 public constant MAX_TREE_DEPTH = 32;
    /// @notice BN254 scalar field modulus. Statement words at or above it are rejected.
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    bytes32 public immutable STATEMENT_ROOT;
    uint256 public immutable TREE_DEPTH;

    error ZeroRoot();
    error InvalidTreeDepth(uint256 depth);

    constructor(bytes32 statementRoot, uint256 treeDepth) {
        if (statementRoot == bytes32(0)) revert ZeroRoot();
        if (treeDepth == 0 || treeDepth > MAX_TREE_DEPTH) revert InvalidTreeDepth(treeDepth);
        STATEMENT_ROOT = statementRoot;
        TREE_DEPTH = treeDepth;
    }

    function hashStatement(uint256[5] calldata pubSignals) external pure returns (bytes32) {
        return _hashStatement(pubSignals);
    }

    function _hashStatement(uint256[5] memory s) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(LEAF_DOMAIN, STATEMENT_DOMAIN, s[0], s[1], s[2], s[3], s[4]));
    }

    /// @inheritdoc IInnocenceVerifier
    function verify(bytes calldata proof, uint256[5] calldata pubSignals) external view returns (bool) {
        uint256 depth = TREE_DEPTH;
        if (proof.length != 32 + 32 * depth) return false;
        uint256 index = uint256(bytes32(proof[0:32]));
        if (index >= (1 << depth)) return false;
        for (uint256 j = 0; j < 5; ++j) {
            if (pubSignals[j] >= SNARK_SCALAR_FIELD) return false;
        }

        bytes32 node = _hashStatement(pubSignals);
        for (uint256 i = 0; i < depth; ++i) {
            bytes32 sibling = bytes32(proof[32 + 32 * i:64 + 32 * i]);
            if ((index >> i) & 1 == 0) {
                node = keccak256(abi.encodePacked(NODE_DOMAIN, node, sibling));
            } else {
                node = keccak256(abi.encodePacked(NODE_DOMAIN, sibling, node));
            }
        }
        return node == STATEMENT_ROOT;
    }
}
