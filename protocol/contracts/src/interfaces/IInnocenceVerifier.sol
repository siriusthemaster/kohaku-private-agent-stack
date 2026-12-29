// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title IInnocenceVerifier
/// @notice Proof-system-agnostic verifier interface for clean-funds ("innocence") proofs.
/// @dev The public statement is fixed and independent of the proof system:
///      pubSignals = [stateRoot, aspRoot, nullifierHash, withdrawnValue, contextHash].
///      This is the same statement layout used by the StealthInnocencePool reference, so a
///      Groth16 adapter, a hash-based adapter, or a future post-quantum STARK verifier can be
///      bound behind this interface without changing the caller.
///
///      Implementations MUST:
///      - be view (verification must not write state),
///      - return false, or revert, for any proof that does not prove the statement,
///      - never return true for malformed or wrong-length proof bytes,
///      - return false for any statement word that is not a canonical BN254 scalar field
///        element (word >= r). PrivateAgentStack only produces canonical words.
///      Callers treat both false and a revert as a failed verification.
interface IInnocenceVerifier {
    function verify(bytes calldata proof, uint256[5] calldata pubSignals) external view returns (bool);
}
