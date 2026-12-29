// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IInnocenceVerifier} from "./interfaces/IInnocenceVerifier.sol";

/// @title PrivateAgentStack
/// @notice Settlement contract for private HTTP 402 agent payments to one-time ERC-5564
///         stealth addresses, and the EIP-7702 delegation target that lets the receiving agent
///         consolidate a stealth balance into its treasury with a sponsored, 0-ETH sweep that
///         carries a clean-funds proof checked through an immutable IInnocenceVerifier.
///
///         Payment path: payNative / payERC20 move the asset to the fresh stealth address and
///         emit the ERC-5564 Announcement in the same call, so a payment can never be recorded
///         without its announcement or the reverse.
///
///         Sweep path: the stealth account signs an EIP-7702 authorization delegating to this
///         contract and signs a SweepAuthorization. Any sponsor may submit it, pay gas, and be
///         repaid the signed fee out of the swept asset up to the signed maxFee. The sweep only
///         executes if the bound IInnocenceVerifier accepts the proof for the statement derived
///         from the signed authorization. A per-account nonce and a global nullifier prevent replay.
contract PrivateAgentStack {
    uint256 public constant SCHEME_ID = 1;

    /// @dev Implementation address. Under an EIP-7702 delegation address(this) is the stealth account.
    address private immutable self = address(this);

    IInnocenceVerifier public immutable VERIFIER;
    /// @notice Association-set state root bound into every innocence statement.
    uint256 public immutable STATE_ROOT;
    /// @notice Association-set provider root bound into every innocence statement.
    uint256 public immutable ASP_ROOT;

    /// @notice BN254 scalar field modulus. Every statement word is a canonical element below it.
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    bytes32 private constant SWEEP_TYPEHASH = keccak256(
        "SweepAuthorization(address stealth,address asset,address treasury,address sponsor,uint256 amount,uint256 fee,uint256 maxFee,uint256 nonce,uint256 deadline,bytes32 requestId)"
    );
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant CONTEXT_DOMAIN = keccak256("PrivateAgentStack.context.v2");
    bytes32 private constant NULLIFIER_DOMAIN = keccak256("PrivateAgentStack.nullifier.v1");

    /// @dev Per-account nonce, stored in the delegated stealth account's own storage.
    uint256 public sweepNonce;

    /// @dev Global nullifier registry in the implementation's storage.
    mapping(bytes32 => bool) public nullifierUsed;

    event Announcement(
        uint256 indexed schemeId,
        address indexed stealthAddress,
        address indexed caller,
        bytes announcementPubKey,
        bytes metadata
    );

    event StealthPayment(
        address indexed stealthAddress, address indexed asset, address indexed payer, uint256 amount, bytes32 requestId
    );

    event Swept(
        address indexed stealth,
        address indexed treasury,
        address indexed sponsor,
        address asset,
        uint256 amount,
        uint256 fee,
        uint256 nonce,
        bytes32 nullifier
    );

    error ZeroAmount();
    error InvalidStealthAddress();
    error InvalidAnnouncementKey();
    error InvalidViewTag();
    error TransferFailed();
    error NotDelegated();
    error WrongDelegationTarget();
    error WrongStealth();
    error BadSponsor();
    error BadTreasury();
    error Expired();
    error FeeAboveCap();
    error FeeAboveAmount();
    error BadNonce();
    error BadSignature();
    error NullifierUsed();
    error InnocenceRejected();
    error ZeroRoot();
    error ZeroVerifier();
    error RootOutOfField();
    error AmountOutOfField();

    struct SweepAuthorization {
        address stealth;
        address asset; // address(0) for native ETH
        address treasury;
        address sponsor; // address(0) allows any submitter
        uint256 amount;
        uint256 fee;
        uint256 maxFee;
        uint256 nonce;
        uint256 deadline;
        bytes32 requestId;
    }

    constructor(IInnocenceVerifier verifier, uint256 stateRoot, uint256 aspRoot) {
        if (address(verifier) == address(0)) revert ZeroVerifier();
        if (stateRoot == 0 || aspRoot == 0) revert ZeroRoot();
        if (stateRoot >= SNARK_SCALAR_FIELD || aspRoot >= SNARK_SCALAR_FIELD) revert RootOutOfField();
        VERIFIER = verifier;
        STATE_ROOT = stateRoot;
        ASP_ROOT = aspRoot;
    }

    // ---------------------------------------------------------------- account classification

    /// @notice True if account is an EOA or an EIP-7702 delegated EOA (code == 0xef0100 || target).
    /// @dev A plain extcodesize check would misclassify a delegated EOA as a contract. This check
    ///      preserves delegated EOAs.
    function isEoaOr7702Delegated(address account) public view returns (bool) {
        bytes memory code = account.code;
        if (code.length == 0) return true;
        return _isDesignator(code);
    }

    /// @notice Delegation target of an EIP-7702 delegated account, or address(0) if not delegated.
    function delegationTarget(address account) public view returns (address) {
        bytes memory code = account.code;
        if (!_isDesignator(code)) return address(0);
        address target;
        assembly {
            target := shr(96, mload(add(add(code, 32), 3)))
        }
        return target;
    }

    function _isDesignator(bytes memory code) private pure returns (bool) {
        return code.length == 23 && code[0] == 0xef && code[1] == 0x01 && code[2] == 0x00;
    }

    // ---------------------------------------------------------------- payment

    /// @notice Pay native ETH to a stealth address and announce it atomically.
    /// @param metadata First byte MUST be the ERC-5564 view tag; it selects the PIR bucket.
    function payNative(
        address stealthAddress,
        bytes calldata announcementPubKey,
        bytes calldata metadata,
        bytes32 requestId
    ) external payable {
        if (msg.value == 0) revert ZeroAmount();
        _checkPayment(stealthAddress, announcementPubKey, metadata);
        (bool ok,) = stealthAddress.call{value: msg.value}("");
        if (!ok) revert TransferFailed();
        _announce(stealthAddress, address(0), msg.value, announcementPubKey, metadata, requestId);
    }

    /// @notice Pay an ERC-20 asset to a stealth address and announce it atomically.
    function payERC20(
        address asset,
        address stealthAddress,
        uint256 amount,
        bytes calldata announcementPubKey,
        bytes calldata metadata,
        bytes32 requestId
    ) external {
        if (amount == 0) revert ZeroAmount();
        _checkPayment(stealthAddress, announcementPubKey, metadata);
        _safeTransferFrom(asset, msg.sender, stealthAddress, amount);
        _announce(stealthAddress, asset, amount, announcementPubKey, metadata, requestId);
    }

    function _checkPayment(address stealthAddress, bytes calldata announcementPubKey, bytes calldata metadata)
        private
        view
    {
        if (stealthAddress == address(0) || stealthAddress == address(this)) revert InvalidStealthAddress();
        if (announcementPubKey.length != 33) revert InvalidAnnouncementKey();
        uint8 prefix = uint8(announcementPubKey[0]);
        if (prefix != 0x02 && prefix != 0x03) revert InvalidAnnouncementKey();
        if (metadata.length == 0) revert InvalidViewTag();
    }

    function _announce(
        address stealthAddress,
        address asset,
        uint256 amount,
        bytes calldata announcementPubKey,
        bytes calldata metadata,
        bytes32 requestId
    ) private {
        emit Announcement(SCHEME_ID, stealthAddress, address(this), announcementPubKey, metadata);
        emit StealthPayment(stealthAddress, asset, msg.sender, amount, requestId);
    }

    // ---------------------------------------------------------------- statement

    /// @notice Nullifier bound to one stealth account and one payment request, reduced to a
    ///         canonical BN254 scalar field element so it is usable as a statement word as is.
    function nullifierOf(address stealth, bytes32 requestId) public pure returns (bytes32) {
        return _toField(keccak256(abi.encodePacked(NULLIFIER_DOMAIN, stealth, requestId)));
    }

    /// @notice Context hash binding the deployment (chain id, implementation and verifier), the
    ///         sweep destinations and the fee, reduced to a canonical BN254 scalar field element.
    /// @dev self is the implementation address also under an EIP-7702 delegation, so a statement
    ///      made for one deployment never matches the statement of another deployment, even when
    ///      both share a verifier or use verifiers committing to the same statement root.
    function contextHashOf(SweepAuthorization calldata a) public view returns (bytes32) {
        return _toField(
            keccak256(
                abi.encode(
                    CONTEXT_DOMAIN,
                    block.chainid,
                    self,
                    address(VERIFIER),
                    a.stealth,
                    a.asset,
                    a.treasury,
                    a.sponsor,
                    a.fee,
                    a.nonce
                )
            )
        );
    }

    /// @notice Public statement the innocence proof must prove for this sweep. Every word is a
    ///         canonical BN254 scalar field element; reverts if the amount is not.
    function statementOf(SweepAuthorization calldata a) external view returns (uint256[5] memory) {
        return _statement(a);
    }

    function _statement(SweepAuthorization calldata a) private view returns (uint256[5] memory s) {
        if (a.amount >= SNARK_SCALAR_FIELD) revert AmountOutOfField();
        s[0] = STATE_ROOT;
        s[1] = ASP_ROOT;
        s[2] = uint256(nullifierOf(a.stealth, a.requestId));
        s[3] = a.amount;
        s[4] = uint256(contextHashOf(a));
    }

    function _toField(bytes32 h) private pure returns (bytes32) {
        return bytes32(uint256(h) % SNARK_SCALAR_FIELD);
    }

    // ---------------------------------------------------------------- sweep

    /// @notice EIP-712 digest a stealth account signs to authorize a sweep.
    function sweepDigest(SweepAuthorization calldata a) external view returns (bytes32) {
        return _digest(a);
    }

    function _digest(SweepAuthorization calldata a) private view returns (bytes32) {
        bytes32 domain =
            keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("PrivateAgentStack"), keccak256("1"), block.chainid, self));
        bytes32 structHash = keccak256(
            abi.encode(
                SWEEP_TYPEHASH,
                a.stealth,
                a.asset,
                a.treasury,
                a.sponsor,
                a.amount,
                a.fee,
                a.maxFee,
                a.nonce,
                a.deadline,
                a.requestId
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domain, structHash));
    }

    /// @notice Executed in the context of the delegated stealth account. Anyone may submit.
    ///         The stealth account needs no ETH for gas: the sponsor pays gas and is reimbursed
    ///         the signed fee of the swept asset.
    function sweep7702(SweepAuthorization calldata a, bytes calldata signature, bytes calldata innocenceProof)
        external
    {
        if (address(this) == self) revert NotDelegated();
        // The executing account must be an EIP-7702 delegated EOA pointing at this implementation.
        if (delegationTarget(address(this)) != self) revert WrongDelegationTarget();
        if (a.stealth != address(this)) revert WrongStealth();
        if (a.sponsor != address(0) && a.sponsor != msg.sender) revert BadSponsor();
        if (a.treasury == address(0) || a.treasury == address(this)) revert BadTreasury();
        if (block.timestamp > a.deadline) revert Expired();
        if (a.fee > a.maxFee) revert FeeAboveCap();
        if (a.amount == 0) revert ZeroAmount();
        if (a.fee > a.amount) revert FeeAboveAmount();
        if (a.amount >= SNARK_SCALAR_FIELD) revert AmountOutOfField();
        if (a.nonce != sweepNonce) revert BadNonce();

        address signer = _recover(_digest(a), signature);
        if (signer != address(this)) revert BadSignature();

        bytes32 nullifier = nullifierOf(a.stealth, a.requestId);
        if (_nullifierUsed(nullifier)) revert NullifierUsed();

        if (!_verifyInnocence(innocenceProof, _statement(a))) revert InnocenceRejected();

        sweepNonce = a.nonce + 1;
        _markNullifier(a.requestId);

        uint256 net = a.amount - a.fee;
        // Both destinations are bound by the stealth account's EIP-712 signature. The fee can only
        // go to msg.sender, further restricted when the signed sponsor is nonzero.
        if (a.asset == address(0)) {
            if (net != 0) {
                (bool netOk,) = a.treasury.call{value: net}("");
                if (!netOk) revert TransferFailed();
            }
            if (a.fee != 0) {
                (bool feeOk,) = msg.sender.call{value: a.fee}("");
                if (!feeOk) revert TransferFailed();
            }
        } else {
            _safeTransfer(a.asset, a.treasury, net);
            if (a.fee != 0) _safeTransfer(a.asset, msg.sender, a.fee);
        }
        emit Swept(address(this), a.treasury, msg.sender, a.asset, a.amount, a.fee, a.nonce, nullifier);
    }

    /// @notice Records the nullifier of the calling delegated stealth account for requestId.
    /// @dev The nullifier is derived from msg.sender, so a delegated account can only consume its
    ///      own nullifiers and cannot grief another stealth account.
    function markNullifier(bytes32 requestId) external {
        if (msg.sender == self || delegationTarget(msg.sender) != self) revert NotDelegated();
        bytes32 nullifier = nullifierOf(msg.sender, requestId);
        if (nullifierUsed[nullifier]) revert NullifierUsed();
        nullifierUsed[nullifier] = true;
    }

    function _nullifierUsed(bytes32 nullifier) private view returns (bool) {
        (bool ok, bytes memory ret) = self.staticcall(abi.encodeWithSelector(this.nullifierUsed.selector, nullifier));
        if (!ok || ret.length != 32) revert InnocenceRejected();
        return abi.decode(ret, (bool));
    }

    function _markNullifier(bytes32 requestId) private {
        (bool ok,) = self.call(abi.encodeCall(this.markNullifier, (requestId)));
        if (!ok) revert NullifierUsed();
    }

    function _verifyInnocence(bytes calldata proof, uint256[5] memory s) private view returns (bool) {
        (bool ok, bytes memory ret) =
            address(VERIFIER).staticcall(abi.encodeCall(IInnocenceVerifier.verify, (proof, s)));
        if (!ok || ret.length != 32) return false;
        return abi.decode(ret, (bool));
    }

    function _recover(bytes32 digest, bytes calldata sig) private pure returns (address) {
        if (sig.length != 65) revert BadSignature();
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        if (v < 27) v += 27;
        if (v != 27 && v != 28) revert BadSignature();
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) revert BadSignature();
        address signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert BadSignature();
        return signer;
    }

    function _safeTransfer(address asset, address to, uint256 amount) private {
        _callAsset(asset, abi.encodeWithSelector(0xa9059cbb, to, amount));
    }

    function _safeTransferFrom(address asset, address from, address to, uint256 amount) private {
        _callAsset(asset, abi.encodeWithSelector(0x23b872dd, from, to, amount));
    }

    function _callAsset(address asset, bytes memory data) private {
        if (asset.code.length == 0) revert TransferFailed();
        (bool ok, bytes memory ret) = asset.call(data);
        if (!ok) revert TransferFailed();
        if (ret.length != 0 && !(ret.length >= 32 && abi.decode(ret, (bool)))) revert TransferFailed();
    }

    receive() external payable {}
}
