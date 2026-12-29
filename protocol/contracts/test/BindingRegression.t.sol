// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {PrivateAgentStack} from "../src/PrivateAgentStack.sol";
import {IInnocenceVerifier} from "../src/interfaces/IInnocenceVerifier.sol";
import {KeccakStatementInnocenceVerifier} from "../src/verifiers/KeccakStatementInnocenceVerifier.sol";
import {StmtTree} from "./PrivateAgentStack.t.sol";

/// @dev Minimal delegate that clears storage slot 0 of the account it runs in.
contract SlotZeroWriter {
    function clear() external {
        assembly {
            sstore(0, 0)
        }
    }
}

/// @dev Plain proxy that forwards every call by DELEGATECALL to a fixed implementation.
contract ForwardingProxy {
    address immutable impl;

    constructor(address i) {
        impl = i;
    }

    fallback() external payable {
        address i = impl;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), i, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            if iszero(ok) { revert(0, returndatasize()) }
            return(0, returndatasize())
        }
    }
}

/// @dev Treasury that tries to re-enter the stealth account with the same signed sweep.
contract ReenteringTreasury {
    PrivateAgentStack.SweepAuthorization internal auth;
    bytes internal sig;
    bytes internal proof;
    bool internal armed;
    bytes4 public lastRevert;
    uint256 public receives;

    function arm(PrivateAgentStack.SweepAuthorization calldata a, bytes calldata s, bytes calldata p) external {
        auth = a;
        sig = s;
        proof = p;
        armed = true;
    }

    receive() external payable {
        receives++;
        if (!armed) return;
        armed = false;
        try PrivateAgentStack(payable(auth.stealth)).sweep7702(auth, sig, proof) {
            lastRevert = bytes4(0);
        } catch (bytes memory reason) {
            lastRevert = bytes4(reason);
        }
    }
}

/// @dev Verifier that accepts every proof, used to reach checks that run before verification.
contract AcceptingVerifier is IInnocenceVerifier {
    function verify(bytes calldata, uint256[5] calldata) external pure returns (bool) {
        return true;
    }
}

/// @notice Regression tests for statement binding, statement word canonicality, signature
///         handling, EIP-7702 classification and verifier bounds.
contract BindingRegressionTest is Test {
    uint256 constant STATE_ROOT = 111;
    uint256 constant ASP_ROOT = 222;
    uint256 constant DEPTH = 2;
    uint256 constant SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint256 constant BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    // Selectors spelled out so the file also compiles against a build without these errors.
    bytes4 constant AMOUNT_OUT_OF_FIELD = bytes4(keccak256("AmountOutOfField()"));
    bytes4 constant ROOT_OUT_OF_FIELD = bytes4(keccak256("RootOutOfField()"));

    uint256 stealthPk = 0xA11CE;
    address stealth;
    address sponsor = address(0xB0B);
    address treasury = address(0x7EA);
    address agentA = address(0xAAA);
    bytes32 requestId = keccak256("request-1");
    bytes announcementPub;
    bytes metadata = hex"2a";

    function setUp() public {
        stealth = vm.addr(stealthPk);
        announcementPub = abi.encodePacked(bytes1(0x02), bytes32(uint256(12345)));
        vm.deal(agentA, 100 ether);
        vm.warp(1_800_000_000);
    }

    // ------------------------------------------------------------ helpers

    function _auth(uint256 amount, uint256 fee) internal view returns (PrivateAgentStack.SweepAuthorization memory) {
        return PrivateAgentStack.SweepAuthorization({
            stealth: stealth,
            asset: address(0),
            treasury: treasury,
            sponsor: sponsor,
            amount: amount,
            fee: fee,
            maxFee: fee,
            nonce: 0,
            deadline: block.timestamp + 600,
            requestId: requestId
        });
    }

    /// @dev Deploys a stack and the verifier it is bound to. The verifier address is predicted so
    ///      the stack's own statementOf fixes the statement tree before the verifier exists.
    function _bound(PrivateAgentStack.SweepAuthorization memory a)
        internal
        returns (PrivateAgentStack s, KeccakStatementInnocenceVerifier v, bytes memory proof)
    {
        address predicted = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        s = new PrivateAgentStack(IInnocenceVerifier(predicted), STATE_ROOT, ASP_ROOT);
        bytes32 root;
        (root, proof) = StmtTree.rootAndProof(s.statementOf(a));
        v = new KeccakStatementInnocenceVerifier(root, DEPTH);
        assertEq(address(v), predicted, "verifier address prediction");
    }

    function _stack(IInnocenceVerifier v) internal returns (PrivateAgentStack) {
        return new PrivateAgentStack(v, STATE_ROOT, ASP_ROOT);
    }

    function _delegate(address account, address impl) internal {
        vm.etch(account, abi.encodePacked(hex"ef0100", bytes20(impl)));
    }

    function _sign(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _pay(PrivateAgentStack s, uint256 amount) internal {
        vm.prank(agentA);
        s.payNative{value: amount}(stealth, announcementPub, metadata, requestId);
    }

    /// @dev Ready-to-submit native sweep on a fresh stack whose verifier commits to the statement.
    function _ready(PrivateAgentStack.SweepAuthorization memory a)
        internal
        returns (PrivateAgentStack s, bytes memory sig, bytes memory proof)
    {
        (s,, proof) = _bound(a);
        _pay(s, a.amount);
        _delegate(stealth, address(s));
        sig = _sign(stealthPk, s.sweepDigest(a));
    }

    /// @dev Clears the per-account nonce in slot 0 by re-delegating to a writer and back.
    function _resetNonce(address back) internal {
        SlotZeroWriter w = new SlotZeroWriter();
        _delegate(stealth, address(w));
        vm.prank(stealth);
        SlotZeroWriter(stealth).clear();
        _delegate(stealth, back);
    }

    // ------------------------------------------------------------ statement binding

    /// A statement and proof accepted by deployment A must be rejected by deployment B, both when
    /// B shares A's verifier and when B has its own verifier committing to the same statement root.
    /// Each deployment has its own nullifier registry, so the statement must bind the deployment.
    function test_proofAcceptedByOneDeploymentRejectedByAnother() public {
        PrivateAgentStack.SweepAuthorization memory a = _auth(1 ether, 0);
        (PrivateAgentStack stackA, KeccakStatementInnocenceVerifier v, bytes memory proof) = _bound(a);
        PrivateAgentStack stackB = _stack(IInnocenceVerifier(address(v)));
        PrivateAgentStack stackC =
            _stack(IInnocenceVerifier(address(new KeccakStatementInnocenceVerifier(v.STATEMENT_ROOT(), DEPTH))));

        // Accepted once by deployment A.
        _pay(stackA, 1 ether);
        _delegate(stealth, address(stackA));
        bytes memory sigA = _sign(stealthPk, stackA.sweepDigest(a));
        vm.prank(sponsor);
        PrivateAgentStack(payable(stealth)).sweep7702(a, sigA, proof);
        assertEq(treasury.balance, 1 ether);
        assertTrue(stackA.nullifierUsed(stackA.nullifierOf(stealth, requestId)));

        // Deployment B, same verifier. The nonce is reset so the statement check is what decides.
        vm.deal(stealth, 1 ether);
        _resetNonce(address(stackB));
        assertFalse(stackB.nullifierUsed(stackB.nullifierOf(stealth, requestId)), "B registry is separate");
        bytes memory sigB = _sign(stealthPk, stackB.sweepDigest(a));
        vm.prank(sponsor);
        vm.expectRevert(PrivateAgentStack.InnocenceRejected.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(a, sigB, proof);

        // Deployment C, its own verifier with the same statement root.
        _delegate(stealth, address(stackC));
        bytes memory sigC = _sign(stealthPk, stackC.sweepDigest(a));
        vm.prank(sponsor);
        vm.expectRevert(PrivateAgentStack.InnocenceRejected.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(a, sigC, proof);
        assertEq(treasury.balance, 1 ether, "no second sweep");
        assertTrue(stackA.contextHashOf(a) != stackB.contextHashOf(a), "context binds the implementation");
        assertTrue(stackA.contextHashOf(a) != stackC.contextHashOf(a), "context binds the deployment");
    }

    /// The statement is bound to block.chainid through the context hash and the signature is
    /// bound through the EIP-712 domain, so a chain id change after signing is rejected.
    function test_chainIdChangeRejected() public {
        PrivateAgentStack.SweepAuthorization memory a = _auth(1 ether, 0);
        (PrivateAgentStack s, bytes memory sig, bytes memory proof) = _ready(a);
        uint256[5] memory before = s.statementOf(a);
        vm.chainId(block.chainid + 1);
        uint256[5] memory afterFork = s.statementOf(a);
        assertTrue(before[4] != afterFork[4], "context hash binds chain id");
        vm.prank(sponsor);
        vm.expectRevert(PrivateAgentStack.BadSignature.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(a, sig, proof);
        // Even with a fresh signature on the new chain the old statement no longer matches.
        bytes memory sig2 = _sign(stealthPk, s.sweepDigest(a));
        vm.prank(sponsor);
        vm.expectRevert(PrivateAgentStack.InnocenceRejected.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(a, sig2, proof);
    }

    /// Amount, fee and requestId are bound by the statement: re-signing with a different value
    /// does not reuse the proof.
    function test_statementBindsAmountFeeAndRequest() public {
        PrivateAgentStack.SweepAuthorization memory a = _auth(1 ether, 0.01 ether);
        (PrivateAgentStack s,, bytes memory proof) = _ready(a);
        bytes memory sigB;

        PrivateAgentStack.SweepAuthorization memory b = a;
        b.amount = 0.5 ether;
        sigB = _sign(stealthPk, s.sweepDigest(b));
        vm.prank(sponsor);
        vm.expectRevert(PrivateAgentStack.InnocenceRejected.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(b, sigB, proof);

        b = a;
        b.fee = 0.005 ether;
        sigB = _sign(stealthPk, s.sweepDigest(b));
        vm.prank(sponsor);
        vm.expectRevert(PrivateAgentStack.InnocenceRejected.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(b, sigB, proof);

        b = a;
        b.requestId = keccak256("request-2");
        sigB = _sign(stealthPk, s.sweepDigest(b));
        vm.prank(sponsor);
        vm.expectRevert(PrivateAgentStack.InnocenceRejected.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(b, sigB, proof);
    }

    /// deadline and maxFee are signed but are not part of the statement: a proof stays valid
    /// when only those two fields change.
    function test_statementOmitsDeadlineAndMaxFee() public {
        PrivateAgentStack.SweepAuthorization memory a = _auth(1 ether, 0.01 ether);
        (PrivateAgentStack s,, bytes memory proof) = _ready(a);
        PrivateAgentStack.SweepAuthorization memory b = a;
        b.deadline = a.deadline + 365 days;
        b.maxFee = 1 ether;
        assertEq(keccak256(abi.encode(s.statementOf(a))), keccak256(abi.encode(s.statementOf(b))));
        bytes memory sigB = _sign(stealthPk, s.sweepDigest(b));
        vm.prank(sponsor);
        PrivateAgentStack(payable(stealth)).sweep7702(b, sigB, proof);
        assertEq(treasury.balance, 0.99 ether);
    }

    // ------------------------------------------------------------ statement word canonicality

    /// Every statement word is a canonical BN254 scalar field element, and the nullifier and
    /// context words equal the public nullifierOf and contextHashOf values.
    function test_statementWordsAreCanonicalFieldElements() public {
        PrivateAgentStack s = _stack(IInnocenceVerifier(address(new KeccakStatementInnocenceVerifier(bytes32(uint256(1)), 1))));
        for (uint256 i = 0; i < 256; i++) {
            PrivateAgentStack.SweepAuthorization memory a = _auth(1 ether, 0);
            a.requestId = keccak256(abi.encode("canonical", i));
            uint256[5] memory st = s.statementOf(a);
            for (uint256 j = 0; j < 5; j++) {
                assertLt(st[j], BN254_R, "statement word below the field modulus");
            }
            assertEq(st[2], uint256(s.nullifierOf(a.stealth, a.requestId)));
            assertEq(st[4], uint256(s.contextHashOf(a)));
        }
    }

    /// An amount that is not a canonical field element cannot form a statement, even with a
    /// verifier that would accept anything.
    function test_amountAtOrAboveFieldModulusRejected() public {
        PrivateAgentStack s = _stack(IInnocenceVerifier(address(new AcceptingVerifier())));
        PrivateAgentStack.SweepAuthorization memory a = _auth(BN254_R, 0);
        vm.expectRevert(AMOUNT_OUT_OF_FIELD);
        s.statementOf(a);

        vm.deal(agentA, BN254_R);
        _pay(s, BN254_R);
        _delegate(stealth, address(s));
        bytes memory sig = _sign(stealthPk, s.sweepDigest(a));
        vm.prank(sponsor);
        vm.expectRevert(AMOUNT_OUT_OF_FIELD);
        PrivateAgentStack(payable(stealth)).sweep7702(a, sig, "");
        assertEq(stealth.balance, BN254_R, "nothing swept");

        // The largest canonical amount still forms a statement.
        a.amount = BN254_R - 1;
        assertEq(s.statementOf(a)[3], BN254_R - 1);
    }

    function test_rootsOutsideFieldRejected() public {
        IInnocenceVerifier v = IInnocenceVerifier(address(new AcceptingVerifier()));
        vm.expectRevert(ROOT_OUT_OF_FIELD);
        new PrivateAgentStack(v, BN254_R, ASP_ROOT);
        vm.expectRevert(ROOT_OUT_OF_FIELD);
        new PrivateAgentStack(v, STATE_ROOT, type(uint256).max);
        new PrivateAgentStack(v, BN254_R - 1, BN254_R - 1);
    }

    /// The verifier rejects a statement with a non-canonical word even when that exact word
    /// sequence is a committed leaf, so w and w + r are never both accepted.
    function test_verifierRejectsNonCanonicalWords() public {
        for (uint256 j = 0; j < 5; j++) {
            uint256[5] memory st = [uint256(1), 2, 3, 4, 5];
            st[j] += BN254_R;
            (bytes32 root, bytes memory proof) = StmtTree.rootAndProof(st);
            KeccakStatementInnocenceVerifier v = new KeccakStatementInnocenceVerifier(root, DEPTH);
            assertFalse(v.verify(proof, st), "non-canonical word rejected");
        }
        uint256[5] memory ok = [BN254_R - 1, 2, 3, 4, BN254_R - 1];
        (bytes32 r2, bytes memory p2) = StmtTree.rootAndProof(ok);
        assertTrue(new KeccakStatementInnocenceVerifier(r2, DEPTH).verify(p2, ok));
    }

    // ------------------------------------------------------------ signatures

    function test_highSSignatureRejected_v01Normalised() public {
        PrivateAgentStack.SweepAuthorization memory a = _auth(1 ether, 0);
        (PrivateAgentStack s,, bytes memory proof) = _ready(a);
        bytes32 digest = s.sweepDigest(a);
        (uint8 v, bytes32 r, bytes32 sv) = vm.sign(stealthPk, digest);

        bytes memory high = abi.encodePacked(r, bytes32(SECP_N - uint256(sv)), v == 27 ? uint8(28) : uint8(27));
        vm.prank(sponsor);
        vm.expectRevert(PrivateAgentStack.BadSignature.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(a, high, proof);

        bytes memory zero = abi.encodePacked(bytes32(0), bytes32(0), uint8(27));
        vm.prank(sponsor);
        vm.expectRevert(PrivateAgentStack.BadSignature.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(a, zero, proof);

        bytes memory short64 = abi.encodePacked(r, sv);
        vm.prank(sponsor);
        vm.expectRevert(PrivateAgentStack.BadSignature.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(a, short64, proof);

        // v in {0, 1} is accepted and maps to the same signer; the nonce still makes it single use.
        bytes memory v01 = abi.encodePacked(r, sv, uint8(v - 27));
        vm.prank(sponsor);
        PrivateAgentStack(payable(stealth)).sweep7702(a, v01, proof);
        vm.deal(stealth, 1 ether);
        vm.prank(sponsor);
        vm.expectRevert(PrivateAgentStack.BadNonce.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(a, abi.encodePacked(r, sv, v), proof);
    }

    function test_openSponsorFeeGoesToAnySubmitter() public {
        PrivateAgentStack.SweepAuthorization memory a = _auth(1 ether, 0.02 ether);
        a.sponsor = address(0);
        (, bytes memory sig, bytes memory proof) = _ready(a);
        address frontRunner = address(0xF00D);
        vm.prank(frontRunner);
        PrivateAgentStack(payable(stealth)).sweep7702(a, sig, proof);
        assertEq(frontRunner.balance, 0.02 ether);
        assertEq(treasury.balance, 0.98 ether, "treasury amount is unaffected by who submits");
    }

    // ------------------------------------------------------------ reentrancy

    function test_reentrantTreasuryReplayRejected() public {
        ReenteringTreasury t = new ReenteringTreasury();
        PrivateAgentStack.SweepAuthorization memory a = _auth(1 ether, 0.01 ether);
        a.treasury = address(t);
        a.sponsor = address(0);
        (, bytes memory sig, bytes memory proof) = _ready(a);
        vm.deal(stealth, 2 ether); // extra balance a successful replay could take
        t.arm(a, sig, proof);
        vm.prank(sponsor);
        PrivateAgentStack(payable(stealth)).sweep7702(a, sig, proof);
        assertEq(t.receives(), 1);
        assertEq(t.lastRevert(), PrivateAgentStack.BadNonce.selector);
        assertEq(address(t).balance, 0.99 ether);
        assertEq(sponsor.balance, 0.01 ether);
        assertEq(stealth.balance, 1 ether);
    }

    // ------------------------------------------------------------ EIP-7702 classification

    /// EIP-3541 forbids deploying runtime code starting with 0xef, so an ordinary contract cannot
    /// impersonate the 0xef0100 designator.
    function test_efPrefixedRuntimeCannotBeDeployed() public {
        bytes memory runtime = abi.encodePacked(hex"ef0100", bytes20(address(0x1234)));
        // initcode: copy 23 bytes of runtime appended after a 12-byte loader and return them.
        bytes memory init = abi.encodePacked(hex"6017600c60003960176000f3", runtime);
        address deployed;
        assembly {
            deployed := create(0, add(init, 32), mload(init))
        }
        assertEq(deployed, address(0));
    }

    function test_designatorLengthIsExact() public {
        PrivateAgentStack s = _stack(IInnocenceVerifier(address(new KeccakStatementInnocenceVerifier(bytes32(uint256(1)), 1))));
        address x = address(0xD00D);
        // 23-byte code whose prefix is not 0xef0100 is classified as a contract.
        vm.etch(x, abi.encodePacked(hex"fe0100", bytes20(address(s))));
        assertFalse(s.isEoaOr7702Delegated(x));
        assertEq(s.delegationTarget(x), address(0));
        vm.etch(x, abi.encodePacked(hex"00ef0100", bytes19(uint152(uint160(address(s))))));
        assertFalse(s.isEoaOr7702Delegated(x));
        // 22 and 24 byte code is never a designator.
        vm.etch(x, abi.encodePacked(hex"60", bytes21(0)));
        assertFalse(s.isEoaOr7702Delegated(x));
        vm.etch(x, abi.encodePacked(hex"60", bytes23(0)));
        assertFalse(s.isEoaOr7702Delegated(x));
    }

    /// A delegated EOA whose delegate is a proxy that DELEGATECALLs the implementation cannot sweep.
    function test_proxyDelegationRejected() public {
        PrivateAgentStack.SweepAuthorization memory a = _auth(1 ether, 0);
        (PrivateAgentStack s, bytes memory sig, bytes memory proof) = _ready(a);
        ForwardingProxy p = new ForwardingProxy(address(s));
        _delegate(stealth, address(p));
        vm.prank(sponsor);
        vm.expectRevert(PrivateAgentStack.WrongDelegationTarget.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(a, sig, proof);
    }

    /// Any account delegated to the implementation may call markNullifier on another delegated
    /// account. That writes only the target account's local storage and never the global registry.
    function test_foreignMarkNullifierOnlyTouchesLocalStorage() public {
        PrivateAgentStack.SweepAuthorization memory a = _auth(1 ether, 0);
        (PrivateAgentStack s, bytes memory sig, bytes memory proof) = _ready(a);
        address attacker = address(0xA77);
        _delegate(attacker, address(s));
        vm.prank(attacker);
        PrivateAgentStack(payable(stealth)).markNullifier(requestId);
        bytes32 n = s.nullifierOf(attacker, requestId);
        assertTrue(PrivateAgentStack(payable(stealth)).nullifierUsed(n), "local write in the stealth account");
        assertFalse(s.nullifierUsed(n), "global registry untouched");
        assertEq(PrivateAgentStack(payable(stealth)).sweepNonce(), 0);
        vm.prank(sponsor);
        PrivateAgentStack(payable(stealth)).sweep7702(a, sig, proof);
        assertEq(treasury.balance, 1 ether);
    }

    // ------------------------------------------------------------ announcements

    /// The contract checks only the SEC1 prefix and length of the announcement key and that the
    /// metadata is non-empty. The payer is emitted in StealthPayment next to the stealth address.
    function test_announcementShapeChecksAndPayerLink() public {
        PrivateAgentStack s = _stack(IInnocenceVerifier(address(new KeccakStatementInnocenceVerifier(bytes32(uint256(1)), 1))));
        bytes memory anyX = abi.encodePacked(bytes1(0x03), bytes32(type(uint256).max));
        vm.expectEmit(true, true, true, true, address(s));
        emit PrivateAgentStack.StealthPayment(stealth, address(0), agentA, 1, requestId);
        vm.prank(agentA);
        s.payNative{value: 1}(stealth, anyX, hex"ff00ff", requestId);

        vm.startPrank(agentA);
        vm.expectRevert(PrivateAgentStack.InvalidAnnouncementKey.selector);
        s.payNative{value: 1}(stealth, abi.encodePacked(bytes1(0x04), bytes32(0)), metadata, requestId);
        vm.expectRevert(PrivateAgentStack.InvalidAnnouncementKey.selector);
        s.payNative{value: 1}(stealth, abi.encodePacked(bytes1(0x02), bytes32(0), bytes1(0)), metadata, requestId);
        vm.expectRevert(PrivateAgentStack.InvalidStealthAddress.selector);
        s.payNative{value: 1}(address(s), announcementPub, metadata, requestId);
        vm.stopPrank();
    }

    // ------------------------------------------------------------ verifier

    function test_verifierIndexAndLengthBounds() public {
        uint256[5] memory st = [uint256(1), 2, 3, 4, 5];
        (bytes32 root, bytes memory proof) = StmtTree.rootAndProof(st);
        KeccakStatementInnocenceVerifier v = new KeccakStatementInnocenceVerifier(root, DEPTH);
        assertTrue(v.verify(proof, st));

        // Index bits above the depth are rejected even though the loop would ignore them.
        bytes memory hi = bytes.concat(bytes32(uint256(1) << DEPTH), _tail(proof));
        assertFalse(v.verify(hi, st));
        bytes memory top = bytes.concat(bytes32(uint256(1) << 255), _tail(proof));
        assertFalse(v.verify(top, st));

        assertFalse(v.verify(bytes.concat(proof, hex"00"), st));
        assertFalse(v.verify(_tail(proof), st));
        assertFalse(v.verify("", st));

        // A statement differing in one word fails.
        st[3] = 5;
        assertFalse(v.verify(proof, st));
    }

    function test_verifierDepthBounds() public {
        new KeccakStatementInnocenceVerifier(bytes32(uint256(1)), 32);
        vm.expectRevert(abi.encodeWithSelector(KeccakStatementInnocenceVerifier.InvalidTreeDepth.selector, 33));
        new KeccakStatementInnocenceVerifier(bytes32(uint256(1)), 33);
        vm.expectRevert(abi.encodeWithSelector(KeccakStatementInnocenceVerifier.InvalidTreeDepth.selector, 0));
        new KeccakStatementInnocenceVerifier(bytes32(uint256(1)), 0);
        vm.expectRevert(KeccakStatementInnocenceVerifier.ZeroRoot.selector);
        new KeccakStatementInnocenceVerifier(bytes32(0), 2);
    }

    /// Values for the SDK parity test in sdk/test/binding-regression.test.ts (chain id 31337).
    function test_parityVectors() public {
        vm.chainId(31337);
        KeccakStatementInnocenceVerifier v = new KeccakStatementInnocenceVerifier(bytes32(uint256(1)), 1);
        PrivateAgentStack s = _stack(IInnocenceVerifier(address(v)));
        PrivateAgentStack.SweepAuthorization memory a = _auth(1 ether, 0.01 ether);
        a.deadline = 1_800_000_600;
        emit log_named_address("impl", address(s));
        emit log_named_address("verifier", address(v));
        emit log_named_address("stealth", a.stealth);
        emit log_named_bytes32("requestId", a.requestId);
        emit log_named_bytes32("nullifier", s.nullifierOf(a.stealth, a.requestId));
        emit log_named_bytes32("context", s.contextHashOf(a));
        emit log_named_bytes32("digest", s.sweepDigest(a));
        assertEq(address(s), 0x2e234DAe75C793f67A35089C9d99245E1C58470b);
        assertEq(address(v), 0x5615dEB798BB3E4dFa0139dFa1b3D433Cc23b72f);
        assertEq(s.nullifierOf(a.stealth, a.requestId), 0x1c03ae681df33479c9176e8d06893654a5707bb0e611b7d4124b095e0fce369f);
        assertEq(s.contextHashOf(a), 0x137f41a46062c01c3c55e4c91a8dc86030eaf449a3a8d76bbfd114bc9cd1c5f3);
        assertEq(s.sweepDigest(a), 0x0fd9ad0c1745fa9a3d9217c1f51973846161946caa4b22d2bf83dcce2fcd0fcb);
    }

    function _tail(bytes memory proof) private pure returns (bytes memory out) {
        out = new bytes(proof.length - 32);
        for (uint256 i = 32; i < proof.length; i++) {
            out[i - 32] = proof[i];
        }
    }
}
