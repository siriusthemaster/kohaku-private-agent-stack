// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {PrivateAgentStack} from "../src/PrivateAgentStack.sol";
import {IInnocenceVerifier} from "../src/interfaces/IInnocenceVerifier.sol";
import {KeccakStatementInnocenceVerifier} from "../src/verifiers/KeccakStatementInnocenceVerifier.sol";

contract MockERC20 {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    bool public failTransfers;

    function setFail(bool f) external {
        failTransfers = f;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        if (failTransfers) return false;
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        if (failTransfers) return false;
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract RevertingReceiver {
    receive() external payable {
        revert("no");
    }
}

contract RevertingVerifier is IInnocenceVerifier {
    function verify(bytes calldata, uint256[5] calldata) external pure returns (bool) {
        revert("boom");
    }
}

/// @dev Depth-2 Keccak statement tree mirroring KeccakStatementInnocenceVerifier.
library StmtTree {
    bytes32 constant STATEMENT_DOMAIN = keccak256("KeccakStatementInnocenceVerifier.statement.v1");

    function leaf(uint256[5] memory s) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x00), STATEMENT_DOMAIN, s[0], s[1], s[2], s[3], s[4]));
    }

    function node(bytes32 l, bytes32 r) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x01), l, r));
    }

    /// @dev 4-leaf tree [target, d1, d2, d3]; returns root and the inclusion proof for index 0.
    function rootAndProof(uint256[5] memory target) internal pure returns (bytes32 root, bytes memory proof) {
        bytes32 l1 = keccak256("dummy1");
        bytes32 n1 = node(keccak256("dummy2"), keccak256("dummy3"));
        root = node(node(leaf(target), l1), n1);
        proof = abi.encodePacked(uint256(0), l1, n1);
    }
}

contract PrivateAgentStackTest is Test {
    uint256 constant STATE_ROOT = 111;
    uint256 constant ASP_ROOT = 222;
    uint256 constant DEPTH = 2;

    uint256 stealthPk = 0xA11CE;
    address stealth;
    address sponsor = address(0xB0B);
    address treasury = address(0x7EA);
    address agentA = address(0xAAA);

    PrivateAgentStack stack;
    MockERC20 erc20;
    bytes32 requestId = keccak256("request-1");
    bytes announcementPub;
    bytes metadata = hex"2a";

    function setUp() public {
        stealth = vm.addr(stealthPk);
        erc20 = new MockERC20();
        announcementPub = abi.encodePacked(bytes1(0x02), bytes32(uint256(12345)));
        vm.deal(agentA, 100 ether);
        vm.warp(1_800_000_000);
        stack = _deployStack(keccak256("placeholder"));
    }

    function _deployStack(bytes32 stmtRoot) internal returns (PrivateAgentStack) {
        KeccakStatementInnocenceVerifier v = new KeccakStatementInnocenceVerifier(stmtRoot, DEPTH);
        return new PrivateAgentStack(IInnocenceVerifier(address(v)), STATE_ROOT, ASP_ROOT);
    }

    /// @dev Fresh stack whose verifier commits to the statement of auth on that stack. The
    ///      statement binds the stack and verifier addresses, so the verifier address is predicted
    ///      and the stack's own statementOf fixes the tree before the verifier is deployed.
    function _stackFor(PrivateAgentStack.SweepAuthorization memory auth) internal returns (bytes memory proof) {
        address predicted = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        stack = new PrivateAgentStack(IInnocenceVerifier(predicted), STATE_ROOT, ASP_ROOT);
        uint256[5] memory s = stack.statementOf(auth);
        bytes32 root;
        (root, proof) = StmtTree.rootAndProof(s);
        KeccakStatementInnocenceVerifier v = new KeccakStatementInnocenceVerifier(root, DEPTH);
        assertEq(address(v), predicted, "verifier address prediction");
        assertEq(uint256(stack.contextHashOf(auth)), s[4], "context word matches contextHashOf");
    }

    function _auth(address a, uint256 amount, uint256 fee)
        internal
        view
        returns (PrivateAgentStack.SweepAuthorization memory)
    {
        return PrivateAgentStack.SweepAuthorization({
            stealth: stealth,
            asset: a,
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

    function _sign(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _delegate(address account, address impl) internal {
        vm.etch(account, abi.encodePacked(hex"ef0100", bytes20(impl)));
    }

    function _payNative(uint256 amount) internal {
        vm.prank(agentA);
        stack.payNative{value: amount}(stealth, announcementPub, metadata, requestId);
    }

    // ------------------------------------------------------------ payment

    function test_AtomicNativePaymentAndAnnouncement() public {
        vm.expectEmit(true, true, true, true);
        emit PrivateAgentStack.Announcement(1, stealth, address(stack), announcementPub, metadata);
        _payNative(1 ether);
        assertEq(stealth.balance, 1 ether);
    }

    function test_AtomicERC20PaymentAndAnnouncement() public {
        erc20.mint(agentA, 500);
        vm.startPrank(agentA);
        erc20.approve(address(stack), 500);
        stack.payERC20(address(erc20), stealth, 500, announcementPub, metadata, requestId);
        vm.stopPrank();
        assertEq(erc20.balanceOf(stealth), 500);
    }

    function test_FailedTransferLeavesNoAnnouncement() public {
        erc20.mint(agentA, 500);
        erc20.setFail(true);
        vm.startPrank(agentA);
        erc20.approve(address(stack), 500);
        vm.expectRevert(PrivateAgentStack.TransferFailed.selector);
        stack.payERC20(address(erc20), stealth, 500, announcementPub, metadata, requestId);
        vm.stopPrank();
        assertEq(erc20.balanceOf(stealth), 0);
    }

    function test_RejectsZeroAmountAndBadInputs() public {
        vm.startPrank(agentA);
        vm.expectRevert(PrivateAgentStack.ZeroAmount.selector);
        stack.payNative{value: 0}(stealth, announcementPub, metadata, requestId);
        vm.expectRevert(PrivateAgentStack.InvalidAnnouncementKey.selector);
        stack.payNative{value: 1}(stealth, hex"04", metadata, requestId);
        vm.expectRevert(PrivateAgentStack.InvalidViewTag.selector);
        stack.payNative{value: 1}(stealth, announcementPub, "", requestId);
        vm.expectRevert(PrivateAgentStack.InvalidStealthAddress.selector);
        stack.payNative{value: 1}(address(0), announcementPub, metadata, requestId);
        vm.stopPrank();
    }

    // ------------------------------------------------------------ classification

    function test_EoaAnd7702DelegatedArePreserved() public {
        assertTrue(stack.isEoaOr7702Delegated(treasury), "plain EOA");
        _delegate(treasury, address(stack));
        assertFalse(treasury.code.length == 0, "delegated EOA has code");
        assertTrue(stack.isEoaOr7702Delegated(treasury), "7702 delegated EOA preserved");
        assertEq(stack.delegationTarget(treasury), address(stack));
        assertFalse(stack.isEoaOr7702Delegated(address(erc20)), "real contract");
        assertEq(stack.delegationTarget(address(erc20)), address(0));
    }

    // ------------------------------------------------------------ sweep

    function _prepareNativeSweep(uint256 amount, uint256 fee)
        internal
        returns (PrivateAgentStack.SweepAuthorization memory auth, bytes memory sig, bytes memory proof)
    {
        auth = _auth(address(0), amount, fee);
        proof = _stackFor(auth);
        _payNative(amount);
        assertEq(stealth.balance, amount, "stealth held no ETH before payment and holds exactly the payment");
        _delegate(stealth, address(stack));
        sig = _sign(stealthPk, stack.sweepDigest(auth));
    }

    function test_GaslessNativeSweepWithInnocenceProof() public {
        (PrivateAgentStack.SweepAuthorization memory auth, bytes memory sig, bytes memory proof) =
            _prepareNativeSweep(1 ether, 0.01 ether);
        vm.prank(sponsor);
        PrivateAgentStack(payable(stealth)).sweep7702(auth, sig, proof);
        assertEq(treasury.balance, 0.99 ether);
        assertEq(sponsor.balance, 0.01 ether);
        assertEq(stealth.balance, 0);
        assertTrue(stack.nullifierUsed(stack.nullifierOf(stealth, requestId)));
    }

    function test_SweepPaysTreasuryThatIsItselfDelegated() public {
        (PrivateAgentStack.SweepAuthorization memory auth, bytes memory sig, bytes memory proof) =
            _prepareNativeSweep(1 ether, 0);
        vm.prank(sponsor);
        PrivateAgentStack(payable(stealth)).sweep7702(auth, sig, proof);
        assertEq(treasury.balance, 1 ether);
    }

    function test_GaslessERC20SweepWithInnocenceProof() public {
        PrivateAgentStack.SweepAuthorization memory auth = _auth(address(erc20), 1000, 10);
        bytes memory proof = _stackFor(auth);
        erc20.mint(agentA, 1000);
        vm.startPrank(agentA);
        erc20.approve(address(stack), 1000);
        stack.payERC20(address(erc20), stealth, 1000, announcementPub, metadata, requestId);
        vm.stopPrank();
        assertEq(stealth.balance, 0, "ERC-20 stealth account holds 0 ETH");
        _delegate(stealth, address(stack));
        bytes memory sig = _sign(stealthPk, stack.sweepDigest(auth));
        vm.prank(sponsor);
        PrivateAgentStack(payable(stealth)).sweep7702(auth, sig, proof);
        assertEq(erc20.balanceOf(treasury), 990);
        assertEq(erc20.balanceOf(sponsor), 10);
        assertEq(stealth.balance, 0);
    }

    function test_InnocenceProofRequired() public {
        (PrivateAgentStack.SweepAuthorization memory auth, bytes memory sig, bytes memory proof) =
            _prepareNativeSweep(1 ether, 0.01 ether);
        vm.startPrank(sponsor);
        vm.expectRevert(PrivateAgentStack.InnocenceRejected.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(auth, sig, "");
        bytes memory bad = proof;
        bad[40] = bytes1(uint8(bad[40]) ^ 1);
        vm.expectRevert(PrivateAgentStack.InnocenceRejected.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(auth, sig, bad);
        vm.stopPrank();
        // Tampering with a signed field changes the statement, so the same proof no longer matches.
        PrivateAgentStack.SweepAuthorization memory moved = auth;
        moved.treasury = address(0xBAD);
        bytes memory sig2 = _sign(stealthPk, stack.sweepDigest(moved));
        vm.prank(sponsor);
        vm.expectRevert(PrivateAgentStack.InnocenceRejected.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(moved, sig2, proof);
        assertEq(treasury.balance, 0);
    }

    function test_RevertingVerifierIsRejection() public {
        PrivateAgentStack.SweepAuthorization memory auth = _auth(address(0), 1 ether, 0);
        RevertingVerifier rv = new RevertingVerifier();
        stack = new PrivateAgentStack(IInnocenceVerifier(address(rv)), STATE_ROOT, ASP_ROOT);
        _payNative(1 ether);
        _delegate(stealth, address(stack));
        bytes memory sig = _sign(stealthPk, stack.sweepDigest(auth));
        vm.prank(sponsor);
        vm.expectRevert(PrivateAgentStack.InnocenceRejected.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(auth, sig, hex"00");
    }

    function test_ReplayReverts() public {
        (PrivateAgentStack.SweepAuthorization memory auth, bytes memory sig, bytes memory proof) =
            _prepareNativeSweep(1 ether, 0.01 ether);
        vm.startPrank(sponsor);
        PrivateAgentStack(payable(stealth)).sweep7702(auth, sig, proof);
        vm.deal(stealth, 1 ether);
        vm.expectRevert(PrivateAgentStack.BadNonce.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(auth, sig, proof);
        vm.stopPrank();
    }

    function test_NullifierCannotBeGriefedByOtherDelegatedAccount() public {
        (PrivateAgentStack.SweepAuthorization memory auth, bytes memory sig, bytes memory proof) =
            _prepareNativeSweep(1 ether, 0.01 ether);
        address other = address(0x077E7);
        _delegate(other, address(stack));
        vm.prank(other);
        PrivateAgentStack(payable(other)).markNullifier(requestId);
        assertFalse(stack.nullifierUsed(stack.nullifierOf(stealth, requestId)));
        vm.expectRevert(PrivateAgentStack.NotDelegated.selector);
        stack.markNullifier(requestId);
        vm.prank(sponsor);
        PrivateAgentStack(payable(stealth)).sweep7702(auth, sig, proof);
        assertEq(treasury.balance, 0.99 ether);
    }

    function test_WrongSignerReverts() public {
        (PrivateAgentStack.SweepAuthorization memory auth,, bytes memory proof) = _prepareNativeSweep(1 ether, 0);
        bytes memory sig = _sign(0xBAD, stack.sweepDigest(auth));
        vm.prank(sponsor);
        vm.expectRevert(PrivateAgentStack.BadSignature.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(auth, sig, proof);
    }

    function test_ForeignSponsorAndFeeCapRevert() public {
        (PrivateAgentStack.SweepAuthorization memory auth, bytes memory sig, bytes memory proof) =
            _prepareNativeSweep(1 ether, 0.01 ether);
        vm.prank(address(0xF0));
        vm.expectRevert(PrivateAgentStack.BadSponsor.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(auth, sig, proof);

        PrivateAgentStack.SweepAuthorization memory hi = auth;
        hi.maxFee = 0.001 ether;
        bytes memory sig2 = _sign(stealthPk, stack.sweepDigest(hi));
        vm.prank(sponsor);
        vm.expectRevert(PrivateAgentStack.FeeAboveCap.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(hi, sig2, proof);
    }

    function test_ExpiredAndUndelegatedRevert() public {
        (PrivateAgentStack.SweepAuthorization memory auth, bytes memory sig, bytes memory proof) =
            _prepareNativeSweep(1 ether, 0);
        vm.expectRevert(PrivateAgentStack.NotDelegated.selector);
        stack.sweep7702(auth, sig, proof);

        // Delegated to a different implementation: the call lands on the ERC-20 mock and reverts.
        _delegate(stealth, address(erc20));
        vm.prank(sponsor);
        vm.expectRevert();
        PrivateAgentStack(payable(stealth)).sweep7702(auth, sig, proof);
        _delegate(stealth, address(stack));

        vm.warp(auth.deadline + 1);
        vm.prank(sponsor);
        vm.expectRevert(PrivateAgentStack.Expired.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(auth, sig, proof);
    }

    function test_RejectingTreasuryRevertsAtomically() public {
        RevertingReceiver rr = new RevertingReceiver();
        PrivateAgentStack.SweepAuthorization memory auth = _auth(address(0), 1 ether, 0.01 ether);
        auth.treasury = address(rr);
        bytes memory proof = _stackFor(auth);
        _payNative(1 ether);
        _delegate(stealth, address(stack));
        bytes memory sig = _sign(stealthPk, stack.sweepDigest(auth));
        vm.prank(sponsor);
        vm.expectRevert(PrivateAgentStack.TransferFailed.selector);
        PrivateAgentStack(payable(stealth)).sweep7702(auth, sig, proof);
        assertEq(stealth.balance, 1 ether);
        assertFalse(stack.nullifierUsed(stack.nullifierOf(stealth, requestId)), "nullifier rolled back");
    }

    function testFuzz_SweepConservation(uint96 amount, uint96 fee, uint96 maxFee) public {
        amount = uint96(bound(amount, 1, 50 ether));
        fee = uint96(bound(fee, 0, amount));
        maxFee = uint96(bound(maxFee, 0, 50 ether));
        PrivateAgentStack.SweepAuthorization memory auth = _auth(address(0), amount, fee);
        auth.maxFee = maxFee;
        bytes memory proof = _stackFor(auth);
        _payNative(amount);
        _delegate(stealth, address(stack));
        bytes memory sig = _sign(stealthPk, stack.sweepDigest(auth));
        vm.prank(sponsor);
        if (fee > maxFee) {
            vm.expectRevert(PrivateAgentStack.FeeAboveCap.selector);
            PrivateAgentStack(payable(stealth)).sweep7702(auth, sig, proof);
            assertEq(stealth.balance, amount);
        } else {
            PrivateAgentStack(payable(stealth)).sweep7702(auth, sig, proof);
            assertEq(treasury.balance, uint256(amount) - fee);
            assertEq(sponsor.balance, fee);
            assertEq(stealth.balance, 0);
        }
    }

    function testFuzz_VerifierRejectsWrongIndex(uint256 idx) public {
        PrivateAgentStack.SweepAuthorization memory auth = _auth(address(0), 1 ether, 0);
        bytes memory proof = _stackFor(auth);
        idx = bound(idx, 1, 3);
        proof[31] = bytes1(uint8(idx));
        uint256[5] memory s = stack.statementOf(auth);
        (bool ok, bytes memory ret) =
            address(stack.VERIFIER()).staticcall(abi.encodeCall(IInnocenceVerifier.verify, (proof, s)));
        assertTrue(ok);
        assertFalse(abi.decode(ret, (bool)));
    }

    // ------------------------------------------------------------ gas

    function test_Gas_PayNative() public {
        vm.prank(agentA);
        uint256 g = gasleft();
        stack.payNative{value: 1 ether}(stealth, announcementPub, metadata, requestId);
        emit log_named_uint("gas payNative", g - gasleft());
    }

    function test_Gas_PayERC20() public {
        erc20.mint(agentA, 1000);
        vm.startPrank(agentA);
        erc20.approve(address(stack), 1000);
        uint256 g = gasleft();
        stack.payERC20(address(erc20), stealth, 1000, announcementPub, metadata, requestId);
        emit log_named_uint("gas payERC20", g - gasleft());
        vm.stopPrank();
    }

    function test_Gas_SweepNativeWithInnocence() public {
        (PrivateAgentStack.SweepAuthorization memory auth, bytes memory sig, bytes memory proof) =
            _prepareNativeSweep(1 ether, 0.01 ether);
        vm.prank(sponsor);
        uint256 g = gasleft();
        PrivateAgentStack(payable(stealth)).sweep7702(auth, sig, proof);
        emit log_named_uint("gas sweep7702 native + innocence (depth 2)", g - gasleft());
    }

    function test_Gas_SweepERC20WithInnocence() public {
        PrivateAgentStack.SweepAuthorization memory auth = _auth(address(erc20), 1000, 10);
        bytes memory proof = _stackFor(auth);
        erc20.mint(stealth, 1000);
        _delegate(stealth, address(stack));
        bytes memory sig = _sign(stealthPk, stack.sweepDigest(auth));
        vm.prank(sponsor);
        uint256 g = gasleft();
        PrivateAgentStack(payable(stealth)).sweep7702(auth, sig, proof);
        emit log_named_uint("gas sweep7702 erc20 + innocence (depth 2)", g - gasleft());
    }
}
