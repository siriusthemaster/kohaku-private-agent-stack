// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {PrivateAgentStack} from "../../src/PrivateAgentStack.sol";
import {IInnocenceVerifier} from "../../src/interfaces/IInnocenceVerifier.sol";
import {KeccakStatementInnocenceVerifier} from "../../src/verifiers/KeccakStatementInnocenceVerifier.sol";

/// @dev Accepts every proof. Used only by the invariant campaign so that arbitrary sweep
///      sequences can be generated without precomputing statement trees; proof soundness is
///      covered by the unit and fuzz tests with the real Keccak verifier.
contract AcceptAllVerifier is IInnocenceVerifier {
    function verify(bytes calldata, uint256[5] calldata) external pure returns (bool) {
        return true;
    }
}

contract StackHandler is Test {
    PrivateAgentStack public stack;
    uint256 constant N = 4;
    uint256[N] public pks;
    address[N] public stealths;
    address public sponsor = address(0xB0B);
    address public treasury = address(0x7EA);
    address public payer = address(0xAAA);

    uint256 public ghostPaid;
    uint256 public ghostSwept;
    uint256 public ghostPayments;
    uint256 public ghostSweeps;
    mapping(address => uint256) public paidTo;
    mapping(address => uint256) public sweptFrom;

    constructor(PrivateAgentStack s) {
        stack = s;
        for (uint256 i = 0; i < N; i++) {
            pks[i] = 0x1000 + i;
            stealths[i] = vm.addr(pks[i]);
        }
        vm.deal(payer, type(uint128).max);
    }

    function pay(uint256 seed, uint96 amount) external {
        uint256 i = seed % N;
        amount = uint96(bound(amount, 1, 10 ether));
        bytes memory pub = abi.encodePacked(bytes1(0x02), bytes32(uint256(7)));
        vm.prank(payer);
        stack.payNative{value: amount}(stealths[i], pub, abi.encodePacked(uint8(i)), keccak256(abi.encode(seed)));
        ghostPaid += amount;
        paidTo[stealths[i]] += amount;
        ghostPayments++;
    }

    function sweep(uint256 seed, uint96 feeBps) external {
        uint256 i = seed % N;
        address st = stealths[i];
        uint256 bal = st.balance;
        if (bal == 0) return;
        uint256 fee = (bal * (feeBps % 10_001)) / 10_000;
        if (st.code.length == 0) vm.etch(st, abi.encodePacked(hex"ef0100", bytes20(address(stack))));
        uint256 nonce = PrivateAgentStack(payable(st)).sweepNonce();
        PrivateAgentStack.SweepAuthorization memory a = PrivateAgentStack.SweepAuthorization({
            stealth: st,
            asset: address(0),
            treasury: treasury,
            sponsor: address(0),
            amount: bal,
            fee: fee,
            maxFee: fee,
            nonce: nonce,
            deadline: block.timestamp + 1,
            requestId: keccak256(abi.encode(seed, nonce))
        });
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pks[i], stack.sweepDigest(a));
        vm.prank(sponsor);
        try PrivateAgentStack(payable(st)).sweep7702(a, abi.encodePacked(r, s, v), hex"01") {
            ghostSwept += bal;
            sweptFrom[st] += bal;
            ghostSweeps++;
        } catch {}
    }

    function n() external pure returns (uint256) {
        return N;
    }
}

contract PrivateAgentStackInvariant is StdInvariant, Test {
    PrivateAgentStack stack;
    StackHandler handler;

    function setUp() public {
        KeccakStatementInnocenceVerifier unused = new KeccakStatementInnocenceVerifier(keccak256("x"), 1);
        unused;
        stack = new PrivateAgentStack(IInnocenceVerifier(address(new AcceptAllVerifier())), 1, 2);
        handler = new StackHandler(stack);
        targetContract(address(handler));
    }

    /// @notice Every wei paid to a stealth account is either still there or was swept out.
    function invariant_ValueConservationPerStealth() public view {
        uint256 count = handler.n();
        uint256 sumBal;
        for (uint256 i = 0; i < count; i++) {
            address st = handler.stealths(i);
            assertEq(st.balance, handler.paidTo(st) - handler.sweptFrom(st));
            sumBal += st.balance;
        }
        assertEq(sumBal + handler.ghostSwept(), handler.ghostPaid());
    }

    /// @notice The settlement implementation never holds funds.
    function invariant_ImplementationHoldsNothing() public view {
        assertEq(address(stack).balance, 0);
    }

    /// @notice Treasury plus sponsor receipts equal total swept value.
    function invariant_SweptValueReachesRecipients() public view {
        assertEq(address(0x7EA).balance + address(0xB0B).balance, handler.ghostSwept());
    }

    function invariant_CallSummary() public view {
        assertGe(handler.ghostPayments() + 1, 1);
    }
}
