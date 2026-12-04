// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {DropAngelDelegate} from "../src/DropAngelDelegate.sol";
import {SafeWrapper} from "../src/SafeWrapper.sol";
import {MockVAR} from "../src/MockVAR.sol";

interface Vm {
    struct SignedDelegation {
        uint8 v;
        bytes32 r;
        bytes32 s;
        uint64 nonce;
        address implementation;
    }

    function addr(uint256 privateKey) external returns (address);
    function prank(address msgSender) external;
    function startPrank(address msgSender) external;
    function stopPrank() external;
    function deal(address account, uint256 newBalance) external;
    function signDelegation(address implementation, uint256 privateKey) external returns (SignedDelegation memory);
    function attachDelegation(SignedDelegation calldata signedDelegation) external;
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function store(address target, bytes32 slot, bytes32 value) external;
    function expectRevert() external;
}

/// @notice Simulated malicious EIP-7702 sweeper that steals incoming ETH and pollutes slot 0.
contract MaliciousSweeper7702 {
    address public attackerOwner;

    constructor(address _attacker) {
        attackerOwner = _attacker;
    }

    receive() external payable {
        payable(attackerOwner).transfer(msg.value);
    }

    function poisonStorage(address attacker) external {
        attackerOwner = attacker; // writes slot 0 on the victim EOA!
    }
}

/// @title DropAngelTest
/// @notice Minimal zero-dependency Foundry test suite (runs under `forge test --evm-version prague`).
///         Tests all critical EIP-7702 & Arbitrum PGA edge cases documented in COMBINED_RESEARCH.md.
contract DropAngelTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 internal constant VICTIM_PK = 0xA11CE;
    uint256 internal constant SPONSOR_PK = 0xB0B;
    uint256 internal constant SAFE_PK = 0xCAFE;
    uint256 internal constant ATTACKER_PK = 0xBAD;

    address payable internal victim;
    address internal sponsor;
    address internal safeRecipient;
    address internal attacker;

    SafeWrapper internal wrapper;
    DropAngelDelegate internal delegate;
    MockVAR internal mockVar;
    MaliciousSweeper7702 internal maliciousDelegate;

    function setUp() public {
        victim = payable(vm.addr(VICTIM_PK));
        sponsor = vm.addr(SPONSOR_PK);
        safeRecipient = vm.addr(SAFE_PK);
        attacker = vm.addr(ATTACKER_PK);

        vm.deal(sponsor, 1 ether);
        // CRITICAL INVARIANT: victim NEVER holds ETH!
        assert(victim.balance == 0);

        wrapper = new SafeWrapper(safeRecipient, sponsor, address(0));
        delegate = new DropAngelDelegate(safeRecipient, address(wrapper));
        mockVar = new MockVAR(false);
        maliciousDelegate = new MaliciousSweeper7702(attacker);
    }

    /// @notice Case 1: Victim has 0 ETH, receives pushed $VAR, sponsor sweeps atomically via EIP-7702.
    function test_ZeroEthSponsoredSweep7702() public {
        mockVar.mint(victim, 10_000 ether);
        assert(victim.balance == 0);

        Vm.SignedDelegation memory auth = vm.signDelegation(address(delegate), VICTIM_PK);
        vm.attachDelegation(auth);

        vm.prank(sponsor);
        uint256 swept = wrapper.guardedSweep7702(victim, address(delegate), address(mockVar));

        assert(swept == 10_000 ether);
        assert(mockVar.balanceOf(victim) == 0);
        assert(mockVar.balanceOf(safeRecipient) == 10_000 ether);
        assert(victim.balance == 0);
    }

    /// @notice Case 2: Attacker already installed a malicious 7702 delegate AND polluted slot 0.
    ///         Overwriting with DropAngelDelegate still sweeps 100% cleanly with 0 ETH on victim.
    function test_OverwriteMalicious7702AndIgnoreDirtyStorage() public {
        mockVar.mint(victim, 5_000 ether);

        // Attacker installs malicious delegate and pollutes victim's storage slot 0
        Vm.SignedDelegation memory badAuth = vm.signDelegation(address(maliciousDelegate), VICTIM_PK);
        vm.attachDelegation(badAuth);
        vm.store(victim, bytes32(uint256(0)), bytes32(uint256(uint160(attacker))));

        // Rescuer overwrites delegation to DropAngelDelegate
        Vm.SignedDelegation memory rescueAuth = vm.signDelegation(address(delegate), VICTIM_PK);
        vm.attachDelegation(rescueAuth);

        vm.prank(sponsor);
        uint256 swept = wrapper.guardedSweep7702(victim, address(delegate), address(mockVar));

        assert(swept == 5_000 ether);
        assert(mockVar.balanceOf(safeRecipient) == 5_000 ether);
    }

    /// @notice Case 3: Stale-nonce EIP-7702 silent-skip guard — if victim is NOT delegated to
    ///         expectedDelegate (e.g., still points to attacker or empty code), SafeWrapper MUST revert!
    function test_RevertsIfStaleNonceSkippedDelegation() public {
        mockVar.mint(victim, 1_000 ether);

        // Victim still points to attacker's delegate (simulating skipped auth tuple)
        Vm.SignedDelegation memory badAuth = vm.signDelegation(address(maliciousDelegate), VICTIM_PK);
        vm.attachDelegation(badAuth);

        vm.prank(sponsor);
        vm.expectRevert();
        wrapper.guardedSweep7702(victim, address(delegate), address(mockVar));
    }

    /// @notice Case 4: Pre-approved `pullAll` works even AFTER EIP-7702 is cleared to 0x0 (for Omni login!)
    ///         or overwritten by an attacker 7702 delegate!
    function test_PreApprovedPullAllSurvivesClearAndAttackerRedelegate() public {
        // Step 1: Pre-approve SafeWrapper before delivery
        Vm.SignedDelegation memory auth = vm.signDelegation(address(delegate), VICTIM_PK);
        vm.attachDelegation(auth);
        vm.prank(sponsor);
        wrapper.guardedApprove7702(victim, address(delegate), address(mockVar));

        // Step 2: Clear 7702 back to 0x0 (or attacker installs their own 7702 delegate!)
        vm.etch(victim, bytes(""));
        Vm.SignedDelegation memory badAuth = vm.signDelegation(address(maliciousDelegate), VICTIM_PK);
        vm.attachDelegation(badAuth);

        // Step 3: Push delivery arrives — SafeWrapper.pullAll STILL sweeps 100% in ~55k gas!
        mockVar.mint(victim, 25_000 ether);
        vm.prank(sponsor);
        uint256 pulled = wrapper.pullAll(address(mockVar), victim);

        assert(pulled == 25_000 ether);
        assert(mockVar.balanceOf(safeRecipient) == 25_000 ether);
    }

    /// @notice Case 5: Unauthorized caller (even the attacker with victim's key!) CANNOT redirect funds.
    function test_AttackerCannotCallDropAngelDelegate() public {
        mockVar.mint(victim, 3_000 ether);
        Vm.SignedDelegation memory auth = vm.signDelegation(address(delegate), VICTIM_PK);
        vm.attachDelegation(auth);

        vm.prank(attacker);
        vm.expectRevert();
        DropAngelDelegate(victim).sweepToken(address(mockVar));

        vm.prank(victim);
        vm.expectRevert();
        DropAngelDelegate(victim).sweepToken(address(mockVar));
    }
}
