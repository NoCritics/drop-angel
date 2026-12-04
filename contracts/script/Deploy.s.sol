// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {DropAngelDelegate} from "../src/DropAngelDelegate.sol";
import {SafeWrapper} from "../src/SafeWrapper.sol";
import {MockVAR} from "../src/MockVAR.sol";

interface Vm {
    function envAddress(string calldata name) external view returns (address);
    function startBroadcast() external;
    function stopBroadcast() external;
}

/// @title DeployDropAngel
/// @notice Deploys SafeWrapper and DropAngelDelegate bound immutably to SAFE_RECIPIENT and SAFE_SPONSOR.
/// @dev Usage (use --account <keystore> or --ledger; NEVER pass raw private keys on the CLI!):
///      SAFE_RECIPIENT=0x... SAFE_SPONSOR=0x... forge script script/Deploy.s.sol:DeployDropAngel \
///        --rpc-url arbitrum_sepolia --account sponsor-keystore --broadcast
contract DeployDropAngel {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function run() external returns (SafeWrapper wrapper, DropAngelDelegate delegate) {
        address safeRecipient = vm.envAddress("SAFE_RECIPIENT");
        address safeSponsor = vm.envAddress("SAFE_SPONSOR");

        vm.startBroadcast();
        // SafeWrapper is the authorized caller of DropAngelDelegate!
        wrapper = new SafeWrapper(safeRecipient, safeSponsor, address(0));
        delegate = new DropAngelDelegate(safeRecipient, address(wrapper));
        vm.stopBroadcast();
    }
}

/// @title DeploySepoliaMockVAR
/// @notice Deploys MockVAR on Arbitrum Sepolia for live end-to-end war-game testing.
contract DeploySepoliaMockVAR {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function run() external returns (MockVAR token) {
        vm.startBroadcast();
        token = new MockVAR(false);
        vm.stopBroadcast();
    }
}
