// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

interface IMockMintable {
    function mint(address to, uint256 amount) external;
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @title MockDistributor
/// @notice Simulates real TGE airdrop distributor contracts where `tx.to == distributor` (NOT token):
///         1. `airdrop(recipients, amounts)`: victim IS in outer calldata, token is NOT.
///         2. `distribute(start, end)`: NEITHER victim NOR token is in outer calldata (storage-driven)!
contract MockDistributor {
    IMockMintable public immutable token;
    address[] public recipients;
    uint256[] public allocations;

    constructor(address _token) {
        token = IMockMintable(_token);
    }

    function setAllocations(address[] calldata _recipients, uint256[] calldata _amounts) external {
        delete recipients;
        delete allocations;
        for (uint256 i = 0; i < _recipients.length; i++) {
            recipients.push(_recipients[i]);
            allocations.push(_amounts[i]);
        }
    }

    /// @notice Direct batch airdrop where recipients appear in calldata, but token does NOT.
    function airdrop(address[] calldata _recipients, uint256[] calldata _amounts) external {
        for (uint256 i = 0; i < _recipients.length; i++) {
            require(token.transfer(_recipients[i], _amounts[i]), "transfer failed");
        }
    }

    /// @notice Storage-driven index batch where NEITHER victim NOR token appears in outer calldata!
    function distribute(uint256 start, uint256 end) external {
        uint256 len = recipients.length;
        if (end > len) end = len;
        for (uint256 i = start; i < end; i++) {
            require(token.transfer(recipients[i], allocations[i]), "transfer failed");
        }
    }
}
