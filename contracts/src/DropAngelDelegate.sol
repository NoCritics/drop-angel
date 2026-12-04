// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

interface IPermit2 {
    struct TokenSpenderPair {
        address token;
        address spender;
    }

    function lockdown(TokenSpenderPair[] calldata approvals) external;
    function invalidateUnorderedNonces(uint256 wordPos, uint256 mask) external;
}

/// @title DropAngelDelegate
/// @notice Stateless, zero-storage EIP-7702 rescue & cleanup delegate deployed once per user with
///         immutable SAFE_RECIPIENT and SAFE_CALLER (typically the user's SafeWrapper).
/// @dev CRITICAL SECURITY PROPERTIES:
///      1. Reads & writes ZERO storage slots. EIP-7702 account storage persists across delegation
///         changes; any prior delegate may have polluted slot 0+. Using strictly `immutable`
///         bytecode constants eliminates storage collision and initialization front-running.
///      2. Hardcodes `SAFE_RECIPIENT` in bytecode — tokens and native ETH can NEVER be redirected
///         to any other address.
///      3. Handles standard bool-returning, non-standard void-returning, short/malformed return
///         data, non-contract targets, and USDT-style reset-to-zero approve ERC-20 tokens via
///         zero-allocation inline assembly.
///      4. Cleanup helpers (`revokeApproval`, `revokeApprovals`, `lockdownPermit2`,
///         `invalidatePermit2Nonces`) can ONLY reduce/revoke allowances (never grant new ones).
contract DropAngelDelegate {
    address public immutable SAFE_RECIPIENT;
    address public immutable SAFE_CALLER;

    error UnauthorizedCaller(address caller);
    error ZeroAddress();
    error LengthMismatch();
    error TokenTransferFailed(address token);
    error TokenApproveFailed(address token);
    error EthTransferFailed();
    error ExternalCallFailed(address target, bytes returnData);

    constructor(address safeRecipient, address safeCaller) {
        if (safeRecipient == address(0) || safeCaller == address(0)) {
            revert ZeroAddress();
        }
        SAFE_RECIPIENT = safeRecipient;
        SAFE_CALLER = safeCaller;
    }

    modifier onlySafeCaller() {
        if (msg.sender != SAFE_CALLER) revert UnauthorizedCaller(msg.sender);
        _;
    }

    /// @notice Immediately forwards any native ETH accidentally sent to the delegated EOA
    ///         straight to SAFE_RECIPIENT so it cannot be trapped or siphoned.
    receive() external payable {
        if (msg.value > 0) {
            (bool ok, ) = SAFE_RECIPIENT.call{value: msg.value}("");
            if (!ok) revert EthTransferFailed();
        }
    }

    /// @notice Sweeps 100% of `token` balance from the delegated EOA (`address(this)`) to SAFE_RECIPIENT.
    function sweepToken(address token) external onlySafeCaller returns (uint256 amount) {
        amount = _balanceOf(token, address(this));
        if (amount > 0) {
            _safeTransfer(token, SAFE_RECIPIENT, amount);
        }
    }

    /// @notice Sweeps 100% of multiple ERC-20 tokens in a single atomic transaction (soft-fail per token
    ///         so one paused/reverting token never blocks rescuing the others!).
    function sweepTokens(address[] calldata tokens) external onlySafeCaller returns (uint256[] memory amounts) {
        uint256 len = tokens.length;
        amounts = new uint256[](len);
        for (uint256 i = 0; i < len; ) {
            address token = tokens[i];
            uint256 bal = _balanceOf(token, address(this));
            if (bal > 0 && _trySafeTransfer(token, SAFE_RECIPIENT, bal)) {
                amounts[i] = bal;
            }
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Grants max allowance on `token` to `SAFE_CALLER` (e.g., SafeWrapper) so future
    ///         sweeps can run via a lightweight ~55k-gas `transferFrom` immune to EOA nonce bumps
    ///         or EIP-7702 clearing/re-delegation.
    function approveSafeCaller(address token) external onlySafeCaller {
        _safeApprove(token, SAFE_CALLER, type(uint256).max);
    }

    /// @notice Executes an arbitrary claim/release call AS the delegated EOA (`msg.sender == victim`),
    ///         optionally forwarding `msg.value` for fee-bearing claims, then atomically sweeps the
    ///         entire resulting `token` balance to SAFE_RECIPIENT. Reverts if the claim call reverts.
    function claimAndSweep(
        address target,
        bytes calldata callData,
        address token
    ) external payable onlySafeCaller returns (uint256 amount) {
        (bool ok, bytes memory ret) = target.call{value: msg.value}(callData);
        if (!ok) revert ExternalCallFailed(target, ret);
        amount = _balanceOf(token, address(this));
        if (amount > 0) {
            _safeTransfer(token, SAFE_RECIPIENT, amount);
        }
    }

    /// @notice Soft-fail claim + sweep: attempts `target.call{value: msg.value}(callData)` without
    ///         reverting if the claim was already executed, then sweeps any resulting `token` balance
    ///         (and refunds any remaining ETH) to SAFE_RECIPIENT.
    function claimOrSweep(
        address target,
        bytes calldata callData,
        address token
    ) external payable onlySafeCaller returns (uint256 amount) {
        if (target != address(0)) {
            (bool ok, ) = target.call{value: msg.value}(callData);
            ok; // intentionally soft-fail
        }
        amount = _balanceOf(token, address(this));
        if (amount > 0) {
            _safeTransfer(token, SAFE_RECIPIENT, amount);
        }
        uint256 remEth = address(this).balance;
        if (remEth > 0) {
            (bool ethOk, ) = SAFE_RECIPIENT.call{value: remEth}("");
            if (!ethOk) revert EthTransferFailed();
        }
    }

    /// @notice Sweeps any native ETH balance sitting on the delegated EOA to SAFE_RECIPIENT.
    function sweepEth() external onlySafeCaller returns (uint256 amount) {
        amount = address(this).balance;
        if (amount > 0) {
            (bool ok, ) = SAFE_RECIPIENT.call{value: amount}("");
            if (!ok) revert EthTransferFailed();
        }
    }

    /// @notice Revokes an ERC-20 approval by strictly setting allowance to 0 (for gas-sponsored cleanup).
    function revokeApproval(address token, address spender) external onlySafeCaller {
        if (!_trySafeApprove(token, spender, 0)) {
            revert TokenApproveFailed(token);
        }
    }

    /// @notice Batch soft-fail ERC-20 approval revocation (strictly sets allowance = 0 for each pair).
    function revokeApprovals(
        address[] calldata tokens,
        address[] calldata spenders
    ) external onlySafeCaller returns (uint256 revokedCount) {
        uint256 len = tokens.length;
        if (len != spenders.length) revert LengthMismatch();
        for (uint256 i = 0; i < len; ) {
            if (_trySafeApprove(tokens[i], spenders[i], 0)) {
                unchecked {
                    ++revokedCount;
                }
            }
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Calls Uniswap Permit2 `lockdown` to zero AllowanceTransfer approvals without ETH on the EOA.
    function lockdownPermit2(
        address permit2,
        IPermit2.TokenSpenderPair[] calldata approvals
    ) external onlySafeCaller {
        if (permit2.code.length == 0) revert ZeroAddress();
        IPermit2(permit2).lockdown(approvals);
    }

    /// @notice Calls Uniswap Permit2 `invalidateUnorderedNonces` to cancel SignatureTransfer nonces.
    function invalidatePermit2Nonces(
        address permit2,
        uint256 wordPos,
        uint256 mask
    ) external onlySafeCaller {
        if (permit2.code.length == 0) revert ZeroAddress();
        IPermit2(permit2).invalidateUnorderedNonces(wordPos, mask);
    }

    /// @dev Zero-allocation assembly `balanceOf(account)` check. Returns 0 on EOA or revert.
    function _balanceOf(address token, address account) internal view returns (uint256 bal) {
        assembly ("memory-safe") {
            if gt(extcodesize(token), 0) {
                mstore(0x00, shl(224, 0x70a08231))
                mstore(0x04, and(account, 0xffffffffffffffffffffffffffffffffffffffff))
                if staticcall(gas(), token, 0x00, 0x24, 0x00, 0x20) {
                    if gt(returndatasize(), 31) {
                        bal := mload(0x00)
                    }
                }
            }
        }
    }

    /// @dev Safe non-reverting ERC-20 `transfer(to, value)` handling void return, bool return,
    ///      non-contract targets, and malformed short return data without panicking.
    function _trySafeTransfer(address token, address to, uint256 value) internal returns (bool success) {
        assembly ("memory-safe") {
            if gt(extcodesize(token), 0) {
                let ptr := mload(0x40)
                mstore(ptr, shl(224, 0xa9059cbb))
                mstore(add(ptr, 0x04), and(to, 0xffffffffffffffffffffffffffffffffffffffff))
                mstore(add(ptr, 0x24), value)
                mstore(0x00, 0)
                let ok := call(gas(), token, 0, ptr, 0x44, 0x00, 0x20)
                if ok {
                    let rds := returndatasize()
                    success := or(iszero(rds), and(gt(rds, 31), iszero(iszero(mload(0x00)))))
                }
            }
        }
    }

    function _safeTransfer(address token, address to, uint256 value) internal {
        if (!_trySafeTransfer(token, to, value)) {
            revert TokenTransferFailed(token);
        }
    }

    function _trySafeApprove(address token, address spender, uint256 value) internal returns (bool success) {
        assembly ("memory-safe") {
            if gt(extcodesize(token), 0) {
                let ptr := mload(0x40)
                mstore(ptr, shl(224, 0x095ea7b3))
                mstore(add(ptr, 0x04), and(spender, 0xffffffffffffffffffffffffffffffffffffffff))
                mstore(add(ptr, 0x24), value)
                mstore(0x00, 0)
                let ok := call(gas(), token, 0, ptr, 0x44, 0x00, 0x20)
                if ok {
                    let rds := returndatasize()
                    success := or(iszero(rds), and(gt(rds, 31), iszero(iszero(mload(0x00)))))
                }
            }
        }
    }

    function _safeApprove(address token, address spender, uint256 value) internal {
        if (_trySafeApprove(token, spender, value)) {
            return;
        }
        // USDT-style fallback: reset allowance to 0 first, then approve target value.
        if (!_trySafeApprove(token, spender, 0) || !_trySafeApprove(token, spender, value)) {
            revert TokenApproveFailed(token);
        }
    }
}
