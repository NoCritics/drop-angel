// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {DropAngelDelegate, IPermit2} from "./DropAngelDelegate.sol";

interface IFiatTokenV2 {
    function receiveWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external;
}

interface IERC20Permit {
    function permit(
        address owner,
        address spender,
        uint256 value,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external;
}

/// @title SafeWrapper
/// @notice Hardened, mainnet-frozen sponsor-side execution guard for `drop-angel`.
/// @dev Solves key EIP-7702, ERC-2612, ERC-3009, and Arbitrum PGA failure modes:
///      1. SILENT-SKIP GUARD: Verifies `victim`'s exact 23-byte EIP-7702 designator
///         (`0xef0100 || expectedDelegate`) via inline `extcodesize`/`extcodecopy` BEFORE calling
///         `victim`, never invoking an unauthorized delegate.
///      2. SOFT-FAIL HYBRID `pullOrSweep`: Tries `transferFrom` allowance pull first without reverting
///         on failure; if any balance remains and `victim` is delegated to `expectedDelegate`, sweeps
///         the remainder via `DropAngelDelegate` — NEVER discarding a partial pull!
///      3. ATOMIC `permitAndPull` & `permitOrSweep`: Zero-7702 ~91k-gas Type-2 ERC-2612 permit+pull
///         for CleanEoa wallets (`permitAndPull`), PLUS atomic Type-4 `permitOrSweep` that tries
///         ERC-2612 `permit` soft-fail first and falls back to `pullOrSweep` in the same transaction!
///      4. COMBINED `executeErc3009OrSweep`: Tries stealth USDC ERC-3009 `receiveWithAuthorization`
///         first (soft-fail if amount differs or victim got 7702-delegated), then falls back to
///         `pullOrSweep` in the same atomic transaction!
///      5. MULTI-TOKEN `rescueMany`, FEE-BEARING `payable` `guardedClaimAndSweep7702` /
///         `guardedClaimOrSweep7702`, GAS-SPONSORED CLEANUP (`guardedRevokeApprovals7702`,
///         `guardedLockdownPermit27702`, `guardedInvalidatePermit2Nonces7702`), AND STRANDED-ASSET
///         RECOVERY (`recoverStrandedToken`, `recoverStrandedEth`) strictly to `SAFE_RECIPIENT`.
///      6. DUAL-LANE SPONSORS: Optional `SAFE_SPONSOR_2` immutable allows running Lane A (Type-4
///         `permitOrSweep`/`pullOrSweep`) and Lane B (Type-2 `permitAndPull`/`pullAll`) in parallel.
contract SafeWrapper {
    address public immutable SAFE_RECIPIENT;
    address public immutable SAFE_SPONSOR;
    address public immutable SAFE_SPONSOR_2;

    error UnauthorizedSponsor(address caller);
    error ZeroAddress();
    error UnexpectedDelegation(address victim, bytes actualCode, address expectedDelegate);
    error ZeroBalanceOrAllowance();
    error TokenTransferFailed(address token);
    error EthTransferFailed();

    constructor(address safeRecipient, address safeSponsor, address safeSponsor2) {
        if (safeRecipient == address(0) || safeSponsor == address(0)) {
            revert ZeroAddress();
        }
        SAFE_RECIPIENT = safeRecipient;
        SAFE_SPONSOR = safeSponsor;
        SAFE_SPONSOR_2 = safeSponsor2;
    }

    modifier onlySponsor() {
        if (msg.sender != SAFE_SPONSOR && (SAFE_SPONSOR_2 == address(0) || msg.sender != SAFE_SPONSOR_2)) {
            revert UnauthorizedSponsor(msg.sender);
        }
        _;
    }

    /// @notice Verifies `victim` is currently delegated via EIP-7702 to `expectedDelegate`,
    ///         then calls `DropAngelDelegate(victim).sweepToken(token)`.
    function guardedSweep7702(
        address payable victim,
        address expectedDelegate,
        address token
    ) external onlySponsor returns (uint256 swept) {
        _assertDelegatedTo(victim, expectedDelegate);
        swept = DropAngelDelegate(victim).sweepToken(token);
        if (swept == 0) revert ZeroBalanceOrAllowance();
    }

    /// @notice Verifies `victim` is delegated to `expectedDelegate`, then sweeps any native ETH
    ///         on `victim` straight to `SAFE_RECIPIENT`.
    function guardedSweepEth7702(
        address payable victim,
        address expectedDelegate
    ) external onlySponsor returns (uint256 swept) {
        _assertDelegatedTo(victim, expectedDelegate);
        swept = DropAngelDelegate(victim).sweepEth();
        if (swept == 0) revert ZeroBalanceOrAllowance();
    }

    /// @notice Verifies `victim` is delegated to `expectedDelegate`, then grants max allowance
    ///         on `token` to `address(this)` (SafeWrapper) for future nonce-independent pulls.
    function guardedApprove7702(
        address payable victim,
        address expectedDelegate,
        address token
    ) external onlySponsor {
        _assertDelegatedTo(victim, expectedDelegate);
        DropAngelDelegate(victim).approveSafeCaller(token);
    }

    /// @notice Verifies `victim` is delegated to `expectedDelegate`, then runs `claimAndSweep`
    ///         (optionally forwarding `msg.value` if the claim contract requires a native fee).
    /// @dev Intentionally allows `swept == 0` when the claim call itself succeeded (e.g., vesting
    ///      unlock or claim contracts that credit/route directly); use `guardedClaimOrSweep7702`
    ///      if you require `swept > 0`.
    function guardedClaimAndSweep7702(
        address payable victim,
        address expectedDelegate,
        address claimTarget,
        bytes calldata claimData,
        address token
    ) external payable onlySponsor returns (uint256 swept) {
        _assertDelegatedTo(victim, expectedDelegate);
        swept = DropAngelDelegate(victim).claimAndSweep{value: msg.value}(claimTarget, claimData, token);
    }

    /// @notice Verifies `victim` is delegated to `expectedDelegate`, then runs soft-fail `claimOrSweep`.
    function guardedClaimOrSweep7702(
        address payable victim,
        address expectedDelegate,
        address claimTarget,
        bytes calldata claimData,
        address token
    ) external payable onlySponsor returns (uint256 swept) {
        _assertDelegatedTo(victim, expectedDelegate);
        swept = DropAngelDelegate(victim).claimOrSweep{value: msg.value}(claimTarget, claimData, token);
        if (swept == 0) revert ZeroBalanceOrAllowance();
    }

    /// @notice Gas-sponsored batch ERC-20 approval revocation (strictly sets allowance = 0).
    function guardedRevokeApprovals7702(
        address payable victim,
        address expectedDelegate,
        address[] calldata tokens,
        address[] calldata spenders
    ) external onlySponsor returns (uint256 revokedCount) {
        _assertDelegatedTo(victim, expectedDelegate);
        revokedCount = DropAngelDelegate(victim).revokeApprovals(tokens, spenders);
    }

    /// @notice Gas-sponsored Uniswap Permit2 `lockdown` (strictly zeroes Permit2 allowances).
    function guardedLockdownPermit27702(
        address payable victim,
        address expectedDelegate,
        address permit2,
        IPermit2.TokenSpenderPair[] calldata approvals
    ) external onlySponsor {
        _assertDelegatedTo(victim, expectedDelegate);
        DropAngelDelegate(victim).lockdownPermit2(permit2, approvals);
    }

    /// @notice Gas-sponsored Uniswap Permit2 `invalidateUnorderedNonces` (cancels SignatureTransfer nonces).
    function guardedInvalidatePermit2Nonces7702(
        address payable victim,
        address expectedDelegate,
        address permit2,
        uint256 wordPos,
        uint256 mask
    ) external onlySponsor {
        _assertDelegatedTo(victim, expectedDelegate);
        DropAngelDelegate(victim).invalidatePermit2Nonces(permit2, wordPos, mask);
    }

    /// @notice Pulls 100% of available `token` balance from `victim` -> `SAFE_RECIPIENT` using
    ///         pre-existing ERC-20 allowance (~55k gas, immune to EOA nonce bumps / 7702 changes).
    function pullAll(address token, address victim) external onlySponsor returns (uint256 pulled) {
        pulled = _tryPullAllSoft(token, victim);
        if (pulled == 0) revert ZeroBalanceOrAllowance();
    }

    /// @notice Soft-fail hybrid single-tx sweep: tries allowance `transferFrom` first (never reverting
    ///         if allowance was revoked or transferFrom fails); if balance remains and `victim` is
    ///         delegated to `expectedDelegate`, sweeps the remainder via `DropAngelDelegate` without
    ///         discarding any partial pull!
    function pullOrSweep(
        address payable victim,
        address expectedDelegate,
        address token
    ) external onlySponsor returns (uint256 totalSwept) {
        totalSwept = _pullOrSweepSoft(victim, expectedDelegate, token);
        if (totalSwept == 0) revert ZeroBalanceOrAllowance();
    }

    /// @notice Non-reverting variant of `pullOrSweep` (returns 0 on empty/paused balance) for
    ///         deterministic nonce accounting or gated pre-positioning lanes.
    function pullOrSweepNoRevert(
        address payable victim,
        address expectedDelegate,
        address token
    ) external onlySponsor returns (uint256 totalSwept) {
        totalSwept = _pullOrSweepSoft(victim, expectedDelegate, token);
    }

    /// @notice Multi-token soft-fail rescue (e.g., `$VAR` + `USDC` in a single atomic transaction).
    ///         One paused or empty token never reverts rescuing the other tokens!
    function rescueMany(
        address payable victim,
        address expectedDelegate,
        address[] calldata tokens
    ) external onlySponsor returns (uint256 totalNonZeroCount) {
        uint256 len = tokens.length;
        for (uint256 i = 0; i < len; ) {
            if (_pullOrSweepSoft(victim, expectedDelegate, tokens[i]) > 0) {
                unchecked {
                    ++totalNonZeroCount;
                }
            }
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Executes an offline-signed ERC-2612 `permit` (soft-fail in case already used or
    ///         front-run) and immediately pulls the entire token balance to `SAFE_RECIPIENT`.
    ///         Ideal zero-7702 Type-2 path (~91k gas, keeps victim CleanEoa, works for ANY amount).
    function permitAndPull(
        address token,
        address victim,
        uint256 value,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external onlySponsor returns (uint256 pulled) {
        if (token.code.length > 0) {
            try IERC20Permit(token).permit(victim, address(this), value, deadline, v, r, s) {} catch {}
        }
        pulled = _tryPullAllSoft(token, victim);
        if (pulled == 0) revert ZeroBalanceOrAllowance();
    }

    /// @notice Best-of-both-worlds atomic ERC-2612 + EIP-7702 sweep: tries offline-signed ERC-2612
    ///         `permit` first (soft-fail if already used, token lacks ERC-2612, or victim got
    ///         7702-delegated breaking ERC-1271), then runs soft-fail `pullOrSweep` in the same tx!
    function permitOrSweep(
        address token,
        address payable victim,
        address expectedDelegate,
        uint256 value,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external onlySponsor returns (uint256 totalSwept) {
        if (token.code.length > 0) {
            try IERC20Permit(token).permit(victim, address(this), value, deadline, v, r, s) {} catch {}
        }
        totalSwept = _pullOrSweepSoft(victim, expectedDelegate, token);
        if (totalSwept == 0) revert ZeroBalanceOrAllowance();
    }

    /// @notice Executes an offline-signed USDC ERC-3009 `receiveWithAuthorization` (where `to` is
    ///         this SafeWrapper contract, so nobody else can front-run it) and atomically forwards
    ///         the received USDC straight to `SAFE_RECIPIENT`.
    function executeErc3009AndForward(
        address usdc,
        address from,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external onlySponsor returns (uint256 received) {
        uint256 beforeSelf = _balanceOf(usdc, address(this));
        IFiatTokenV2(usdc).receiveWithAuthorization(
            from,
            address(this),
            value,
            validAfter,
            validBefore,
            nonce,
            v,
            r,
            s
        );
        received = _balanceOf(usdc, address(this)) - beforeSelf;
        if (received == 0) revert ZeroBalanceOrAllowance();
        _safeTransfer(usdc, SAFE_RECIPIENT, received);
    }

    /// @notice Best-of-both-worlds atomic USDC rescue: tries stealth ERC-3009 `receiveWithAuthorization`
    ///         first (soft-fail if amount differs or victim was 7702-delegated breaking ERC-1271),
    ///         forwards any received USDC, and falls back to soft-fail `pullOrSweep` for any remaining
    ///         USDC balance — all in one single transaction!
    function executeErc3009OrSweep(
        address usdc,
        address payable victim,
        address expectedDelegate,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external onlySponsor returns (uint256 totalSwept) {
        if (usdc.code.length > 0) {
            uint256 beforeSelf = _balanceOf(usdc, address(this));
            try IFiatTokenV2(usdc).receiveWithAuthorization(
                victim,
                address(this),
                value,
                validAfter,
                validBefore,
                nonce,
                v,
                r,
                s
            ) {
                uint256 received = _balanceOf(usdc, address(this)) - beforeSelf;
                if (received > 0) {
                    _safeTransfer(usdc, SAFE_RECIPIENT, received);
                    totalSwept += received;
                }
            } catch {}
        }

        totalSwept += _pullOrSweepSoft(victim, expectedDelegate, usdc);
        if (totalSwept == 0) revert ZeroBalanceOrAllowance();
    }

    /// @notice Recovers any ERC-20 tokens accidentally sent directly to SafeWrapper, strictly to SAFE_RECIPIENT.
    function recoverStrandedToken(address token) external onlySponsor returns (uint256 amount) {
        amount = _balanceOf(token, address(this));
        if (amount == 0) revert ZeroBalanceOrAllowance();
        _safeTransfer(token, SAFE_RECIPIENT, amount);
    }

    /// @notice Recovers any native ETH accidentally held by SafeWrapper, strictly to SAFE_RECIPIENT.
    function recoverStrandedEth() external onlySponsor returns (uint256 amount) {
        amount = address(this).balance;
        if (amount == 0) revert ZeroBalanceOrAllowance();
        (bool ok, ) = SAFE_RECIPIENT.call{value: amount}("");
        if (!ok) revert EthTransferFailed();
    }

    /// @notice Gas-optimal check for `victim`'s exact 23-byte EIP-7702 designator: `0xef0100 || expectedDelegate`.
    ///         Uses inline `extcodesize` + `extcodecopy` into scratch space (zero heap allocations, zero keccak256).
    function isDelegatedTo(address victim, address expectedDelegate) public view returns (bool ok) {
        assembly ("memory-safe") {
            if eq(extcodesize(victim), 23) {
                mstore(0x00, 0)
                extcodecopy(victim, 0x00, 0, 23)
                let actual := shr(72, mload(0x00))
                let expected := or(shl(160, 0xef0100), and(expectedDelegate, 0xffffffffffffffffffffffffffffffffffffffff))
                ok := eq(actual, expected)
            }
        }
    }

    function _pullOrSweepSoft(
        address payable victim,
        address expectedDelegate,
        address token
    ) internal returns (uint256 totalSwept) {
        totalSwept = _tryPullAllSoft(token, victim);
        uint256 remaining = _balanceOf(token, victim);
        if (remaining > 0 && isDelegatedTo(victim, expectedDelegate)) {
            try DropAngelDelegate(victim).sweepToken(token) returns (uint256 swept) {
                totalSwept += swept;
            } catch {}
        }
    }

    function _assertDelegatedTo(address victim, address expectedDelegate) internal view {
        if (!isDelegatedTo(victim, expectedDelegate)) {
            revert UnexpectedDelegation(victim, victim.code, expectedDelegate);
        }
    }

    /// @dev Zero-allocation soft-fail ERC-20 `transferFrom(victim, SAFE_RECIPIENT, min(bal, allow))`
    ///      handling void return, bool return, non-contract targets, and malformed short return data.
    function _tryPullAllSoft(address token, address victim) internal returns (uint256 pulled) {
        uint256 bal = _balanceOf(token, victim);
        if (bal == 0) return 0;
        uint256 allow = _allowance(token, victim, address(this));
        if (allow == 0) return 0;
        uint256 toPull = bal < allow ? bal : allow;
        address recipient = SAFE_RECIPIENT;
        bool success;
        assembly ("memory-safe") {
            if gt(extcodesize(token), 0) {
                let ptr := mload(0x40)
                mstore(ptr, shl(224, 0x23b872dd))
                mstore(add(ptr, 0x04), and(victim, 0xffffffffffffffffffffffffffffffffffffffff))
                mstore(add(ptr, 0x24), and(recipient, 0xffffffffffffffffffffffffffffffffffffffff))
                mstore(add(ptr, 0x44), toPull)
                mstore(0x00, 0)
                let ok := call(gas(), token, 0, ptr, 0x64, 0x00, 0x20)
                if ok {
                    let rds := returndatasize()
                    success := or(iszero(rds), and(gt(rds, 31), iszero(iszero(mload(0x00)))))
                }
            }
        }
        if (success) {
            pulled = toPull;
        }
    }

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

    function _allowance(address token, address owner, address spender) internal view returns (uint256 allow) {
        assembly ("memory-safe") {
            if gt(extcodesize(token), 0) {
                let ptr := mload(0x40)
                mstore(ptr, shl(224, 0xdd62ed3e))
                mstore(add(ptr, 0x04), and(owner, 0xffffffffffffffffffffffffffffffffffffffff))
                mstore(add(ptr, 0x24), and(spender, 0xffffffffffffffffffffffffffffffffffffffff))
                if staticcall(gas(), token, ptr, 0x44, 0x00, 0x20) {
                    if gt(returndatasize(), 31) {
                        allow := mload(0x00)
                    }
                }
            }
        }
    }

    function _safeTransfer(address token, address to, uint256 value) internal {
        bool success;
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
        if (!success) {
            revert TokenTransferFailed(token);
        }
    }
}
