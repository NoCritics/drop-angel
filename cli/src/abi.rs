use alloy::sol;

sol! {
    #[allow(missing_docs)]
    #[sol(rpc)]
    interface IERC20 {
        function name() external view returns (string memory);
        function symbol() external view returns (string memory);
        function decimals() external view returns (uint8);
        function balanceOf(address account) external view returns (uint256);
        function allowance(address owner, address spender) external view returns (uint256);
        function nonces(address owner) external view returns (uint256);
        function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external;
        function approve(address spender, uint256 value) external returns (bool);
        function transfer(address to, uint256 value) external returns (bool);
        function transferFrom(address from, address to, uint256 value) external returns (bool);

        event Transfer(address indexed from, address indexed to, uint256 value);
        event Approval(address indexed owner, address indexed spender, uint256 value);
    }

    #[allow(missing_docs)]
    struct TokenSpenderPair {
        address token;
        address spender;
    }

    #[allow(missing_docs)]
    #[sol(rpc)]
    interface ISafeWrapper {
        function SAFE_RECIPIENT() external view returns (address);
        function SAFE_SPONSOR() external view returns (address);
        function SAFE_SPONSOR_2() external view returns (address);
        function isDelegatedTo(address victim, address expectedDelegate) external view returns (bool);
        function guardedSweep7702(address victim, address expectedDelegate, address token) external returns (uint256);
        function guardedSweepEth7702(address victim, address expectedDelegate) external returns (uint256);
        function guardedApprove7702(address victim, address expectedDelegate, address token) external;
        function guardedClaimAndSweep7702(
            address victim,
            address expectedDelegate,
            address claimTarget,
            bytes calldata claimData,
            address token
        ) external payable returns (uint256);
        function guardedClaimOrSweep7702(
            address victim,
            address expectedDelegate,
            address claimTarget,
            bytes calldata claimData,
            address token
        ) external payable returns (uint256);
        function guardedRevokeApprovals7702(
            address victim,
            address expectedDelegate,
            address[] calldata tokens,
            address[] calldata spenders
        ) external returns (uint256);
        function guardedLockdownPermit27702(
            address victim,
            address expectedDelegate,
            address permit2,
            TokenSpenderPair[] calldata approvals
        ) external;
        function guardedInvalidatePermit2Nonces7702(
            address victim,
            address expectedDelegate,
            address permit2,
            uint256 wordPos,
            uint256 mask
        ) external;
        function pullAll(address token, address victim) external returns (uint256);
        function pullOrSweep(address victim, address expectedDelegate, address token) external returns (uint256);
        function pullOrSweepNoRevert(address victim, address expectedDelegate, address token) external returns (uint256);
        function rescueMany(address victim, address expectedDelegate, address[] calldata tokens) external returns (uint256);
        function permitAndPull(
            address token,
            address victim,
            uint256 value,
            uint256 deadline,
            uint8 v,
            bytes32 r,
            bytes32 s
        ) external returns (uint256);
        function permitOrSweep(
            address token,
            address victim,
            address expectedDelegate,
            uint256 value,
            uint256 deadline,
            uint8 v,
            bytes32 r,
            bytes32 s
        ) external returns (uint256);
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
        ) external returns (uint256);
        function executeErc3009OrSweep(
            address usdc,
            address victim,
            address expectedDelegate,
            uint256 value,
            uint256 validAfter,
            uint256 validBefore,
            bytes32 nonce,
            uint8 v,
            bytes32 r,
            bytes32 s
        ) external returns (uint256);
        function recoverStrandedToken(address token) external returns (uint256);
        function recoverStrandedEth() external returns (uint256);
    }

    #[allow(missing_docs)]
    #[sol(rpc)]
    interface IDropAngelDelegate {
        function SAFE_RECIPIENT() external view returns (address);
        function SAFE_CALLER() external view returns (address);
        function sweepToken(address token) external returns (uint256);
        function sweepTokens(address[] calldata tokens) external returns (uint256[] memory);
        function approveSafeCaller(address token) external;
        function sweepEth() external returns (uint256);
        function revokeApproval(address token, address spender) external;
        function revokeApprovals(address[] calldata tokens, address[] calldata spenders) external returns (uint256);
        function lockdownPermit2(address permit2, TokenSpenderPair[] calldata approvals) external;
        function invalidatePermit2Nonces(address permit2, uint256 wordPos, uint256 mask) external;
    }

    #[allow(missing_docs)]
    #[sol(rpc)]
    interface IFastFeedTickets {
        function roundNumber() external view returns (uint256);
        function currentPrice() external view returns (uint256);
        function roundEnd() external view returns (uint256);
        function tokenBalance(address account) external view returns (uint256);
        function depositToken(uint256 amount) external;
        function purchaseTickets(
            uint256 expectedRound,
            uint256 expectedPrice,
            uint256 numTicketsDesired,
            bytes32 apiKeyHash
        ) external;
    }

    #[allow(missing_docs)]
    struct ReceiveWithAuthorization {
        address from;
        address to;
        uint256 value;
        uint256 validAfter;
        uint256 validBefore;
        bytes32 nonce;
    }

    #[allow(missing_docs)]
    struct Permit {
        address owner;
        address spender;
        uint256 value;
        uint256 nonce;
        uint256 deadline;
    }
}
