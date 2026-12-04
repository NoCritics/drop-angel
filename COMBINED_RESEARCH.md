# Recovering Omni USDC and the $VAR airdrop

Research snapshot, December 3, 2026. The original review combined four research passes (Gemini Neon, Astra, Carbon, and Opus), official documentation, verified contract source, Arbitrum RPC reads, and mainnet withdrawal transactions. For installation and the guided rescue, see the [README](README.md).

**Both assets arrive at the compromised wallet first.** You request a USDC withdrawal in Omni. Variational sends `$VAR` automatically after registration. A separate gas wallet can pay to move either asset to safety. Keep the compromised wallet at **0 ETH**. Anyone else holding the key can still move tokens first.

## Airdrop dates and unknowns

| Item | What the December 3 review found |
| --- | --- |
| Registration | Opened December 1 for eligible users with at least one point. Register manually through [Omni](https://omni.variational.io) by **February 27, 2027 at 00:00 UTC**, unless Variational announces an extension. Missing the deadline forfeits the allocation. |
| Delivery | Early registrants are expected to receive tokens around the token generation event (TGE). Later registrants may receive one or more tranches. The first cutoff, exact TGE date or block, and later delivery dates were unconfirmed. |
| Allocation | The published split was 32% genesis, 18% ecosystem, and 50% team and investors. The team and investor share has a 12-month cliff and at least 36 months of vesting. The genesis allocation was intended to unlock fully at TGE, subject to transfer restrictions under §4.A. Total supply and the points conversion formula were unknown. |
| Token identity | Omni settles USDC on Arbitrum One. The review could not confirm the `$VAR` chain, token or distributor address, contract interface, permit support, initial transfer status, or eligibility of wallets with active delegation. Verify the chain and address through two official Variational channels. A matching ticker proves nothing. |

The announced delivery requires no on-chain claim. Variational normally delivers once to the registered wallet and will not redirect a completed delivery on request. Points are non-transferable. Register from your usual device and follow §5.A.i on identity and location checks. Save the confirmation and timestamp. [Airdrop terms §§3–5](https://docs.variational.io/token/airdrop-terms-and-conditions) · [Points transfer policy](https://help.variational.io/en/articles/15029266-can-i-transfer-my-points-to-a-new-address)

## If your wallet is compromised

Start with `drop-angel check` on a clean machine. For an incident review, record the affected chains, public addresses, transaction hashes, wallet code, nonce, balances, and live token allowances. Approval events show past grants. Check whether each allowance is still active. Unpublished signed permits are invisible on-chain.

| What happened | What changes for recovery |
| --- | --- |
| You signed a bad approval or delegation but still control the key | Revoke the affected token approvals, including grants to Permit2. Inspect Permit2 permissions and invalidate affected nonces. Clear unwanted EIP-7702 delegation on each affected chain. Recheck after the token deploys. |
| The key leaked and the bot only takes ETH | Sponsored transfers avoid funding the wallet. Recovery is more favorable while the bot ignores the token. |
| The bot also takes ERC-20s | Each deposit or unlock can start a race. A faster feed can shorten detection time. Another holder of the key can still transfer first. |
| An attacker already installed a delegate | A clean ETH balance offers little protection. Check the wallet’s code before using Omni and again after a rescue attempt. A key holder can replace a delegate or revoke an allowance. |
| The seed leaked or someone is targeting this allocation | The attacker can sign into Omni, close positions, register, or initiate a withdrawal on their own schedule. No script gives the owner priority. Ask Variational for a hold **before delivery**. |

For a hold request, provide public incident evidence and offer identity verification, historical device or login details, and proof of control of a fresh wallet. A signature from the compromised key alone proves little. Ask support to review conflicting claims and treat the replacement as part of the same case. Sections 2.E and 2.F allow holds and identity checks. Section 5.B addresses commonly controlled wallets. Approval is discretionary. For a high-value incident, contact SEAL 911 through its official site. Keep private keys out of tickets and recovery websites. [Variational terms](https://docs.variational.io/token/airdrop-terms-and-conditions) · [SEAL 911](https://securityalliance.org/sos)

## How USDC withdrawals work

1. **Request the withdrawal in Omni.** Close positions as needed. The authenticated web app submits the request and charges a flat 0.10 USDC fee in the reviewed flow. The public API’s signing keys have read and trade scopes. Linked mobile sessions also lack transfer permission.
2. **The Oracle sends native USDC to the connected wallet.** Each user has a settlement pool paired with the Omni Liquidity Provider (OLP). Only the Oracle can call the pool’s withdrawal function, and the contract restricts recipients to the pool parties. The review identified 17 Oracle provider accounts. The pool factory fixes the asset to native USDC. A user cannot specify a fresh destination or combine the withdrawal and rescue in one transaction. [Mainnet contracts](https://docs.variational.io/technical-documentation/mainnet-contracts) · [Full addresses and network endpoints](config/networks.toml)
3. **The gas wallet pays for the transfer to safety.** Arbitrum’s native USDC supports ERC-3009 and EIP-2612. With ERC-3009, the owner can authorize the exact net amount offline with a validity window and a separate random nonce. In this implementation, `SafeWrapper` receives the USDC and forwards it to the configured safe wallet. The authorization survives changes to the owner’s transaction nonce. [SafeWrapper](contracts/src/SafeWrapper.sol)

Omni documents a smart-account restriction on deposits, and active EIP-7702 delegation can interfere with access. Keep the wallet undelegated for registration and withdrawals. Check that `eth_getCode` returns `0x` after clearing it. Delegation can also change how USDC validates the owner’s signature. [Omni smart-account guidance](https://help.variational.io/en/articles/18179744-deposit-failed-turn-off-your-wallet-smart-account-eip-7702)

## What changes the outcome on Arbitrum

- **Detection.** Priority Gas Auctions replaced Timeboost in September 2026. Arbitrum One normally has two 125 ms ordering rounds per 250 ms block. Its pending queue is private. The paid Fast Feed publishes executed transactions and logs during a block. A first-round delivery may leave time for a second-round rescue. The feed has no replay on reconnect, so use the free sequencer feed or RPC to reconcile missed events. The research recorded a 17 USDG minimum per 24-hour ticket round. Check the price and activation round before purchase. [PGA ordering](https://docs.arbitrum.io/how-arbitrum-works/priority-gas-auction/pga) · [Fast Feed tickets](https://docs.arbitrum.io/how-arbitrum-works/priority-gas-auction/use-fast-feed)
- **Delivery and unlocks.** Look for a transfer from the verified token contract to the affected address. A delivered balance may still be locked. If transfers are paused, monitor the issuer’s unlock event and verify transferability. A future beneficiary-only claim or vesting release could allow one atomic claim and transfer. That path depends on the actual contract. If delivery moves to Ethereum L1, private relay or whitehat assistance is a separate contingency.
- **Allowances.** If the verified token permits approval before delivery, an allowance can survive a change of delegate or wallet nonce because the token contract stores it. The key holder can revoke it. Waiting for a later tranche may give more time to inspect the token, but also gives another key holder more time to register. An early delegation may interfere with Omni access or delivery eligibility.
- **Ordering and confirmation.** Within a round the effective tip is capped at the lower of the priority fee and the maximum fee minus the base fee. Arrival time can break ties. A higher tip cannot guarantee inclusion, and a queued transaction can expire. Confirm the canonical receipt and the actual increase in the safe wallet’s token balance before reporting recovery. [Transaction submission](https://docs.arbitrum.io/arbitrum-essentials/arbitrum-vs-ethereum/transaction-submission)

## Contract and signing safeguards

The gas wallet sponsors EIP-7702 transactions. The delegate fixes its authorized caller and recipient in bytecode because wallet storage survives delegation changes. The wrapper checks the installed delegate before calling the wallet. A stale authorization can be skipped even when the outer transaction succeeds. Conversely, a valid delegation can persist when the transfer reverts. Re-read the account code, nonce, and balances before retrying. [Delegate](contracts/src/DropAngelDelegate.sol) · [Wrapper](contracts/src/SafeWrapper.sol)

Bind authorizations to the intended chain. A zero chain ID allows replay across chains. Several consecutive authorizations for the same delegate can all take effect in sequence, consuming additional nonces and gas. A fork rehearsal should reproduce the calldata and account for Arbitrum’s L1 data fees. Treat signatures made on a fork with a production chain ID as live secrets. Use a clean machine, a locked build, and hidden key prompts. Keep keys out of arguments, logs, and environment files. After the final tranche, retire any wallet whose key leaked. [Security notes](SECURITY.md)

## Evidence behind the design

- **Withdrawal evidence.** The December review checked the pool implementation against Sourcify and mainnet RPC reads, then traced two withdrawals (transaction hashes beginning `0xc8f8a67e` and `0x9ab85227`). It identified the OLP vault as the working-capital account, the treasury as an Oracle provider, and the factory owner as the Oracle admin. The user-facing withdrawal is a cookie-authenticated web request. These roles explain why only the Oracle can release pool funds. [Contract registry](config/networks.toml)
- **Delegation support.** Arbitrum One enabled EIP-7702 with ArbOS 40 in June 2025 and fixed a precompile issue in ArbOS 51 in January 2026. Hardware-wallet support for signing a delegation varies by model and firmware. The receiving wallet only needs to supply its public address.
- **Test evidence.** The repository includes Solidity tests and a Sepolia rehearsal using mock tokens. These exercise specific contract paths. They cannot establish mainnet success odds against another holder of the key, or predict how the unreleased token will behave. [Contract tests](contracts/test/DropAngel.t.sol) · [Sepolia rehearsal](cli/src/wargame.rs)

## RPC dates to track

| Planned date | Change |
| --- | --- |
| December 16, 2026 | On Arbitrum One, `eth_sendRawTransaction` is scheduled to return a hash when the sequencer accepts a transaction into its queue. For an execution receipt, use `eth_sendRawTransactionSync` on a compatible Nitro 3.13.x RPC node. A canonical receipt is available after the block closes. [Rollout notice](https://docs.arbitrum.io/notices/transaction-submission-changes-notice) |
| January 17, 2027 | Arbitrum plans to disable `eth_sendRawTransactionConditional` at the public One and Nova sequencer endpoints. [Deprecation notice](https://docs.arbitrum.io/notices/eth-send-raw-transaction-conditional-deprecation-notice) |
