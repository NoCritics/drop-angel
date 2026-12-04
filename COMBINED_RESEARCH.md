# `drop-angel` Combined Research Report: Variational Omni `$VAR` Airdrop & Compromised Wallet Recovery

**Date:** December 3, 2026  
**Contributors & Cross-Verification:** Combined synthesis of four independent primary-source research passes:
1. **Gemini 4 Neon (Coordinator)** — Primary-source Variational docs, Arbitrum PGA + Fast Feed specs, EIP-7702 & adversarial rescue synthesis
2. **Astra (`gpt-6.2-astra`)** — Real mainnet Arbitrum withdrawal tx verification, EIP-7702 protocol failure modes, ERC-3009 USDC authorization, incident acceptance tests ([astra_report.md](file:///C:/Users/user/.gemini/antigravity-cli/brain/d8867578-6497-41ee-bcb0-a6f90e9dc858/scratch/astra_report.md))
3. **Carbon (`gemini-4-carbon-high`)** — Live Arbitrum RPC & Sourcify on-chain contract verification, Omni internal withdrawal endpoint, Dec 16 RPC rollout, `DropAngelDelegate.sol` & `viem` blueprint ([RESEARCH.md](file:///C:/Users/user/source/repos/workstation/drop-angel/RESEARCH.md))
4. **Opus (`claude-opus-5-5`)** — 20-cell compromise × delivery options matrix, byte-verified Airdrop Terms legal levers, security/supply-chain audit of existing rescue tools, pre-delivery lobbying strategy ([Variational airdrop wallet rescue.md](file:///C:/Users/user/source/repos/workstation/drop-angel/reports/Variational%20airdrop%20wallet%20rescue.md))

---

## 1. Executive Bottom Line (Verified as of December 3, 2026)

Four verified, late-2026 facts completely redefine how `drop-angel` must be designed:

1. **There is NO on-chain `$VAR` claim contract — it is an automatic push airdrop.**  
   Variational published the [VAR Airdrop Program Terms and Conditions](https://docs.variational.io/token/airdrop-terms-and-conditions) on **December 1, 2026**. Eligible users ($\ge 1$ point) must register on `https://omni.variational.io` by **February 27, 2027 at 00:00 UTC**. Under **§3.C**:
   > *"Following successful registration, any Tokens allocated to you will be delivered automatically to the eligible Digital Wallet with which you registered, without any further action on your part... Unless we determine otherwise, Tokens will only be delivered to the eligible Digital Wallet used for registration, each allocation will be delivered only once, and a completed delivery cannot be redirected to another Digital Wallet at your request."*
   - **Consequence:** You **cannot** batch `claim() + transfer()` atomically because Variational—not the user—broadcasts the delivery transaction. On-chain rescue of `$VAR` is therefore a **post-delivery reactive sweep**, NOT an atomic claim-and-sweep.
2. **You CANNOT withdraw from Variational Omni to a different address, via smart contract, or via official API.**  
   - **Smart contract (`SettlementPool.sol`):** Verified on-chain via Sourcify and Arbitrum RPC. `withdrawUSDC` has the `onlyOracle` modifier (only Variational's 17 `PROVIDER_ROLE` Transactor accounts can call it), and `_withdrawUSDCOnBehalf` enforces `require(requestor == creatorAddress || otherAddresses[requestor] == true)`—funds can only go to the connected wallet or OLP. `SettlementPoolFactory.usdcAddress()` is immutable native Arbitrum USDC (`0xaf88...5831`), so `$VAR` will **not** sit inside `SettlementPool`.
   - **Official REST API (`api.omni.variational.io/v1/*`):** Ed25519 keys have `read` and `trade` scopes **only**—no withdrawal, deposit, or airdrop endpoints exist.
   - **Web App (`omni.variational.io`):** Initiates a gasless withdrawal (`0.1 USDC` flat fee) via cookie-authenticated session (`POST /api/transfers/insert_pending_transfer`), after which Variational's Oracle pushes USDC to the connected wallet within seconds.
3. **Arbitrum One RETIRED Timeboost on September 23, 2026 — it now runs Priority Gas Auctions (PGA) + Fast Feed.**  
   - Timeboost (`timeboost_sendExpressLaneTransaction`, Kairos express lane, 200ms speed bump) is **decommissioned**. Do **not** build against Timeboost.
   - Arbitrum One now orders transactions in **125ms PGA rounds** (2 rounds per 250ms block) by descending effective EIP-1559 priority fee (`min(maxPriorityFeePerGas, maxFeePerGas - baseFeePerGas)`), breaking ties by arrival time at `https://arb1-sequencer.arbitrum.io/rpc`. The mempool remains **private** (no public pending tx visibility, no Flashbots-style multi-tx `eth_sendBundle`).
   - **Arbitrum Fast Feed (`wss://arb1-txfeed.arbitrum.io/`)** is a permissionless paid WebSocket (**17 USDG / 24h** minimum via `Tickets` proxy `0x451DD62C26b753d07d6104aaC6865AaE73a6A598`) that streams executed transactions **and their event `logs` mid-block inside each 125ms PGA round before the 250ms block closes**. A Fast Feed watcher that sees a Round-1 push `Transfer` can land a high-priority-fee rescue sweep in **Round 2 of the very same block**, ~125ms+ ahead of standard Sequencer Feed or RPC pollers.
   - **Two imminent Arbitrum RPC changes:** On **December 16, 2026**, `eth_sendRawTransaction` switches to returning on queue admission (use `eth_sendRawTransactionSync` on Nitro `v3.13.0+` nodes for immediate receipts). On **January 17, 2027**, `eth_sendRawTransactionConditional` is permanently disabled.
4. **EIP-7702 is LIVE on Arbitrum One, WITH one critical Variational gotcha.**  
   - ArbOS 40 "Callisto" activated EIP-7702 on June 17, 2025 (precompile quirk fixed in ArbOS 51 "Dia", Jan 8, 2026). Sponsored Type-4 (`0x04`) transactions let a clean sponsor pay 100% of gas, overwrite attacker 7702 delegates, and sweep ERC-20s with **zero ETH ever entering the compromised wallet**.
   - **CRITICAL GOTCHA ([Variational Help Center #18179744](https://help.variational.io/en/articles/18179744-deposit-failed-turn-off-your-wallet-smart-account-eip-7702)):** Omni explicitly **blocks login/deposits when EIP-7702 is active** (`"Your wallet's smart account (EIP-7702) is blocking this action"`). Compromised wallets MUST have EIP-7702 cleared (`0x0`) during registration and Omni USDC withdrawals.

### Verified Facts vs. Critical Unknowns (TBD as of Dec 3, 2026)

| Dimension | Verified Status | Still Unknown / TBD |
| :--- | :--- | :--- |
| **Token & Allocation** | `$VAR`; 32% Genesis Distribution (100% intended unlocked at TGE, though §4.A reserves transfer restrictions); 18% Ecosystem; 50% Team/Investors (12m cliff + $\ge$36m vesting). | Total token supply, exact Q4 2026 TGE date/block, exact points-to-`$VAR` formula. |
| **Distribution Chain & Contract** | Omni trades/settles USDC on **Arbitrum One (`42161`)**. | **`$VAR` deployment chain (Arbitrum One vs. Ethereum L1 vs. OFT), `$VAR` contract address, distributor address, ABI, EIP-2612/3009 support, and whether initial transfers are paused.** |
| **Registration & Waves** | Open **Dec 1, 2026 – Feb 27, 2027 00:00 UTC** at `omni.variational.io`. Wave 1 (register before initial cutoff -> TGE delivery); Wave 2 (register after initial cutoff -> post-TGE tranche(s)). **Anti-bot/anti-VPN clause (§5.A.i).** | Wave 1 cutoff date; Wave 2 delivery dates; whether Variational's delivery pipeline filters out EIP-7702 delegated EOAs (`eth_getCode != 0x`). |
| **Compromised Wallet Policy** | Points are non-transferable ([Help Center #15029266](https://help.variational.io/en/articles/15029266-can-i-transfer-my-points-to-a-new-address)); completed deliveries cannot be redirected (§3.C); Variational disclaims key recovery (§3.G, §7.E). | Whether Variational will honor a **pre-delivery** hold or receiving-address change backed by KYC + device/IP history (§2.E, §2.F, §5.B). |

---

## 2. Variational Omni Protocol & On-Chain Architecture

### 2.1 Verified Arbitrum One (`42161`) Contracts

Cross-verified via [Variational Mainnet Contracts](https://docs.variational.io/technical-documentation/mainnet-contracts), Sourcify (`solc 0.8.28`), live Arbitrum RPC `eth_call`/`eth_getCode`, and mainnet Arbiscan withdrawal transactions (`0xc8f8a67e...807e1`, `0x9ab85227...6bd3`):

| Component | Arbitrum One Address | Verified Type & Role |
| :--- | :--- | :--- |
| **SettlementPoolFactory** | `0x0F820B9afC270d658a9fD7D16B1Bdc45b70f074C` | Contract (`Clones.clone`). Deploys isolated per-user `User <> OLP` pools (`onlyOwner` / `onlyOracle`). Immutable `usdcAddress()`. |
| **SettlementPool Logic** | `0x8db6c8B7a085C3839e93EB8DaD45b93FB1ef5836` | Implementation contract behind ~208,000+ user pools. `withdrawUSDC` is `onlyOracle` and restricted to `creatorAddress` or `otherAddresses`. |
| **Variational Oracle** | `0x84BE56470d45b7f6629A66A219a38681F6BA6172` | `AccessControl` + `Pausable` + `ReentrancyGuard`. 17 `PROVIDER_ROLE` Transactor keys execute deposits, fee pulls, and withdrawals (`withdrawUSDC(address requestor, uint256 amountRequested, uint128 poolUuid, uint128 transferUuid)`). |
| **Core OLP Vault** | `0x74bBBb0E7F0bAd6938509Dd4B556a39A4Db1F2Cd` | EOA / Fireblocks MPC (`0 bytes` code). Holds OLP working USDC capital. |
| **Protocol Treasury** | `0x5e91b40467fb8902c46a7b6cb90482363188d645` | EOA / Fireblocks MPC (`0 bytes` code). Holds `PROVIDER_ROLE` on `Oracle`. |
| **Factory Owner / Admin** | `0x8e4d1Ad423E4f37600CdA314fD3d99629CeAEABF` | EOA / Fireblocks MPC (`0 bytes` code). `owner()` of Factory & `DEFAULT_ADMIN_ROLE` on `Oracle`. |
| **Native USDC** | `0xaf88d065e77c8cC2239327C5EDb3A432268e5831` | Circle `FiatTokenV2_2` (`name: "USD Coin"`, `version: "2"`). Supports **EIP-2612** and **ERC-3009** (`receiveWithAuthorization`). |

### 2.2 Why Automated Withdrawal from Omni Cannot Bypass the Compromised Wallet

1. **No custom destination:** Both the web endpoint (`POST /api/transfers/insert_pending_transfer` with `{asset, qty, target_pool_location, transfer_type: "withdrawal"}`) and `SettlementPool._withdrawUSDCOnBehalf` strictly bind payouts to the connected wallet (`creatorAddress`).
2. **No direct on-chain withdrawal:** `withdrawUSDC` carries `onlyOracle`—there is no permissionless escape hatch or EIP-712 user-signed withdrawal schema for an EOA to batch `withdraw + transfer` atomically on-chain.
3. **No official withdrawal API:** The official Ed25519 REST API (`api.omni.variational.io/v1/*`) only exposes `read` and `trade` scopes (`/v1/account`, `/v1/positions`, `/v1/orders`, `/v1/fills`, `/v1/instruments`, `/v1/tickers`). Mobile QR-linked sessions carry `scope: transfer:none` (7-day TTL, up to 10 concurrent sessions).
4. **Adversarial symmetry:** Because Omni login is a gasless wallet signature (EIP-191 `personal_sign`), **any attacker holding the compromised private key has full Omni account control**—they can log in, create sessions, close positions, withdraw available USDC to the compromised EOA, and even sign the Airdrop Registration terms.
5. **Therefore:** Auto-withdrawing **USDC collateral** from Omni is a **two-step workflow**:
   - Step 1: Close positions and trigger withdrawal in the authenticated Omni UI (with EIP-7702 cleared to `0x0` so Omni doesn't reject login).
   - Step 2: Watch Arbitrum Fast Feed for Variational's `Oracle.withdrawUSDC` / USDC `Transfer` and immediately sweep the USDC out using a pre-signed **ERC-3009 `receiveWithAuthorization`** (or EIP-7702 fallback) paid by `0xSafeSponsor` with a high PGA priority fee.

---

## 3. Complete Rescue Options Matrix (Compromise Type × Delivery Mechanism)

> **Operative column:** **Column C (Automatic Push Delivery)** is what Variational announced on Dec 1, 2026 (§3.C). Columns A, B, and D are retained as fallbacks if Variational adjusts mechanics, adds a future claim round, or enforces lockups (§4.A).

| Compromise Type | (A) Omni Collateral Withdrawal (`SettlementPool` USDC) | (B) Hypothetical Pull Claim Contract (`claim()`) | (C) Automatic Push Delivery (**Announced `$VAR` Model**) | (D) Vesting / Post-Delivery Lockup (§4.A) |
| :--- | :--- | :--- | :--- | :--- |
| **1. Private key leaked + generic ETH-only sweeper** | **High Success.** Clear 7702 -> withdraw USDC in UI -> sweep via pre-signed **ERC-3009 `receiveWithAuthorization`** (or sponsored 7702). Zero ETH touches victim EOA. | **Near-100% Success.** Single sponsored EIP-7702 Type-4 tx runs `claim() + transfer(SAFE)` atomically; 0 ETH touches EOA. | **High Success.** ETH-only bot ignores `$VAR`. After push lands, one sponsored EIP-7702 Type-4 tx sweeps `$VAR` to `SAFE` with 0 ETH ever sent to EOA. | **High Success.** Repeat sponsored 7702 sweep at each unlock. |
| **2. Private key leaked + generic ERC-20 / multi-asset sweeper** | **Contested Race (Favorable w/ Fast Feed + PGA).** Pre-sign ERC-3009 `receiveWithAuthorization` (`amount - 0.1 USDC`). Watch Fast Feed for `Oracle.withdrawUSDC` -> fire high-PGA-tip tx in same/next 125ms round. | **High Success (if bot doesn't call `claim()`).** Single atomic 7702 `claim + transfer` leaves zero intermediate balance for balance-reactive bots. | **Contested Race (Favorable w/ Pre-`approve` + Fast Feed + High PGA Tip).** Generic bots watch standard RPCs/blocks & pay low tips. Pre-approving `SAFE_SPONSOR` (if `$VAR` deploys before push) + Fast Feed detection + high PGA tip beats standard sweepers. | **Contested Race.** In-wallet unlock = push-style race at `Unpaused` event; beneficiary `release()` contract = atomic 7702 win. |
| **3. Private key leaked + attacker EIP-7702 delegate already installed** | **Contested Race.** Must clear attacker 7702 (`0x0`) right before Omni UI login/withdrawal (Omni blocks 7702 login!), then race via ERC-3009 / 7702 overwrite + high PGA tip. | **Contested Race.** One sponsored Type-4 tx overwrites attacker's 7702 delegate + runs `claim + transfer`, unless attacker bumps EOA nonce first. | **Poor-to-Moderate Odds (Blind Tip & Nonce Race).** Attacker already has a delegate ready (only needs 1 sponsored call into their delegate). Rescuer must overwrite delegate (using `[N, N+1, N+2]` nonce ladder) OR hold pre-existing `$VAR` `approve()` AND win the 125ms PGA round via Fast Feed + higher priority fee. | **Poor-to-Moderate Odds.** Same contest at every unlock. |
| **4. Private key SAFE; malicious ERC-20 approval, Permit2, or phished EIP-7702 delegate** | **~100% Solvable.** Revoke malicious USDC approvals + USDC->Permit2 approval + invalidate Permit2 nonces; if 7702 was phished, clear to `0x0` **on every chain** (guarding against `chain_id=0` replay). Then withdraw normally. | **~100% Solvable.** Clean approvals/delegations first, then claim & transfer safely. | **~100% Solvable.** No ERC-20 approval for `$VAR` can predate `$VAR` contract deployment! Clear any phished EIP-7702 delegation across all chains (`eth_getCode` check), re-audit Permit2 once `$VAR` deploys, and move `$VAR` normally. | **~100% Solvable.** Keep key safe and revoke any bad grants before unlocks. |
| **5. Seed phrase leaked or dedicated `$VAR` airdrop sniper targeting the wallet** | **Unwinnable reliably by script.** Attacker can log into Omni via wallet signature, trigger withdrawal themselves on their schedule, and sweep immediately. | **Coin-Flip / Blind Tip Race.** Victim can try first-block high-tip atomic 7702 `claim + transfer`, but attacker can outbid blindly in the private PGA queue. | **Not Reliably Winnable by Script.** Both sides hold the key; neither sees the other's pending tx in Arbitrum's private mempool; a targeted sniper can also buy Fast Feed and bid an arbitrarily high percentage of airdrop value as a PGA tip. **Off-chain pre-delivery address change with Variational is the ONLY reliable rescue.** | **Not Reliably Winnable by Script** (unless beneficiary-only vesting contract -> blind tip race). |

---

## 4. Deep-Dive on Every Rescue Strategy & Critical Protocol Edge Cases

### 4.1 Strategy #1 (Highest ROI for Rows 2, 3, 5): Off-Chain Pre-Delivery Address Binding & Support Escalation

All four researchers converged on a stark reality: **for a leaked-key wallet targeted by a capable ERC-20/7702 sniper under Variational's push-delivery model, on-chain scripting is a blind tip contest you can lose.** The only zero-race rescue is getting Variational to hold delivery and bind a verified replacement address **before delivery executes**.

- **Legal hooks already inside Variational's Dec 1 Airdrop Terms:**
  - **§3.C** forbids redirecting a **completed** delivery (*"Unless we determine otherwise... a completed delivery cannot be redirected"*), leaving pre-delivery discretion open.
  - **§2.E** explicitly grants Variational the power to **"block, delay or refuse any registration or delivery of Tokens."**
  - **§2.F** lets Variational require **KYC (ID, selfie, liveness)** at any time.
  - **§5.B** lets Variational treat wallets under common ownership/control as **one single participant** (preventing double allocation and sybil penalty).
  - **Privacy Policy:** Variational already logs **device IDs and IP addresses** tied to points and Omni trading history—evidence the legitimate owner possesses and an attacker who stole only a key/seed **cannot forge**.
  - **Help Center #15029266** explicitly notes *"the team is discussing internally how to best support users facing similar issues in the future."*
  - **Industry Precedent:** Comparable perp DEX **Lighter** reportedly allowed users to designate alternate receiving wallets ahead of its December 2025 `$LIT` TGE.
- **Design rule for any Variational request:** Never ask for an address change authorized solely by a signature from the compromised key (the attacker could abuse the exact same flow!). Request:
  1. **Delivery hold** on `0xCompromised` ahead of Wave 1 cutoff.
  2. **Out-of-band identity proof:** KYC + historical Omni device/IP + signature from the **new** safe wallet + a **challenge window** (if conflicting claims arrive, freeze delivery pending human review).
  3. **§5.B single-participant mapping** so moving tokens / registering a replacement wallet is not auto-flagged as sybil behavior.
- **Whitehat Triage — SEAL 911:** For large allocations, open a free confidential ticket early at [securityalliance.org/sos](https://securityalliance.org/sos) (verify official Telegram `@seal_911_bot` on the website first). Never pay unverified web "drainer recovery" sites (e.g., Unsweep/Antidrain ask for raw keys in browser forms and charge 5%–20%).
- **If `$VAR` Launches on Ethereum L1 Instead of Arbitrum One:** **Flashbots / Titan / Beaverbuild** private bundles (`eth_sendBundle`) and **Flashbots Whitehat** (`whitehat.flashbots.net`, >$1,000 threshold) immediately become viable for atomic multi-tx or private Type-4 rescue!

---

### 4.2 Strategy #2 (Best On-Chain Architecture on Arbitrum One): Fast Feed + Pre-`approve` + Sponsored EIP-7702 + PGA Bidding

When executing on-chain on Arbitrum One (`42161`), combining the best techniques from all four research passes produces a **layered defense-in-depth pipeline**:

#### Layer A — Sub-Block Detection via Arbitrum Fast Feed (`wss://arb1-txfeed.arbitrum.io/`)
- **Why it beats normal bots:** On Arbitrum One, a 250ms block has **two 125ms PGA rounds**. Standard RPCs (`eth_getLogs` / `newHeads`) and even the free Sequencer Feed (`wss://arb1-feed.arbitrum.io/feed`) only emit **after** the 250ms block closes. **Fast Feed** streams each executed transaction + its `receipt.logs` **mid-block during the 125ms PGA round**—letting `drop-angel` fire its rescue sweep into **Round 2 of the exact same block** (or the start of Round 1 of `N+1`), ~125ms+ ahead of standard bots.
- **Cost & Access:** Completely permissionless via Arbitrum's `Tickets` proxy (`0x451DD62C26b753d07d6104aaC6865AaE73a6A598`), paid in `USDG` (`0x004B506865409877C9fA29bfb1ebA929984B9bbC`), minimum **17 USDG per 24-hour ticket round**. (Always keep `wss://arb1-feed.arbitrum.io/feed` + commercial WebSocket RPCs running in parallel as hot failover, since Fast Feed has no replay cache on disconnect.)
- **Watch targets:**
  - `$VAR` `Transfer(address indexed from, address indexed to, uint256 value)` where `to == 0xCompromised` (verified against the **official issuer-confirmed `$VAR` contract**—ignore spoofed same-ticker tokens!).
  - `$VAR` `Unpaused` / `TransfersEnabled` events if tokens are pushed while non-transferable and later unlocked.
  - For Omni USDC withdrawal rescue: `Oracle` (`0x84BE...6172`) `Withdrawn` / USDC `Transfer(userSettlementPool -> 0xCompromised)`.

#### Layer B — Pre-Delivery Token Allowance Trick (Immune to EOA Nonce Bumps & 7702 Re-Delegation!)
- **Key insight (Carbon + Neon):** If `$VAR`'s ERC-20 contract is deployed on Arbitrum One **before** push distribution (very common at TGE, and guaranteed for Wave 2!), `0xSafeSponsor` can submit **one** sponsored Type-4 tx that:
  1. Temporarily delegates `0xCompromised` to `DropAngelDelegate`, calls `IERC20($VAR).approve(0xSafeSponsor, type(uint256).max)`, AND (in a follow-up tx if Omni login is still needed) clears 7702 back to `0x0`.
  2. **Why this is devastatingly effective:** The ERC-20 allowance lives in **`$VAR`'s contract storage**, NOT in `0xCompromised`'s code or nonce! Even if the attacker later bumps `0xCompromised`'s nonce or installs a malicious 7702 delegate, `0xSafeSponsor` can STILL sweep `$VAR` via a **plain, ultra-fast 55k-gas Type-2 `VAR.transferFrom(0xCompromised, 0xSafeRecipient, bal)`** with a massive PGA priority fee—unless the attacker explicitly notices and calls `approve(0xSafeSponsor, 0)`!
- **For Omni USDC Withdrawals (Zero On-Chain Footprint Pre-Positioning — Astra + Carbon):**
  - Native Arbitrum USDC (`0xaf88...5831`) implements **ERC-3009 `receiveWithAuthorization`**.
  - Sign offline: `receiveWithAuthorization(from=0xCompromised, to=0xSafeSponsor, value=withdrawAmount - 0.10 USDC, validAfter, validBefore, nonce=randomBytes32)`.
  - Zero prior on-chain transaction (stealthy—cannot tip off an attacker!), random `bytes32` nonce (immune to EOA nonce bumps!), and `msg.sender == to` enforced on-chain (cannot be front-run!). Keep `eth_getCode(0xCompromised) == 0x` so `FiatTokenV2_2` uses ECDSA `ecrecover` rather than EIP-1271.

#### Layer C — Hardened EIP-7702 Sponsored Rescue Contract (`DropAngelDelegate` + `SponsorWrapper`)
When sweeping via EIP-7702 Type-4 (`0x04`) transaction, **all four researchers identified critical protocol traps that MUST be engineered around**:

1. **Zero ETH ever enters `0xCompromised`:** `0xSafeSponsor` is the Type-4 `tx.from` and pays 100% of gas + PGA priority fees. Completely defeats ETH-sweeper bots AND malicious 7702 `receive()` ETH-forwarder traps.
2. **Hardcoded `immutable` `SAFE_RECIPIENT` and `SAFE_SPONSOR` — ZERO storage reads:**
   - *Why (Astra & Opus):* EIP-7702 account storage **persists across code changes**. If an attacker's previous 7702 delegate wrote dirty data into storage slot 0, a delegate reading `owner` from storage could authorize the attacker! Using `immutable` constructor parameters compiles addresses directly into bytecode—zero initialization front-run risk and zero storage collision risk.
3. **Sponsor-side `RescueWrapper` checking `extcodecopy` before calling:**
   - *Why (Astra & Opus):* Under EIP-7702, if a competing tx bumped `0xCompromised`'s nonce, our authorization tuple is **skipped silently** while the outer tx still executes! Calling `0xCompromised` directly could invoke the *attacker's* existing delegate with our calldata or return a silent no-op success. Routing through a `SponsorWrapper` that verifies `0xCompromised`'s runtime code equals `0xef0100 || DropAngelDelegate` (and reverts if not, or falls back to `VAR.transferFrom` if allowance exists!) prevents silent failures and attacker-code invocation.
4. **Multi-Nonce Authorization Ladder (`[N, N+1, N+2]`):**
   - *Why (Carbon):* Including authorizations signed for `currentNonce`, `currentNonce + 1`, and `currentNonce + 2` in `authorizationList` (remember: invalid/non-matching nonces skip without reverting, and the last valid tuple wins—wait: **BE CAREFUL!** If `currentNonce == N`, then `[N, N+1, N+2]` are **ALL THREE VALID IN SEQUENCE** because processing `N` increments the EOA nonce to `N+1`, which makes `N+1` valid and increments to `N+2`, which makes `N+2` valid!! That's actually *fine* when all three point to the SAME `DropAngelDelegate`—it only costs extra `25,000` gas per extra tuple, and guarantees that even if the attacker bumped the nonce once or twice before inclusion, one of the remaining tuples still matches and delegates to `DropAngelDelegate`! Just keep the ladder short, e.g. 2–3 tuples, and set gas limit accordingly!).
5. **NEVER sign `chain_id = 0`:** Always bind explicit `chain_id` (read from `eth_chainId`, e.g., `42161`) to prevent cross-chain authorization replay.
6. **Authorized-failure persistence:** Remember that a processed EIP-7702 authorization **persists even if the inner transfer reverts** (consuming the authority nonce). Always re-read `eth_getCode` and `eth_getTransactionCount` after any reverted tx before retrying.
7. **Direct Sequencer Submission + PGA Priority Fee Strategy:**
   - Submit signed Type-4/Type-2 raw transactions directly to `https://arb1-sequencer.arbitrum.io/rpc` (and backup commercial Nitro `v3.13.0+` RPCs supporting `eth_sendRawTransactionSync` after Dec 16, 2026).
   - Set `maxPriorityFeePerGas` proportional to the value at stake (e.g., for a $5,000+ allocation, bidding 5–50+ gwei on 200k gas costs only ~$0.003–$0.03–$30 depending on ETH price and gwei, and remember `maxFeePerGas` MUST be $\ge \text{baseFee} + \text{maxPriorityFeePerGas}$ so the effective tip isn't clipped!).
   - Account for the Sequencer's bounded 1,024-tx queue and 12-second silent drop timeout: always verify on-chain nonce/balance before declaring success or retrying.
   - **Never rely on `eth_sendRawTransactionConditional`** (deprecated, disabled Jan 17, 2027) or blind pre-positioned spam loops (expensive lottery over unknown TGE timing).

---

### 4.3 Resolving Strategic Tradeoffs Across the 4 Research Reports

| Tradeoff | Analysis | Recommended Policy |
| :--- | :--- | :--- |
| **Register Early (Wave 1) vs. Delay to Wave 2?** | **Wave 1 (Early):** Captures legitimate owner's genuine device/IP/KYC record early, prevents attacker from registering first, and aligns with filing a pre-delivery support hold. **Wave 2 (Delayed):** Guarantees `$VAR` contract address is public before delivery (enabling pre-`approve`), *only* helpful against dumb ETH-only sweepers who won't log into Omni themselves. | **Default: Register early (manually in browser, NO VPN/bots)** from your real residential IP + open a Variational Support ticket immediately. Only consider Wave 2 if you are confident the compromise is a generic passive ETH sweeper and you specifically want `$VAR`'s contract address live beforehand. |
| **Pre-Arm EIP-7702 Delegate Before TGE?** | Omni **blocks login/deposits when EIP-7702 is active** (Help Center #18179744), and pre-delegating could trigger unknown eligibility/delivery filters or tip off a monitoring attacker. | **Keep `eth_getCode == 0x` during Omni registration and Omni USDC withdrawals.** Once `$VAR` deploys, prefer setting a persistent `approve(SAFE_SPONSOR, max)` (and clearing back to `0x0` if needed), and only fire EIP-7702 dynamically on Fast Feed delivery detection (or pre-arm strictly *after* registration & *only* for dumb Row 1–2 sweepers if Variational confirms delegated EOAs receive deliveries). |
| **Clear EIP-7702 After Sweep vs. Leave Gated Delegate?** | Clearing to `0x0` restores plain EOA state; leaving a gated `DropAngelDelegate` (whose `receive()` forwards ETH to `SAFE_RECIPIENT`) blocks naive follow-up ETH-funded sweeps on future tranches. | If 100% unlocked & no future tranches: either clear to `0x0` or leave gated, then **permanently retire the wallet**. If future vesting/tranches exist: leave the strictly gated immutable delegate installed (recognizing a key-holding attacker can still overwrite it). |
| **Implementation Stack: Rust (`alloy`) vs. TypeScript (`viem`)** | 2025–2026 saw severe npm supply-chain crypto-stealer attacks (Shai-Hulud worm, hijacked `chalk`/`debug` packages, malicious VS Code Solidity extensions). `viem` has great 7702 ergonomics; Rust `alloy` delivers a single static, auditable binary with sub-ms Fast Feed hot path and minimal supply-chain risk. | **Rust (`alloy`)** single static binary with reproducible builds, SHA-256 checksums, and GPG/Sigstore signatures for any publicly distributed `drop-angel` release. If prototyping locally in TypeScript/`viem`, enforce `pnpm` 10+ with frozen lockfile, zero lifecycle scripts, and `minimumReleaseAge` cooldown. |

---

## 5. Concrete Architecture & Security Design for `drop-angel`

`drop-angel` MUST be built as a **100% local, open-source, trustless, modular CLI tool** (zero web forms, zero backend servers, zero telemetry):

### 5.1 Modular Architecture

1. **Versioned Deployment Registry (`registry.toml` / `registry.json`)**
   - Ships with verified Arbitrum One Omni (`SettlementPoolFactory`, `SettlementPool`, `Oracle`, `USDC`) and Fast Feed (`Tickets`, `USDG`) addresses + expected codehashes.
   - Keeps `$VAR` chain ID, token address, distributor address, and ABI explicitly `UNCONFIRMED` until verified across **at least two independent official Variational channels** (preventing counterfeit-token phishing traps).
2. **Module 1 — Read-Only Forensic Triage & Evidence Exporter (Zero Keys Required — Ship First!)**
   - Input: `0xCompromised` public address + `0xSafeRecipient` (confirmed via typed checksum, never clipboard-only).
   - Inspects across Arbitrum One **and** Ethereum L1 / major EVM chains:
     - `eth_getCode`: classifies `0x` (clean EOA), `0xef0100 || addr` (EIP-7702 delegation + fingerprints known drainers), or full contract.
     - `eth_getTransactionCount` (`latest` vs `pending`), native ETH balance, USDC balance, user's Omni `SettlementPool` balance.
     - ERC-20 `Approval` logs -> live `allowance(owner, spender)` + Uniswap `Permit2` (`0x000000000022D473030F116dDEE9F6B43aC78BA3`) allowances/nonces (explicitly warning that off-chain unpublished permits are invisible on-chain).
   - Outputs: (a) **Compromise Classification** (Row 1–5) with honest odds, and (b) a **Support & SEAL 911 Evidence Packet** (public address, incident tx hashes, delegation code, registration timestamp—zero secrets!).
3. **Module 2 — Row 4 Safe-Key Remediation**
   - For key-safe wallets: batch-revokes bad ERC-20 approvals, revokes ERC-20 approval to Permit2, calls Permit2 `lockdown`/`invalidateNonces`/`invalidateUnorderedNonces`, and clears any phished EIP-7702 delegation (`address(0)`) **on every affected chain**.
4. **Module 3 — Pluggable Rescue Adapters (`describe` / `preflight` / `buildCalls` / `verifyPostState`)**
   - `OmniUsdcWithdrawAdapter`: Pre-signs offline ERC-3009 `receiveWithAuthorization` (`withdrawAmount - 0.10 USDC`, `to = SAFE_SPONSOR`), listens on Fast Feed for `Oracle.withdrawUSDC`, fires high-PGA tx (+ EIP-7702 residual sweep fallback).
   - `VarPushWatcherAdapter` (**Primary `$VAR` Mode**): Supports optional pre-delivery `approveSponsor($VAR)`, subscribes to Arbitrum Fast Feed (`wss://arb1-txfeed.arbitrum.io/`) + standard Sequencer Feed (`wss://arb1-feed.arbitrum.io/feed`) + RPC backfill, triggers on verified `$VAR` `Transfer(to == 0xCompromised)` or `Unpaused`, and fires parallel `transferFrom` + `SponsorWrapper -> DropAngelDelegate.sweepToken($VAR)` (with `[N, N+1, N+2]` 7702 authorization ladder) directly to `https://arb1-sequencer.arbitrum.io/rpc` with value-scaled `maxPriorityFeePerGas`.
   - `EthereumL1FlashbotsAdapter` (**Contingency if `$VAR` deploys on L1**): Submits sponsored EIP-7702 Type-4 rescue privately via Flashbots / Titan / Beaverbuild `eth_sendBundle`.
   - `PullClaimAdapter` / `VestingReleaseAdapter`: Ready-made atomic 7702 `claimAndSweep` adapters if Variational introduces any on-chain claim or vesting contract.
5. **Strict Key-Handling, Simulation & Reconciliation Guardrails**
   - **No keys in `.env`, CLI argv, logs, or web UIs.** Use encrypted keystores (`cast wallet import` / Foundry keystore) or masked stdin held only in memory; split signing from broadcasting; enforce `--incident active` mode that **hard-blocks sending any ETH to `0xCompromised`**.
   - **Hardware wallet note:** Ledger currently restricts EIP-7702 authorizations to the Ethereum Foundation simple delegate (Nano S has no 7702 support); burned keys should be signed via local encrypted keystore in software, while clean sponsor/safe wallets can live on hardware.
   - **Mandatory Fork Rehearsal (`anvil --fork-url ... --hardfork prague`):** Simulate byte-identical calldata before live arming (accounting for Arbitrum differences: `ArbSys(100).arbBlockNumber()`, `gasUsedForL1`, and never reusing a real-chainId fork authorization artifact without treating it as a live secret!).
   - **True Outcome Reconciliation:** Never report "Rescued" from an HTTP `200`, tx hash, or even a `status == 1` receipt (because stale 7702 tuples skip silently!). Only report **RECOVERED** after verifying the exact `$VAR` / `USDC` balance increase at `0xSafeRecipient` on-chain.

---

## 6. Prioritized Action Timeline (Starting Today: December 3, 2026)

1. **Immediately (Dec 3 – Dec 7, 2026):**
   - **Do NOT send ETH** to any compromised wallet, and **do NOT paste private keys** into any web recovery tool.
   - File a **Variational Support ticket** (and coordinate a community request in Discord/X) asking for a **pre-delivery hold and KYC + device/IP-verified receiving-address change** under Airdrop Terms §§2.E, 2.F, 3.C, and 5.B.
   - For high-value compromised wallets, open an early confidential ticket with **SEAL 911** (`https://securityalliance.org/sos`).
   - Run read-only diagnostics (`eth_getCode` across chains, approvals, Permit2). Row 4 (key-safe) users: revoke approvals and clear any phished EIP-7702 delegation across all chains now.
   - **Register manually** in a standard browser on `https://omni.variational.io` (from your genuine residential IP, **NO VPN/proxies/scripts**, and with EIP-7702 cleared to `0x0`), saving screenshots/timestamps as provenance evidence.
2. **Short-Term (Dec 4 – Dec 15, 2026 — ahead of Q4 2026 TGE & Dec 16 RPC rollout):**
   - Build and ship **`drop-angel` v0** (read-only triage classifier + cross-chain 7702/approval scanner + support/SEAL evidence packet exporter).
   - Build, test, and Anvil-fork-rehearse **`DropAngelDelegate.sol` + `SponsorWrapper.sol`**, `OmniUsdcWithdrawAdapter` (ERC-3009), and `VarPushWatcherAdapter` (Fast Feed + Sequencer Feed + Direct Sequencer PGA submission + Dec 16 `eth_sendRawTransactionSync` support).
3. **Trigger Event (When Variational Publishes `$VAR` Chain, Contract Address, & Wave 1 Cutoff):**
   - Verify the official `$VAR` chain and contract address across **two independent official Variational channels**.
   - If **Arbitrum One**: load `$VAR` config, run fork rehearsal, purchase 24h Fast Feed ticket (`17 USDG`) for TGE day, optionally execute pre-delivery `approveSponsor($VAR)`, and arm the reactive PGA watcher.
   - If **Ethereum L1**: activate the Flashbots / Titan / Beaverbuild private bundle adapter and coordinate with Flashbots Whitehat (`whitehat.flashbots.net`) if eligible.
4. **Key Hard Dates to Track:**
   - **Dec 16, 2026:** Arbitrum One `eth_sendRawTransaction` / `eth_sendRawTransactionSync` rollout.
   - **Jan 17, 2027:** Arbitrum One disables `eth_sendRawTransactionConditional`.
   - **Feb 27, 2027 00:00 UTC:** Final `$VAR` Airdrop registration deadline (unregistered allocations forfeited).
