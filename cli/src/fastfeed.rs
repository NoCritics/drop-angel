use crate::{
    abi::{IERC20, IFastFeedTickets},
    registry::NetworkConfig,
    shooter::build_signed_type2_raw_tx,
};
use alloy::{
    primitives::{keccak256, U256},
    providers::{Provider, ProviderBuilder},
    signers::local::PrivateKeySigner,
    sol_types::SolCall,
};
use anyhow::{bail, Context, Result};
use rand::RngCore;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Purchases Arbitrum Fast Feed ticket(s) on-chain using `SAFE_SPONSOR` (USDG on Arbitrum One,
/// TEST on Arbitrum Sepolia). Dry-run by default; requires `--broadcast` to submit txs.
pub async fn buy_fast_feed_ticket(
    net_cfg: &NetworkConfig,
    rpc_http: &str,
    sponsor: &PrivateKeySigner,
    num_tickets: u64,
    custom_api_key: Option<String>,
    broadcast: bool,
) -> Result<()> {
    let tickets_addr = NetworkConfig::parse_opt_addr(&net_cfg.fast_feed_tickets)?
        .context("Fast Feed ticket contract is not configured for this network (Arbitrum One / Sepolia only)")?;
    let pay_token_addr = NetworkConfig::parse_opt_addr(&net_cfg.fast_feed_payment_token)?
        .context("Fast Feed payment token is not configured for this network")?;

    if num_tickets == 0 {
        bail!("--tickets must be >= 1");
    }

    let provider = ProviderBuilder::new().connect_http(rpc_http.parse()?);
    let live_chain_id = provider.get_chain_id().await?;
    if live_chain_id != net_cfg.chain_id {
        bail!(
            "chain_id mismatch: RPC returned {live_chain_id}, expected {}",
            net_cfg.chain_id
        );
    }

    let tickets = IFastFeedTickets::new(tickets_addr, &provider);
    let pay_token = IERC20::new(pay_token_addr, &provider);

    let (round_num, current_price, round_end, deposited_bal, wallet_bal, allowance, decimals, symbol) =
        tokio::try_join!(
            async { tickets.roundNumber().call().await.context("roundNumber() failed") },
            async { tickets.currentPrice().call().await.context("currentPrice() failed") },
            async { tickets.roundEnd().call().await.context("roundEnd() failed") },
            async { tickets.tokenBalance(sponsor.address()).call().await.context("tokenBalance() failed") },
            async { pay_token.balanceOf(sponsor.address()).call().await.context("payment token balanceOf() failed") },
            async { pay_token.allowance(sponsor.address(), tickets_addr).call().await.context("allowance() failed") },
            async { Ok::<_, anyhow::Error>(pay_token.decimals().call().await.unwrap_or(6)) },
            async { Ok::<_, anyhow::Error>(pay_token.symbol().call().await.unwrap_or_else(|_| "TOKEN".to_string())) },
        )?;

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let round_end_u64 = round_end.try_into().unwrap_or(u64::MAX);
    let secs_left = round_end_u64.saturating_sub(now_secs);

    let total_cost = current_price.saturating_mul(U256::from(num_tickets));
    let deposit_needed = total_cost.saturating_sub(deposited_bal);
    let scale = 10f64.powi(decimals as i32);

    println!("=== drop-angel Arbitrum Fast Feed Ticket Purchase ===");
    println!("  Network:         {} ({})", net_cfg.name, net_cfg.chain_id);
    println!("  Ticket Contract: {}", tickets_addr.to_checksum(None));
    println!("  Payment Token:   {} ({symbol})", pay_token_addr.to_checksum(None));
    println!("  Sponsor:         {}", sponsor.address().to_checksum(None));
    println!("  Current Round:   {round_num} (ends unix={round_end}, {secs_left}s remaining)");
    println!(
        "  Ticket Price:    {:.4} {symbol} x {num_tickets} = {:.4} {symbol}",
        u256_to_f64(current_price) / scale,
        u256_to_f64(total_cost) / scale
    );
    println!(
        "  Balances:        deposited={:.4} {symbol} | wallet={:.4} {symbol} | deposit_needed={:.4} {symbol}",
        u256_to_f64(deposited_bal) / scale,
        u256_to_f64(wallet_bal) / scale,
        u256_to_f64(deposit_needed) / scale
    );

    if wallet_bal < deposit_needed {
        bail!(
            "INSUFFICIENT {symbol}: need {:.4} more {symbol} in SAFE_SPONSOR ({}) to purchase {num_tickets} ticket(s)!",
            u256_to_f64(deposit_needed - wallet_bal) / scale,
            sponsor.address().to_checksum(None)
        );
    }

    if !broadcast {
        println!("\n[DRY-RUN] Verified round, price, and balances. Re-run with --broadcast to generate a key & purchase on-chain.");
        return Ok(());
    }

    if secs_left < 20 {
        bail!(
            "ABORTED: only {secs_left}s remaining in round {round_num} — wait for the next round to open so your deposit isn't stranded across a rollover!"
        );
    }

    let raw_api_key = match custom_api_key {
        Some(k) if !k.trim().is_empty() => k.trim().to_string(),
        _ => {
            let mut rnd = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut rnd);
            format!("da_{}", hex::encode(rnd))
        }
    };
    let api_key_hash = keccak256(raw_api_key.as_bytes());

    let gas_price = provider.get_gas_price().await?;
    let prio = 50_000_000u128; // 0.05 gwei
    let max_fee = gas_price.saturating_mul(3).max(500_000_000).saturating_add(prio);
    let mut nonce = provider.get_transaction_count(sponsor.address()).pending().await?;

    // 1. Approve exact deposit amount if needed
    if deposit_needed > U256::ZERO && allowance < deposit_needed {
        let approve_data = IERC20::approveCall {
            spender: tickets_addr,
            value: deposit_needed,
        }
        .abi_encode();
        let raw = build_signed_type2_raw_tx(
            sponsor,
            net_cfg.chain_id,
            nonce,
            pay_token_addr,
            approve_data.into(),
            350_000,
            prio,
            max_fee,
        )?;
        let raw_bytes = hex::decode(raw.trim_start_matches("0x"))?;
        let pending = provider.send_raw_transaction(&raw_bytes).await?;
        let tx_hash = *pending.tx_hash();
        println!("  [TX] Submitted approve({symbol}): {tx_hash:?}");
        let receipt = tokio::time::timeout(Duration::from_secs(60), pending.get_receipt())
            .await
            .with_context(|| format!("timed out waiting for approve() receipt (tx={tx_hash:?})"))??;
        if !receipt.status() {
            bail!("payment token approve() reverted: {tx_hash:?}");
        }
        println!("  [OK] Approved {symbol}");
        nonce += 1;
    }

    // 2. Deposit payment token if needed
    if deposit_needed > U256::ZERO {
        let dep_data = IFastFeedTickets::depositTokenCall {
            amount: deposit_needed,
        }
        .abi_encode();
        let raw = build_signed_type2_raw_tx(
            sponsor,
            net_cfg.chain_id,
            nonce,
            tickets_addr,
            dep_data.into(),
            500_000,
            prio,
            max_fee,
        )?;
        let raw_bytes = hex::decode(raw.trim_start_matches("0x"))?;
        let pending = provider.send_raw_transaction(&raw_bytes).await?;
        let tx_hash = *pending.tx_hash();
        println!("  [TX] Submitted depositToken({symbol}): {tx_hash:?}");
        let receipt = tokio::time::timeout(Duration::from_secs(60), pending.get_receipt())
            .await
            .with_context(|| format!("timed out waiting for depositToken() receipt (tx={tx_hash:?})"))??;
        if !receipt.status() {
            bail!("depositToken() reverted: {tx_hash:?}");
        }
        println!("  [OK] Deposited {symbol}");
        nonce += 1;
    }

    // Re-read LIVE round, price, & deposited balance right before purchase (prevents buying an
    // unexpected round or paying above the displayed price!)
    let (live_round, live_price, live_deposited) = tokio::try_join!(
        async { tickets.roundNumber().call().await.context("live roundNumber() failed") },
        async { tickets.currentPrice().call().await.context("live currentPrice() failed") },
        async { tickets.tokenBalance(sponsor.address()).call().await.context("live tokenBalance() failed") },
    )?;
    if live_round != round_num {
        bail!(
            "ABORTED: Fast Feed round rolled over from {round_num} to {live_round} during deposit! Your deposited balance ({:.4} {symbol}) remains credited on-chain — re-run to purchase in round {live_round}.",
            u256_to_f64(live_deposited) / scale,
        );
    }
    if live_price > current_price {
        bail!(
            "ABORTED: Fast Feed ticket price increased from {:.4} to {:.4} {symbol} during deposit! Your deposited balance ({:.4} {symbol}) remains credited on-chain — re-run to accept new price.",
            u256_to_f64(current_price) / scale,
            u256_to_f64(live_price) / scale,
            u256_to_f64(live_deposited) / scale,
        );
    }

    // CRITICAL: Print raw API key BEFORE broadcasting purchaseTickets so a receipt timeout/drop
    // can NEVER lose a paid-for Fast Feed API key!
    println!("\n[SAVE NOW] Raw Fast Feed API Key (only keccak256={api_key_hash:?} goes on-chain):");
    println!("  >>> {raw_api_key} <<<\n");

    // 3. Purchase ticket(s) bound to keccak256(raw_api_key)
    let buy_data = IFastFeedTickets::purchaseTicketsCall {
        expectedRound: live_round,
        expectedPrice: live_price,
        numTicketsDesired: U256::from(num_tickets),
        apiKeyHash: api_key_hash,
    }
    .abi_encode();
    let raw = build_signed_type2_raw_tx(
        sponsor,
        net_cfg.chain_id,
        nonce,
        tickets_addr,
        buy_data.into(),
        700_000,
        prio,
        max_fee,
    )?;
    let raw_bytes = hex::decode(raw.trim_start_matches("0x"))?;
    let pending = provider.send_raw_transaction(&raw_bytes).await?;
    let buy_tx_hash = *pending.tx_hash();
    println!("  [TX] Submitted purchaseTickets(round={live_round}): {buy_tx_hash:?}");
    let receipt = tokio::time::timeout(Duration::from_secs(60), pending.get_receipt())
        .await
        .with_context(|| format!("timed out waiting for purchaseTickets() receipt (tx={buy_tx_hash:?}) — check Arbiscan; your API key was printed above!"))??;
    if !receipt.status() {
        bail!("purchaseTickets() reverted: {buy_tx_hash:?}");
    }

    println!(
        "[SUCCESS] Fast Feed purchase confirmed (round={live_round}, tx={buy_tx_hash:?}, logs={})!",
        receipt.inner.logs().len()
    );
    println!("  Endpoint: {}", net_cfg.fast_feed_ws);
    println!("  Pass the API key printed above via `--turbo` (masked prompt) when arming `rescue-var` or `rescue-usdc`.");
    Ok(())
}

fn u256_to_f64(v: U256) -> f64 {
    v.to_string().parse::<f64>().unwrap_or(0.0)
}
