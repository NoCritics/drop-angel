use crate::{
    abi::{IDropAngelDelegate, IERC20, ISafeWrapper, TokenSpenderPair},
    eip7702::{build_clear_7702_raw_tx, build_signed_type4_raw_tx, sign_authorization_ladder},
    profile::parse_checked_address,
    registry::NetworkConfig,
    shooter::compute_tge_fee_caps,
};
use alloy::{
    primitives::{Address, U256},
    providers::{Provider, ProviderBuilder},
    signers::local::PrivateKeySigner,
    sol_types::SolCall,
};
use anyhow::{bail, Context, Result};
use std::time::Duration;

fn parse_addr_pair(spec: &str) -> Result<(Address, Address)> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 2 {
        bail!("expected <TOKEN_ADDRESS>:<SPENDER_ADDRESS>, got '{spec}'");
    }
    let token = parse_checked_address(parts[0].trim()).with_context(|| format!("invalid token address in '{spec}'"))?;
    let spender = parse_checked_address(parts[1].trim()).with_context(|| format!("invalid spender address in '{spec}'"))?;
    Ok((token, spender))
}

/// Gas-sponsored wallet hygiene & revocation for key-safe phished wallets (or anyone revoking
/// malicious ERC-20 / Permit2 approvals + clearing EIP-7702 WITHOUT sending ETH to the victim!).
#[allow(clippy::too_many_arguments)]
pub async fn run_clean_wallet(
    net_cfg: &NetworkConfig,
    rpc_http: &str,
    wrapper: Address,
    delegate: Address,
    victim: &PrivateKeySigner,
    sponsor: &PrivateKeySigner,
    revoke_specs: &[String],
    permit2_specs: &[String],
    clear_7702_after: bool,
    priority_wei: u128,
    broadcast: bool,
) -> Result<()> {
    if revoke_specs.is_empty() && permit2_specs.is_empty() && !clear_7702_after {
        bail!("nothing to clean: pass at least one --revoke <TOKEN>:<SPENDER>, --lockdown-permit2 <TOKEN>:<SPENDER>, or --clear-7702-after");
    }
    if victim.address() == sponsor.address() {
        bail!("SAFETY ABORT: victim and sponsor cannot be the same address!");
    }

    let mut erc20_tokens = Vec::with_capacity(revoke_specs.len());
    let mut erc20_spenders = Vec::with_capacity(revoke_specs.len());
    for s in revoke_specs {
        let (t, sp) = parse_addr_pair(s)?;
        erc20_tokens.push(t);
        erc20_spenders.push(sp);
    }

    let mut p2_pairs = Vec::with_capacity(permit2_specs.len());
    for s in permit2_specs {
        let (t, sp) = parse_addr_pair(s)?;
        p2_pairs.push(TokenSpenderPair { token: t, spender: sp });
    }

    let provider = ProviderBuilder::new().connect_http(rpc_http.parse()?);
    let wrapper_ro = ISafeWrapper::new(wrapper, &provider);
    let delegate_ro = IDropAngelDelegate::new(delegate, &provider);

    let (
        live_chain_id,
        onchain_recipient,
        onchain_sponsor,
        onchain_sponsor2,
        del_recipient,
        del_caller,
        v_nonce_init,
        s_nonce_init,
        gas_price,
    ) = tokio::try_join!(
        async { provider.get_chain_id().await.context("get_chain_id failed") },
        async { wrapper_ro.SAFE_RECIPIENT().call().await.context("failed to read SafeWrapper.SAFE_RECIPIENT") },
        async { wrapper_ro.SAFE_SPONSOR().call().await.context("failed to read SafeWrapper.SAFE_SPONSOR") },
        async { Ok::<_, anyhow::Error>(wrapper_ro.SAFE_SPONSOR_2().call().await.unwrap_or(Address::ZERO)) },
        async { delegate_ro.SAFE_RECIPIENT().call().await.context("failed to read DropAngelDelegate.SAFE_RECIPIENT") },
        async { delegate_ro.SAFE_CALLER().call().await.context("failed to read DropAngelDelegate.SAFE_CALLER") },
        async { provider.get_transaction_count(victim.address()).pending().await.context("victim nonce failed") },
        async { provider.get_transaction_count(sponsor.address()).pending().await.context("sponsor nonce failed") },
        async { provider.get_gas_price().await.context("get_gas_price failed") },
    )?;

    if live_chain_id != net_cfg.chain_id {
        bail!("chain_id mismatch: RPC returned {live_chain_id}, expected {}", net_cfg.chain_id);
    }
    if sponsor.address() != onchain_sponsor && sponsor.address() != onchain_sponsor2 {
        bail!("SAFE_SPONSOR ({}) is not authorized on SafeWrapper!", sponsor.address());
    }
    if del_caller != wrapper {
        bail!("DropAngelDelegate.SAFE_CALLER ({del_caller}) != --wrapper ({wrapper})");
    }
    if del_recipient != onchain_recipient {
        bail!("DropAngelDelegate.SAFE_RECIPIENT ({del_recipient}) != SafeWrapper.SAFE_RECIPIENT ({onchain_recipient})");
    }

    let (prio, max_fee) = compute_tge_fee_caps(gas_price, priority_wei);

    println!("=== drop-angel Sponsored Wallet Clean (ZERO ETH sent to victim) ===");
    println!("  Network:           {} ({})", net_cfg.name, net_cfg.chain_id);
    println!("  Victim EOA:        {} (nonce {v_nonce_init})", victim.address().to_checksum(None));
    println!("  Sponsor EOA:       {} (nonce {s_nonce_init})", sponsor.address().to_checksum(None));
    println!("  ERC-20 revokes:    {}", erc20_tokens.len());
    println!("  Permit2 lockdowns: {}", p2_pairs.len());
    println!("  Clear 7702 after:  {clear_7702_after}");
    if !clear_7702_after {
        println!("  [NOTE] Without --clear-7702-after, your wallet remains delegated afterward (Variational Omni blocks login while delegated).");
    }

    if !broadcast {
        println!("\n[DRY-RUN] Verified on-chain SafeWrapper/Delegate bindings (no revocation tx simulated). Pass --broadcast to execute.");
        return Ok(());
    }

    let mut v_nonce = v_nonce_init;
    let mut s_nonce = s_nonce_init;

    // 1. Gas-sponsored batch ERC-20 revocations (allowance = 0) + on-chain allowance verification!
    if !erc20_tokens.is_empty() {
        let auths = sign_authorization_ladder(victim, net_cfg.chain_id, delegate, v_nonce, 1)?;
        let data = ISafeWrapper::guardedRevokeApprovals7702Call {
            victim: victim.address(),
            expectedDelegate: delegate,
            tokens: erc20_tokens.clone(),
            spenders: erc20_spenders.clone(),
        }
        .abi_encode();
        let raw = build_signed_type4_raw_tx(
            sponsor,
            net_cfg.chain_id,
            s_nonce,
            wrapper,
            data.into(),
            auths,
            1_500_000,
            prio,
            max_fee,
        )?;
        let raw_bytes = hex::decode(raw.trim_start_matches("0x"))?;
        let pending = provider.send_raw_transaction(&raw_bytes).await?;
        let tx_hash = *pending.tx_hash();
        println!("  [TX] Submitted batch ERC-20 revoke: {tx_hash:?}");
        let receipt = tokio::time::timeout(Duration::from_secs(60), pending.get_receipt())
            .await
            .with_context(|| format!("timed out waiting for revoke receipt (tx={tx_hash:?})"))??;
        if !receipt.status() {
            bail!("batch ERC-20 revoke tx reverted (tx={tx_hash:?}); aborting before clearing delegation!");
        }
        // Verify EVERY requested allowance actually reached 0 on-chain!
        for (tok, sp) in erc20_tokens.iter().zip(erc20_spenders.iter()) {
            let rem = IERC20::new(*tok, &provider)
                .allowance(victim.address(), *sp)
                .call()
                .await
                .unwrap_or(U256::MAX);
            if rem != U256::ZERO {
                bail!(
                    "VERIFICATION FAILED: allowance for token {} -> spender {} is still {rem} (non-zero)! Stopping before clearing delegation.",
                    tok.to_checksum(None),
                    sp.to_checksum(None)
                );
            }
        }
        println!("  [OK] Confirmed all {} ERC-20 allowance(s) are now 0 on-chain!", erc20_tokens.len());
        v_nonce += 1;
        s_nonce += 1;
    }

    // 2. Gas-sponsored Permit2 lockdown + receipt verification
    if !p2_pairs.is_empty() {
        let permit2 = net_cfg
            .permit2_address()?
            .context("Permit2 address is not configured for this network")?;
        let auths = sign_authorization_ladder(victim, net_cfg.chain_id, delegate, v_nonce, 1)?;
        let data = ISafeWrapper::guardedLockdownPermit27702Call {
            victim: victim.address(),
            expectedDelegate: delegate,
            permit2,
            approvals: p2_pairs,
        }
        .abi_encode();
        let raw = build_signed_type4_raw_tx(
            sponsor,
            net_cfg.chain_id,
            s_nonce,
            wrapper,
            data.into(),
            auths,
            1_500_000,
            prio,
            max_fee,
        )?;
        let raw_bytes = hex::decode(raw.trim_start_matches("0x"))?;
        let pending = provider.send_raw_transaction(&raw_bytes).await?;
        let tx_hash = *pending.tx_hash();
        println!("  [TX] Submitted Permit2 lockdown: {tx_hash:?}");
        let receipt = tokio::time::timeout(Duration::from_secs(60), pending.get_receipt())
            .await
            .with_context(|| format!("timed out waiting for Permit2 lockdown receipt (tx={tx_hash:?})"))??;
        if !receipt.status() {
            bail!("Permit2 lockdown tx reverted (tx={tx_hash:?}); aborting before clearing delegation!");
        }
        println!("  [OK] Confirmed Permit2 lockdown on-chain!");
        v_nonce += 1;
        s_nonce += 1;
    }

    // 3. Optional clear EIP-7702 back to 0x0 + verify empty bytecode on-chain!
    if clear_7702_after {
        let raw = build_clear_7702_raw_tx(
            victim,
            sponsor,
            net_cfg.chain_id,
            v_nonce,
            s_nonce,
            prio,
            max_fee,
        )?;
        let raw_bytes = hex::decode(raw.trim_start_matches("0x"))?;
        let pending = provider.send_raw_transaction(&raw_bytes).await?;
        let tx_hash = *pending.tx_hash();
        println!("  [TX] Submitted clear-7702: {tx_hash:?}");
        let receipt = tokio::time::timeout(Duration::from_secs(60), pending.get_receipt())
            .await
            .with_context(|| format!("timed out waiting for clear-7702 receipt (tx={tx_hash:?})"))??;
        if !receipt.status() {
            bail!("clear-7702 tx reverted (tx={tx_hash:?})");
        }
        let code_after = provider.get_code_at(victim.address()).await?;
        if !code_after.is_empty() {
            bail!("VERIFICATION FAILED: victim code is still non-empty ({} bytes) after clear-7702!", code_after.len());
        }
        println!("  [OK] Confirmed victim returned to CleanEoa (0x0) on-chain!");
    }

    Ok(())
}
