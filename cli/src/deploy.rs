use crate::registry::NetworkConfig;
use alloy::{
    consensus::{SignableTransaction, TxEip1559, TxEnvelope},
    eips::eip2718::Encodable2718,
    primitives::{Address, Bytes, TxKind, U256},
    providers::{Provider, ProviderBuilder},
    signers::{local::PrivateKeySigner, SignerSync},
    sol_types::SolValue,
};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::time::Duration;

const SAFE_WRAPPER_ARTIFACT: &str = include_str!("../../contracts/out/SafeWrapper.json");
const DELEGATE_ARTIFACT: &str = include_str!("../../contracts/out/DropAngelDelegate.json");

#[derive(Deserialize)]
struct EmbeddedArtifact {
    bytecode: String,
}

fn embedded_bytecode(json_str: &str, name: &str) -> Result<Vec<u8>> {
    let art: EmbeddedArtifact = serde_json::from_str(json_str)
        .with_context(|| format!("failed to parse embedded {name} artifact"))?;
    hex::decode(art.bytecode.trim_start_matches("0x"))
        .with_context(|| format!("invalid hex bytecode in embedded {name}"))
}

/// Deploys personal immutable `SafeWrapper` and `DropAngelDelegate` contracts directly from the
/// standalone `drop-angel` binary — zero Foundry or Node.js required!
pub async fn deploy_user_contracts(
    net_cfg: &NetworkConfig,
    rpc_http: &str,
    sponsor: &PrivateKeySigner,
    safe_recipient: Address,
    safe_sponsor2: Address,
    broadcast: bool,
) -> Result<(Address, Address)> {
    if safe_recipient == Address::ZERO {
        bail!("SAFE_RECIPIENT cannot be the zero address");
    }
    let provider = ProviderBuilder::new().connect_http(rpc_http.parse()?);
    let (live_chain_id, start_nonce, gas_price, sponsor_bal) = tokio::try_join!(
        async { provider.get_chain_id().await.context("get_chain_id failed") },
        async { provider.get_transaction_count(sponsor.address()).pending().await.context("get_transaction_count failed") },
        async { provider.get_gas_price().await.context("get_gas_price failed") },
        async { provider.get_balance(sponsor.address()).await.context("get_balance failed") },
    )?;

    if live_chain_id != net_cfg.chain_id {
        bail!(
            "chain_id mismatch: RPC returned {live_chain_id}, expected {}",
            net_cfg.chain_id
        );
    }

    // Parse BOTH artifacts upfront (even in dry-run!) and compute deterministic CREATE addresses!
    let predicted_wrapper = sponsor.address().create(start_nonce);
    let predicted_delegate = sponsor.address().create(start_nonce + 1);

    let mut wrapper_init = embedded_bytecode(SAFE_WRAPPER_ARTIFACT, "SafeWrapper")?;
    wrapper_init.extend_from_slice(&(safe_recipient, sponsor.address(), safe_sponsor2).abi_encode_params());

    let delegate_base = embedded_bytecode(DELEGATE_ARTIFACT, "DropAngelDelegate")?;
    let mut delegate_init_preview = delegate_base.clone();
    delegate_init_preview.extend_from_slice(&(safe_recipient, predicted_wrapper).abi_encode_params());

    let (prio, max_fee) = if net_cfg.chain_id == 1 {
        let p = 1_000_000_000u128; // 1.0 gwei on Ethereum L1
        let base_cap = (gas_price.saturating_mul(3) / 2).max(500_000_000);
        (p, base_cap.saturating_add(p))
    } else {
        // Scale headroom dynamically to live Arbitrum gasPrice so low-balance sponsor wallets
        // (~0.0005 ETH on Arbitrum One) aren't falsely blocked while preserving 3x headroom.
        let p = (gas_price / 4).clamp(1_000_000, 50_000_000);
        (p, gas_price.saturating_mul(3).max(50_000_000).saturating_add(p))
    };

    // Estimate exact gas for BOTH deployments even during dry-run (surfaces any revert/size bug before broadcasting!)
    let wrapper_gas_est = provider
        .estimate_gas(
            alloy::rpc::types::TransactionRequest::default()
                .from(sponsor.address())
                .input(Bytes::from(wrapper_init.clone()).into()),
        )
        .await
        .context("SafeWrapper deployment simulation (eth_estimateGas) failed")?;
    let delegate_gas_est = provider
        .estimate_gas(
            alloy::rpc::types::TransactionRequest::default()
                .from(sponsor.address())
                .input(Bytes::from(delegate_init_preview).into()),
        )
        .await
        .context("DropAngelDelegate deployment simulation (eth_estimateGas) failed")?;

    let wrapper_gas_limit = (wrapper_gas_est.saturating_mul(120) / 100).max(500_000);
    let delegate_gas_limit = (delegate_gas_est.saturating_mul(120) / 100).max(500_000);
    let est_actual_wei = U256::from(wrapper_gas_est + delegate_gas_est) * U256::from(gas_price.saturating_add(prio));
    let total_budget = U256::from(wrapper_gas_limit + delegate_gas_limit) * U256::from(max_fee);

    println!("[SETUP] Network: {} ({})", net_cfg.name, net_cfg.chain_id);
    println!("  Safe Wallet:         {}", safe_recipient.to_checksum(None));
    println!("  Gas Wallet:          {} (nonce={start_nonce})", sponsor.address().to_checksum(None));
    if safe_sponsor2 != Address::ZERO {
        println!("  Second Gas Wallet:   {}", safe_sponsor2.to_checksum(None));
    }
    println!("  Predicted Vault #1:  {} (est_gas={wrapper_gas_est})", predicted_wrapper.to_checksum(None));
    println!("  Predicted Vault #2:  {} (est_gas={delegate_gas_est})", predicted_delegate.to_checksum(None));
    println!(
        "  Gas Wallet ETH:      {:.6} ETH (est. cost ~{:.6} ETH, max upfront budget {:.6} ETH)",
        wei_to_eth(sponsor_bal),
        wei_to_eth(est_actual_wei),
        wei_to_eth(total_budget),
    );

    if sponsor_bal < total_budget {
        bail!(
            "Gas Wallet ({}) ETH balance ({:.6} ETH) is below the required upfront budget ({:.6} ETH) for both setup contracts. Fund it slightly more before continuing!",
            sponsor.address().to_checksum(None),
            wei_to_eth(sponsor_bal),
            wei_to_eth(total_budget),
        );
    }

    if !broadcast {
        println!(
            "  [OK] Dry-run simulation passed ({} B + {} B).",
            wrapper_init.len(),
            delegate_base.len()
        );
        return Ok((predicted_wrapper, predicted_delegate));
    }

    let wrapper_addr = send_create_tx(
        &provider,
        sponsor,
        net_cfg.chain_id,
        start_nonce,
        wrapper_init,
        wrapper_gas_limit,
        prio,
        max_fee,
        "SafeWrapper",
    )
    .await?;
    println!("  [OK] Deployed SafeWrapper:       {}", wrapper_addr.to_checksum(None));

    let mut delegate_init = delegate_base;
    delegate_init.extend_from_slice(&(safe_recipient, wrapper_addr).abi_encode_params());
    let delegate_addr = match send_create_tx(
        &provider,
        sponsor,
        net_cfg.chain_id,
        start_nonce + 1,
        delegate_init,
        delegate_gas_limit,
        prio,
        max_fee,
        "DropAngelDelegate",
    )
    .await
    {
        Ok(addr) => addr,
        Err(e) => {
            bail!(
                "SafeWrapper ALREADY deployed at {}, but DropAngelDelegate deployment failed: {e}\n  Save your SafeWrapper address above before retrying!",
                wrapper_addr.to_checksum(None)
            );
        }
    };
    println!("  [OK] Deployed DropAngelDelegate: {} (NEVER send tokens directly to this address!)", delegate_addr.to_checksum(None));

    Ok((wrapper_addr, delegate_addr))
}

fn wei_to_eth(v: U256) -> f64 {
    v.to_string().parse::<f64>().unwrap_or(0.0) / 1e18
}

#[allow(clippy::too_many_arguments)]
async fn send_create_tx(
    provider: &impl Provider,
    deployer: &PrivateKeySigner,
    chain_id: u64,
    nonce: u64,
    initcode: Vec<u8>,
    gas_limit: u64,
    prio: u128,
    max_fee: u128,
    label: &str,
) -> Result<Address> {
    let tx = TxEip1559 {
        chain_id,
        nonce,
        gas_limit,
        max_fee_per_gas: max_fee,
        max_priority_fee_per_gas: prio,
        to: TxKind::Create,
        value: U256::ZERO,
        access_list: Default::default(),
        input: initcode.into(),
    };
    let sig = deployer.sign_hash_sync(&tx.signature_hash())?;
    let mut raw = Vec::new();
    TxEnvelope::Eip1559(tx.into_signed(sig)).encode_2718(&mut raw);
    let pending = provider.send_raw_transaction(&raw).await?;
    let tx_hash = *pending.tx_hash();
    println!("  [TX] Submitted {label} deployment: {tx_hash:?} (waiting for confirmation...)");
    let receipt = tokio::time::timeout(Duration::from_secs(90), pending.get_receipt())
        .await
        .with_context(|| format!("timed out waiting for {label} receipt (tx={tx_hash:?})"))??;
    if !receipt.status() {
        bail!("{label} deployment transaction reverted (tx={tx_hash:?})");
    }
    receipt
        .contract_address
        .context("deployment receipt missing contract_address")
}
