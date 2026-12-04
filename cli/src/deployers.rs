use crate::registry::NetworkRegistry;
use alloy::providers::{Provider, ProviderBuilder};
use anyhow::Result;
use std::collections::HashMap;
use std::time::Duration;

/// Monitors Variational's verified Mainnet (`0x8e4d...`) and Arbitrum Sepolia (`0xC27e...`, `0x2A5c...`)
/// deployer addresses for nonce increments — giving an immediate early-warning alert the moment
/// Variational deploys a testnet or mainnet `$VAR` token, airdrop distributor, or spot contract.
pub async fn watch_variational_deployers(reg: &NetworkRegistry, poll_secs: u64) -> Result<()> {
    println!("=== Watching Variational Deployers (Arbitrum One + Arbitrum Sepolia) ===");

    let arb1_provider = ProviderBuilder::new().connect_http(reg.arbitrum_one.rpc_http.parse()?);
    let sep_provider = ProviderBuilder::new().connect_http(reg.arbitrum_sepolia.rpc_http.parse()?);

    let arb1_deployers = reg.arbitrum_one.deployer_addresses()?;
    let sep_deployers = reg.arbitrum_sepolia.deployer_addresses()?;

    let mut last_nonces: HashMap<(u64, alloy::primitives::Address), u64> = HashMap::new();

    for addr in &arb1_deployers {
        let n = arb1_provider.get_transaction_count(*addr).await.unwrap_or(0);
        println!("[Arb One 42161]   {} | initial nonce = {n}", addr.to_checksum(None));
        last_nonces.insert((42161, *addr), n);
    }
    for addr in &sep_deployers {
        let n = sep_provider.get_transaction_count(*addr).await.unwrap_or(0);
        println!("[Sepolia 421614]  {} | initial nonce = {n}", addr.to_checksum(None));
        last_nonces.insert((421614, *addr), n);
    }

    println!("\nPolling every {poll_secs}s for new deployments (Ctrl+C to stop)...");
    loop {
        tokio::time::sleep(Duration::from_secs(poll_secs)).await;

        for addr in &arb1_deployers {
            if let Ok(n) = arb1_provider.get_transaction_count(*addr).await {
                if let Some(prev) = last_nonces.get_mut(&(42161, *addr)) {
                    if n > *prev {
                        println!(
                            "\n[ALERT][Arb One] Variational deployer {} nonce jumped {} -> {}! Check Arbiscan/Blockscout immediately for $VAR / distributor deployment!",
                            addr.to_checksum(None), *prev, n
                        );
                        *prev = n;
                    }
                }
            }
        }

        for addr in &sep_deployers {
            if let Ok(n) = sep_provider.get_transaction_count(*addr).await {
                if let Some(prev) = last_nonces.get_mut(&(421614, *addr)) {
                    if n > *prev {
                        println!(
                            "\n[ALERT][Arb Sepolia] Variational testnet deployer {} nonce jumped {} -> {}! Check Sepolia Blockscout immediately!",
                            addr.to_checksum(None), *prev, n
                        );
                        *prev = n;
                    }
                }
            }
        }
    }
}
