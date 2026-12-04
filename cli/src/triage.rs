use crate::{
    abi::IERC20,
    registry::{NetworkConfig, NetworkRegistry},
};
use alloy::{
    primitives::{Address, U256},
    providers::{Provider, ProviderBuilder},
};
use anyhow::Result;
use chrono::Utc;
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum CodeClassification {
    CleanEoa,
    Eip7702Delegated { delegate: Address },
    SmartContract { bytecode_len: usize },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainTriageReport {
    pub network: String,
    pub chain_id: u64,
    pub block_number: u64,
    pub nonce: u64,
    pub eth_balance_wei: String,
    pub usdc_balance_raw: String,
    pub usdc_permit2_allowance: String,
    pub code_status: CodeClassification,
    pub omni_login_warning: Option<String>,
    pub rpc_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvidencePacket {
    pub generated_at_utc: String,
    pub victim_address: String,
    pub safe_recipient_candidate: Option<String>,
    pub chains: Vec<ChainTriageReport>,
    pub recommended_profile: String,
    pub next_steps: Vec<String>,
    pub variational_support_template: String,
}

/// Classifies runtime bytecode into CleanEoa, EIP-7702 Delegation (`0xef0100 || 20-byte addr`),
/// or regular SmartContract.
pub fn classify_code(bytes: &[u8]) -> CodeClassification {
    if bytes.is_empty() {
        return CodeClassification::CleanEoa;
    }
    if bytes.len() == 23 && bytes[0] == 0xef && bytes[1] == 0x01 && bytes[2] == 0x00 {
        let delegate = Address::from_slice(&bytes[3..23]);
        return CodeClassification::Eip7702Delegated { delegate };
    }
    CodeClassification::SmartContract {
        bytecode_len: bytes.len(),
    }
}

async fn inspect_single_chain(cfg: &NetworkConfig, victim: Address) -> ChainTriageReport {
    let url = match cfg.rpc_http.parse() {
        Ok(u) => u,
        Err(e) => {
            return ChainTriageReport {
                network: cfg.name.clone(),
                chain_id: cfg.chain_id,
                block_number: 0,
                nonce: 0,
                eth_balance_wei: "0".into(),
                usdc_balance_raw: "0".into(),
                usdc_permit2_allowance: "0".into(),
                code_status: CodeClassification::CleanEoa,
                omni_login_warning: None,
                rpc_error: Some(format!("invalid rpc url: {e}")),
            };
        }
    };

    let provider = ProviderBuilder::new().connect_http(url);

    let block_number = match provider.get_block_number().await {
        Ok(b) => b,
        Err(e) => {
            return ChainTriageReport {
                network: cfg.name.clone(),
                chain_id: cfg.chain_id,
                block_number: 0,
                nonce: 0,
                eth_balance_wei: "0".into(),
                usdc_balance_raw: "0".into(),
                usdc_permit2_allowance: "0".into(),
                code_status: CodeClassification::CleanEoa,
                omni_login_warning: None,
                rpc_error: Some(format!("RPC unreachable: {e}")),
            };
        }
    };

    let nonce = provider.get_transaction_count(victim).await.unwrap_or(0);
    let eth_balance = provider.get_balance(victim).await.unwrap_or(U256::ZERO);
    let code = provider.get_code_at(victim).await.unwrap_or_default();
    let code_status = classify_code(&code);

        let omni_login_warning = match &code_status {
        CodeClassification::Eip7702Delegated { delegate } if cfg.chain_id == 42161 || cfg.chain_id == 421614 => {
            Some(format!(
                "BOT CODE ATTACHED ({delegate:?}). Variational blocks login while code is attached to your wallet! Run `drop-angel unlock` before logging into omni.variational.io."
            ))
        }
        _ => None,
    };

    let mut usdc_bal = U256::ZERO;
    let mut permit2_allow = U256::ZERO;
    if let Ok(usdc_addr) = cfg.usdc_address() {
        let usdc = IERC20::new(usdc_addr, &provider);
        if let Ok(bal) = usdc.balanceOf(victim).call().await {
            usdc_bal = bal;
        }
        if let Ok(Some(p2)) = cfg.permit2_address() {
            if let Ok(al) = usdc.allowance(victim, p2).call().await {
                permit2_allow = al;
            }
        }
    }

    ChainTriageReport {
        network: cfg.name.clone(),
        chain_id: cfg.chain_id,
        block_number,
        nonce,
        eth_balance_wei: eth_balance.to_string(),
        usdc_balance_raw: usdc_bal.to_string(),
        usdc_permit2_allowance: permit2_allow.to_string(),
        code_status,
        omni_login_warning,
        rpc_error: None,
    }
}

pub async fn run_triage(
    reg: &NetworkRegistry,
    victim: Address,
    safe_candidate: Option<Address>,
    export_path: Option<&Path>,
) -> Result<EvidencePacket> {
    println!("=== drop-angel Zero-Key Forensic Triage ===");
    println!("Victim address: {}", victim.to_checksum(None));
    println!("Inspecting Arbitrum One, Arbitrum Sepolia, and Ethereum Mainnet...\n");

    let (arb1, arb_sep, eth1) = tokio::join!(
        inspect_single_chain(&reg.arbitrum_one, victim),
        inspect_single_chain(&reg.arbitrum_sepolia, victim),
        inspect_single_chain(&reg.ethereum_mainnet, victim),
    );

    let chains = vec![arb1.clone(), arb_sep.clone(), eth1.clone()];

    for c in &chains {
        println!("[{} (chainId {})]", c.network, c.chain_id);
        if let Some(err) = &c.rpc_error {
            println!("  RPC Error: {err}");
            continue;
        }
        println!("  Block: {} | Nonce: {} | ETH (wei): {}", c.block_number, c.nonce, c.eth_balance_wei);
        println!("  USDC (raw 6 dec): {} | USDC->Permit2 Allowance: {}", c.usdc_balance_raw, c.usdc_permit2_allowance);
        println!("  Code Status: {:?}", c.code_status);
        if let Some(w) = &c.omni_login_warning {
            println!("  [!] WARNING: {w}");
        }
    }

    let has_7702_anywhere = chains
        .iter()
        .any(|c| matches!(c.code_status, CodeClassification::Eip7702Delegated { .. }));

    let recommended_profile = if has_7702_anywhere {
        "PROFILE B / HIGH-ALERT (Active EIP-7702 delegation detected — possible 7702 sweeper OR phished delegation!)"
            .to_string()
    } else {
        "PROFILE A DEFAULT (Clean EOA code — if key leaked, use Standard Mode with zero ETH sent to victim; if key safe, audit/revoke approvals)."
            .to_string()
    };

    let safe_str = safe_candidate
        .map(|a| a.to_checksum(None))
        .unwrap_or_else(|| "<NEW_CLEAN_HARDWARE_WALLET>".to_string());

    let support_template = format!(
        "Wallet Check Summary (UTC: {})\n\
Hacked Wallet: {}\n\
Safe Replacement Wallet: {}\n\
Note: Variational currently states airdrop deliveries cannot be redirected — watch official Variational announcements for any changes, and keep drop-angel ready for launch.",
        Utc::now().to_rfc3339(),
        victim.to_checksum(None),
        safe_str
    );

    let next_steps = vec![
        "NEVER send ETH to the hacked wallet — always pay fees from a separate throwaway Gas Wallet.".into(),
        "Just run `drop-angel` (no extra flags) — it handles one-time setup, fixing Variational login if blocked, sweeping existing balances, and rescuing Omni USDC or $VAR in one guided flow.".into(),
        "When logging into https://omni.variational.io, always use your normal home browser (no VPN/bots).".into(),
    ];

    let packet = EvidencePacket {
        generated_at_utc: Utc::now().to_rfc3339(),
        victim_address: victim.to_checksum(None),
        safe_recipient_candidate: safe_candidate.map(|a| a.to_checksum(None)),
        chains,
        recommended_profile: recommended_profile.clone(),
        next_steps: next_steps.clone(),
        variational_support_template: support_template,
    };

    println!("\n=== Diagnosis ===");
    println!("Profile: {recommended_profile}");
    for (i, step) in next_steps.iter().enumerate() {
        println!("  {}. {step}", i + 1);
    }

    if let Some(path) = export_path {
        let json = serde_json::to_string_pretty(&packet)?;
        std::fs::write(path, json)?;
        println!("\n[OK] Exported zero-secret Support & SEAL 911 evidence packet to {}", path.display());
    }

    Ok(packet)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_7702_designator_correctly() {
        assert!(matches!(classify_code(&[]), CodeClassification::CleanEoa));

        let mut raw = vec![0xef, 0x01, 0x00];
        let target = Address::repeat_byte(0x42);
        raw.extend_from_slice(target.as_slice());
        match classify_code(&raw) {
            CodeClassification::Eip7702Delegated { delegate } => assert_eq!(delegate, target),
            other => panic!("expected Eip7702Delegated, got {other:?}"),
        }

        assert!(matches!(
            classify_code(&[0x60, 0x80, 0x60, 0x40]),
            CodeClassification::SmartContract { bytecode_len: 4 }
        ));
    }
}
