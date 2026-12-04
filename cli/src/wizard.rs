use crate::{
    abi::{IDropAngelDelegate, IERC20, ISafeWrapper},
    deploy::deploy_user_contracts,
    eip7702::{build_clear_7702_raw_tx, build_signed_type4_raw_tx, sign_authorization_ladder},
    erc3009::sign_erc2612_permit,
    keys::{confirm_safe_recipient, load_signer},
    profile::{
        prompt_address, prompt_line, prompt_network, prompt_optional_address, prompt_yes_no,
        UserProfile,
    },
    registry::{NetworkRegistry, TargetNetwork},
    rescue::{run_armed_rescue_loop, Erc2612PermitParams, RescueConfig},
    shooter::{
        build_signed_type2_raw_tx, compute_tge_fee_caps, verify_recovery_balance,
    },
    triage::{classify_code, run_triage, CodeClassification},
};
use alloy::{
    primitives::{Address, U256},
    providers::{Provider, ProviderBuilder},
    signers::local::PrivateKeySigner,
    sol_types::SolCall,
};
use anyhow::{bail, Context, Result};
use std::time::Duration;

const GWEI: u128 = 1_000_000_000;

/// Verifies on-chain chain ID, wallet role separation, and ALL immutable bindings on both
/// `SafeWrapper` and `DropAngelDelegate` before allowing any wallet to sign anything.
async fn verify_vault_bindings<P: Provider>(
    provider: &P,
    expected_chain_id: u64,
    safe_recipient: Address,
    wrapper: Address,
    delegate: Address,
    victim_addr: Address,
    sponsor_addr: Address,
) -> Result<()> {
    if safe_recipient == Address::ZERO || wrapper == Address::ZERO || delegate == Address::ZERO {
        bail!("SAFETY ABORT: zero address detected in vault configuration!");
    }
    if victim_addr == safe_recipient {
        bail!("SAFETY ABORT: your Hacked Wallet and Safe Wallet cannot be the same address!");
    }
    if victim_addr == sponsor_addr {
        bail!("SAFETY ABORT: your Hacked Wallet and Gas Wallet cannot be the same address (never fund the hacked wallet with ETH)!");
    }

    let w_ro = ISafeWrapper::new(wrapper, provider);
    let d_ro = IDropAngelDelegate::new(delegate, provider);
    let (live_chain_id, w_recip, w_s1, w_s2, d_recip, d_caller) = tokio::try_join!(
        async { provider.get_chain_id().await.context("get_chain_id failed") },
        async { w_ro.SAFE_RECIPIENT().call().await.context("failed to read SafeWrapper.SAFE_RECIPIENT — is your saved profile from another network?") },
        async { w_ro.SAFE_SPONSOR().call().await.context("failed to read SafeWrapper.SAFE_SPONSOR") },
        async { Ok::<_, anyhow::Error>(w_ro.SAFE_SPONSOR_2().call().await.unwrap_or(Address::ZERO)) },
        async { d_ro.SAFE_RECIPIENT().call().await.context("failed to read DropAngelDelegate.SAFE_RECIPIENT") },
        async { d_ro.SAFE_CALLER().call().await.context("failed to read DropAngelDelegate.SAFE_CALLER") },
    )?;

    if live_chain_id != expected_chain_id {
        bail!("SAFETY ABORT: RPC chain_id ({live_chain_id}) != expected ({expected_chain_id})!");
    }
    if w_recip != safe_recipient {
        bail!("SAFETY ABORT: on-chain SafeWrapper.SAFE_RECIPIENT ({w_recip}) != saved Safe Wallet ({safe_recipient})!");
    }
    if sponsor_addr != w_s1 && (w_s2 == Address::ZERO || sponsor_addr != w_s2) {
        bail!(
            "SAFETY ABORT: Gas Wallet ({}) is NOT an authorized sponsor on SafeWrapper (expected {w_s1})!",
            sponsor_addr.to_checksum(None)
        );
    }
    if d_recip != safe_recipient {
        bail!("SAFETY ABORT: on-chain DropAngelDelegate.SAFE_RECIPIENT ({d_recip}) != saved Safe Wallet ({safe_recipient})!");
    }
    if d_caller != wrapper {
        bail!("SAFETY ABORT: on-chain DropAngelDelegate.SAFE_CALLER ({d_caller}) != SafeWrapper ({wrapper})!");
    }
    Ok(())
}

/// Sends a raw signed tx via the provider and waits (up to 60s) for receipt confirmation.
async fn send_and_confirm<P: Provider>(provider: &P, raw_hex: &str, label: &str) -> Result<()> {
    let raw_bytes = hex::decode(raw_hex.trim_start_matches("0x"))
        .context("invalid hex in signed transaction")?;
    let pending = provider.send_raw_transaction(&raw_bytes).await?;
    let tx_hash = *pending.tx_hash();
    println!("  [TX] Submitted {label}: {tx_hash:?} (waiting for confirmation...)");
    let receipt = tokio::time::timeout(Duration::from_secs(60), pending.get_receipt())
        .await
        .with_context(|| format!("timed out waiting for {label} receipt (tx={tx_hash:?})"))??;
    if !receipt.status() {
        bail!("{label} reverted on-chain (tx={tx_hash:?})");
    }
    Ok(())
}

/// Single end-to-end guided flow when a user runs `drop-angel` with no arguments.
/// Handles EVERYTHING automatically in the exact right order:
/// 1. Pick Mainnet or Testnet
/// 2. Load saved public setup (or run one-time setup right here and save public addresses)
/// 3. Prompt hidden for Hacked Wallet + Gas Wallet keys & verify ALL on-chain vault bindings!
/// 4. Auto-detect delegation blocking Variational login -> offer 1-click fix + on-chain verify
/// 5. Auto-detect USDC already in hacked wallet -> offer zero-7702 Type-2 `permitAndPull` sweep
///    (keeping CleanEoa so Variational login never breaks!)
/// 6. Ask ONE question: rescue USDC withdrawal OR rescue $VAR airdrop -> arm!
pub async fn run_guided_flow(
    reg: &NetworkRegistry,
    net_opt: Option<TargetNetwork>,
    rpc_override: Option<&str>,
) -> Result<()> {
    println!("============================================================");
    println!("  drop-angel — Zero-ETH Wallet Rescue");
    println!("============================================================");
    println!("  • Never send ETH to your hacked wallet.");
    println!("  • Private keys are hidden and NEVER saved to disk.");
    println!("  • Your Safe Wallet's private key is NEVER needed (0x address only).");
    println!("  • Keep your Gas Wallet key safe until all rescues finish (keep only fee ETH on it).\n");

    // 1. Network
    let net = match net_opt {
        Some(n) => n,
        None => prompt_network(TargetNetwork::ArbitrumOne)?,
    };
    let net_cfg = reg.get(net);
    let rpc_http = rpc_override.unwrap_or(&net_cfg.rpc_http);
    let usdc_addr = net_cfg.usdc_address()?;

    // 2. Load saved public setup (fails cleanly on corrupt file!) OR run one-time setup right here
    let mut profile = UserProfile::load_default()?;
    let mut sponsor_signer: Option<PrivateKeySigner> = None;

    let (safe_recipient, wrapper, delegate) = if let Some(entry) = profile.get(net) {
        let (safe, w, d) = entry.parsed()?;
        println!(
            "\n[SAVED SETUP] {} -> Safe Wallet: {}",
            net_cfg.name,
            safe.to_checksum(None)
        );
        confirm_safe_recipient(safe, false)?;
        (safe, w, d)
    } else {
        println!("\n--- One-Time Setup ({}) ---", net_cfg.name);
        println!("We will create your personal rescue vault locked to your Safe Wallet.");
        println!("Keep your Gas Wallet key safe — it is permanently authorized for your vault.\n");

        let safe = prompt_address("Paste your NEW SAFE wallet address (0x...): ")?;
        confirm_safe_recipient(safe, false)?;

        let sponsor2 = prompt_optional_address(
            "Optional second Gas Wallet address for backup/turbo (press Enter to skip): ",
        )?
        .unwrap_or(Address::ZERO);

        println!();
        let sponsor = load_signer("GAS WALLET (dedicated fee wallet)", None)?;
        if sponsor.address() == safe {
            println!("  [NOTE] Using Safe Wallet as Gas Wallet works, though a separate dedicated Gas Wallet is cleaner.");
        }

        println!("\nChecking live network fees and simulating setup...");
        let _ = deploy_user_contracts(net_cfg, rpc_http, &sponsor, safe, sponsor2, false).await?;

        if !prompt_yes_no(&format!("\nSend one-time setup transactions on {} now?", net_cfg.name), false)? {
            println!("Cancelled. Nothing was sent.");
            return Ok(());
        }

        let (w, d) =
            deploy_user_contracts(net_cfg, rpc_http, &sponsor, safe, sponsor2, true).await?;
        profile.set(net, safe, w, d);
        let saved = profile.save_default()?;
        println!("  [SAVED] Remembered your public setup in {} (ZERO private keys saved).\n", saved.display());
        sponsor_signer = Some(sponsor);
        (safe, w, d)
    };

    // 3. Load Hacked Wallet + Gas Wallet keys (reuse Gas Wallet if already entered during setup!)
    println!();
    let victim = load_signer("HACKED WALLET", None)?;
    let sponsor = match sponsor_signer {
        Some(s) => s,
        None => load_signer("GAS WALLET (pays fees)", None)?,
    };

    let provider = ProviderBuilder::new().connect_http(rpc_http.parse()?);

    // CRITICAL: Verify chain ID, wallet role separation, and ALL on-chain vault immutables BEFORE signing!
    verify_vault_bindings(
        &provider,
        net_cfg.chain_id,
        safe_recipient,
        wrapper,
        delegate,
        victim.address(),
        sponsor.address(),
    )
    .await?;
    println!("  [OK] Verified on-chain vault bindings & Safe Wallet match.");

    // 4. Automatic live wallet inspection
    let usdc = IERC20::new(usdc_addr, &provider);
    let (mut v_code, v_usdc, safe_usdc_before, sponsor_bal, live_gas) = tokio::try_join!(
        async { provider.get_code_at(victim.address()).await.context("get_code_at failed") },
        async { usdc.balanceOf(victim.address()).call().await.context("usdc balanceOf(hacked) failed") },
        async { usdc.balanceOf(safe_recipient).call().await.context("usdc balanceOf(safe) failed") },
        async { provider.get_balance(sponsor.address()).await.context("get_balance(sponsor) failed") },
        async { provider.get_gas_price().await.context("get_gas_price failed") },
    )?;

    // 4a. Auto-detect & offer to fix Variational login block (distinguish own delegate vs unknown bot!)
    let code_status = classify_code(&v_code);
    if !matches!(code_status, CodeClassification::CleanEoa) {
        match code_status {
            CodeClassification::Eip7702Delegated { delegate: cur_del } if cur_del == delegate => {
                println!("\n[NOTICE] Your hacked wallet is currently delegated to YOUR OWN rescue vault (from a prior sweep).");
                println!("         Variational blocks login while ANY delegation is active.");
            }
            CodeClassification::Eip7702Delegated { delegate: cur_del } => {
                println!("\n[WARNING] Unknown bot code ({cur_del:?}) is attached to your hacked wallet, blocking Variational login!");
            }
            CodeClassification::SmartContract { bytecode_len } => {
                println!("\n[WARNING] Non-standard contract code ({bytecode_len} bytes) detected on hacked wallet.");
            }
            CodeClassification::CleanEoa => {}
        }
        if prompt_yes_no("Clear wallet delegation back to a clean wallet now so Variational lets you log in?", false)? {
            let (v_n, s_n, gp) = tokio::try_join!(
                async { provider.get_transaction_count(victim.address()).pending().await },
                async { provider.get_transaction_count(sponsor.address()).pending().await },
                async { provider.get_gas_price().await },
            )?;
            let prio = (gp / 2).clamp(5_000_000, 2 * GWEI);
            let max_fee = gp.saturating_mul(5).max(100_000_000).saturating_add(prio);
            let clr_raw = build_clear_7702_raw_tx(&victim, &sponsor, net_cfg.chain_id, v_n, s_n, prio, max_fee)?;
            send_and_confirm(&provider, &clr_raw, "login clear").await?;
            v_code = provider.get_code_at(victim.address()).await?;
            if !v_code.is_empty() {
                bail!("login clear confirmed, but wallet code is still non-empty ({} bytes) — a bot may have re-attached immediately!", v_code.len());
            }
            println!("  [OK] Verified on-chain: wallet is now clean (ready for omni.variational.io login)!");
        }
    }

    // 4b. Auto-detect & offer instant sweep if USDC is ALREADY sitting in the hacked wallet
    //     Uses zero-7702 Type-2 `permitAndPull` when CleanEoa so Variational login stays intact!
    if v_usdc > U256::ZERO {
        let human = v_usdc.to_string().parse::<f64>().unwrap_or(0.0) / 1e6;
        let is_clean = matches!(classify_code(&v_code), CodeClassification::CleanEoa);
        println!("\n[FOUND FUNDS] {human:.2} USDC is already sitting in your hacked wallet right now!");
        if prompt_yes_no(&format!("Sweep {human:.2} USDC straight to {} now?", safe_recipient.to_checksum(None)), false)? {
            let (v_n, s_n, gp, p_nonce) = tokio::try_join!(
                async { provider.get_transaction_count(victim.address()).pending().await.context("victim nonce failed") },
                async { provider.get_transaction_count(sponsor.address()).pending().await.context("sponsor nonce failed") },
                async { provider.get_gas_price().await.context("gas price failed") },
                async { usdc.nonces(victim.address()).call().await.context("usdc nonces() failed") },
            )?;
            let prio = (gp / 2).clamp(10_000_000, 2 * GWEI);
            let max_fee = gp.saturating_mul(5).max(150_000_000).saturating_add(prio);

            let raw = if is_clean {
                // Zero-7702 Type-2 ERC-2612 permitAndPull (~89k gas) — keeps CleanEoa for Variational login!
                let permit = sign_erc2612_permit(
                    &victim,
                    net_cfg.chain_id,
                    usdc_addr,
                    &net_cfg.usdc_eip712_name,
                    &net_cfg.usdc_eip712_version,
                    wrapper,
                    U256::MAX,
                    p_nonce,
                    u64::MAX,
                )?;
                let calldata = ISafeWrapper::permitAndPullCall {
                    token: usdc_addr,
                    victim: victim.address(),
                    value: permit.value,
                    deadline: permit.deadline,
                    v: permit.v,
                    r: permit.r,
                    s: permit.s,
                }
                .abi_encode();
                build_signed_type2_raw_tx(&sponsor, net_cfg.chain_id, s_n, wrapper, calldata.into(), 800_000, prio, max_fee)?
            } else {
                let auths = sign_authorization_ladder(&victim, net_cfg.chain_id, delegate, v_n, 3)?;
                let calldata = ISafeWrapper::pullOrSweepCall {
                    victim: victim.address(),
                    expectedDelegate: delegate,
                    token: usdc_addr,
                }
                .abi_encode();
                build_signed_type4_raw_tx(&sponsor, net_cfg.chain_id, s_n, wrapper, calldata.into(), auths, 1_500_000, prio, max_fee)?
            };
            send_and_confirm(&provider, &raw, "immediate USDC sweep").await?;
            verify_recovery_balance(rpc_http, usdc_addr, safe_recipient, safe_usdc_before, 20).await?;
        }
    }

    // 5. ONE simple choice: USDC withdrawal or $VAR airdrop!
    println!("\nWhat are you rescuing right now?");
    println!("  1. USDC withdrawal from Variational Omni");
    println!("  2. $VAR airdrop (requires official $VAR token address)");
    let pick = loop {
        let p = prompt_line("Enter 1 or 2 [default 1]: ")?;
        match p.to_ascii_lowercase().as_str() {
            "" | "1" | "usdc" => break 1u8,
            "2" | "var" => break 2u8,
            _ => println!("  Please enter 1 (USDC) or 2 ($VAR)."),
        }
    };

    // Show live Gas Wallet balance & required upfront ETH budget clearly before confirming!
    let (default_prio, default_max_prio, gas_budget_units) = if pick == 1 {
        let is_clean = matches!(classify_code(&v_code), CodeClassification::CleanEoa);
        (10 * GWEI, 50 * GWEI, if is_clean { 900_000u64 } else { 1_500_000u64 })
    } else {
        (15 * GWEI, 75 * GWEI, 1_500_000u64)
    };
    let (_, needed_max_fee) = compute_tge_fee_caps(live_gas, default_prio);
    let required_wei = U256::from(gas_budget_units) * U256::from(needed_max_fee);
    println!(
        "\n[GAS CHECK] Gas Wallet ETH: {:.6} ETH | Upfront budget for competitive rescue: {:.6} ETH",
        sponsor_bal.to_string().parse::<f64>().unwrap_or(0.0) / 1e18,
        required_wei.to_string().parse::<f64>().unwrap_or(0.0) / 1e18,
    );
    if sponsor_bal < required_wei {
        bail!(
            "Gas Wallet ({}) needs at least {:.6} ETH upfront for competitive rescue fees (currently {:.6} ETH). Send a bit more ETH to your Gas Wallet (NEVER the hacked wallet!) and run `drop-angel` again.",
            sponsor.address().to_checksum(None),
            required_wei.to_string().parse::<f64>().unwrap_or(0.0) / 1e18,
            sponsor_bal.to_string().parse::<f64>().unwrap_or(0.0) / 1e18,
        );
    }

    match pick {
        1 => {
            if !prompt_yes_no(
                &format!("\nArm LIVE USDC rescue watcher on {} (sends rescued USDC to {})?", net_cfg.name, safe_recipient.to_checksum(None)),
                false,
            )? {
                println!("Cancelled. Nothing was armed.");
                return Ok(());
            }
            let mut extra_targets = Vec::new();
            if let Some(oracle) = net_cfg.oracle_address()? {
                extra_targets.push(oracle);
            }
            let cfg = RescueConfig {
                chain_id: net_cfg.chain_id,
                network_name: net_cfg.name.clone(),
                rpc_http: rpc_http.to_string(),
                rpc_ws: None,
                sequencer_rpc: net_cfg.sequencer_rpc.clone(),
                sequencer_feed_ws: net_cfg.sequencer_feed_ws.clone(),
                sequencer_sockets: 2,
                fast_feed_ws: None,
                fast_feed_key: None,
                wrapper,
                delegate,
                safe_recipient,
                token: usdc_addr,
                extra_targets,
                watch_unpause: false,
                nonce_ladder: 3,
                poll_ms: 150,
                priority_wei: default_prio,
                max_priority_wei: default_max_prio,
                sync_rpc: false,
                broadcast: true,
                continuous: true,
                target_waves: None,
                max_runtime_secs: None,
                erc3009: None,
                erc2612: Some(Erc2612PermitParams {
                    eip712_name: net_cfg.usdc_eip712_name.clone(),
                    eip712_version: net_cfg.usdc_eip712_version.clone(),
                    prefer_type2_when_clean: true,
                }),
            };
            if net_cfg.chain_id == 42161 || net_cfg.chain_id == 421614 {
                println!("\nOnce you see >>> ARMED <<< below:");
                println!("  1. Open https://omni.variational.io in your normal home browser (no VPN).");
                println!("  2. Click Withdraw and leave THIS window open until USDC arrives in your Safe Wallet.\n");
            }
            run_armed_rescue_loop(cfg, victim, sponsor, None).await?;
        }
        _ => {
            println!("\nOnly paste a $VAR address verified on at least TWO official Variational channels.");
            let var_input = prompt_address("Paste the official $VAR token address (0x...): ")?;
            let token_addr = net_cfg.resolve_var_token(Some(var_input))?;
            if !prompt_yes_no(
                &format!("\nArm LIVE $VAR rescue watcher on {} (sends rescued tokens to {})?", net_cfg.name, safe_recipient.to_checksum(None)),
                false,
            )? {
                println!("Cancelled. Nothing was armed.");
                return Ok(());
            }
            let mut extra_targets = Vec::new();
            if let Some(d) = crate::registry::NetworkConfig::parse_opt_addr(&net_cfg.var_distributor)? {
                extra_targets.push(d);
            }
            let cfg = RescueConfig {
                chain_id: net_cfg.chain_id,
                network_name: net_cfg.name.clone(),
                rpc_http: rpc_http.to_string(),
                rpc_ws: None,
                sequencer_rpc: net_cfg.sequencer_rpc.clone(),
                sequencer_feed_ws: net_cfg.sequencer_feed_ws.clone(),
                sequencer_sockets: 2,
                fast_feed_ws: None,
                fast_feed_key: None,
                wrapper,
                delegate,
                safe_recipient,
                token: token_addr,
                extra_targets,
                watch_unpause: true,
                nonce_ladder: 3,
                poll_ms: 150,
                priority_wei: default_prio,
                max_priority_wei: default_max_prio,
                sync_rpc: false,
                broadcast: true,
                continuous: true,
                target_waves: None,
                max_runtime_secs: None,
                erc3009: None,
                erc2612: None,
            };
            println!("\nLeave THIS window open while waiting for delivery — it automatically catches multiple waves.\n");
            run_armed_rescue_loop(cfg, victim, sponsor, None).await?;
        }
    }

    Ok(())
}

/// `drop-angel check` — read-only wallet check with zero private keys!
pub async fn wizard_check(reg: &NetworkRegistry) -> Result<()> {
    println!("\n=== Check Hacked Wallet (No Keys Needed) ===");
    let victim = prompt_address("Paste your HACKED wallet address (0x...): ")?;
    let safe = prompt_optional_address("Paste your NEW SAFE wallet address (optional, press Enter to skip): ")?;
    let _ = run_triage(reg, victim, safe, None).await?;
    Ok(())
}
