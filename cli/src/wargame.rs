use crate::{
    abi::{IERC20, ISafeWrapper},
    eip7702::{build_clear_7702_raw_tx, build_signed_type4_raw_tx, sign_authorization_ladder},
    erc3009::{sign_erc2612_permit, sign_usdc_receive_with_authorization},
    feed::wait_on_sequencer_feed_with_ready,
    registry::NetworkConfig,
    rescue::{run_armed_rescue_loop, RescueConfig},
    shooter::{build_signed_type2_raw_tx, PrebuiltShot, SequencerShooter, ShotOutcome},
    triage::{classify_code, CodeClassification},
};
use alloy::{
    consensus::{SignableTransaction, TxEip1559, TxEnvelope},
    eips::eip2718::Encodable2718,
    network::TransactionBuilder,
    primitives::{Address, Bytes, TxKind, U256},
    providers::{Provider, ProviderBuilder},
    signers::{
        local::{coins_bip39::English, MnemonicBuilder, PrivateKeySigner},
        SignerSync,
    },
    sol,
    sol_types::{SolCall, SolValue},
};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::{
    path::Path,
    time::{Duration, Instant},
};

sol! {
    #[allow(missing_docs)]
    #[sol(rpc)]
    interface IMockVAR {
        function mint(address to, uint256 amount) external;
        function setPaused(bool _paused) external;
        function paused() external view returns (bool);
        function balanceOf(address account) external view returns (uint256);
    }

    #[allow(missing_docs)]
    #[sol(rpc)]
    interface IMaliciousSweeper7702 {
        function poisonSlot0() external;
        function drainToken(address token) external returns (uint256);
    }

    #[allow(missing_docs)]
    #[sol(rpc)]
    interface IMockUSDC3009 {
        function mint(address to, uint256 amount) external;
        function balanceOf(address account) external view returns (uint256);
    }

    #[allow(missing_docs)]
    #[sol(rpc)]
    interface IMockDistributor {
        function setAllocations(address[] calldata _recipients, uint256[] calldata _amounts) external;
        function airdrop(address[] calldata _recipients, uint256[] calldata _amounts) external;
        function distribute(uint256 start, uint256 end) external;
    }
}

fn outcome_tx_hash(outcome: &ShotOutcome) -> Option<String> {
    match outcome {
        ShotOutcome::Accepted { result, .. } => result.as_str().map(|s| s.to_string()),
        _ => None,
    }
}

#[derive(Deserialize)]
struct CompiledArtifact {
    bytecode: String,
}

fn load_bytecode(contracts_out: &Path, name: &str) -> Result<Vec<u8>> {
    let p = contracts_out.join(format!("{name}.json"));
    let raw = std::fs::read_to_string(&p)
        .with_context(|| format!("failed to read artifact {}", p.display()))?;
    let art: CompiledArtifact = serde_json::from_str(&raw)?;
    let hex_str = art.bytecode.trim_start_matches("0x");
    Ok(hex::decode(hex_str)?)
}

fn derive_wallet(phrase: &str, index: u32) -> Result<PrivateKeySigner> {
    let signer = MnemonicBuilder::<English>::default()
        .phrase(phrase.trim())
        .index(index)?
        .build()?;
    Ok(signer)
}

async fn send_and_wait_receipt<P: Provider>(
    provider: &P,
    shooter: &SequencerShooter,
    raw_hex: &str,
) -> Result<(alloy::primitives::B256, alloy::rpc::types::TransactionReceipt)> {
    let outcome = shooter.fire_raw_tx(raw_hex, false).await?;
    let hash_str = outcome_tx_hash(&outcome).context("missing tx hash in RPC response")?;
    let tx_hash: alloy::primitives::B256 = hash_str.parse()?;

    let deadline = Instant::now() + Duration::from_secs(45);
    while Instant::now() < deadline {
        if let Ok(Some(receipt)) = provider.get_transaction_receipt(tx_hash).await {
            return Ok((tx_hash, receipt));
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    bail!("timed out waiting for receipt of {tx_hash:?}");
}

#[allow(clippy::too_many_arguments)]
async fn deploy_contract<P: Provider>(
    provider: &P,
    shooter: &SequencerShooter,
    deployer: &PrivateKeySigner,
    chain_id: u64,
    nonce: u64,
    init_code: Vec<u8>,
    gas_limit: u64,
    max_prio: u128,
    max_fee: u128,
) -> Result<(Address, alloy::primitives::B256, u64)> {
    // Dynamically estimate Arbitrum gas (includes L1 data posting cost `gasUsedForL1`!)
    let mut est_req = alloy::rpc::types::TransactionRequest::default()
        .with_from(deployer.address())
        .with_input(Bytes::from(init_code.clone()));
    est_req.to = Some(TxKind::Create);
    let est = provider.estimate_gas(est_req).await.unwrap_or(gas_limit);
    let safe_gas_limit = est.saturating_mul(130) / 100;

    let tx = TxEip1559 {
        chain_id,
        nonce,
        gas_limit: safe_gas_limit.max(gas_limit),
        max_fee_per_gas: max_fee,
        max_priority_fee_per_gas: max_prio,
        to: TxKind::Create,
        value: U256::ZERO,
        access_list: Default::default(),
        input: Bytes::from(init_code),
    };
    let sig = deployer.sign_hash_sync(&tx.signature_hash())?;
    let envelope = TxEnvelope::Eip1559(tx.into_signed(sig));
    let mut encoded = Vec::new();
    envelope.encode_2718(&mut encoded);
    let raw = format!("0x{}", hex::encode(encoded));

    let (hash, receipt) = send_and_wait_receipt(provider, shooter, &raw).await?;
    if !receipt.status() {
        bail!("deployment tx {hash:?} reverted!");
    }
    let addr = receipt
        .contract_address
        .context("missing contract_address on deploy receipt")?;
    Ok((addr, hash, receipt.gas_used))
}

#[allow(clippy::too_many_arguments)]
async fn send_eth<P: Provider>(
    provider: &P,
    shooter: &SequencerShooter,
    from: &PrivateKeySigner,
    chain_id: u64,
    nonce: u64,
    to: Address,
    value: U256,
    max_prio: u128,
    max_fee: u128,
) -> Result<alloy::primitives::B256> {
    let est_req = alloy::rpc::types::TransactionRequest::default()
        .with_from(from.address())
        .with_to(to)
        .with_value(value);
    let est = provider.estimate_gas(est_req).await.unwrap_or(200_000);
    let tx = TxEip1559 {
        chain_id,
        nonce,
        gas_limit: (est.saturating_mul(130) / 100).max(200_000),
        max_fee_per_gas: max_fee,
        max_priority_fee_per_gas: max_prio,
        to: TxKind::Call(to),
        value,
        access_list: Default::default(),
        input: Bytes::new(),
    };
    let sig = from.sign_hash_sync(&tx.signature_hash())?;
    let envelope = TxEnvelope::Eip1559(tx.into_signed(sig));
    let mut encoded = Vec::new();
    envelope.encode_2718(&mut encoded);
    let raw = format!("0x{}", hex::encode(encoded));
    let (hash, receipt) = send_and_wait_receipt(provider, shooter, &raw).await?;
    if !receipt.status() {
        bail!("ETH transfer {hash:?} reverted");
    }
    Ok(hash)
}

/// Runs a complete 5-scenario live Arbitrum Sepolia war-game testing:
///   1. Zero-ETH Sponsored EIP-7702 Sweep (Profile A)
///   2. Attacker 7702 + Dirty Slot 0 Overwrite + Stale-Nonce Silent-Skip Guard (Profile B)
///   3. Pre-Approved `pullAll` Surviving `clear-7702` AND Attacker Re-Delegation
///   4. Live Head-to-Head Race: drop-angel Rescuer vs. Competing Attacker 7702 Sweeper Bot
///   5. Paused TGE Token (`Unpaused`) Head-to-Head Unlock Race
pub async fn run_sepolia_wargame(
    cfg: &NetworkConfig,
    rpc_http: &str,
    mnemonic_file: &Path,
    contracts_out: &Path,
) -> Result<()> {
    if cfg.chain_id != 421614 {
        bail!("SAFETY GUARD: `wargame` is restricted strictly to Arbitrum Sepolia (chainId 421614)!");
    }

    let phrase = std::fs::read_to_string(mnemonic_file)
        .with_context(|| format!("failed to read testnet mnemonic from {}", mnemonic_file.display()))?;

    let sponsor = derive_wallet(&phrase, 0)?;
    let victim = derive_wallet(&phrase, 1)?;
    let safe_recipient = derive_wallet(&phrase, 2)?;
    let attacker = derive_wallet(&phrase, 3)?;

    let provider = ProviderBuilder::new().connect_http(rpc_http.parse()?);
    let live_chain_id = provider.get_chain_id().await?;
    if live_chain_id != 421614 {
        bail!("RPC chain_id mismatch: got {live_chain_id}, expected 421614");
    }

    let sponsor_bal = provider.get_balance(sponsor.address()).await?;
    let victim_bal = provider.get_balance(victim.address()).await?;
    let base_gas_price = provider.get_gas_price().await?;

    println!("==================================================================");
    println!("  drop-angel LIVE ARBITRUM SEPOLIA WAR-GAME (chainId 421614)");
    println!("==================================================================");
    println!("SAFE_SPONSOR   (idx 0): {} | ETH = {} wei ({:.6} ETH)", sponsor.address().to_checksum(None), sponsor_bal, sponsor_bal.to::<u128>() as f64 / 1e18);
    println!("VICTIM         (idx 1): {} | ETH = {} wei (MUST STAY 0!)", victim.address().to_checksum(None), victim_bal);
    println!("SAFE_RECIPIENT (idx 2): {}", safe_recipient.address().to_checksum(None));
    println!("ATTACKER       (idx 3): {}", attacker.address().to_checksum(None));
    println!("Live Sepolia gas price: {} wei ({:.4} gwei)\n", base_gas_price, base_gas_price as f64 / 1e9);

    if sponsor_bal < U256::from(300_000_000_000_000u128) {
        bail!("SAFE_SPONSOR needs at least 0.0003 ETH on Arbitrum Sepolia (has {sponsor_bal} wei)");
    }

    let shooter = SequencerShooter::new(rpc_http.to_string(), vec![])?;
    shooter.warm_connections().await;

    // Conservative Sepolia fees (0.02 gwei live base fee) so 0.001 ETH easily covers all deploys + 5 live war-games
    let base_prio: u128 = 2_000_000; // 0.002 gwei
    let max_fee: u128 = base_gas_price.saturating_mul(2).max(50_000_000) + base_prio;
    let arb_tx_gas: u64 = 1_200_000; // Safe Arbitrum gas limit covering L2 exec + L1 data posting (`gasUsedForL1`)
    let mut s_nonce = provider.get_transaction_count(sponsor.address()).await?;

    // ------------------------------------------------------------------
    // PHASE 0: DEPLOY CONTRACTS & FUND ATTACKER BOT (0.00018 ETH)
    // ------------------------------------------------------------------
    println!("--- [PHASE 0] Deploying Prague EIP-7702 Contracts to Arbitrum Sepolia ---");

    let mut wrapper_code = load_bytecode(contracts_out, "SafeWrapper")?;
    wrapper_code.extend_from_slice(&(safe_recipient.address(), sponsor.address(), Address::ZERO).abi_encode_params());
    let (wrapper_addr, h_wrap, g_wrap) = deploy_contract(
        &provider, &shooter, &sponsor, 421614, s_nonce, wrapper_code, 1_500_000, base_prio, max_fee,
    ).await?;
    s_nonce += 1;
    println!("  [DEPLOY] SafeWrapper          : {} (gas={g_wrap}, tx={h_wrap:?})", wrapper_addr.to_checksum(None));

    let mut delegate_code = load_bytecode(contracts_out, "DropAngelDelegate")?;
    delegate_code.extend_from_slice(&(safe_recipient.address(), wrapper_addr).abi_encode_params());
    let (delegate_addr, h_del, g_del) = deploy_contract(
        &provider, &shooter, &sponsor, 421614, s_nonce, delegate_code, 1_200_000, base_prio, max_fee,
    ).await?;
    s_nonce += 1;
    println!("  [DEPLOY] DropAngelDelegate    : {} (gas={g_del}, tx={h_del:?})", delegate_addr.to_checksum(None));

    let mut mock_var_code = load_bytecode(contracts_out, "MockVAR")?;
    mock_var_code.extend_from_slice(&(false,).abi_encode_params());
    let (mock_var_addr, h_var, g_var) = deploy_contract(
        &provider, &shooter, &sponsor, 421614, s_nonce, mock_var_code, 1_000_000, base_prio, max_fee,
    ).await?;
    s_nonce += 1;
    println!("  [DEPLOY] MockVAR              : {} (gas={g_var}, tx={h_var:?})", mock_var_addr.to_checksum(None));

    let mut sweeper_code = load_bytecode(contracts_out, "MaliciousSweeper7702")?;
    sweeper_code.extend_from_slice(&(attacker.address(),).abi_encode_params());
    let (sweeper_addr, h_swp, g_swp) = deploy_contract(
        &provider, &shooter, &sponsor, 421614, s_nonce, sweeper_code, 800_000, base_prio, max_fee,
    ).await?;
    s_nonce += 1;
    println!("  [DEPLOY] MaliciousSweeper7702 : {} (gas={g_swp}, tx={h_swp:?})", sweeper_addr.to_checksum(None));

    // Fund ATTACKER with 0.00018 ETH if needed so it can run live competing 7702 drain txs
    let attacker_bal = provider.get_balance(attacker.address()).await?;
    if attacker_bal < U256::from(150_000_000_000_000u128) {
        let h_fund = send_eth(
            &provider,
            &shooter,
            &sponsor,
            421614,
            s_nonce,
            attacker.address(),
            U256::from(180_000_000_000_000u128), // 0.00018 ETH
            base_prio,
            max_fee,
        )
        .await?;
        s_nonce += 1;
        println!("  [FUND]   Funded ATTACKER with 0.00018 Sepolia ETH (tx={h_fund:?})");
    }

    let mock_var = IMockVAR::new(mock_var_addr, &provider);
    let mut a_nonce = provider.get_transaction_count(attacker.address()).await?;
    let unit = U256::from(1_000_000_000_000_000_000u128);

    // ------------------------------------------------------------------
    // SCENARIO 1: PROFILE A — ZERO-ETH SPONSORED EIP-7702 SWEEP
    // ------------------------------------------------------------------
    println!("\n--- [SCENARIO 1] Profile A: Zero-ETH Sponsored EIP-7702 Sweep ---");
    let amt1 = U256::from(1_000u64) * unit;
    let mint1_data = IMockVAR::mintCall { to: victim.address(), amount: amt1 }.abi_encode();
    let mint1_raw = build_signed_type2_raw_tx(&sponsor, 421614, s_nonce, mock_var_addr, mint1_data.into(), arb_tx_gas, base_prio, max_fee)?;
    s_nonce += 1;
    let (h_m1, r_m1) = send_and_wait_receipt(&provider, &shooter, &mint1_raw).await?;
    println!("  Minted 1,000 mVAR to 0-ETH VICTIM in block {:?} (tx={h_m1:?})", r_m1.block_number);

    let v_nonce = provider.get_transaction_count(victim.address()).await?;
    let auths1 = sign_authorization_ladder(&victim, 421614, delegate_addr, v_nonce, 2)?;
    let sweep1_data = ISafeWrapper::pullOrSweepCall {
        victim: victim.address(),
        expectedDelegate: delegate_addr,
        token: mock_var_addr,
    }.abi_encode();
    let sweep1_raw = build_signed_type4_raw_tx(&sponsor, 421614, s_nonce, wrapper_addr, sweep1_data.into(), auths1, arb_tx_gas, base_prio, max_fee)?;
    s_nonce += 1;
    let (h_s1, r_s1) = send_and_wait_receipt(&provider, &shooter, &sweep1_raw).await?;
    assert!(r_s1.status(), "Scenario 1 sweep reverted!");

    let safe_bal1 = mock_var.balanceOf(safe_recipient.address()).call().await?;
    let vic_eth1 = provider.get_balance(victim.address()).await?;
    let vic_code1 = classify_code(&provider.get_code_at(victim.address()).await?);
    println!(
        "  [PASS] Swept in block {:?} (gas={}, tx={h_s1:?}) | SAFE_RECIPIENT={} mVAR | VICTIM ETH={} wei | Code={vic_code1:?}",
        r_s1.block_number, r_s1.gas_used, safe_bal1 / unit, vic_eth1
    );

    // ------------------------------------------------------------------
    // SCENARIO 2: MALICIOUS 7702 + DIRTY SLOT 0 OVERWRITE + SILENT-SKIP GUARD
    // ------------------------------------------------------------------
    println!("\n--- [SCENARIO 2] Profile B: Malicious 7702 + Dirty Slot 0 Overwrite & Silent-Skip Guard ---");
    let v_nonce = provider.get_transaction_count(victim.address()).await?;
    let bad_auth = sign_authorization_ladder(&victim, 421614, sweeper_addr, v_nonce, 1)?;
    let poison_data = IMaliciousSweeper7702::poisonSlot0Call {}.abi_encode();
    let bad_raw = build_signed_type4_raw_tx(&attacker, 421614, a_nonce, victim.address(), poison_data.into(), bad_auth, arb_tx_gas, base_prio, max_fee)?;
    a_nonce += 1;
    let (h_bad, r_bad) = send_and_wait_receipt(&provider, &shooter, &bad_raw).await?;
    assert!(r_bad.status(), "Attacker 7702 install failed");
    let code_after_attack = classify_code(&provider.get_code_at(victim.address()).await?);
    println!("  Attacker installed MaliciousSweeper7702 & poisoned slot 0 (tx={h_bad:?}) -> Code={code_after_attack:?}");

    // Sub-test 2a: Prove SafeWrapper's silent-skip guard reverts via eth_call when victim still points to attacker!
    let wrapper_ro = ISafeWrapper::new(wrapper_addr, &provider);
    let guard_check = wrapper_ro
        .guardedSweep7702(victim.address(), delegate_addr, mock_var_addr)
        .from(sponsor.address())
        .call()
        .await;
    println!(
        "  [PASS] Silent-skip guard check (calling while attacker delegate active): reverted as expected = {}",
        guard_check.is_err()
    );
    assert!(guard_check.is_err(), "SafeWrapper MUST revert when victim points to attacker!");

    // Sub-test 2b: Mint 2,000 mVAR & overwrite MaliciousSweeper7702 in-place!
    let amt2 = U256::from(2_000u64) * unit;
    let mint2_data = IMockVAR::mintCall { to: victim.address(), amount: amt2 }.abi_encode();
    let mint2_raw = build_signed_type2_raw_tx(&sponsor, 421614, s_nonce, mock_var_addr, mint2_data.into(), arb_tx_gas, base_prio, max_fee)?;
    s_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &mint2_raw).await?;

    let v_nonce = provider.get_transaction_count(victim.address()).await?;
    let overwrite_auths = sign_authorization_ladder(&victim, 421614, delegate_addr, v_nonce, 2)?;
    let sweep2_data = ISafeWrapper::pullOrSweepCall {
        victim: victim.address(),
        expectedDelegate: delegate_addr,
        token: mock_var_addr,
    }.abi_encode();
    let sweep2_raw = build_signed_type4_raw_tx(&sponsor, 421614, s_nonce, wrapper_addr, sweep2_data.into(), overwrite_auths, arb_tx_gas, base_prio, max_fee)?;
    s_nonce += 1;
    let (h_s2, r_s2) = send_and_wait_receipt(&provider, &shooter, &sweep2_raw).await?;
    assert!(r_s2.status(), "Scenario 2 overwrite sweep reverted!");
    let safe_bal2 = mock_var.balanceOf(safe_recipient.address()).call().await?;
    println!(
        "  [PASS] Overwrote MaliciousSweeper7702 & ignored dirty slot 0! (gas={}, tx={h_s2:?}) | SAFE_RECIPIENT={} mVAR",
        r_s2.gas_used, safe_bal2 / unit
    );

    // ------------------------------------------------------------------
    // SCENARIO 3: PRE-APPROVE + CLEAR-7702 (FOR OMNI LOGIN) + ATTACKER RE-DELEGATE -> `pullAll` STILL WINS!
    // ------------------------------------------------------------------
    println!("\n--- [SCENARIO 3] Pre-Approve -> Clear-7702 (Omni Login Safe) -> Attacker Re-Delegate -> 55k-gas pullAll ---");
    let v_nonce = provider.get_transaction_count(victim.address()).await?;
    let app_auths = sign_authorization_ladder(&victim, 421614, delegate_addr, v_nonce, 1)?;
    let app_data = ISafeWrapper::guardedApprove7702Call {
        victim: victim.address(),
        expectedDelegate: delegate_addr,
        token: mock_var_addr,
    }.abi_encode();
    let app_raw = build_signed_type4_raw_tx(&sponsor, 421614, s_nonce, wrapper_addr, app_data.into(), app_auths, arb_tx_gas, base_prio, max_fee)?;
    s_nonce += 1;
    let (h_app, r_app) = send_and_wait_receipt(&provider, &shooter, &app_raw).await?;
    assert!(r_app.status(), "Pre-approve reverted!");
    println!("  Pre-approved SafeWrapper on MockVAR (tx={h_app:?})");

    // Clear 7702 back to 0x0 so omni.variational.io login is NOT blocked!
    let v_nonce = provider.get_transaction_count(victim.address()).await?;
    let clr_raw = build_clear_7702_raw_tx(&victim, &sponsor, 421614, v_nonce, s_nonce, base_prio, max_fee)?;
    s_nonce += 1;
    let (h_clr, r_clr) = send_and_wait_receipt(&provider, &shooter, &clr_raw).await?;
    assert!(r_clr.status(), "Clear-7702 reverted!");
    let code_cleared = classify_code(&provider.get_code_at(victim.address()).await?);
    println!("  Cleared 7702 for Omni compatibility (tx={h_clr:?}) -> Code={code_cleared:?}");
    assert!(matches!(code_cleared, CodeClassification::CleanEoa));

    // Attacker now re-installs MaliciousSweeper7702 AND bumps victim nonce!
    let v_nonce = provider.get_transaction_count(victim.address()).await?;
    let bad_auth2 = sign_authorization_ladder(&victim, 421614, sweeper_addr, v_nonce, 1)?;
    let bad_raw2 = build_signed_type4_raw_tx(&attacker, 421614, a_nonce, victim.address(), Bytes::new(), bad_auth2, arb_tx_gas, base_prio, max_fee)?;
    a_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &bad_raw2).await?;
    println!("  Attacker re-installed MaliciousSweeper7702 & bumped victim nonce!");

    // Mint 3,000 mVAR -> rescue via plain Type-2 `pullAll` (no 7702 needed!)
    let amt3 = U256::from(3_000u64) * unit;
    let mint3_data = IMockVAR::mintCall { to: victim.address(), amount: amt3 }.abi_encode();
    let mint3_raw = build_signed_type2_raw_tx(&sponsor, 421614, s_nonce, mock_var_addr, mint3_data.into(), arb_tx_gas, base_prio, max_fee)?;
    s_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &mint3_raw).await?;

    let pull_data = ISafeWrapper::pullAllCall { token: mock_var_addr, victim: victim.address() }.abi_encode();
    let pull_raw = build_signed_type2_raw_tx(&sponsor, 421614, s_nonce, wrapper_addr, pull_data.into(), arb_tx_gas, base_prio, max_fee)?;
    s_nonce += 1;
    let (h_p3, r_p3) = send_and_wait_receipt(&provider, &shooter, &pull_raw).await?;
    assert!(r_p3.status(), "Scenario 3 pullAll reverted!");
    let safe_bal3 = mock_var.balanceOf(safe_recipient.address()).call().await?;
    println!(
        "  [PASS] Type-2 pullAll swept 3,000 mVAR straight past attacker's 7702 delegate! (gas={}, tx={h_p3:?}) | SAFE_RECIPIENT={} mVAR",
        r_p3.gas_used, safe_bal3 / unit
    );

    // ------------------------------------------------------------------
    // SCENARIO 4: LIVE HEAD-TO-HEAD RACE (drop-angel vs. ATTACKER 7702 BOT)
    // ------------------------------------------------------------------
    println!("\n--- [SCENARIO 4] LIVE HEAD-TO-HEAD RACE: drop-angel (pre-signed Type-2 pullAll) vs. Attacker 7702 Bot ---");
    // Notice MaliciousSweeper7702 is ALREADY live on VICTIM (attacker's best-case starting position!).
    // Pre-sign BOTH contestants' exact raw txs BEFORE the airdrop mint tx fires!
    let race_res_prio: u128 = 30_000_000; // 0.03 gwei (higher PGA bid)
    let race_atk_prio: u128 = 5_000_000;  // 0.005 gwei (standard bot tip)
    let race_max_fee: u128 = base_gas_price.saturating_mul(2).max(50_000_000) + race_res_prio;

    let res_pull_data = ISafeWrapper::pullAllCall { token: mock_var_addr, victim: victim.address() }.abi_encode();
    // Reserve s_nonce for mint, s_nonce+1 for rescuer shot!
    let mint_nonce = s_nonce;
    let rescuer_nonce = s_nonce + 1;
    s_nonce += 2;

    let pre_signed_rescuer = build_signed_type2_raw_tx(
        &sponsor, 421614, rescuer_nonce, wrapper_addr, res_pull_data.into(), arb_tx_gas, race_res_prio, race_max_fee,
    )?;

    let atk_drain_data = IMaliciousSweeper7702::drainTokenCall { token: mock_var_addr }.abi_encode();
    let pre_signed_attacker = build_signed_type2_raw_tx(
        &attacker, 421614, a_nonce, victim.address(), atk_drain_data.into(), arb_tx_gas, race_atk_prio, race_max_fee,
    )?;

    let rpc_r = rpc_http.to_string();
    let rpc_a = rpc_http.to_string();
    let vic_addr = victim.address();

    let (start_tx, _) = tokio::sync::broadcast::channel::<()>(1);
    let mut rx_r = start_tx.subscribe();
    let mut rx_a = start_tx.subscribe();

    // Rescuer task (polls at 40ms, zero signing on hot path!)
    let rescuer_task = tokio::spawn(async move {
        let _ = rx_r.recv().await;
        let p = ProviderBuilder::new().connect_http(rpc_r.parse().unwrap());
        let tok = IERC20::new(mock_var_addr, &p);
        let sh = SequencerShooter::new(rpc_r, vec![]).unwrap();
        sh.warm_connections().await;
        let t0 = Instant::now();
        loop {
            if let Ok(b) = tok.balanceOf(vic_addr).call().await {
                if b > U256::ZERO {
                    let detect_ms = t0.elapsed().as_secs_f64() * 1000.0;
                    let res = send_and_wait_receipt(&p, &sh, &pre_signed_rescuer).await;
                    let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
                    return (detect_ms, total_ms, res);
                }
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    });

    // Competing Attacker 7702 Bot task (polls at 120ms, zero signing on hot path!)
    let attacker_task = tokio::spawn(async move {
        let _ = rx_a.recv().await;
        let p = ProviderBuilder::new().connect_http(rpc_a.parse().unwrap());
        let tok = IERC20::new(mock_var_addr, &p);
        let sh = SequencerShooter::new(rpc_a, vec![]).unwrap();
        sh.warm_connections().await;
        let t0 = Instant::now();
        loop {
            if let Ok(b) = tok.balanceOf(vic_addr).call().await {
                if b > U256::ZERO {
                    let detect_ms = t0.elapsed().as_secs_f64() * 1000.0;
                    let res = send_and_wait_receipt(&p, &sh, &pre_signed_attacker).await;
                    let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
                    return (detect_ms, total_ms, res);
                }
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    });

    // Arm both watchers, then broadcast the simulated 5,000 mVAR TGE push delivery!
    let _ = start_tx.send(());
    tokio::time::sleep(Duration::from_millis(250)).await;

    let amt4 = U256::from(5_000u64) * unit;
    let mint4_data = IMockVAR::mintCall { to: victim.address(), amount: amt4 }.abi_encode();
    let mint4_raw = build_signed_type2_raw_tx(&sponsor, 421614, mint_nonce, mock_var_addr, mint4_data.into(), arb_tx_gas, base_prio, max_fee)?;
    let (h_m4, r_m4) = send_and_wait_receipt(&provider, &shooter, &mint4_raw).await?;
    println!("  [AIRDROP PUSH] Minted 5,000 mVAR in block {:?} (tx={h_m4:?})", r_m4.block_number);

    let (res_out, atk_out) = tokio::join!(rescuer_task, attacker_task);
    let (r_det, r_tot, r_res) = res_out?;
    let (a_det, a_tot, a_res) = atk_out?;

    match &r_res {
        Ok((h, rec)) => println!("  [RESCUER]  detect={r_det:.0}ms | confirmed={r_tot:.0}ms | block={:?} | status={} | gas={} | tx={h:?}", rec.block_number, rec.status(), rec.gas_used),
        Err(e) => println!("  [RESCUER]  detect={r_det:.0}ms | err={e}"),
    }
    match &a_res {
        Ok((h, rec)) => println!("  [ATTACKER] detect={a_det:.0}ms | confirmed={a_tot:.0}ms | block={:?} | status={} | gas={} | tx={h:?}", rec.block_number, rec.status(), rec.gas_used),
        Err(e) => println!("  [ATTACKER] detect={a_det:.0}ms | err={e}"),
    }

    let safe_bal4 = mock_var.balanceOf(safe_recipient.address()).call().await?;
    let atk_bal4 = mock_var.balanceOf(attacker.address()).call().await?;
    println!(
        "  [RACE RESULT] SAFE_RECIPIENT={} mVAR (gained +{}) | ATTACKER={} mVAR",
        safe_bal4 / unit,
        (safe_bal4 - safe_bal3) / unit,
        atk_bal4 / unit
    );

    // ------------------------------------------------------------------
    // SCENARIO 5: PAUSED TGE TOKEN -> `Unpaused` UNLOCK RACE
    // ------------------------------------------------------------------
    println!("\n--- [SCENARIO 5] Paused Pre-TGE Push -> Live `Unpaused` Unlock Rescue ---");
    let pause_data = IMockVAR::setPausedCall { _paused: true }.abi_encode();
    let pause_raw = build_signed_type2_raw_tx(&sponsor, 421614, s_nonce, mock_var_addr, pause_data.into(), arb_tx_gas, base_prio, max_fee)?;
    s_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &pause_raw).await?;

    let amt5 = U256::from(4_000u64) * unit;
    let mint5_data = IMockVAR::mintCall { to: victim.address(), amount: amt5 }.abi_encode();
    let mint5_raw = build_signed_type2_raw_tx(&sponsor, 421614, s_nonce, mock_var_addr, mint5_data.into(), arb_tx_gas, base_prio, max_fee)?;
    s_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &mint5_raw).await?;
    println!("  Paused MockVAR & pushed 4,000 locked mVAR to VICTIM.");

    let unpause_nonce = s_nonce;
    let sweep5_nonce = s_nonce + 1;
    s_nonce += 2;
    let sweep5_data = ISafeWrapper::pullAllCall { token: mock_var_addr, victim: victim.address() }.abi_encode();
    let pre_signed_s5 = build_signed_type2_raw_tx(&sponsor, 421614, sweep5_nonce, wrapper_addr, sweep5_data.into(), arb_tx_gas, race_res_prio, race_max_fee)?;

    let rpc_u = rpc_http.to_string();
    let unlock_watcher = tokio::spawn(async move {
        let p = ProviderBuilder::new().connect_http(rpc_u.parse().unwrap());
        let mv = IMockVAR::new(mock_var_addr, &p);
        let sh = SequencerShooter::new(rpc_u, vec![]).unwrap();
        sh.warm_connections().await;
        let t0 = Instant::now();
        loop {
            if let Ok(false) = mv.paused().call().await {
                let det = t0.elapsed().as_secs_f64() * 1000.0;
                let res = send_and_wait_receipt(&p, &sh, &pre_signed_s5).await;
                return (det, res);
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    });

    tokio::time::sleep(Duration::from_millis(200)).await;
    let unpause_data = IMockVAR::setPausedCall { _paused: false }.abi_encode();
    let unpause_raw = build_signed_type2_raw_tx(&sponsor, 421614, unpause_nonce, mock_var_addr, unpause_data.into(), arb_tx_gas, base_prio, max_fee)?;
    let (h_unp, r_unp) = send_and_wait_receipt(&provider, &shooter, &unpause_raw).await?;
    let (u_det, u_res) = unlock_watcher.await?;
    let (h_s5, r_s5) = u_res?;
    assert!(r_s5.status(), "Scenario 5 unlock sweep reverted!");
    let safe_bal5 = mock_var.balanceOf(safe_recipient.address()).call().await?;
    println!(
        "  [PASS] Unpaused in block {:?} (tx={h_unp:?}) -> Swept in block {:?} (detect={u_det:.0}ms, tx={h_s5:?}) | SAFE_RECIPIENT={} mVAR",
        r_unp.block_number, r_s5.block_number, safe_bal5 / unit
    );

    // ------------------------------------------------------------------
    // CLEANUP: CLEAR VICTIM 7702 & CHECK FINAL INVARIANTS
    // ------------------------------------------------------------------
    println!("\n--- [CLEANUP] Clearing VICTIM EIP-7702 & Verifying Final Invariants ---");
    let v_nonce = provider.get_transaction_count(victim.address()).await?;
    let final_clr = build_clear_7702_raw_tx(&victim, &sponsor, 421614, v_nonce, s_nonce, base_prio, max_fee)?;
    let (h_fc, r_fc) = send_and_wait_receipt(&provider, &shooter, &final_clr).await?;
    assert!(r_fc.status());

    let final_victim_eth = provider.get_balance(victim.address()).await?;
    let final_victim_var = mock_var.balanceOf(victim.address()).call().await?;
    let final_safe_var = mock_var.balanceOf(safe_recipient.address()).call().await?;
    let final_attacker_var = mock_var.balanceOf(attacker.address()).call().await?;
    let final_sponsor_eth = provider.get_balance(sponsor.address()).await?;
    let final_code = classify_code(&provider.get_code_at(victim.address()).await?);

    println!("==================================================================");
    println!("  WAR-GAME SUMMARY (ARBITRUM SEPOLIA 421614)");
    println!("==================================================================");
    println!("Total mVAR distributed : 15,000 mVAR");
    println!("SAFE_RECIPIENT rescued : {} mVAR", final_safe_var / unit);
    println!("ATTACKER stole         : {} mVAR", final_attacker_var / unit);
    println!("VICTIM leftover mVAR   : {} mVAR", final_victim_var / unit);
    println!("VICTIM ETH balance     : {} wei (0 ETH invariant upheld!)", final_victim_eth);
    println!("VICTIM final code      : {final_code:?} (clear tx={h_fc:?})");
    println!("SAFE_SPONSOR ETH left  : {} wei ({:.6} ETH)", final_sponsor_eth, final_sponsor_eth.to::<u128>() as f64 / 1e18);
    println!("Total ETH spent        : {:.6} ETH", (sponsor_bal - final_sponsor_eth).to::<u128>() as f64 / 1e18);
    println!("==================================================================");

    Ok(())
}

/// Runs the Round-2 advanced Arbitrum Sepolia benchmark suite reusing already-deployed contracts:
///   A. 5-Round Head-to-Head Race: drop-angel (FREE Sequencer Feed WebSocket push + PrebuiltShot)
///      vs. Competing Attacker 7702 Bot (HTTP RPC polling at 80ms)
///   B. Live ERC-3009 Stealth USDC Withdrawal Rescue (`MockUSDC3009` + Sequencer Feed)
///   C. Mid-Flight Attacker Nonce-Bump -> `[N, N+1, N+2]` EIP-7702 Ladder Save (Zero Re-Sign!)
///   D. Live `Unpaused` TGE Unlock Race: Sequencer Feed `setPaused(false)` Push vs. Attacker Bot
#[allow(clippy::too_many_arguments)]
pub async fn run_sepolia_benchmarks(
    cfg: &NetworkConfig,
    rpc_http: &str,
    mnemonic_file: &Path,
    contracts_out: &Path,
    wrapper_addr: Address,
    delegate_addr: Address,
    mock_var_addr: Address,
    sweeper_addr: Address,
    race_rounds: usize,
) -> Result<()> {
    if cfg.chain_id != 421614 {
        bail!("SAFETY GUARD: `bench` is restricted strictly to Arbitrum Sepolia (chainId 421614)!");
    }

    let phrase = std::fs::read_to_string(mnemonic_file)?;
    let sponsor = derive_wallet(&phrase, 0)?;
    let victim = derive_wallet(&phrase, 1)?;
    let safe_recipient = derive_wallet(&phrase, 2)?;
    let attacker = derive_wallet(&phrase, 3)?;

    let provider = ProviderBuilder::new().connect_http(rpc_http.parse()?);
    let sponsor_start_bal = provider.get_balance(sponsor.address()).await?;
    let base_gas_price = provider.get_gas_price().await?;

    println!("==================================================================");
    println!("  drop-angel ROUND 2 LIVE BENCHMARKS (ARBITRUM SEPOLIA 421614)");
    println!("==================================================================");
    println!("SAFE_SPONSOR ETH : {:.6} ETH | Base Gas: {:.4} gwei", sponsor_start_bal.to::<u128>() as f64 / 1e18, base_gas_price as f64 / 1e9);
    println!("Seq Feed WSS     : {}", cfg.sequencer_feed_ws);
    println!("Reusing Wrapper={wrapper_addr:?} | Delegate={delegate_addr:?} | MockVAR={mock_var_addr:?}\n");

    let shooter = SequencerShooter::new(rpc_http.to_string(), vec![])?;
    shooter.warm_connections().await;

    let base_prio: u128 = 2_000_000; // 0.002 gwei
    let race_res_prio: u128 = 30_000_000; // 0.03 gwei
    let race_atk_prio: u128 = 5_000_000; // 0.005 gwei
    let max_fee: u128 = base_gas_price.saturating_mul(2).max(60_000_000) + race_res_prio;
    let arb_tx_gas: u64 = 1_200_000;

    let mut s_nonce = provider.get_transaction_count(sponsor.address()).await?;
    let mut a_nonce = provider.get_transaction_count(attacker.address()).await?;

    // Top up attacker to >= 0.001 ETH so it has plenty of ammo for all rounds
    let atk_bal = provider.get_balance(attacker.address()).await?;
    if atk_bal < U256::from(1_000_000_000_000_000u128) {
        let _ = send_eth(
            &provider,
            &shooter,
            &sponsor,
            421614,
            s_nonce,
            attacker.address(),
            U256::from(1_000_000_000_000_000u128),
            base_prio,
            max_fee,
        )
        .await?;
        s_nonce += 1;
        println!("  [FUND] Topped up ATTACKER to >= 0.001 Sepolia ETH");
    }

    let unit = U256::from(1_000_000_000_000_000_000u128);
    let mock_var = IMockVAR::new(mock_var_addr, &provider);

    // Ensure MaliciousSweeper7702 is installed on VICTIM so Attacker has its BEST-CASE starting state!
    let v_nonce = provider.get_transaction_count(victim.address()).await?;
    let bad_auth = sign_authorization_ladder(&victim, 421614, sweeper_addr, v_nonce, 1)?;
    let bad_raw = build_signed_type4_raw_tx(&attacker, 421614, a_nonce, victim.address(), Bytes::new(), bad_auth, arb_tx_gas, base_prio, max_fee)?;
    a_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &bad_raw).await?;

    // Ensure SafeWrapper still has allowance on MockVAR
    let erc20_var = IERC20::new(mock_var_addr, &provider);
    if erc20_var.allowance(victim.address(), wrapper_addr).call().await.unwrap_or(U256::ZERO) == U256::ZERO {
        let vn = provider.get_transaction_count(victim.address()).await?;
        let aa = sign_authorization_ladder(&victim, 421614, delegate_addr, vn, 1)?;
        let ad = ISafeWrapper::guardedApprove7702Call { victim: victim.address(), expectedDelegate: delegate_addr, token: mock_var_addr }.abi_encode();
        let ar = build_signed_type4_raw_tx(&sponsor, 421614, s_nonce, wrapper_addr, ad.into(), aa, arb_tx_gas, base_prio, max_fee)?;
        s_nonce += 1;
        let _ = send_and_wait_receipt(&provider, &shooter, &ar).await?;
        // Re-install attacker's 7702 delegate after approve so attacker stays pre-armed!
        let vn2 = provider.get_transaction_count(victim.address()).await?;
        let ba2 = sign_authorization_ladder(&victim, 421614, sweeper_addr, vn2, 1)?;
        let br2 = build_signed_type4_raw_tx(&attacker, 421614, a_nonce, victim.address(), Bytes::new(), ba2, arb_tx_gas, base_prio, max_fee)?;
        let _ = send_and_wait_receipt(&provider, &shooter, &br2).await?;
    }

    // ------------------------------------------------------------------
    // BENCHMARK A: 5-ROUND LIVE HEAD-TO-HEAD RACE
    //   drop-angel (FREE Sequencer Feed WebSocket push + PrebuiltShot)
    //   vs. ATTACKER 7702 Bot (HTTP RPC polling @ 80ms)
    // ------------------------------------------------------------------
    println!("\n--- [BENCHMARK A] {race_rounds}-Round Live Race: FREE Sequencer Feed Push vs. Attacker HTTP Poller ---");
    let mut rescuer_wins = 0usize;
    let mut attacker_wins = 0usize;

    for round in 1..=race_rounds {
        let safe_before = mock_var.balanceOf(safe_recipient.address()).call().await?;
        let atk_before = mock_var.balanceOf(attacker.address()).call().await?;
        a_nonce = provider.get_transaction_count(attacker.address()).await?;

        let mint_nonce = s_nonce;
        let rescuer_nonce = s_nonce + 1;
        s_nonce += 2;
        let atk_nonce_this = a_nonce;

        let res_data = ISafeWrapper::pullAllCall { token: mock_var_addr, victim: victim.address() }.abi_encode();
        let res_raw = build_signed_type2_raw_tx(&sponsor, 421614, rescuer_nonce, wrapper_addr, res_data.into(), arb_tx_gas, race_res_prio, max_fee)?;
        let res_shot = PrebuiltShot::new(&res_raw, false)?;

        let atk_data = IMaliciousSweeper7702::drainTokenCall { token: mock_var_addr }.abi_encode();
        let atk_raw = build_signed_type2_raw_tx(&attacker, 421614, atk_nonce_this, victim.address(), atk_data.into(), arb_tx_gas, race_atk_prio, max_fee)?;
        let atk_shot = PrebuiltShot::new(&atk_raw, false)?;

        let seq_ws = cfg.sequencer_feed_ws.clone();
        let rpc_r = rpc_http.to_string();
        let rpc_a = rpc_http.to_string();
        let vic_addr = victim.address();

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();

        // Spawn drop-angel on FREE Sequencer Feed WebSocket Push (waits for CONNECTED before mint fires!)
        let r_task = tokio::spawn(async move {
            let sh = SequencerShooter::new(rpc_r.clone(), vec![]).unwrap();
            sh.warm_connections().await;
            let p = ProviderBuilder::new().connect_http(rpc_r.parse().unwrap());
            let t0 = Instant::now();
            let reason = wait_on_sequencer_feed_with_ready(&seq_ws, mock_var_addr, vic_addr, &[], false, Some(ready_tx)).await.unwrap();
            let det_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let resp = sh.fire_prebuilt(&res_shot).await;
            let hash_opt = resp.ok().and_then(|o| outcome_tx_hash(&o));
            let mut block_opt = None;
            let mut status_ok = false;
            if let Some(h) = hash_opt {
                if let Ok(b256) = h.parse::<alloy::primitives::B256>() {
                    for _ in 0..80 {
                        if let Ok(Some(rec)) = p.get_transaction_receipt(b256).await {
                            block_opt = rec.block_number;
                            status_ok = rec.status();
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
            (det_ms, block_opt, status_ok, reason)
        });

        // Spawn Attacker 7702 Bot polling HTTP balanceOf every 80ms (4s cap in case drop-angel sweeps in block N+1 before attacker ever sees tokens!)
        let a_task = tokio::spawn(async move {
            let sh = SequencerShooter::new(rpc_a.clone(), vec![]).unwrap();
            sh.warm_connections().await;
            let p = ProviderBuilder::new().connect_http(rpc_a.parse().unwrap());
            let tok = IERC20::new(mock_var_addr, &p);
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_secs(4) {
                if let Ok(b) = tok.balanceOf(vic_addr).call().await {
                    if b > U256::ZERO {
                        let det_ms = t0.elapsed().as_secs_f64() * 1000.0;
                        let resp = sh.fire_prebuilt(&atk_shot).await;
                        let hash_opt = resp.ok().and_then(|o| outcome_tx_hash(&o));
                        let mut block_opt = None;
                        let mut status_ok = false;
                        if let Some(h) = hash_opt {
                            if let Ok(b256) = h.parse::<alloy::primitives::B256>() {
                                for _ in 0..80 {
                                    if let Ok(Some(rec)) = p.get_transaction_receipt(b256).await {
                                        block_opt = rec.block_number;
                                        status_ok = rec.status();
                                        break;
                                    }
                                    tokio::time::sleep(Duration::from_millis(200)).await;
                                }
                            }
                        }
                        return (det_ms, block_opt, status_ok, true);
                    }
                }
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
            (t0.elapsed().as_secs_f64() * 1000.0, None, false, false)
        });

        // Wait strictly until Sequencer Feed WebSocket is OPEN & streaming before minting!
        let _ = ready_rx.await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        let mint_data = IMockVAR::mintCall { to: victim.address(), amount: U256::from(1_000u64) * unit }.abi_encode();
        let mint_raw = build_signed_type2_raw_tx(&sponsor, 421614, mint_nonce, mock_var_addr, mint_data.into(), arb_tx_gas, base_prio, max_fee)?;
        let (_, r_mint) = send_and_wait_receipt(&provider, &shooter, &mint_raw).await?;

        let (r_out, a_out) = tokio::join!(r_task, a_task);
        let (r_det, r_blk, r_ok, r_reason) = r_out?;
        let (a_det, a_blk, a_ok, a_fired) = a_out?;

        let safe_after = mock_var.balanceOf(safe_recipient.address()).call().await?;
        let atk_after = mock_var.balanceOf(attacker.address()).call().await?;

        let winner = if safe_after > safe_before {
            rescuer_wins += 1;
            "DROP-ANGEL WON"
        } else if atk_after > atk_before {
            attacker_wins += 1;
            "ATTACKER WON"
        } else {
            "TIE/NEITHER"
        };

        if a_fired {
            let delta_ms = a_det - r_det;
            println!(
                "  Round {round}/{race_rounds}: [{winner}] mint_blk={:?} | Rescuer blk={:?} (ok={r_ok}, det={r_det:.0}ms, {r_reason:?}) vs Attacker blk={:?} (ok={a_ok}, det={a_det:.0}ms) | Rescuer edge={delta_ms:+.0}ms",
                r_mint.block_number, r_blk, a_blk
            );
        } else {
            println!(
                "  Round {round}/{race_rounds}: [{winner} - SHUTOUT!] mint_blk={:?} -> Rescuer swept in blk={:?} (ok={r_ok}, det={r_det:.0}ms, {r_reason:?}) BEFORE Attacker HTTP poller even saw >0 balance!",
                r_mint.block_number, r_blk
            );
        }
    }
    println!("  >>> BENCHMARK A SCORE: drop-angel {rescuer_wins}/{race_rounds} | Attacker {attacker_wins}/{race_rounds} <<<");

    // ------------------------------------------------------------------
    // BENCHMARK B: LIVE ERC-3009 STEALTH USDC RESCUE ON ARBITRUM SEPOLIA
    // ------------------------------------------------------------------
    println!("\n--- [BENCHMARK B] Live ERC-3009 Stealth USDC Rescue (CleanEoa + 0 ETH + Sequencer Feed) ---");
    // Clear VICTIM back to CleanEoa (0x) so MockUSDC3009 matches Omni login & FiatTokenV2_2 ECDSA path!
    let v_nonce = provider.get_transaction_count(victim.address()).await?;
    let clr_raw = build_clear_7702_raw_tx(&victim, &sponsor, 421614, v_nonce, s_nonce, base_prio, max_fee)?;
    s_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &clr_raw).await?;
    assert!(matches!(classify_code(&provider.get_code_at(victim.address()).await?), CodeClassification::CleanEoa));

    let usdc_code = load_bytecode(contracts_out, "MockUSDC3009")?;
    let (mock_usdc_addr, h_mu, _) = deploy_contract(&provider, &shooter, &sponsor, 421614, s_nonce, usdc_code, 1_500_000, base_prio, max_fee).await?;
    s_nonce += 1;
    println!("  [DEPLOY] MockUSDC3009: {} (tx={h_mu:?})", mock_usdc_addr.to_checksum(None));

    // Pre-sign offline ERC-3009 receiveWithAuthorization for 999.90 mUSDC (simulating 1,000 USDC - 0.10 Omni fee!)
    let net_usdc = U256::from(999_900_000u64);
    let auth3009 = sign_usdc_receive_with_authorization(
        &victim, 421614, mock_usdc_addr, "USD Coin", "2", wrapper_addr, net_usdc, 0, u64::MAX,
    )?;
    let erc3009_data = ISafeWrapper::executeErc3009AndForwardCall {
        usdc: mock_usdc_addr,
        from: auth3009.from,
        value: auth3009.value,
        validAfter: auth3009.valid_after,
        validBefore: auth3009.valid_before,
        nonce: auth3009.nonce,
        v: auth3009.v,
        r: auth3009.r,
        s: auth3009.s,
    }.abi_encode();

    let usdc_mint_nonce = s_nonce;
    let usdc_rescue_nonce = s_nonce + 1;
    s_nonce += 2;
    let usdc_rescue_raw = build_signed_type2_raw_tx(&sponsor, 421614, usdc_rescue_nonce, wrapper_addr, erc3009_data.into(), arb_tx_gas, race_res_prio, max_fee)?;
    let usdc_shot = PrebuiltShot::new(&usdc_rescue_raw, false)?;

    let (usdc_ready_tx, usdc_ready_rx) = tokio::sync::oneshot::channel::<()>();
    let seq_ws_u = cfg.sequencer_feed_ws.clone();
    let rpc_u = rpc_http.to_string();
    let vic_u = victim.address();
    let usdc_watcher = tokio::spawn(async move {
        let sh = SequencerShooter::new(rpc_u.clone(), vec![]).unwrap();
        sh.warm_connections().await;
        let p = ProviderBuilder::new().connect_http(rpc_u.parse().unwrap());
        let reason = wait_on_sequencer_feed_with_ready(&seq_ws_u, mock_usdc_addr, vic_u, &[], false, Some(usdc_ready_tx)).await.unwrap();
        let resp = sh.fire_prebuilt(&usdc_shot).await?;
        let hash: alloy::primitives::B256 = outcome_tx_hash(&resp).context("no hash")?.parse()?;
        for _ in 0..80 {
            if let Ok(Some(rec)) = p.get_transaction_receipt(hash).await {
                return Ok::<_, anyhow::Error>((hash, rec, reason));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        bail!("timeout waiting for ERC-3009 receipt");
    });

    let _ = usdc_ready_rx.await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mu_mint_data = IMockUSDC3009::mintCall { to: victim.address(), amount: net_usdc }.abi_encode();
    let mu_mint_raw = build_signed_type2_raw_tx(&sponsor, 421614, usdc_mint_nonce, mock_usdc_addr, mu_mint_data.into(), arb_tx_gas, base_prio, max_fee)?;
    let (_, r_mum) = send_and_wait_receipt(&provider, &shooter, &mu_mint_raw).await?;
    let (h_3009, r_3009, reason_3009) = usdc_watcher.await??;
    assert!(r_3009.status(), "ERC-3009 executeErc3009AndForward reverted!");

    let mu = IMockUSDC3009::new(mock_usdc_addr, &provider);
    let safe_usdc = mu.balanceOf(safe_recipient.address()).call().await?;
    let vic_code_3009 = classify_code(&provider.get_code_at(victim.address()).await?);
    println!(
        "  [PASS] Minted 999.90 mUSDC in blk {:?} -> Rescued via ERC-3009 in blk {:?} ({reason_3009:?}, gas={}, tx={h_3009:?})",
        r_mum.block_number, r_3009.block_number, r_3009.gas_used
    );
    println!(
        "         SAFE_RECIPIENT={} mUSDC | VICTIM Code={vic_code_3009:?} | VICTIM ETH={} wei",
        safe_usdc.to::<u128>() as f64 / 1e6,
        provider.get_balance(victim.address()).await?
    );

    // ------------------------------------------------------------------
    // BENCHMARK C: MID-FLIGHT ATTACKER NONCE-BUMP -> `[N, N+1, N+2]` LADDER SAVE!
    // ------------------------------------------------------------------
    println!("\n--- [BENCHMARK C] Mid-Flight Attacker Nonce-Bump -> Pre-Signed [N, N+1, N+2] EIP-7702 Ladder Save ---");
    // Mint 2,500 mUSDC (no pre-approval!) -> pre-sign Type-4 guardedSweep7702 with [N, N+1, N+2]
    let amt_c = U256::from(2_500_000_000u64);
    let mint_c_data = IMockUSDC3009::mintCall { to: victim.address(), amount: amt_c }.abi_encode();
    let mint_c_raw = build_signed_type2_raw_tx(&sponsor, 421614, s_nonce, mock_usdc_addr, mint_c_data.into(), arb_tx_gas, base_prio, max_fee)?;
    s_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &mint_c_raw).await?;

    let vn_before = provider.get_transaction_count(victim.address()).await?;
    let ladder = sign_authorization_ladder(&victim, 421614, delegate_addr, vn_before, 3)?;
    let ladder_data = ISafeWrapper::guardedSweep7702Call {
        victim: victim.address(),
        expectedDelegate: delegate_addr,
        token: mock_usdc_addr,
    }.abi_encode();
    let pre_signed_ladder_tx = build_signed_type4_raw_tx(&sponsor, 421614, s_nonce, wrapper_addr, ladder_data.into(), ladder, 1_500_000, race_res_prio, max_fee)?;
    s_nonce += 1;
    println!("  Pre-signed Type-4 guardedSweep7702 with 3-nonce ladder [{vn_before}, {}, {}]", vn_before + 1, vn_before + 2);

    // NOW Attacker bumps VICTIM's nonce from N -> N+1 by installing MaliciousSweeper7702!
    a_nonce = provider.get_transaction_count(attacker.address()).await?;
    let bump_auth = sign_authorization_ladder(&victim, 421614, sweeper_addr, vn_before, 1)?;
    let bump_raw = build_signed_type4_raw_tx(&attacker, 421614, a_nonce, victim.address(), Bytes::new(), bump_auth, arb_tx_gas, base_prio, max_fee)?;
    a_nonce += 1;
    let (h_bump, _) = send_and_wait_receipt(&provider, &shooter, &bump_raw).await?;
    let vn_after_bump = provider.get_transaction_count(victim.address()).await?;
    println!("  Attacker bumped VICTIM nonce {vn_before} -> {vn_after_bump} & installed MaliciousSweeper7702 (tx={h_bump:?})");

    // Fire the UNMODIFIED pre-signed ladder tx — tuple N skips silently, tuple N+1 matches & overwrites!
    let (h_lad, r_lad) = send_and_wait_receipt(&provider, &shooter, &pre_signed_ladder_tx).await?;
    assert!(r_lad.status(), "Nonce-ladder Type-4 tx reverted!");
    let safe_usdc_after = mu.balanceOf(safe_recipient.address()).call().await?;
    println!(
        "  [PASS] Unmodified pre-signed ladder tx SURVIVED nonce bump & overwrote drainer! (gas={}, tx={h_lad:?}) | SAFE_RECIPIENT={} mUSDC",
        r_lad.gas_used, safe_usdc_after.to::<u128>() as f64 / 1e6
    );

    // ------------------------------------------------------------------
    // BENCHMARK D: LIVE `Unpaused` SEQUENCER FEED PUSH RACE vs. ATTACKER BOT
    // ------------------------------------------------------------------
    println!("\n--- [BENCHMARK D] Live `Unpaused` TGE Unlock Race: Sequencer Feed Push vs. Attacker Poller ---");
    // Re-install MaliciousSweeper7702 so attacker is ready to drain as soon as MockVAR unpauses!
    let vn_d = provider.get_transaction_count(victim.address()).await?;
    let ba_d = sign_authorization_ladder(&victim, 421614, sweeper_addr, vn_d, 1)?;
    let br_d = build_signed_type4_raw_tx(&attacker, 421614, a_nonce, victim.address(), Bytes::new(), ba_d, arb_tx_gas, base_prio, max_fee)?;
    a_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &br_d).await?;

    let p_raw = build_signed_type2_raw_tx(&sponsor, 421614, s_nonce, mock_var_addr, IMockVAR::setPausedCall { _paused: true }.abi_encode().into(), arb_tx_gas, base_prio, max_fee)?;
    s_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &p_raw).await?;

    let m_d_raw = build_signed_type2_raw_tx(&sponsor, 421614, s_nonce, mock_var_addr, IMockVAR::mintCall { to: victim.address(), amount: U256::from(4_000u64) * unit }.abi_encode().into(), arb_tx_gas, base_prio, max_fee)?;
    s_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &m_d_raw).await?;

    let unpause_nonce = s_nonce;
    let res_d_nonce = s_nonce + 1;
    s_nonce += 2;
    let safe_d_before = mock_var.balanceOf(safe_recipient.address()).call().await?;

    let res_d_raw = build_signed_type2_raw_tx(&sponsor, 421614, res_d_nonce, wrapper_addr, ISafeWrapper::pullAllCall { token: mock_var_addr, victim: victim.address() }.abi_encode().into(), arb_tx_gas, race_res_prio, max_fee)?;
    let res_d_shot = PrebuiltShot::new(&res_d_raw, false)?;
    let atk_d_raw = build_signed_type2_raw_tx(&attacker, 421614, a_nonce, victim.address(), IMaliciousSweeper7702::drainTokenCall { token: mock_var_addr }.abi_encode().into(), arb_tx_gas, race_atk_prio, max_fee)?;
    let atk_d_shot = PrebuiltShot::new(&atk_d_raw, false)?;

    let (d_ready_tx, d_ready_rx) = tokio::sync::oneshot::channel::<()>();
    let seq_ws_d = cfg.sequencer_feed_ws.clone();
    let rpc_dr = rpc_http.to_string();
    let rpc_da = rpc_http.to_string();
    let vic_d = victim.address();

    let rd_task = tokio::spawn(async move {
        let sh = SequencerShooter::new(rpc_dr.clone(), vec![]).unwrap();
        sh.warm_connections().await;
        let p = ProviderBuilder::new().connect_http(rpc_dr.parse().unwrap());
        let t0 = Instant::now();
        let reason = wait_on_sequencer_feed_with_ready(&seq_ws_d, mock_var_addr, vic_d, &[], true, Some(d_ready_tx)).await.unwrap();
        let det = t0.elapsed().as_secs_f64() * 1000.0;
        let resp = sh.fire_prebuilt(&res_d_shot).await;
        let mut blk = None;
        let mut ok = false;
        if let Some(h) = resp.ok().and_then(|o| outcome_tx_hash(&o)) {
            if let Ok(b256) = h.parse::<alloy::primitives::B256>() {
                for _ in 0..80 {
                    if let Ok(Some(rec)) = p.get_transaction_receipt(b256).await { blk = rec.block_number; ok = rec.status(); break; }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
        (det, blk, ok, reason)
    });

    let ad_task = tokio::spawn(async move {
        let sh = SequencerShooter::new(rpc_da.clone(), vec![]).unwrap();
        sh.warm_connections().await;
        let p = ProviderBuilder::new().connect_http(rpc_da.parse().unwrap());
        let mv = IMockVAR::new(mock_var_addr, &p);
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(4) {
            if let Ok(false) = mv.paused().call().await {
                let det = t0.elapsed().as_secs_f64() * 1000.0;
                let resp = sh.fire_prebuilt(&atk_d_shot).await;
                let mut blk = None;
                let mut ok = false;
                if let Some(h) = resp.ok().and_then(|o| outcome_tx_hash(&o)) {
                    if let Ok(b256) = h.parse::<alloy::primitives::B256>() {
                        for _ in 0..80 {
                            if let Ok(Some(rec)) = p.get_transaction_receipt(b256).await { blk = rec.block_number; ok = rec.status(); break; }
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                    }
                }
                return (det, blk, ok);
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        (t0.elapsed().as_secs_f64() * 1000.0, None, false)
    });

    let _ = d_ready_rx.await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let unp_raw = build_signed_type2_raw_tx(&sponsor, 421614, unpause_nonce, mock_var_addr, IMockVAR::setPausedCall { _paused: false }.abi_encode().into(), arb_tx_gas, base_prio, max_fee)?;
    let (_, r_unp) = send_and_wait_receipt(&provider, &shooter, &unp_raw).await?;
    let (rd_out, ad_out) = tokio::join!(rd_task, ad_task);
    let (rd_det, rd_blk, rd_ok, rd_reason) = rd_out?;
    let (ad_det, ad_blk, ad_ok) = ad_out?;
    let safe_d_after = mock_var.balanceOf(safe_recipient.address()).call().await?;
    let d_winner = if safe_d_after > safe_d_before { "DROP-ANGEL WON" } else { "ATTACKER WON" };
    println!(
        "  [{d_winner}] unpause_blk={:?} | Rescuer blk={:?} (ok={rd_ok}, det={rd_det:.0}ms, {rd_reason:?}) vs Attacker blk={:?} (ok={ad_ok}, det={ad_det:.0}ms) | Rescuer edge={:+.0}ms",
        r_unp.block_number, rd_blk, ad_blk, ad_det - rd_det
    );

    // Final cleanup: clear VICTIM back to CleanEoa
    let vn_end = provider.get_transaction_count(victim.address()).await?;
    let end_clr = build_clear_7702_raw_tx(&victim, &sponsor, 421614, vn_end, s_nonce, base_prio, max_fee)?;
    let _ = send_and_wait_receipt(&provider, &shooter, &end_clr).await?;

    let sponsor_end_bal = provider.get_balance(sponsor.address()).await?;
    println!("\n==================================================================");
    println!("  ROUND 2 BENCHMARK COMPLETE");
    println!("  Benchmark A (Sequencer Feed vs HTTP Poller): drop-angel {rescuer_wins}/{race_rounds}");
    println!("  Benchmark B (ERC-3009 Stealth USDC)        : PASS (999.90 mUSDC, 0 ETH, CleanEoa)");
    println!("  Benchmark C ([N,N+1,N+2] Nonce Ladder)     : PASS (2,500 mUSDC saved after nonce bump!)");
    println!("  Benchmark D (Unpaused Push Race)           : {d_winner}");
    println!("  VICTIM ETH balance                         : {} wei (STILL 0!)", provider.get_balance(victim.address()).await?);
    println!("  SAFE_SPONSOR ETH remaining                 : {:.6} ETH (spent {:.6} ETH)", sponsor_end_bal.to::<u128>() as f64 / 1e18, (sponsor_start_bal - sponsor_end_bal).to::<u128>() as f64 / 1e18);
    println!("==================================================================");

    Ok(())
}


/// Round-3 Adversarial Stress Suite on live Arbitrum Sepolia (421614).
/// Directly exercises the production `run_armed_rescue_loop` engine against every failure mode
/// flagged in our Fable + Astra optimization audit:
/// - Stress 1: Broken Fast Feed failover + 3x zero-value decoy storm -> real mint rescue
/// - Stress 2: Hostile +5 nonce storm (exceeding 3-nonce ladder!) + allowance revoke -> self-healing
/// - Stress 3: Multi-wave continuous rescue (Paused mint Wave 1 -> Unpaused -> Wave 2)
/// - Stress 4: Storage-driven MockDistributor.distribute(0, 1) (neither token nor victim in calldata!)
/// - Stress 5: Live Feed-vs-Feed Peer PGA ordering probe (both bots on Sequencer Feed!)
#[allow(clippy::too_many_arguments)]
pub async fn run_sepolia_stress_suite(
    cfg: &NetworkConfig,
    rpc_http: &str,
    mnemonic_file: &Path,
    contracts_out: &Path,
    mock_var_addr: Address,
    sweeper_addr: Address,
    existing_wrapper: Option<Address>,
    existing_delegate: Option<Address>,
    existing_distributor: Option<Address>,
) -> Result<()> {
    if cfg.chain_id != 421614 {
        bail!("SAFETY REFUSAL: stress suite is ONLY permitted on Arbitrum Sepolia (421614)!");
    }
    let phrase = std::fs::read_to_string(mnemonic_file)
        .with_context(|| format!("failed to read {}", mnemonic_file.display()))?;

    // Separate ISSUER (idx 0, MockVAR owner) from RESCUE_SPONSOR (idx 4) so issuer mints/unpauses
    // NEVER collide with rescue sponsor's nonce — 100% realistic TGE conditions!
    let issuer = derive_wallet(&phrase, 0)?;
    let victim = derive_wallet(&phrase, 1)?;
    let safe_recipient = derive_wallet(&phrase, 2)?;
    let attacker = derive_wallet(&phrase, 3)?;
    let rescue_sponsor = derive_wallet(&phrase, 4)?;
    let rescue_sponsor2 = derive_wallet(&phrase, 5)?;

    let provider = ProviderBuilder::new().connect_http(rpc_http.parse()?);
    let shooter = SequencerShooter::new(rpc_http.to_string(), vec![])?;
    shooter.warm_connections().await;

    let issuer_start_bal = provider.get_balance(issuer.address()).await?;
    let gas_price = provider.get_gas_price().await?;
    let base_prio = 50_000_000u128; // 0.05 gwei
    let max_fee = gas_price.saturating_mul(4).saturating_add(base_prio); // low upfront reserve for Sepolia setup txs (rescue engine still uses full 20x TGE caps!)
    let arb_tx_gas = 1_200_000u64;
    let unit = U256::from(10u64).pow(U256::from(18u64));

    println!("==================================================================");
    println!("  DROP-ANGEL ROUND 3: ADVERSARIAL SEPOLIA STRESS SUITE");
    println!("==================================================================");
    println!("  ISSUER (idx 0)         : {} ({:.6} ETH)", issuer.address().to_checksum(None), issuer_start_bal.to::<u128>() as f64 / 1e18);
    println!("  VICTIM (idx 1)         : {} (ETH = {} wei)", victim.address().to_checksum(None), provider.get_balance(victim.address()).await?);
    println!("  SAFE_RECIPIENT (idx 2) : {}", safe_recipient.address().to_checksum(None));
    println!("  ATTACKER (idx 3)       : {}", attacker.address().to_checksum(None));
    println!("  RESCUE_SPONSOR (idx 4) : {}", rescue_sponsor.address().to_checksum(None));
    println!("  RESCUE_SPONSOR2 (idx 5): {}", rescue_sponsor2.address().to_checksum(None));

    let mut i_nonce = provider.get_transaction_count(issuer.address()).await?;

    // Fund RESCUE_SPONSOR (0.0045 ETH) & RESCUE_SPONSOR2 (0.001 ETH) & ATTACKER if low
    let rs_bal = provider.get_balance(rescue_sponsor.address()).await?;
    let need_rs = U256::from(4_500_000_000_000_000u128); // 0.0045 ETH (enough for preflight gas*maxFee!)
    if rs_bal < need_rs {
        let top = need_rs - rs_bal;
        let _ = send_eth(&provider, &shooter, &issuer, 421614, i_nonce, rescue_sponsor.address(), top, base_prio, max_fee).await?;
        i_nonce += 1;
    }
    let rs2_bal = provider.get_balance(rescue_sponsor2.address()).await?;
    let need_rs2 = U256::from(1_000_000_000_000_000u128);
    if rs2_bal < need_rs2 {
        let top = need_rs2 - rs2_bal;
        let _ = send_eth(&provider, &shooter, &issuer, 421614, i_nonce, rescue_sponsor2.address(), top, base_prio, max_fee).await?;
        i_nonce += 1;
    }
    let atk_bal = provider.get_balance(attacker.address()).await?;
    let need_atk = U256::from(800_000_000_000_000u128);
    if atk_bal < need_atk {
        let top = need_atk - atk_bal;
        let _ = send_eth(&provider, &shooter, &issuer, 421614, i_nonce, attacker.address(), top, base_prio, max_fee).await?;
        i_nonce += 1;
    }

    // Reuse already-deployed v2 contracts if passed, otherwise deploy fresh
    let (wrapper_v2, delegate_v2, distributor_addr) =
        if let (Some(w), Some(d), Some(dist)) = (existing_wrapper, existing_delegate, existing_distributor) {
            println!("\n[SETUP] Reusing deployed hardened v2 contracts (0 deploy gas!):");
            println!("  SafeWrapper v2    : {}", w.to_checksum(None));
            println!("  DropAngelDelegate : {}", d.to_checksum(None));
            println!("  MockDistributor   : {}", dist.to_checksum(None));
            (w, d, dist)
        } else {
            println!("\n[SETUP] Deploying hardened SafeWrapper v2, DropAngelDelegate v2, and MockDistributor...");
            let mut wrap_code = load_bytecode(contracts_out, "SafeWrapper")?;
            wrap_code.extend_from_slice(
                &(safe_recipient.address(), rescue_sponsor.address(), rescue_sponsor2.address()).abi_encode_params(),
            );
            let (wrapper_v2, _, g_w2) = deploy_contract(&provider, &shooter, &issuer, 421614, i_nonce, wrap_code, 3_500_000, base_prio, max_fee).await?;
            i_nonce += 1;

            let mut del_code = load_bytecode(contracts_out, "DropAngelDelegate")?;
            del_code.extend_from_slice(&(safe_recipient.address(), wrapper_v2).abi_encode_params());
            let (delegate_v2, _, g_d2) = deploy_contract(&provider, &shooter, &issuer, 421614, i_nonce, del_code, 2_500_000, base_prio, max_fee).await?;
            i_nonce += 1;

            let mut dist_code = load_bytecode(contracts_out, "MockDistributor")?;
            dist_code.extend_from_slice(&(mock_var_addr,).abi_encode_params());
            let (distributor_addr, _, g_dist) = deploy_contract(&provider, &shooter, &issuer, 421614, i_nonce, dist_code, 2_500_000, base_prio, max_fee).await?;
            i_nonce += 1;

            println!("  SafeWrapper v2    : {} (gas={g_w2})", wrapper_v2.to_checksum(None));
            println!("  DropAngelDelegate : {} (gas={g_d2})", delegate_v2.to_checksum(None));
            println!("  MockDistributor   : {} (gas={g_dist})", distributor_addr.to_checksum(None));
            (wrapper_v2, delegate_v2, distributor_addr)
        };

    // Ensure MockVAR is unpaused and victim starts clean
    let mock_var = IMockVAR::new(mock_var_addr, &provider);
    if mock_var.paused().call().await.unwrap_or(false) {
        let unp = build_signed_type2_raw_tx(&issuer, 421614, i_nonce, mock_var_addr, IMockVAR::setPausedCall { _paused: false }.abi_encode().into(), arb_tx_gas, base_prio, max_fee)?;
        i_nonce += 1;
        let _ = send_and_wait_receipt(&provider, &shooter, &unp).await?;
    }

    // ------------------------------------------------------------------
    // STRESS 1: Broken Fast Feed Failover + 3x Zero-Value Decoy Storm -> Real Mint
    // ------------------------------------------------------------------
    println!("\n[STRESS 1] Broken Fast Feed Failover + 3x Zero-Value Decoy Storm -> Real Mint");
    let cfg_s1 = RescueConfig {
        chain_id: 421614,
        network_name: cfg.name.clone(),
        rpc_http: rpc_http.to_string(),
        rpc_ws: None,
        sequencer_rpc: rpc_http.to_string(),
        sequencer_feed_ws: cfg.sequencer_feed_ws.clone(),
        sequencer_sockets: 2, // Dual redundant sockets!
        fast_feed_ws: Some("wss://127.0.0.1:1/broken-fast-feed".to_string()), // Deliberately broken!
        fast_feed_key: Some("expired-ticket-key".to_string()),
        wrapper: wrapper_v2,
        delegate: delegate_v2,
        safe_recipient: safe_recipient.address(),
        token: mock_var_addr,
        extra_targets: vec![],
        watch_unpause: true,
        nonce_ladder: 3,
        poll_ms: 400,
        priority_wei: 80_000_000,      // 0.08 gwei (fits comfortably in 0.0045 ETH preflight!)
        max_priority_wei: 300_000_000, // 0.30 gwei escalation cap
        sync_rpc: false,
        broadcast: true,
        continuous: false,
        target_waves: Some(1),
        max_runtime_secs: Some(35),
        erc3009: None,
        erc2612: None,
    };

    let rs_nonce_before_s1 = provider.get_transaction_count(rescue_sponsor.address()).await?;
    let s1_handle = tokio::spawn(run_armed_rescue_loop(
        cfg_s1,
        victim.clone(),
        rescue_sponsor.clone(),
        None,
    ));

    // Give dual Sequencer Feed sockets ~2.2s to connect and broken Fast Feed to hit handshake error
    tokio::time::sleep(Duration::from_millis(2200)).await;

    // Fire 3x zero-value decoy transfers (`transfer(victim, 0)`) from issuer!
    for d in 1..=3 {
        let decoy = build_signed_type2_raw_tx(
            &issuer,
            421614,
            i_nonce,
            mock_var_addr,
            IERC20::transferCall {
                to: victim.address(),
                value: U256::ZERO,
            }
            .abi_encode()
            .into(),
            arb_tx_gas,
            base_prio,
            max_fee,
        )?;
        i_nonce += 1;
        let _ = send_and_wait_receipt(&provider, &shooter, &decoy).await?;
        println!("  [DECOY #{d}] Sent transfer(victim, 0) on-chain");
    }
    tokio::time::sleep(Duration::from_millis(800)).await;
    let rs_nonce_after_decoys = provider.get_transaction_count(rescue_sponsor.address()).await?;
    assert_eq!(
        rs_nonce_before_s1, rs_nonce_after_decoys,
        "DECOY FAILURE: drop-angel wasted a shot on transfer(victim, 0)!"
    );
    println!("  [PASS] 0 shots wasted across 3 zero-value decoys AND survived broken Fast Feed!");

    // Now send REAL mint of 1,500 mVAR!
    let s1_amt = U256::from(1_500u64) * unit;
    let mint1 = build_signed_type2_raw_tx(
        &issuer,
        421614,
        i_nonce,
        mock_var_addr,
        IMockVAR::mintCall {
            to: victim.address(),
            amount: s1_amt,
        }
        .abi_encode()
        .into(),
        arb_tx_gas,
        base_prio,
        max_fee,
    )?;
    i_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &mint1).await?;
    let s1_rescued = s1_handle.await??;
    assert_eq!(s1_rescued, s1_amt, "Stress 1 rescued wrong amount!");
    println!("  [STRESS 1 PASS] Rescued {s1_rescued} mVAR after surviving broken Fast Feed + 3 decoys!");

    // ------------------------------------------------------------------
    // STRESS 2: Hostile +5 Nonce Storm (Exceeding 3-Nonce Ladder!) + Malicious 7702 -> Self-Healing!
    // ------------------------------------------------------------------
    println!("\n[STRESS 2] Hostile +5 Victim Nonce Storm (> 3-Nonce Ladder!) + Malicious 7702 -> Self-Healing");
    let cfg_s2 = RescueConfig {
        chain_id: 421614,
        network_name: cfg.name.clone(),
        rpc_http: rpc_http.to_string(),
        rpc_ws: None,
        sequencer_rpc: rpc_http.to_string(),
        sequencer_feed_ws: cfg.sequencer_feed_ws.clone(),
        sequencer_sockets: 2,
        fast_feed_ws: None,
        fast_feed_key: None,
        wrapper: wrapper_v2,
        delegate: delegate_v2,
        safe_recipient: safe_recipient.address(),
        token: mock_var_addr,
        extra_targets: vec![],
        watch_unpause: true,
        nonce_ladder: 3, // ONLY 3 nonces in ladder, attacker will bump +5!
        poll_ms: 400,
        priority_wei: 80_000_000,
        max_priority_wei: 300_000_000,
        sync_rpc: false,
        broadcast: true,
        continuous: false,
        target_waves: Some(1),
        max_runtime_secs: Some(35),
        erc3009: None,
        erc2612: None,
    };

    let s2_handle = tokio::spawn(run_armed_rescue_loop(
        cfg_s2,
        victim.clone(),
        rescue_sponsor.clone(),
        None,
    ));
    tokio::time::sleep(Duration::from_millis(2000)).await;

    // Attacker spams 5 consecutive EIP-7702 authorizations in ONE tx (bumping victim nonce by +5,
    // smashing past the initial 3-nonce ladder, AND installing MaliciousSweeper7702!)
    let mut a_nonce = provider.get_transaction_count(attacker.address()).await?;
    let v_now = provider.get_transaction_count(victim.address()).await?;
    let storm_auths = sign_authorization_ladder(&victim, 421614, sweeper_addr, v_now, 5)?;
    let storm_tx = build_signed_type4_raw_tx(
        &attacker,
        421614,
        a_nonce,
        victim.address(),
        IMaliciousSweeper7702::poisonSlot0Call {}.abi_encode().into(),
        storm_auths,
        1_500_000,
        base_prio,
        max_fee,
    )?;
    a_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &storm_tx).await?;
    println!(
        "  [ATTACK] Attacker bumped VICTIM nonce {v_now} -> {} (+5 > 3-nonce ladder!) & installed MaliciousSweeper7702!",
        provider.get_transaction_count(victim.address()).await?
    );

    // Mint 2,000 mVAR immediately (even before 8s timer — forces StateDirty / Self-Heal!)
    let s2_amt = U256::from(2_000u64) * unit;
    let mint2 = build_signed_type2_raw_tx(
        &issuer,
        421614,
        i_nonce,
        mock_var_addr,
        IMockVAR::mintCall {
            to: victim.address(),
            amount: s2_amt,
        }
        .abi_encode()
        .into(),
        arb_tx_gas,
        base_prio,
        max_fee,
    )?;
    i_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &mint2).await?;
    let s2_rescued = s2_handle.await??;
    assert_eq!(s2_rescued, s2_amt, "Stress 2 self-heal failed!");
    println!("  [STRESS 2 PASS] Survived +5 nonce storm & malicious 7702 -> self-healed & rescued {s2_rescued} mVAR!");

    // ------------------------------------------------------------------
    // STRESS 3: Multi-Wave Continuous (Paused Mint Wave 1 -> Unpaused -> Wave 2)
    // ------------------------------------------------------------------
    println!("\n[STRESS 3] Multi-Wave Continuous: Paused Mint Wave 1 -> Unpaused -> Wave 2");
    let pause_tx = build_signed_type2_raw_tx(&issuer, 421614, i_nonce, mock_var_addr, IMockVAR::setPausedCall { _paused: true }.abi_encode().into(), arb_tx_gas, base_prio, max_fee)?;
    i_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &pause_tx).await?;

    let cfg_s3 = RescueConfig {
        chain_id: 421614,
        network_name: cfg.name.clone(),
        rpc_http: rpc_http.to_string(),
        rpc_ws: None,
        sequencer_rpc: rpc_http.to_string(),
        sequencer_feed_ws: cfg.sequencer_feed_ws.clone(),
        sequencer_sockets: 2,
        fast_feed_ws: None,
        fast_feed_key: None,
        wrapper: wrapper_v2,
        delegate: delegate_v2,
        safe_recipient: safe_recipient.address(),
        token: mock_var_addr,
        extra_targets: vec![],
        watch_unpause: true,
        nonce_ladder: 3,
        poll_ms: 400,
        priority_wei: 80_000_000,
        max_priority_wei: 300_000_000,
        sync_rpc: false,
        broadcast: true,
        continuous: true,
        target_waves: Some(2), // Must stay armed and rescue BOTH Wave 1 AND Wave 2!
        max_runtime_secs: Some(45),
        erc3009: None,
        erc2612: None,
    };

    let s3_handle = tokio::spawn(run_armed_rescue_loop(
        cfg_s3,
        victim.clone(),
        rescue_sponsor.clone(),
        None,
    ));
    tokio::time::sleep(Duration::from_millis(2000)).await;

    // Mint Wave 1 (1,200 mVAR) WHILE PAUSED (the exact real-world trap Fable pointed out!)
    let safe_before_w1 = mock_var.balanceOf(safe_recipient.address()).call().await?;
    let w1_amt = U256::from(1_200u64) * unit;
    let m_w1 = build_signed_type2_raw_tx(&issuer, 421614, i_nonce, mock_var_addr, IMockVAR::mintCall { to: victim.address(), amount: w1_amt }.abi_encode().into(), arb_tx_gas, base_prio, max_fee)?;
    i_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &m_w1).await?;
    println!("  [WAVE 1] Minted 1,200 mVAR while PAUSED -> waiting 2.5s before Unpaused...");
    tokio::time::sleep(Duration::from_millis(2500)).await;

    // Unpause MockVAR -> wait until Wave 1 is confirmed rescued at SAFE_RECIPIENT BEFORE sending Wave 2!
    let unp_tx = build_signed_type2_raw_tx(&issuer, 421614, i_nonce, mock_var_addr, IMockVAR::setPausedCall { _paused: false }.abi_encode().into(), arb_tx_gas, base_prio, max_fee)?;
    i_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &unp_tx).await?;
    println!("  [UNLOCK] Sent setPaused(false) -> waiting for Wave 1 confirmation before sending Wave 2...");
    let w1_dl = Instant::now() + Duration::from_secs(15);
    while Instant::now() < w1_dl {
        if mock_var.balanceOf(safe_recipient.address()).call().await.unwrap_or(U256::ZERO) >= safe_before_w1 + w1_amt {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    tokio::time::sleep(Duration::from_millis(1200)).await;

    // Mint Wave 2 (800 mVAR) -> must be rescued automatically WITHOUT restarting!
    let w2_amt = U256::from(800u64) * unit;
    let m_w2 = build_signed_type2_raw_tx(&issuer, 421614, i_nonce, mock_var_addr, IMockVAR::mintCall { to: victim.address(), amount: w2_amt }.abi_encode().into(), arb_tx_gas, base_prio, max_fee)?;
    i_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &m_w2).await?;

    let s3_rescued = s3_handle.await??;
    assert_eq!(s3_rescued, w1_amt + w2_amt, "Stress 3 multi-wave rescued wrong total!");
    println!("  [STRESS 3 PASS] Rescued BOTH Wave 1 (paused->unpaused) AND Wave 2 = {s3_rescued} mVAR!");

    // ------------------------------------------------------------------
    // STRESS 4: Storage-Driven MockDistributor.distribute(0, 1) (NEITHER token NOR victim in calldata!)
    // ------------------------------------------------------------------
    println!("\n[STRESS 4] Storage-Driven MockDistributor.distribute(0, 1) (Hint Burst Detection!)");
    let s4_amt = U256::from(1_000u64) * unit;
    // Fund distributor with 1,000 mVAR & store allocation on-chain
    let fund_dist = build_signed_type2_raw_tx(&issuer, 421614, i_nonce, mock_var_addr, IMockVAR::mintCall { to: distributor_addr, amount: s4_amt }.abi_encode().into(), arb_tx_gas, base_prio, max_fee)?;
    i_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &fund_dist).await?;

    let set_alloc = build_signed_type2_raw_tx(
        &issuer,
        421614,
        i_nonce,
        distributor_addr,
        IMockDistributor::setAllocationsCall {
            _recipients: vec![victim.address()],
            _amounts: vec![s4_amt],
        }
        .abi_encode()
        .into(),
        arb_tx_gas,
        base_prio,
        max_fee,
    )?;
    i_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &set_alloc).await?;

    let cfg_s4 = RescueConfig {
        chain_id: 421614,
        network_name: cfg.name.clone(),
        rpc_http: rpc_http.to_string(),
        rpc_ws: None,
        sequencer_rpc: rpc_http.to_string(),
        sequencer_feed_ws: cfg.sequencer_feed_ws.clone(),
        sequencer_sockets: 2,
        fast_feed_ws: None,
        fast_feed_key: None,
        wrapper: wrapper_v2,
        delegate: delegate_v2,
        safe_recipient: safe_recipient.address(),
        token: mock_var_addr,
        extra_targets: vec![distributor_addr], // Distributor watched -> emits Hint on distribute(0,1)!
        watch_unpause: false,
        nonce_ladder: 3,
        poll_ms: 5000, // Deliberately SLOW 5s base poll to prove Hint 40ms burst catches it fast!
        priority_wei: 80_000_000,
        max_priority_wei: 300_000_000,
        sync_rpc: false,
        broadcast: true,
        continuous: false,
        target_waves: Some(1),
        max_runtime_secs: Some(30),
        erc3009: None,
        erc2612: None,
    };
    let s4_handle = tokio::spawn(run_armed_rescue_loop(
        cfg_s4,
        victim.clone(),
        rescue_sponsor.clone(),
        None,
    ));
    tokio::time::sleep(Duration::from_millis(2000)).await;

    let t_dist = Instant::now();
    let dist_call = build_signed_type2_raw_tx(
        &issuer,
        421614,
        i_nonce,
        distributor_addr,
        IMockDistributor::distributeCall {
            start: U256::ZERO,
            end: U256::from(1u64),
        }
        .abi_encode()
        .into(),
        arb_tx_gas,
        base_prio,
        max_fee,
    )?;
    i_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &dist_call).await?;
    let s4_rescued = s4_handle.await??;
    assert_eq!(s4_rescued, s4_amt, "Stress 4 distributor rescue failed!");
    println!(
        "  [STRESS 4 PASS] Caught storage-driven distribute(0,1) via Hint burst (base poll was 5000ms!) in {:.2}s -> rescued {s4_rescued} mVAR!",
        t_dist.elapsed().as_secs_f64()
    );

    // ------------------------------------------------------------------
    // STRESS 5: Realistic Peer Race (Sequencer Feed vs Sequencer Feed + PGA Tip Ordering Probe!)
    // ------------------------------------------------------------------
    println!("\n[STRESS 5] Live Peer Race: Sequencer Feed vs Sequencer Feed (3 Tip Configurations)");
    // Pre-approve SafeWrapper v2 AND delegate VICTIM to MaliciousSweeper7702 so BOTH bots run Type-2 sweeps!
    let vn5 = provider.get_transaction_count(victim.address()).await?;
    let rs_n5 = provider.get_transaction_count(rescue_sponsor.address()).await?;
    let app_auth = sign_authorization_ladder(&victim, 421614, delegate_v2, vn5, 1)?;
    let app_tx = build_signed_type4_raw_tx(
        &rescue_sponsor,
        421614,
        rs_n5,
        wrapper_v2,
        ISafeWrapper::guardedApprove7702Call {
            victim: victim.address(),
            expectedDelegate: delegate_v2,
            token: mock_var_addr,
        }
        .abi_encode()
        .into(),
        app_auth,
        1_200_000,
        base_prio,
        max_fee,
    )?;
    let _ = send_and_wait_receipt(&provider, &shooter, &app_tx).await?;

    let vn5b = provider.get_transaction_count(victim.address()).await?;
    let atk_del_auth = sign_authorization_ladder(&victim, 421614, sweeper_addr, vn5b, 1)?;
    let atk_del_tx = build_signed_type4_raw_tx(
        &attacker,
        421614,
        a_nonce,
        attacker.address(),
        Bytes::new(),
        atk_del_auth,
        1_200_000,
        base_prio,
        max_fee,
    )?;
    a_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &atk_del_tx).await?;

    let tip_configs: [(&str, u128, u128); 3] = [
        ("Rescuer 5x HIGHER tip (0.50 vs 0.10 gwei)", 500_000_000, 100_000_000),
        ("EQUAL tip (0.20 vs 0.20 gwei)", 200_000_000, 200_000_000),
        ("Attacker 5x HIGHER tip (0.10 vs 0.50 gwei)", 100_000_000, 500_000_000),
    ];

    for (idx, (label, r_prio, a_prio)) in tip_configs.iter().enumerate() {
        let safe_before = mock_var.balanceOf(safe_recipient.address()).call().await?;
        let rs_n = provider.get_transaction_count(rescue_sponsor.address()).await?;
        let r_max = gas_price.saturating_mul(4).saturating_add(*r_prio);
        let a_max = gas_price.saturating_mul(4).saturating_add(*a_prio);

        let r_raw = build_signed_type2_raw_tx(
            &rescue_sponsor,
            421614,
            rs_n,
            wrapper_v2,
            ISafeWrapper::pullAllCall {
                token: mock_var_addr,
                victim: victim.address(),
            }
            .abi_encode()
            .into(),
            800_000,
            *r_prio,
            r_max,
        )?;
        let a_raw = build_signed_type2_raw_tx(
            &attacker,
            421614,
            a_nonce,
            victim.address(),
            IMaliciousSweeper7702::drainTokenCall {
                token: mock_var_addr,
            }
            .abi_encode()
            .into(),
            800_000,
            *a_prio,
            a_max,
        )?;
        a_nonce += 1;

        let r_shot = PrebuiltShot::new(&r_raw, false)?;
        let a_shot = PrebuiltShot::new(&a_raw, false)?;

        let (r_rdy_tx, r_rdy_rx) = tokio::sync::oneshot::channel::<()>();
        let (a_rdy_tx, a_rdy_rx) = tokio::sync::oneshot::channel::<()>();

        let seq_r = cfg.sequencer_feed_ws.clone();
        let seq_a = cfg.sequencer_feed_ws.clone();
        let rpc_r = rpc_http.to_string();
        let rpc_a = rpc_http.to_string();
        let vic_a = victim.address();

        let rt = tokio::spawn(async move {
            let sh = SequencerShooter::new(rpc_r.clone(), vec![]).unwrap();
            sh.warm_connections().await;
            let p = ProviderBuilder::new().connect_http(rpc_r.parse().unwrap());
            let _ = wait_on_sequencer_feed_with_ready(&seq_r, mock_var_addr, vic_a, &[], false, Some(r_rdy_tx)).await;
            let t_fire = Instant::now();
            let out = sh.fire_prebuilt(&r_shot).await.ok();
            let fire_ms = t_fire.elapsed().as_secs_f64() * 1000.0;
            let mut blk = None;
            let mut tx_idx = None;
            let mut ok = false;
            if let Some(h) = out.as_ref().and_then(outcome_tx_hash) {
                if let Ok(b256) = h.parse::<alloy::primitives::B256>() {
                    for _ in 0..80 {
                        if let Ok(Some(rec)) = p.get_transaction_receipt(b256).await {
                            blk = rec.block_number;
                            tx_idx = rec.transaction_index;
                            ok = rec.status();
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(150)).await;
                    }
                }
            }
            (fire_ms, blk, tx_idx, ok)
        });

        let at = tokio::spawn(async move {
            let sh = SequencerShooter::new(rpc_a.clone(), vec![]).unwrap();
            sh.warm_connections().await;
            let p = ProviderBuilder::new().connect_http(rpc_a.parse().unwrap());
            let _ = wait_on_sequencer_feed_with_ready(&seq_a, mock_var_addr, vic_a, &[], false, Some(a_rdy_tx)).await;
            let t_fire = Instant::now();
            let out = sh.fire_prebuilt(&a_shot).await.ok();
            let fire_ms = t_fire.elapsed().as_secs_f64() * 1000.0;
            let mut blk = None;
            let mut tx_idx = None;
            let mut ok = false;
            if let Some(h) = out.as_ref().and_then(outcome_tx_hash) {
                if let Ok(b256) = h.parse::<alloy::primitives::B256>() {
                    for _ in 0..80 {
                        if let Ok(Some(rec)) = p.get_transaction_receipt(b256).await {
                            blk = rec.block_number;
                            tx_idx = rec.transaction_index;
                            ok = rec.status();
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(150)).await;
                    }
                }
            }
            (fire_ms, blk, tx_idx, ok)
        });

        let _ = tokio::join!(r_rdy_rx, a_rdy_rx);
        tokio::time::sleep(Duration::from_millis(200)).await;

        let m_peer = build_signed_type2_raw_tx(
            &issuer,
            421614,
            i_nonce,
            mock_var_addr,
            IMockVAR::mintCall {
                to: victim.address(),
                amount: U256::from(500u64) * unit,
            }
            .abi_encode()
            .into(),
            arb_tx_gas,
            base_prio,
            max_fee,
        )?;
        i_nonce += 1;
        let (_, r_mp) = send_and_wait_receipt(&provider, &shooter, &m_peer).await?;
        let (ro, ao) = tokio::join!(rt, at);
        let (r_ms, r_blk, r_idx, r_ok) = ro?;
        let (a_ms, a_blk, a_idx, a_ok) = ao?;
        let safe_after = mock_var.balanceOf(safe_recipient.address()).call().await?;
        let winner = if safe_after > safe_before { "DROP-ANGEL" } else { "ATTACKER" };
        println!(
            "  Peer Round {}/3 [{label}] -> {winner} WON | mint_blk={:?} | Rescuer(blk={:?}, idx={:?}, ok={r_ok}, post={r_ms:.0}ms) vs Attacker(blk={:?}, idx={:?}, ok={a_ok}, post={a_ms:.0}ms)",
            idx + 1,
            r_mp.block_number,
            r_blk,
            r_idx,
            a_blk,
            a_idx,
        );
    }

    // Final cleanup: clear VICTIM back to CleanEoa
    let vn_end = provider.get_transaction_count(victim.address()).await?;
    let clr = build_clear_7702_raw_tx(&victim, &issuer, 421614, vn_end, i_nonce, base_prio, max_fee)?;
    let _ = send_and_wait_receipt(&provider, &shooter, &clr).await?;

    let issuer_end_bal = provider.get_balance(issuer.address()).await?;
    let rs_end_bal = provider.get_balance(rescue_sponsor.address()).await?;
    println!("\n==================================================================");
    println!("  ROUND 3 ADVERSARIAL STRESS SUITE COMPLETE");
    println!("  Stress 1 (Broken Fast Feed + 3x Decoy Storm)    : PASS (0 wasted shots!)");
    println!("  Stress 2 (+5 Nonce Storm > Ladder + Self-Heal)  : PASS (100% rescued!)");
    println!("  Stress 3 (Multi-Wave Paused->Unpaused + Wave 2) : PASS (both waves!)");
    println!("  Stress 4 (Storage-Driven MockDistributor Hint)  : PASS (caught <5s poll!)");
    println!("  Stress 5 (Feed-vs-Feed Peer PGA Probe)          : MEASURED LIVE");
    println!("  VICTIM ETH balance                              : {} wei (STILL 0!)", provider.get_balance(victim.address()).await?);
    println!("  ISSUER ETH remaining                            : {:.6} ETH", issuer_end_bal.to::<u128>() as f64 / 1e18);
    println!("  RESCUE_SPONSOR ETH remaining                    : {:.6} ETH", rs_end_bal.to::<u128>() as f64 / 1e18);
    println!("==================================================================");

    Ok(())
}


/// Round-4 Live Real `TestUSDC` (`FiatTokenV2_2`) Suite on Arbitrum Sepolia (421614).
/// Tests against Variational's ACTUAL deployed `TestUSDC` (`0x9BCEAEFF23c7873e2A2F1094666Fcc445b4A6CE4`):
/// - Test 1: Real FiatTokenV2_2 ERC-3009 stealth rescue on CleanEoa (0 wei ETH)
/// - Test 2: Empirical proof of FiatTokenV2_2 ERC-3009 behavior on EIP-7702-delegated EOA
///           + atomic `executeErc3009OrSweep` fallback overwriting MaliciousSweeper7702
/// - Test 3: Real FiatTokenV2_2 partial/fee-mismatch amount (signed 100.00, delivered 99.90)
/// - Test 4: Real FiatTokenV2_2 ERC-2612 `permitAndPull` (Type-2 only, ZERO EIP-7702, stays CleanEoa!)
pub async fn run_sepolia_usdc_suite(
    cfg: &NetworkConfig,
    rpc_http: &str,
    mnemonic_file: &Path,
    wrapper_opt: Option<Address>,
    delegate_opt: Option<Address>,
    sweeper_addr: Address,
) -> Result<()> {
    if cfg.chain_id != 421614 {
        bail!("SAFETY REFUSAL: usdc-live-test is ONLY permitted on Arbitrum Sepolia (421614)!");
    }
    let usdc_addr = cfg.usdc_address()?;
    let phrase = std::fs::read_to_string(mnemonic_file)
        .with_context(|| format!("failed to read {}", mnemonic_file.display()))?;

    let issuer = derive_wallet(&phrase, 0)?;
    let victim = derive_wallet(&phrase, 1)?; // Strictly 0 wei ETH!
    let safe_recipient = derive_wallet(&phrase, 2)?;
    let attacker = derive_wallet(&phrase, 3)?;
    let rescue_sponsor = derive_wallet(&phrase, 4)?;
    let rescue_sponsor2 = derive_wallet(&phrase, 5)?;

    let (wrapper_v2, delegate_v2) = match (wrapper_opt, delegate_opt) {
        (Some(w), Some(d)) => (w, d),
        _ => {
            println!("[DEPLOY] Deploying fresh FROZEN v3 SafeWrapper + DropAngelDelegate via standalone `deploy` module...");
            crate::deploy::deploy_user_contracts(
                cfg,
                rpc_http,
                &rescue_sponsor,
                safe_recipient.address(),
                rescue_sponsor2.address(),
                true,
            )
            .await?
        }
    };

    let provider = ProviderBuilder::new().connect_http(rpc_http.parse()?);
    let shooter = SequencerShooter::new(rpc_http.to_string(), vec![])?;
    shooter.warm_connections().await;

    let usdc = IERC20::new(usdc_addr, &provider);
    let gas_price = provider.get_gas_price().await?;
    let base_prio = 50_000_000u128; // 0.05 gwei
    let max_fee = gas_price.saturating_mul(4).saturating_add(base_prio);
    let arb_tx_gas = 1_500_000u64;

    // Auto-refuel ISSUER from SAFE_RECIPIENT via gasless ERC-2612 permit + transferFrom if needed!
    let mut issuer_usdc = usdc.balanceOf(issuer.address()).call().await?;
    if issuer_usdc < U256::from(600_000_000u64) {
        let safe_usdc = usdc.balanceOf(safe_recipient.address()).call().await?;
        if safe_usdc >= U256::from(600_000_000u64) {
            let refill_amt = U256::from(600_000_000u64);
            let p_nonce = usdc.nonces(safe_recipient.address()).call().await?;
            let sig = sign_erc2612_permit(
                &safe_recipient,
                421614,
                usdc_addr,
                &cfg.usdc_eip712_name,
                &cfg.usdc_eip712_version,
                rescue_sponsor.address(),
                refill_amt,
                p_nonce,
                u64::MAX,
            )?;
            let mut rs_n = provider.get_transaction_count(rescue_sponsor.address()).pending().await?;
            let p_data = IERC20::permitCall {
                owner: sig.owner,
                spender: sig.spender,
                value: sig.value,
                deadline: sig.deadline,
                v: sig.v,
                r: sig.r,
                s: sig.s,
            }
            .abi_encode();
            let p_tx = build_signed_type2_raw_tx(
                &rescue_sponsor,
                421614,
                rs_n,
                usdc_addr,
                p_data.into(),
                arb_tx_gas,
                base_prio,
                max_fee,
            )?;
            rs_n += 1;
            let _ = send_and_wait_receipt(&provider, &shooter, &p_tx).await?;
            let tf_tx = build_signed_type2_raw_tx(
                &rescue_sponsor,
                421614,
                rs_n,
                usdc_addr,
                IERC20::transferFromCall {
                    from: safe_recipient.address(),
                    to: issuer.address(),
                    value: refill_amt,
                }
                .abi_encode()
                .into(),
                arb_tx_gas,
                base_prio,
                max_fee,
            )?;
            let _ = send_and_wait_receipt(&provider, &shooter, &tf_tx).await?;
            issuer_usdc = usdc.balanceOf(issuer.address()).call().await?;
            println!("  [REFUEL] Gaslessly moved 600.00 TestUSDC from SAFE_RECIPIENT -> ISSUER for suite run.");
        }
    }

    println!("==================================================================");
    println!("  DROP-ANGEL FROZEN v3: LIVE REAL TestUSDC (FiatTokenV2_2) SUITE");
    println!("==================================================================");
    println!("  TestUSDC          : {} (name={}, ver={})", usdc_addr.to_checksum(None), cfg.usdc_eip712_name, cfg.usdc_eip712_version);
    println!("  ISSUER (idx 0)    : {} ({:.2} TestUSDC)", issuer.address().to_checksum(None), issuer_usdc.to::<u128>() as f64 / 1e6);
    println!("  VICTIM (idx 1)    : {} (ETH = {} wei)", victim.address().to_checksum(None), provider.get_balance(victim.address()).await?);
    println!("  SAFE_RECIPIENT    : {}", safe_recipient.address().to_checksum(None));
    println!("  RESCUE_SPONSOR    : {}", rescue_sponsor.address().to_checksum(None));
    println!("  SafeWrapper v3    : {}", wrapper_v2.to_checksum(None));
    println!("  DropAngelDelegate : {}", delegate_v2.to_checksum(None));

    if issuer_usdc < U256::from(500_000_000u64) {
        bail!("ISSUER needs at least 500 TestUSDC (has {})", issuer_usdc);
    }

    let mut i_nonce = provider.get_transaction_count(issuer.address()).pending().await?;
    let mut rs_nonce = provider.get_transaction_count(rescue_sponsor.address()).pending().await?;
    let mut a_nonce = provider.get_transaction_count(attacker.address()).pending().await?;

    // Helper: ensure victim is CleanEoa before starting
    let v_code = provider.get_code_at(victim.address()).await?;
    if !v_code.is_empty() {
        let vn = provider.get_transaction_count(victim.address()).await?;
        let clr = build_clear_7702_raw_tx(&victim, &rescue_sponsor, 421614, vn, rs_nonce, base_prio, max_fee)?;
        rs_nonce += 1;
        let _ = send_and_wait_receipt(&provider, &shooter, &clr).await?;
    }

    // ------------------------------------------------------------------
    // TEST 1: Real FiatTokenV2_2 ERC-3009 Stealth Rescue on CleanEoa (Type-2!)
    // ------------------------------------------------------------------
    println!("\n[TEST 1] Real FiatTokenV2_2 ERC-3009 Stealth Rescue on CleanEoa (0 wei ETH)");
    let amt_100 = U256::from(100_000_000u64); // 100.00 TestUSDC
    let safe_before_1 = usdc.balanceOf(safe_recipient.address()).call().await?;

    let send1 = build_signed_type2_raw_tx(
        &issuer,
        421614,
        i_nonce,
        usdc_addr,
        IERC20::transferCall { to: victim.address(), value: amt_100 }.abi_encode().into(),
        arb_tx_gas,
        base_prio,
        max_fee,
    )?;
    i_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &send1).await?;

    let auth1 = sign_usdc_receive_with_authorization(
        &victim,
        421614,
        usdc_addr,
        &cfg.usdc_eip712_name,
        &cfg.usdc_eip712_version,
        wrapper_v2,
        amt_100,
        0,
        u64::MAX,
    )?;
    let data1 = ISafeWrapper::executeErc3009OrSweepCall {
        usdc: usdc_addr,
        victim: victim.address(),
        expectedDelegate: delegate_v2,
        value: auth1.value,
        validAfter: auth1.valid_after,
        validBefore: auth1.valid_before,
        nonce: auth1.nonce,
        v: auth1.v,
        r: auth1.r,
        s: auth1.s,
    }
    .abi_encode();
    let tx1 = build_signed_type2_raw_tx(&rescue_sponsor, 421614, rs_nonce, wrapper_v2, data1.into(), arb_tx_gas, base_prio, max_fee)?;
    rs_nonce += 1;
    let (h1, r1) = send_and_wait_receipt(&provider, &shooter, &tx1).await?;
    assert!(r1.status(), "Test 1 executeErc3009OrSweep reverted!");
    let safe_after_1 = usdc.balanceOf(safe_recipient.address()).call().await?;
    let v_cls_1 = classify_code(&provider.get_code_at(victim.address()).await?);
    assert_eq!(safe_after_1 - safe_before_1, amt_100);
    assert_eq!(v_cls_1, CodeClassification::CleanEoa);
    println!(
        "  [TEST 1 PASS] Rescued +100.00 real TestUSDC via FiatTokenV2_2 ERC-3009! gas={} | victim={v_cls_1:?} | tx={h1:?}",
        r1.gas_used
    );

    // ------------------------------------------------------------------
    // TEST 2: EMPIRICAL PROOF — FiatTokenV2_2 ERC-3009 on EIP-7702-Delegated Victim!
    // ------------------------------------------------------------------
    println!("\n[TEST 2] Empirical Proof: Real FiatTokenV2_2 ERC-3009 on EIP-7702-Delegated Victim + Atomic Fallback");
    let vn2 = provider.get_transaction_count(victim.address()).await?;
    let bad_auth = sign_authorization_ladder(&victim, 421614, sweeper_addr, vn2, 1)?;
    let bad_tx = build_signed_type4_raw_tx(&attacker, 421614, a_nonce, victim.address(), Bytes::new(), bad_auth, arb_tx_gas, base_prio, max_fee)?;
    let _ = send_and_wait_receipt(&provider, &shooter, &bad_tx).await?;
    let v_cls_2 = classify_code(&provider.get_code_at(victim.address()).await?);
    println!("  Victim is now EIP-7702 delegated to MaliciousSweeper7702: {v_cls_2:?}");

    let safe_before_2 = usdc.balanceOf(safe_recipient.address()).call().await?;
    let send2 = build_signed_type2_raw_tx(
        &issuer,
        421614,
        i_nonce,
        usdc_addr,
        IERC20::transferCall { to: victim.address(), value: amt_100 }.abi_encode().into(),
        arb_tx_gas,
        base_prio,
        max_fee,
    )?;
    i_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &send2).await?;

    let auth2 = sign_usdc_receive_with_authorization(
        &victim,
        421614,
        usdc_addr,
        &cfg.usdc_eip712_name,
        &cfg.usdc_eip712_version,
        wrapper_v2,
        amt_100,
        0,
        u64::MAX,
    )?;
    // 2a: Simulate RAW `executeErc3009AndForward` via eth_call while victim has EIP-7702 code!
    let raw3009_data = ISafeWrapper::executeErc3009AndForwardCall {
        usdc: usdc_addr,
        from: auth2.from,
        value: auth2.value,
        validAfter: auth2.valid_after,
        validBefore: auth2.valid_before,
        nonce: auth2.nonce,
        v: auth2.v,
        r: auth2.r,
        s: auth2.s,
    }
    .abi_encode();
    let sim_req = alloy::rpc::types::TransactionRequest::default()
        .from(rescue_sponsor.address())
        .to(wrapper_v2)
        .input(raw3009_data.into());
    let raw_3009_res = provider.call(sim_req).await;
    println!(
        "  [EMPIRICAL] Raw FiatTokenV2_2 ERC-3009 while victim has EIP-7702 code: {}",
        if raw_3009_res.is_err() {
            "REVERTED! (CONFIRMS Fable's [I] hypothesis: FiatTokenV2_2 routes code-bearing EOAs to ERC-1271!)"
        } else {
            "SUCCEEDED! (ECDSA fallback accepted)"
        }
    );

    // 2b: Now fire our hardened Type-4 `executeErc3009OrSweep` (tries ERC-3009 in try/catch, then
    //     overwrites MaliciousSweeper7702 -> DropAngelDelegate -> soft-fail pullOrSweep!)
    let vn2b = provider.get_transaction_count(victim.address()).await?;
    let ladder2 = sign_authorization_ladder(&victim, 421614, delegate_v2, vn2b, 3)?;
    let data2 = ISafeWrapper::executeErc3009OrSweepCall {
        usdc: usdc_addr,
        victim: victim.address(),
        expectedDelegate: delegate_v2,
        value: auth2.value,
        validAfter: auth2.valid_after,
        validBefore: auth2.valid_before,
        nonce: auth2.nonce,
        v: auth2.v,
        r: auth2.r,
        s: auth2.s,
    }
    .abi_encode();
    let tx2 = build_signed_type4_raw_tx(&rescue_sponsor, 421614, rs_nonce, wrapper_v2, data2.into(), ladder2, arb_tx_gas, base_prio, max_fee)?;
    rs_nonce += 1;
    let (h2, r2) = send_and_wait_receipt(&provider, &shooter, &tx2).await?;
    assert!(r2.status(), "Test 2 executeErc3009OrSweep reverted!");
    let safe_after_2 = usdc.balanceOf(safe_recipient.address()).call().await?;
    assert_eq!(safe_after_2 - safe_before_2, amt_100);
    println!(
        "  [TEST 2 PASS] Atomic Type-4 executeErc3009OrSweep overcame MaliciousSweeper7702 & rescued +100.00 real TestUSDC! gas={} | tx={h2:?}",
        r2.gas_used
    );

    // ------------------------------------------------------------------
    // TEST 3: Real FiatTokenV2_2 Partial / Fee-Mismatch Amount (Signed 100.00, Delivered 99.90!)
    // ------------------------------------------------------------------
    println!("\n[TEST 3] Real FiatTokenV2_2 Fee-Mismatch (Signed ERC-3009 for 100.00, Delivered 99.90)");
    let vn3_clr = provider.get_transaction_count(victim.address()).await?;
    let clr3 = build_clear_7702_raw_tx(&victim, &rescue_sponsor, 421614, vn3_clr, rs_nonce, base_prio, max_fee)?;
    rs_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &clr3).await?;

    let amt_99_90 = U256::from(99_900_000u64); // 99.90 TestUSDC (0.10 Omni fee mismatch!)
    let safe_before_3 = usdc.balanceOf(safe_recipient.address()).call().await?;
    let send3 = build_signed_type2_raw_tx(
        &issuer,
        421614,
        i_nonce,
        usdc_addr,
        IERC20::transferCall { to: victim.address(), value: amt_99_90 }.abi_encode().into(),
        arb_tx_gas,
        base_prio,
        max_fee,
    )?;
    i_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &send3).await?;

    let auth3 = sign_usdc_receive_with_authorization(
        &victim,
        421614,
        usdc_addr,
        &cfg.usdc_eip712_name,
        &cfg.usdc_eip712_version,
        wrapper_v2,
        amt_100, // Deliberately 0.10 TestUSDC TOO HIGH -> ERC-3009 reverts, soft-fail catches it!
        0,
        u64::MAX,
    )?;
    let vn3 = provider.get_transaction_count(victim.address()).await?;
    let ladder3 = sign_authorization_ladder(&victim, 421614, delegate_v2, vn3, 3)?;
    let data3 = ISafeWrapper::executeErc3009OrSweepCall {
        usdc: usdc_addr,
        victim: victim.address(),
        expectedDelegate: delegate_v2,
        value: auth3.value,
        validAfter: auth3.valid_after,
        validBefore: auth3.valid_before,
        nonce: auth3.nonce,
        v: auth3.v,
        r: auth3.r,
        s: auth3.s,
    }
    .abi_encode();
    let tx3 = build_signed_type4_raw_tx(&rescue_sponsor, 421614, rs_nonce, wrapper_v2, data3.into(), ladder3, arb_tx_gas, base_prio, max_fee)?;
    rs_nonce += 1;
    let (h3, r3) = send_and_wait_receipt(&provider, &shooter, &tx3).await?;
    assert!(r3.status(), "Test 3 fee-mismatch fallback reverted!");
    let safe_after_3 = usdc.balanceOf(safe_recipient.address()).call().await?;
    assert_eq!(safe_after_3 - safe_before_3, amt_99_90);
    println!(
        "  [TEST 3 PASS] ERC-3009 soft-failed on 0.10 mismatch & atomic fallback rescued +99.90 real TestUSDC! gas={} | tx={h3:?}",
        r3.gas_used
    );

    // ------------------------------------------------------------------
    // TEST 4: Real FiatTokenV2_2 ERC-2612 `permitAndPull` (Type-2 Only, ZERO 7702, Stays CleanEoa!)
    // ------------------------------------------------------------------
    println!("\n[TEST 4] Real FiatTokenV2_2 ERC-2612 `permitAndPull` (Type-2, ZERO 7702, Any Amount!)");
    let vn4_clr = provider.get_transaction_count(victim.address()).await?;
    let clr4 = build_clear_7702_raw_tx(&victim, &rescue_sponsor, 421614, vn4_clr, rs_nonce, base_prio, max_fee)?;
    rs_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &clr4).await?;

    let safe_before_4 = usdc.balanceOf(safe_recipient.address()).call().await?;
    let amt_77_50 = U256::from(77_500_000u64); // 77.50 TestUSDC (arbitrary unknown amount!)
    let send4 = build_signed_type2_raw_tx(
        &issuer,
        421614,
        i_nonce,
        usdc_addr,
        IERC20::transferCall { to: victim.address(), value: amt_77_50 }.abi_encode().into(),
        arb_tx_gas,
        base_prio,
        max_fee,
    )?;
    let _ = send_and_wait_receipt(&provider, &shooter, &send4).await?;

    let permit_nonce = usdc.nonces(victim.address()).call().await?;
    let signed_permit = sign_erc2612_permit(
        &victim,
        421614,
        usdc_addr,
        &cfg.usdc_eip712_name,
        &cfg.usdc_eip712_version,
        wrapper_v2,
        U256::MAX,
        permit_nonce,
        u64::MAX,
    )?;
    let data4 = ISafeWrapper::permitAndPullCall {
        token: usdc_addr,
        victim: signed_permit.owner,
        value: signed_permit.value,
        deadline: signed_permit.deadline,
        v: signed_permit.v,
        r: signed_permit.r,
        s: signed_permit.s,
    }
    .abi_encode();
    let tx4 = build_signed_type2_raw_tx(&rescue_sponsor, 421614, rs_nonce, wrapper_v2, data4.into(), arb_tx_gas, base_prio, max_fee)?;
    rs_nonce += 1;
    i_nonce += 1;
    let (h4, r4) = send_and_wait_receipt(&provider, &shooter, &tx4).await?;
    assert!(r4.status(), "Test 4 permitAndPull reverted!");
    let safe_after_4 = usdc.balanceOf(safe_recipient.address()).call().await?;
    let v_cls_4 = classify_code(&provider.get_code_at(victim.address()).await?);
    assert_eq!(safe_after_4 - safe_before_4, amt_77_50);
    assert_eq!(v_cls_4, CodeClassification::CleanEoa);
    println!(
        "  [TEST 4 PASS] Rescued +77.50 arbitrary real TestUSDC via ERC-2612 permitAndPull! gas={} | victim={v_cls_4:?} | tx={h4:?}",
        r4.gas_used
    );

    // ------------------------------------------------------------------
    // TEST 5: Frozen v3 `permitOrSweep` overcoming MaliciousSweeper7702 + revoked allowance!
    // ------------------------------------------------------------------
    println!("\n[TEST 5] Frozen v3 Atomic Type-4 `permitOrSweep` vs MaliciousSweeper7702 + Revoked Allowance");
    // Revoke wrapper allowance first via our new `guardedRevokeApprovals7702`!
    let vn5_rev = provider.get_transaction_count(victim.address()).pending().await?;
    let rev_ladder = sign_authorization_ladder(&victim, 421614, delegate_v2, vn5_rev, 1)?;
    let rev_data = ISafeWrapper::guardedRevokeApprovals7702Call {
        victim: victim.address(),
        expectedDelegate: delegate_v2,
        tokens: vec![usdc_addr],
        spenders: vec![wrapper_v2],
    }
    .abi_encode();
    let rev_tx = build_signed_type4_raw_tx(&rescue_sponsor, 421614, rs_nonce, wrapper_v2, rev_data.into(), rev_ladder, arb_tx_gas, base_prio, max_fee)?;
    rs_nonce += 1;
    let (h_rev, r_rev) = send_and_wait_receipt(&provider, &shooter, &rev_tx).await?;
    assert!(r_rev.status(), "guardedRevokeApprovals7702 reverted!");
    assert_eq!(usdc.allowance(victim.address(), wrapper_v2).call().await?, U256::ZERO);
    println!("  [TEST 5a PASS] guardedRevokeApprovals7702 zeroed allowance! gas={} | tx={h_rev:?}", r_rev.gas_used);

    // Now attacker installs MaliciousSweeper7702 on victim (breaking ERC-2612 ecrecover via ERC-1271!)
    a_nonce += 1;
    let vn5_atk = provider.get_transaction_count(victim.address()).pending().await?;
    let atk_auth5 = sign_authorization_ladder(&victim, 421614, sweeper_addr, vn5_atk, 1)?;
    let atk_tx5 = build_signed_type4_raw_tx(&attacker, 421614, a_nonce, attacker.address(), Bytes::new(), atk_auth5, arb_tx_gas, base_prio, max_fee)?;
    let _ = send_and_wait_receipt(&provider, &shooter, &atk_tx5).await?;

    // Send 50.00 TestUSDC to victim + 10.00 accidentally stranded directly on SafeWrapper!
    let amt_50 = U256::from(50_000_000u64);
    let amt_10 = U256::from(10_000_000u64);
    let send5 = build_signed_type2_raw_tx(
        &issuer,
        421614,
        i_nonce,
        usdc_addr,
        IERC20::transferCall { to: victim.address(), value: amt_50 }.abi_encode().into(),
        arb_tx_gas,
        base_prio,
        max_fee,
    )?;
    i_nonce += 1;
    let _ = send_and_wait_receipt(&provider, &shooter, &send5).await?;
    let send_stranded = build_signed_type2_raw_tx(
        &issuer,
        421614,
        i_nonce,
        usdc_addr,
        IERC20::transferCall { to: wrapper_v2, value: amt_10 }.abi_encode().into(),
        arb_tx_gas,
        base_prio,
        max_fee,
    )?;
    let _ = send_and_wait_receipt(&provider, &shooter, &send_stranded).await?;

    let safe_before_5 = usdc.balanceOf(safe_recipient.address()).call().await?;
    let p_nonce5 = usdc.nonces(victim.address()).call().await?;
    let sig5 = sign_erc2612_permit(
        &victim,
        421614,
        usdc_addr,
        &cfg.usdc_eip712_name,
        &cfg.usdc_eip712_version,
        wrapper_v2,
        U256::MAX,
        p_nonce5,
        u64::MAX,
    )?;
    let vn5_res = provider.get_transaction_count(victim.address()).pending().await?;
    let ladder5 = sign_authorization_ladder(&victim, 421614, delegate_v2, vn5_res, 3)?;
    let data5 = ISafeWrapper::permitOrSweepCall {
        token: usdc_addr,
        victim: victim.address(),
        expectedDelegate: delegate_v2,
        value: sig5.value,
        deadline: sig5.deadline,
        v: sig5.v,
        r: sig5.r,
        s: sig5.s,
    }
    .abi_encode();
    let tx5 = build_signed_type4_raw_tx(&rescue_sponsor, 421614, rs_nonce, wrapper_v2, data5.into(), ladder5, arb_tx_gas, base_prio, max_fee)?;
    rs_nonce += 1;
    let (h5, r5) = send_and_wait_receipt(&provider, &shooter, &tx5).await?;
    assert!(r5.status(), "Test 5 permitOrSweep reverted!");
    let safe_after_5 = usdc.balanceOf(safe_recipient.address()).call().await?;
    assert_eq!(safe_after_5 - safe_before_5, amt_50);
    println!(
        "  [TEST 5b PASS] Atomic Type-4 permitOrSweep overcame MaliciousSweeper7702 & rescued +50.00 TestUSDC! gas={} | tx={h5:?}",
        r5.gas_used
    );

    // Test 6: recoverStrandedToken on SafeWrapper!
    let rec_data = ISafeWrapper::recoverStrandedTokenCall { token: usdc_addr }.abi_encode();
    let rec_tx = build_signed_type2_raw_tx(&rescue_sponsor, 421614, rs_nonce, wrapper_v2, rec_data.into(), arb_tx_gas, base_prio, max_fee)?;
    rs_nonce += 1;
    let (h6, r6) = send_and_wait_receipt(&provider, &shooter, &rec_tx).await?;
    assert!(r6.status(), "Test 6 recoverStrandedToken reverted!");
    let safe_after_6 = usdc.balanceOf(safe_recipient.address()).call().await?;
    assert_eq!(safe_after_6 - safe_after_5, amt_10);
    println!(
        "  [TEST 6 PASS] recoverStrandedToken recovered +10.00 stranded TestUSDC strictly to SAFE_RECIPIENT! gas={} | tx={h6:?}",
        r6.gas_used
    );

    // Clean victim back to CleanEoa!
    let vn_end = provider.get_transaction_count(victim.address()).pending().await?;
    let clr_end = build_clear_7702_raw_tx(&victim, &rescue_sponsor, 421614, vn_end, rs_nonce, base_prio, max_fee)?;
    let _ = send_and_wait_receipt(&provider, &shooter, &clr_end).await?;

    println!("\n==================================================================");
    println!("  ROUND 4 LIVE REAL TestUSDC (FiatTokenV2_2) SUITE COMPLETE");
    println!("  Test 1 (Real FiatTokenV2_2 ERC-3009 CleanEoa)    : PASS (+100.00 TestUSDC)");
    println!("  Test 2 (Delegated EOA Proof + Atomic Fallback)   : PASS (+100.00 TestUSDC)");
    println!("  Test 3 (0.10 Fee Mismatch -> Atomic Fallback)    : PASS (+99.90 TestUSDC)");
    println!("  Test 4 (ERC-2612 permitAndPull, ZERO 7702!)      : PASS (+77.50 TestUSDC, CleanEoa)");
    println!("  VICTIM ETH balance                               : {} wei (STILL 0!)", provider.get_balance(victim.address()).await?);
    println!("==================================================================");

    Ok(())
}


/// Live interactive dress rehearsal for a REAL Variational Omni Testnet withdrawal!
/// Arms dual Sequencer Feed sockets + warm HTTP/2 keepalive watching `idx 0` (`0x8e04...6f54`),
/// `TestUSDC`, Variational `Oracle` (`0xAe52...4560`), AND the user's `SettlementPool`.
/// Uses Type-2 ERC-2612 `SafeWrapper.permitAndPull` paid by `RESCUE_SPONSOR` (`idx 4`) so `idx 0`
/// remains `CleanEoa` (never locked out of `omni.testnet.variational.io`!) and evacuates to
/// `SAFE_RECIPIENT` (`idx 2`) the instant Variational's live Oracle settles the withdrawal on-chain!
pub async fn run_sepolia_omni_live_watch(
    cfg: &NetworkConfig,
    rpc_http: &str,
    mnemonic_file: &Path,
    wrapper_v2: Address,
    settlement_pool: Address,
    timeout_secs: u64,
) -> Result<()> {
    use crate::feed::{spawn_feed_pipeline, FeedEvent, FeedPipelineConfig};

    if cfg.chain_id != 421614 {
        bail!("SAFETY REFUSAL: omni-live-watch is ONLY permitted on Arbitrum Sepolia (421614)!");
    }
    let usdc_addr = cfg.usdc_address()?;
    let oracle_addr = cfg.oracle_address()?.context("missing Sepolia Oracle address")?;
    let phrase = std::fs::read_to_string(mnemonic_file)
        .with_context(|| format!("failed to read {}", mnemonic_file.display()))?;

    let omni_user = derive_wallet(&phrase, 0)?; // Live Variational Omni Testnet account!
    let safe_recipient = derive_wallet(&phrase, 2)?;
    let rescue_sponsor = derive_wallet(&phrase, 4)?;

    let provider = ProviderBuilder::new().connect_http(rpc_http.parse()?);
    let shooter = SequencerShooter::new(rpc_http.to_string(), vec![])?;
    shooter.warm_connections().await;
    let keepalive = shooter.spawn_keepalive_loop(20);

    let usdc = IERC20::new(usdc_addr, &provider);
    let baseline_user_usdc = usdc.balanceOf(omni_user.address()).call().await?;
    let safe_before = usdc.balanceOf(safe_recipient.address()).call().await?;
    let permit_nonce = usdc.nonces(omni_user.address()).call().await?;
    let rs_nonce = provider.get_transaction_count(rescue_sponsor.address()).await?;
    let gas_price = provider.get_gas_price().await?;
    let prio = 200_000_000u128; // 0.20 gwei
    let max_fee = gas_price.saturating_mul(10).max(500_000_000).saturating_add(prio);

    // Pre-sign zero-7702 Type-2 `permitAndPull` (keeps omni_user CleanEoa & rescues ANY withdrawn amount!)
    let signed_permit = sign_erc2612_permit(
        &omni_user,
        421614,
        usdc_addr,
        &cfg.usdc_eip712_name,
        &cfg.usdc_eip712_version,
        wrapper_v2,
        U256::MAX,
        permit_nonce,
        u64::MAX,
    )?;
    let calldata = ISafeWrapper::permitAndPullCall {
        token: usdc_addr,
        victim: signed_permit.owner,
        value: signed_permit.value,
        deadline: signed_permit.deadline,
        v: signed_permit.v,
        r: signed_permit.r,
        s: signed_permit.s,
    }
    .abi_encode();
    let raw_tx = build_signed_type2_raw_tx(
        &rescue_sponsor,
        421614,
        rs_nonce,
        wrapper_v2,
        calldata.into(),
        1_200_000,
        prio,
        max_fee,
    )?;
    let shot = PrebuiltShot::new_with_meta(&raw_tx, false, rs_nonce, prio, max_fee)?;

    let (mut feed_rx, _hint) = spawn_feed_pipeline(FeedPipelineConfig {
        sequencer_feed_ws: cfg.sequencer_feed_ws.clone(),
        sequencer_sockets: 2,
        fast_feed_ws: None,
        fast_feed_key: None,
        rpc_http: rpc_http.to_string(),
        rpc_ws: None,
        token: usdc_addr,
        victim: omni_user.address(),
        wrapper: Some(wrapper_v2),
        extra_targets: vec![oracle_addr, settlement_pool],
        watch_unpause: false,
        baseline_balance: baseline_user_usdc,
        backup_poll_ms: 150,
        own_raw_tx_watch: None,
        own_tx_notify: None,
    });

    println!("==================================================================");
    println!("  ARMED LIVE FOR VARIATIONAL OMNI TESTNET WITHDRAWAL");
    println!("==================================================================");
    println!("  Omni Account (monitored): {}", omni_user.address().to_checksum(None));
    println!("  SettlementPool watched  : {}", settlement_pool.to_checksum(None));
    println!("  Variational Oracle      : {}", oracle_addr.to_checksum(None));
    println!("  SAFE_RECIPIENT          : {}", safe_recipient.address().to_checksum(None));
    println!("  RESCUE_SPONSOR (gas)    : {}", rescue_sponsor.address().to_checksum(None));
    println!(
        "  Baseline TestUSDC on Omni acct: {:.2} TestUSDC | SAFE_RECIPIENT: {:.2} TestUSDC",
        baseline_user_usdc.to::<u128>() as f64 / 1e6,
        safe_before.to::<u128>() as f64 / 1e6
    );
    println!("  Pre-signed path         : Type-2 ERC-2612 permitAndPull (ZERO EIP-7702 -> stays CleanEoa!)");
    println!("\n>>> CLICK WITHDRAW ON https://omni.testnet.variational.io NOW (waiting up to {timeout_secs}s)! <<<\n");

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let mut fired_tx: Option<alloy::primitives::B256> = None;
    let mut trigger_label = String::new();

    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(rem, feed_rx.recv()).await {
            Ok(Some(FeedEvent::Trigger(reason))) => {
                // Only fire once the actual balance increased OR Oracle/TestUSDC directly mentions omni_user!
                let live_bal = usdc.balanceOf(omni_user.address()).call().await.unwrap_or(baseline_user_usdc);
                let is_seq_direct = matches!(reason, crate::feed::TriggerReason::SequencerFeedCalldata { .. });
                if !is_seq_direct && live_bal <= baseline_user_usdc {
                    continue;
                }
                let t0 = Instant::now();
                let outcome = shooter.fire_prebuilt(&shot).await?;
                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                trigger_label = format!("{reason:?}");
                println!("[FIRED] Trigger={reason:?} | dispatch={ms:.2}ms | outcome={outcome:?}");
                if let Some(h) = outcome_tx_hash(&outcome) {
                    fired_tx = h.parse().ok();
                    break;
                }
            }
            Ok(Some(_)) => {}
            _ => break,
        }
    }

    keepalive.abort();

    let Some(tx_hash) = fired_tx else {
        bail!("Timed out after {timeout_secs}s waiting for Omni Testnet withdrawal!");
    };

    // Wait for our rescue receipt and inspect the block delta vs Variational's withdrawal log!
    let mut rescue_blk = None;
    let mut rescue_gas = 0u64;
    for _ in 0..80 {
        if let Ok(Some(rec)) = provider.get_transaction_receipt(tx_hash).await {
            rescue_blk = rec.block_number;
            rescue_gas = rec.gas_used;
            assert!(rec.status(), "Rescue permitAndPull tx reverted!");
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let safe_after = usdc.balanceOf(safe_recipient.address()).call().await?;
    let user_after = usdc.balanceOf(omni_user.address()).call().await?;
    let rescued_total = safe_after - safe_before;
    let withdrawn_net = rescued_total.saturating_sub(baseline_user_usdc);
    let code_cls = classify_code(&provider.get_code_at(omni_user.address()).await?);

    println!("\n==================================================================");
    println!("  LIVE VARIATIONAL OMNI TESTNET WITHDRAWAL RESCUED!");
    println!("  Trigger               : {trigger_label}");
    println!("  Rescue tx             : {tx_hash:?}");
    println!("  Rescue block / gas    : {rescue_blk:?} / {rescue_gas} gas");
    println!("  Omni account after    : {:.2} TestUSDC | code={code_cls:?} (still Omni-compatible!)", user_after.to::<u128>() as f64 / 1e6);
    println!("  SAFE_RECIPIENT gained : +{:.2} TestUSDC (baseline {:.2} + net withdrawn {:.2})",
        rescued_total.to::<u128>() as f64 / 1e6,
        baseline_user_usdc.to::<u128>() as f64 / 1e6,
        withdrawn_net.to::<u128>() as f64 / 1e6,
    );
    println!("==================================================================");

    Ok(())
}


/// Live head-to-head race on a REAL Variational Omni Testnet withdrawal!
/// BOTH `drop-angel` (Type-2 ERC-2612 `permitAndPull`, 0.50 gwei tip) AND an active
/// `MaliciousSweeper7702` bot (Type-4 delegate + `drainToken`, 0.10 gwei tip) listen on the
/// EXACT SAME Arbitrum Sepolia Sequencer Feed simultaneously!
/// Resets allowance to 0 before arming for a 100% fair zero-pre-setup stealth race, and clears
/// any leftover attacker EIP-7702 delegation afterward so `idx 0` stays Omni-compatible (`CleanEoa`).
pub async fn run_sepolia_omni_live_race(
    cfg: &NetworkConfig,
    rpc_http: &str,
    mnemonic_file: &Path,
    wrapper_v2: Address,
    sweeper_addr: Address,
    settlement_pool: Address,
    timeout_secs: u64,
) -> Result<()> {
    if cfg.chain_id != 421614 {
        bail!("SAFETY REFUSAL: omni-live-race is ONLY permitted on Arbitrum Sepolia (421614)!");
    }
    let usdc_addr = cfg.usdc_address()?;
    let oracle_addr = cfg.oracle_address()?.context("missing Sepolia Oracle address")?;
    let phrase = std::fs::read_to_string(mnemonic_file)
        .with_context(|| format!("failed to read {}", mnemonic_file.display()))?;

    let omni_user = derive_wallet(&phrase, 0)?;
    let safe_recipient = derive_wallet(&phrase, 2)?;
    let attacker = derive_wallet(&phrase, 3)?;
    let rescue_sponsor = derive_wallet(&phrase, 4)?;

    let provider = ProviderBuilder::new().connect_http(rpc_http.parse()?);
    let shooter = SequencerShooter::new(rpc_http.to_string(), vec![])?;
    shooter.warm_connections().await;

    let usdc = IERC20::new(usdc_addr, &provider);
    let gas_price = provider.get_gas_price().await?;
    let setup_prio = 50_000_000u128;
    let setup_max = gas_price.saturating_mul(4).saturating_add(setup_prio);

    // Ensure fair cold-start: revoke any existing SafeWrapper allowance on TestUSDC so drop-angel
    // MUST use offline-signed ERC-2612 permit (zero pre-approval advantage!)
    let existing_allow = usdc.allowance(omni_user.address(), wrapper_v2).call().await?;
    if existing_allow > U256::ZERO {
        let u_nonce = provider.get_transaction_count(omni_user.address()).await?;
        let rev = build_signed_type2_raw_tx(
            &omni_user,
            421614,
            u_nonce,
            usdc_addr,
            IERC20::approveCall {
                spender: wrapper_v2,
                value: U256::ZERO,
            }
            .abi_encode()
            .into(),
            800_000,
            setup_prio,
            setup_max,
        )?;
        let _ = send_and_wait_receipt(&provider, &shooter, &rev).await?;
        println!("[SETUP] Reset SafeWrapper allowance to 0 for a 100% fair cold-start stealth race.");
    }

    // Ensure CleanEoa before user clicks Withdraw in Omni UI
    if !provider.get_code_at(omni_user.address()).await?.is_empty() {
        let un = provider.get_transaction_count(omni_user.address()).await?;
        let rsn = provider.get_transaction_count(rescue_sponsor.address()).await?;
        let clr = build_clear_7702_raw_tx(&omni_user, &rescue_sponsor, 421614, un, rsn, setup_prio, setup_max)?;
        let _ = send_and_wait_receipt(&provider, &shooter, &clr).await?;
    }

    let safe_before = usdc.balanceOf(safe_recipient.address()).call().await?;
    let atk_before = usdc.balanceOf(attacker.address()).call().await?;
    let user_before = usdc.balanceOf(omni_user.address()).call().await?;

    let permit_nonce = usdc.nonces(omni_user.address()).call().await?;
    let user_eoa_nonce = provider.get_transaction_count(omni_user.address()).await?;
    let rs_nonce = provider.get_transaction_count(rescue_sponsor.address()).await?;
    let atk_nonce = provider.get_transaction_count(attacker.address()).await?;

    // Build drop-angel's pre-signed Type-2 ERC-2612 `permitAndPull` (0.50 gwei PGA tip!)
    let res_prio = 500_000_000u128; // 0.50 gwei
    let res_max = gas_price.saturating_mul(6).saturating_add(res_prio);
    let signed_permit = sign_erc2612_permit(
        &omni_user,
        421614,
        usdc_addr,
        &cfg.usdc_eip712_name,
        &cfg.usdc_eip712_version,
        wrapper_v2,
        U256::MAX,
        permit_nonce,
        u64::MAX,
    )?;
    let res_data = ISafeWrapper::permitAndPullCall {
        token: usdc_addr,
        victim: signed_permit.owner,
        value: signed_permit.value,
        deadline: signed_permit.deadline,
        v: signed_permit.v,
        r: signed_permit.r,
        s: signed_permit.s,
    }
    .abi_encode();
    let res_raw = build_signed_type2_raw_tx(
        &rescue_sponsor,
        421614,
        rs_nonce,
        wrapper_v2,
        res_data.into(),
        1_000_000,
        res_prio,
        res_max,
    )?;
    let res_shot = PrebuiltShot::new_with_meta(&res_raw, false, rs_nonce, res_prio, res_max)?;

    // Build Attacker's pre-signed Type-4 EIP-7702 drainer (`MaliciousSweeper7702.drainToken(TestUSDC)`, 0.10 gwei tip!)
    let atk_prio = 100_000_000u128; // 0.10 gwei
    let atk_max = gas_price.saturating_mul(6).saturating_add(atk_prio);
    let atk_auth = sign_authorization_ladder(&omni_user, 421614, sweeper_addr, user_eoa_nonce, 1)?;
    let atk_data = IMaliciousSweeper7702::drainTokenCall { token: usdc_addr }.abi_encode();
    let atk_raw = build_signed_type4_raw_tx(
        &attacker,
        421614,
        atk_nonce,
        omni_user.address(),
        atk_data.into(),
        atk_auth,
        1_200_000,
        atk_prio,
        atk_max,
    )?;
    let atk_shot = PrebuiltShot::new_with_meta(&atk_raw, false, atk_nonce, atk_prio, atk_max)?;

    let (r_rdy_tx, r_rdy_rx) = tokio::sync::oneshot::channel::<()>();
    let (a_rdy_tx, a_rdy_rx) = tokio::sync::oneshot::channel::<()>();

    let seq_r = cfg.sequencer_feed_ws.clone();
    let seq_a = cfg.sequencer_feed_ws.clone();
    let rpc_r = rpc_http.to_string();
    let rpc_a = rpc_http.to_string();
    let vic = omni_user.address();
    let targets_r = vec![oracle_addr, settlement_pool];
    let targets_a = vec![oracle_addr, settlement_pool];

    // Spawn drop-angel racer on Arbitrum Sepolia Sequencer Feed + 20s keepalive!
    let r_task = tokio::spawn(async move {
        let sh = SequencerShooter::new(rpc_r.clone(), vec![]).unwrap();
        sh.warm_connections().await;
        let ka = sh.spawn_keepalive_loop(20);
        let p = ProviderBuilder::new().connect_http(rpc_r.parse().unwrap());
        let reason = wait_on_sequencer_feed_with_ready(&seq_r, usdc_addr, vic, &targets_r, false, Some(r_rdy_tx)).await;
        let t0 = Instant::now();
        let out = sh.fire_prebuilt(&res_shot).await;
        let post_ms = t0.elapsed().as_secs_f64() * 1000.0;
        ka.abort();
        let mut blk = None;
        let mut idx = None;
        let mut gas = 0u64;
        let mut ok = false;
        let hash_s = out.as_ref().ok().and_then(outcome_tx_hash);
        if let Some(ref h) = hash_s {
            if let Ok(b256) = h.parse::<alloy::primitives::B256>() {
                for _ in 0..80 {
                    if let Ok(Some(rec)) = p.get_transaction_receipt(b256).await {
                        blk = rec.block_number;
                        idx = rec.transaction_index;
                        gas = rec.gas_used;
                        ok = rec.status();
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
            }
        }
        (reason, hash_s, blk, idx, gas, ok, post_ms)
    });

    // Spawn MaliciousSweeper7702 racer on the EXACT SAME Arbitrum Sepolia Sequencer Feed + 20s keepalive!
    let a_task = tokio::spawn(async move {
        let sh = SequencerShooter::new(rpc_a.clone(), vec![]).unwrap();
        sh.warm_connections().await;
        let ka = sh.spawn_keepalive_loop(20);
        let p = ProviderBuilder::new().connect_http(rpc_a.parse().unwrap());
        let reason = wait_on_sequencer_feed_with_ready(&seq_a, usdc_addr, vic, &targets_a, false, Some(a_rdy_tx)).await;
        let t0 = Instant::now();
        let out = sh.fire_prebuilt(&atk_shot).await;
        let post_ms = t0.elapsed().as_secs_f64() * 1000.0;
        ka.abort();
        let mut blk = None;
        let mut idx = None;
        let mut gas = 0u64;
        let mut ok = false;
        let hash_s = out.as_ref().ok().and_then(outcome_tx_hash);
        if let Some(ref h) = hash_s {
            if let Ok(b256) = h.parse::<alloy::primitives::B256>() {
                for _ in 0..80 {
                    if let Ok(Some(rec)) = p.get_transaction_receipt(b256).await {
                        blk = rec.block_number;
                        idx = rec.transaction_index;
                        gas = rec.gas_used;
                        ok = rec.status();
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
            }
        }
        (reason, hash_s, blk, idx, gas, ok, post_ms)
    });

    let _ = tokio::join!(r_rdy_rx, a_rdy_rx);

    println!("==================================================================");
    println!("  LIVE HEAD-TO-HEAD RACE ARMED ON VARIATIONAL OMNI TESTNET!");
    println!("==================================================================");
    println!("  Monitored Omni Acct : {} (CleanEoa, allowance=0, bal={:.2} TestUSDC)", omni_user.address().to_checksum(None), user_before.to::<u128>() as f64 / 1e6);
    println!("  DROP-ANGEL (Blue)   : Sequencer Feed -> Type-2 ERC-2612 permitAndPull (0.50 gwei PGA tip)");
    println!("  MALICIOUS BOT (Red) : Sequencer Feed -> Type-4 7702 MaliciousSweeper7702.drainToken (0.10 gwei tip)");
    println!("  SAFE_RECIPIENT      : {}", safe_recipient.address().to_checksum(None));
    println!("  ATTACKER            : {}", attacker.address().to_checksum(None));
    println!("\n>>> CLICK WITHDRAW ON https://omni.testnet.variational.io NOW (waiting up to {timeout_secs}s)! <<<\n");

    let join_res = tokio::time::timeout(Duration::from_secs(timeout_secs), async {
        tokio::join!(r_task, a_task)
    })
    .await;

    let (r_res, a_res) = match join_res {
        Ok((r, a)) => (r?, a?),
        Err(_) => bail!("Timed out after {timeout_secs}s waiting for Omni Testnet withdrawal!"),
    };

    let (r_reason, r_hash, r_blk, r_idx, r_gas, r_ok, r_ms) = r_res;
    let (a_reason, a_hash, a_blk, a_idx, a_gas, a_ok, a_ms) = a_res;

    let safe_after = usdc.balanceOf(safe_recipient.address()).call().await?;
    let atk_after = usdc.balanceOf(attacker.address()).call().await?;
    let safe_gained = safe_after.saturating_sub(safe_before);
    let atk_gained = atk_after.saturating_sub(atk_before);

    // Cleanup: if the losing attacker's Type-4 tx still applied EIP-7702 delegation after our
    // sweep emptied the wallet, clear 7702 immediately so Omni Testnet stays CleanEoa!
    let mut cleared_after = false;
    if !provider.get_code_at(omni_user.address()).await?.is_empty() {
        let un = provider.get_transaction_count(omni_user.address()).await?;
        let rsn = provider.get_transaction_count(rescue_sponsor.address()).await?;
        let clr = build_clear_7702_raw_tx(&omni_user, &rescue_sponsor, 421614, un, rsn, setup_prio, setup_max)?;
        let _ = send_and_wait_receipt(&provider, &shooter, &clr).await?;
        cleared_after = true;
    }

    let winner = if safe_gained > U256::ZERO && atk_gained == U256::ZERO {
        "DROP-ANGEL WON (100% RESCUED, ATTACKER GOT 0!)"
    } else if atk_gained > U256::ZERO {
        "ATTACKER WON"
    } else {
        "TIE / NEITHER MOVED FUNDS"
    };

    println!("\n==================================================================");
    println!("  LIVE OMNI TESTNET HEAD-TO-HEAD RACE RESULT: {winner}");
    println!("==================================================================");
    println!("  DROP-ANGEL  : blk={r_blk:?}, tx_idx={r_idx:?}, ok={r_ok}, gas={r_gas}, post={r_ms:.0}ms, trigger={r_reason:?}");
    println!("                tx={r_hash:?}");
    println!("                SAFE_RECIPIENT gained : +{:.2} TestUSDC", safe_gained.to::<u128>() as f64 / 1e6);
    println!("  ATTACKER    : blk={a_blk:?}, tx_idx={a_idx:?}, ok={a_ok}, gas={a_gas}, post={a_ms:.0}ms, trigger={a_reason:?}");
    println!("                tx={a_hash:?}");
    println!("                ATTACKER stole        : +{:.2} TestUSDC", atk_gained.to::<u128>() as f64 / 1e6);
    println!("  Post-race   : Omni acct cleared back to CleanEoa={cleared_after} (ready for Omni UI!)");
    println!("==================================================================");

    Ok(())
}
