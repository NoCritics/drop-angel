use crate::{
    abi::{IDropAngelDelegate, IERC20, ISafeWrapper},
    eip7702::{build_signed_type4_raw_tx, sign_authorization_ladder},
    erc3009::{sign_erc2612_permit, sign_usdc_receive_with_authorization},
    feed::{spawn_feed_pipeline, FeedEvent, FeedPipelineConfig},
    shooter::{
        build_signed_type2_raw_tx, compute_tge_fee_caps, PrebuiltShot, SequencerShooter,
        ShotOutcome,
    },
    triage::{classify_code, CodeClassification},
};
use alloy::{
    primitives::{keccak256, Address, U256},
    providers::{Provider, ProviderBuilder},
    signers::local::PrivateKeySigner,
    sol_types::SolCall,
};
use anyhow::{bail, Context, Result};
use std::{
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use tokio::sync::Notify;

#[derive(Clone)]
pub struct Erc3009Params {
    pub eip712_name: String,
    pub eip712_version: String,
    pub expected_net_raw: u128,
}

#[derive(Clone)]
pub struct Erc2612PermitParams {
    pub eip712_name: String,
    pub eip712_version: String,
    /// When true and victim is `CleanEoa`, arms the ultra-fast ~91k-gas Type-2 `permitAndPull`
    /// (keeping victim `CleanEoa` so Variational Omni UI never breaks), while automatically
    /// escalating to atomic Type-4 `permitOrSweep` if delegated or on self-healing retry!
    pub prefer_type2_when_clean: bool,
}

#[derive(Clone)]
pub struct RescueConfig {
    pub chain_id: u64,
    pub network_name: String,
    pub rpc_http: String,
    pub rpc_ws: Option<String>,
    pub sequencer_rpc: String,
    pub sequencer_feed_ws: String,
    pub sequencer_sockets: usize,
    pub fast_feed_ws: Option<String>,
    pub fast_feed_key: Option<String>,
    pub wrapper: Address,
    pub delegate: Address,
    pub safe_recipient: Address,
    pub token: Address,
    pub extra_targets: Vec<Address>,
    pub watch_unpause: bool,
    pub nonce_ladder: u64,
    pub poll_ms: u64,
    pub priority_wei: u128,
    pub max_priority_wei: u128,
    pub sync_rpc: bool,
    pub broadcast: bool,
    /// When true, stays armed after rescuing Wave 1 to catch Wave 2 / subsequent tranches!
    pub continuous: bool,
    /// Optional stop after rescuing `target_waves` waves (useful for automated tests; `None` = 1 wave unless `continuous`).
    pub target_waves: Option<usize>,
    /// Optional overall timeout (useful for tests; `None` = run indefinitely).
    pub max_runtime_secs: Option<u64>,
    pub erc3009: Option<Erc3009Params>,
    pub erc2612: Option<Erc2612PermitParams>,
}

/// Verified pre-flight snapshot of immutables, wallet code status, & sponsor funding.
pub struct PreflightInfo {
    pub before_safe: U256,
    pub before_victim: U256,
    pub victim_nonce: u64,
    pub sponsor_nonce: u64,
    pub sponsor2_nonce: Option<u64>,
    pub gas_price: u128,
    pub pre_allowance: U256,
    pub permit_nonce: U256,
    pub is_clean_eoa: bool,
}

/// Runs strict security & funding preflight checks BEFORE arming any rescue transaction.
pub async fn run_preflight(
    cfg: &RescueConfig,
    victim: &PrivateKeySigner,
    sponsor: &PrivateKeySigner,
    sponsor2: Option<&PrivateKeySigner>,
) -> Result<PreflightInfo> {
    let provider = ProviderBuilder::new().connect_http(cfg.rpc_http.parse()?);

    let wrapper_ro = ISafeWrapper::new(cfg.wrapper, &provider);
    let delegate_ro = IDropAngelDelegate::new(cfg.delegate, &provider);
    let erc20 = IERC20::new(cfg.token, &provider);

    // Parallelize all preflight RPC reads (~6x faster arming!)
    let (
        live_chain_id,
        onchain_recipient,
        onchain_sponsor,
        onchain_sponsor2_res,
        del_recipient,
        del_caller,
        before_safe,
        before_victim,
        pre_allowance_res,
        permit_nonce_res,
        victim_code,
        victim_nonce,
        sponsor_nonce,
        gas_price,
        sponsor_bal,
    ) = tokio::try_join!(
        async { provider.get_chain_id().await.context("get_chain_id failed") },
        async { wrapper_ro.SAFE_RECIPIENT().call().await.context("failed to read SafeWrapper.SAFE_RECIPIENT") },
        async { wrapper_ro.SAFE_SPONSOR().call().await.context("failed to read SafeWrapper.SAFE_SPONSOR") },
        async { Ok::<_, anyhow::Error>(wrapper_ro.SAFE_SPONSOR_2().call().await.unwrap_or(Address::ZERO)) },
        async { delegate_ro.SAFE_RECIPIENT().call().await.context("failed to read DropAngelDelegate.SAFE_RECIPIENT") },
        async { delegate_ro.SAFE_CALLER().call().await.context("failed to read DropAngelDelegate.SAFE_CALLER") },
        async { erc20.balanceOf(cfg.safe_recipient).call().await.context("balanceOf(safe_recipient) failed") },
        async { erc20.balanceOf(victim.address()).call().await.context("balanceOf(victim) failed") },
        async { Ok::<_, anyhow::Error>(erc20.allowance(victim.address(), cfg.wrapper).call().await.unwrap_or(U256::ZERO)) },
        async {
            if cfg.erc2612.is_some() {
                Ok::<_, anyhow::Error>(erc20.nonces(victim.address()).call().await.unwrap_or(U256::ZERO))
            } else {
                Ok(U256::ZERO)
            }
        },
        async { provider.get_code_at(victim.address()).await.context("get_code_at(victim) failed") },
        async { provider.get_transaction_count(victim.address()).pending().await.context("victim nonce failed") },
        async { provider.get_transaction_count(sponsor.address()).pending().await.context("sponsor nonce failed") },
        async { provider.get_gas_price().await.context("get_gas_price failed") },
        async { provider.get_balance(sponsor.address()).await.context("sponsor balance failed") },
    )?;

    if live_chain_id != cfg.chain_id {
        bail!(
            "PREFLIGHT ABORT: chain_id mismatch (RPC returned {live_chain_id}, expected {})",
            cfg.chain_id
        );
    }
    if onchain_recipient != cfg.safe_recipient {
        bail!(
            "PREFLIGHT ABORT: SafeWrapper.SAFE_RECIPIENT ({onchain_recipient}) != --safe-recipient ({})",
            cfg.safe_recipient
        );
    }
    let onchain_sponsor2 = onchain_sponsor2_res;
    if sponsor.address() != onchain_sponsor && sponsor.address() != onchain_sponsor2 {
        bail!(
            "PREFLIGHT ABORT: SAFE_SPONSOR ({}) is NOT authorized on SafeWrapper (expected {onchain_sponsor} or {onchain_sponsor2})!",
            sponsor.address()
        );
    }
    let (_prio, max_fee) = compute_tge_fee_caps(gas_price, cfg.priority_wei);

    let sponsor2_nonce = match sponsor2 {
        Some(s2) => {
            if s2.address() != onchain_sponsor && s2.address() != onchain_sponsor2 {
                bail!(
                    "PREFLIGHT ABORT: SAFE_SPONSOR_2 ({}) is NOT authorized on SafeWrapper!",
                    s2.address()
                );
            }
            let (s2_n, s2_bal) = tokio::try_join!(
                async { provider.get_transaction_count(s2.address()).pending().await.context("sponsor2 nonce failed") },
                async { provider.get_balance(s2.address()).await.context("sponsor2 balance failed") },
            )?;
            let s2_req = U256::from(1_500_000u64) * U256::from(max_fee);
            if cfg.broadcast && s2_bal < s2_req {
                bail!(
                    "PREFLIGHT ABORT: SAFE_SPONSOR_2 ({}) ETH balance ({:.6} ETH) < required upfront gas*maxFee ({:.6} ETH).",
                    s2.address().to_checksum(None),
                    wei_to_eth(s2_bal),
                    wei_to_eth(s2_req),
                );
            }
            Some(s2_n)
        }
        None => None,
    };

    if del_recipient != cfg.safe_recipient {
        bail!(
            "PREFLIGHT ABORT: DropAngelDelegate.SAFE_RECIPIENT ({del_recipient}) != --safe-recipient ({})!",
            cfg.safe_recipient
        );
    }
    if del_caller != cfg.wrapper {
        bail!(
            "PREFLIGHT ABORT: DropAngelDelegate.SAFE_CALLER ({del_caller}) != --wrapper ({})!",
            cfg.wrapper
        );
    }

    let is_clean_eoa = matches!(classify_code(&victim_code), CodeClassification::CleanEoa);
    let primary_gas_budget: u64 = if cfg.erc2612.as_ref().is_some_and(|p| p.prefer_type2_when_clean) && is_clean_eoa {
        900_000
    } else {
        1_500_000
    };
    let required_wei = U256::from(primary_gas_budget) * U256::from(max_fee);
    if cfg.broadcast && sponsor_bal < required_wei {
        bail!(
            "PREFLIGHT ABORT: SAFE_SPONSOR ({}) ETH balance ({:.6} ETH) < required upfront gas*maxFee ({:.6} ETH). Fund sponsor or lower --priority-gwei!",
            sponsor.address().to_checksum(None),
            wei_to_eth(sponsor_bal),
            wei_to_eth(required_wei),
        );
    }

    Ok(PreflightInfo {
        before_safe,
        before_victim,
        victim_nonce,
        sponsor_nonce,
        sponsor2_nonce,
        gas_price,
        pre_allowance: pre_allowance_res,
        permit_nonce: permit_nonce_res,
        is_clean_eoa,
    })
}

fn wei_to_eth(v: U256) -> f64 {
    let s = v.to_string();
    s.parse::<f64>().unwrap_or(0.0) / 1e18
}

#[derive(Clone)]
struct ArmedDeck {
    /// Primary pre-signed shot:
    /// - Type-2 `permitAndPull` (~91k gas, zero 7702) when `erc2612.prefer_type2_when_clean` && `CleanEoa`
    /// - Type-4 `permitOrSweep` (atomic ERC-2612 + 7702 fallback) when `erc2612` & delegated/forced
    /// - Type-4 `executeErc3009OrSweep` when `erc3009` is configured
    /// - Type-4 `pullOrSweep` for `$VAR` / general ERC-20 rescues
    primary: PrebuiltShot,
    /// Optional Lane B parallel shot on `sponsor2` (zero nonce collision!).
    lane2: Option<PrebuiltShot>,
    victim_nonce: u64,
    sponsor_nonce: u64,
    sponsor2_nonce: Option<u64>,
    gas_price: u128,
    pre_allowance: U256,
    permit_nonce: U256,
    is_clean_eoa: bool,
    mode_label: &'static str,
    built_at: Instant,
}

#[allow(clippy::too_many_arguments)]
fn build_armed_deck(
    cfg: &RescueConfig,
    victim: &PrivateKeySigner,
    sponsor: &PrivateKeySigner,
    sponsor2: Option<&PrivateKeySigner>,
    victim_nonce: u64,
    sponsor_nonce: u64,
    sponsor2_nonce: Option<u64>,
    gas_price: u128,
    priority_wei: u128,
    pre_allowance: U256,
    permit_nonce: U256,
    is_clean_eoa: bool,
    force_type4: bool,
) -> Result<ArmedDeck> {
    let (prio, max_fee) = compute_tge_fee_caps(gas_price, priority_wei);

    // Optional ERC-2612 max-value permit signature (works for ANY amount, immune to 0.10 USDC fee!)
    let signed_permit = if let Some(ref p2612) = cfg.erc2612 {
        Some(sign_erc2612_permit(
            victim,
            cfg.chain_id,
            cfg.token,
            &p2612.eip712_name,
            &p2612.eip712_version,
            cfg.wrapper,
            U256::MAX,
            permit_nonce,
            u64::MAX,
        )?)
    } else {
        None
    };

    let use_clean_type2_permit = signed_permit.is_some()
        && cfg.erc2612.as_ref().is_some_and(|p| p.prefer_type2_when_clean)
        && is_clean_eoa
        && !force_type4;

    let (primary, lane2, mode_label) = if use_clean_type2_permit {
        let p = signed_permit.as_ref().unwrap();
        let p_data = ISafeWrapper::permitAndPullCall {
            token: cfg.token,
            victim: victim.address(),
            value: p.value,
            deadline: p.deadline,
            v: p.v,
            r: p.r,
            s: p.s,
        }
        .abi_encode();
        let primary_raw = build_signed_type2_raw_tx(
            sponsor,
            cfg.chain_id,
            sponsor_nonce,
            cfg.wrapper,
            p_data.into(),
            800_000,
            prio,
            max_fee,
        )?;
        let primary = PrebuiltShot::new_with_meta(&primary_raw, cfg.sync_rpc, sponsor_nonce, prio, max_fee)?;

        // Optional Lane 2 (`sponsor2`): atomic Type-4 `permitOrSweep` backup in case an attacker
        // delegates victim right before settlement!
        let lane2 = if let (Some(s2), Some(s2_nonce)) = (sponsor2, sponsor2_nonce) {
            let auths = sign_authorization_ladder(
                victim,
                cfg.chain_id,
                cfg.delegate,
                victim_nonce,
                cfg.nonce_ladder,
            )?;
            let pos_data = ISafeWrapper::permitOrSweepCall {
                token: cfg.token,
                victim: victim.address(),
                expectedDelegate: cfg.delegate,
                value: p.value,
                deadline: p.deadline,
                v: p.v,
                r: p.r,
                s: p.s,
            }
            .abi_encode();
            let raw2 = build_signed_type4_raw_tx(
                s2,
                cfg.chain_id,
                s2_nonce,
                cfg.wrapper,
                pos_data.into(),
                auths,
                1_500_000,
                prio,
                max_fee,
            )?;
            Some(PrebuiltShot::new_with_meta(&raw2, cfg.sync_rpc, s2_nonce, prio, max_fee)?)
        } else {
            None
        };

        (primary, lane2, "Type-2 permitAndPull (zero-7702)")
    } else {
        let auths = sign_authorization_ladder(
            victim,
            cfg.chain_id,
            cfg.delegate,
            victim_nonce,
            cfg.nonce_ladder,
        )?;

        let (primary_calldata, label) = if let Some(ref p) = signed_permit {
            (
                ISafeWrapper::permitOrSweepCall {
                    token: cfg.token,
                    victim: victim.address(),
                    expectedDelegate: cfg.delegate,
                    value: p.value,
                    deadline: p.deadline,
                    v: p.v,
                    r: p.r,
                    s: p.s,
                }
                .abi_encode(),
                "Type-4 permitOrSweep (atomic ERC-2612 + 7702)",
            )
        } else if let Some(ref p3009) = cfg.erc3009 {
            let auth3009 = sign_usdc_receive_with_authorization(
                victim,
                cfg.chain_id,
                cfg.token,
                &p3009.eip712_name,
                &p3009.eip712_version,
                cfg.wrapper,
                U256::from(p3009.expected_net_raw),
                0,
                u64::MAX,
            )?;
            (
                ISafeWrapper::executeErc3009OrSweepCall {
                    usdc: cfg.token,
                    victim: victim.address(),
                    expectedDelegate: cfg.delegate,
                    value: auth3009.value,
                    validAfter: auth3009.valid_after,
                    validBefore: auth3009.valid_before,
                    nonce: auth3009.nonce,
                    v: auth3009.v,
                    r: auth3009.r,
                    s: auth3009.s,
                }
                .abi_encode(),
                "Type-4 executeErc3009OrSweep",
            )
        } else {
            (
                ISafeWrapper::pullOrSweepCall {
                    victim: victim.address(),
                    expectedDelegate: cfg.delegate,
                    token: cfg.token,
                }
                .abi_encode(),
                "Type-4 pullOrSweep",
            )
        };

        let primary_raw = build_signed_type4_raw_tx(
            sponsor,
            cfg.chain_id,
            sponsor_nonce,
            cfg.wrapper,
            primary_calldata.into(),
            auths,
            1_500_000,
            prio,
            max_fee,
        )?;
        let primary = PrebuiltShot::new_with_meta(&primary_raw, cfg.sync_rpc, sponsor_nonce, prio, max_fee)?;

        // Optional Lane 2 (`sponsor2`): lightweight Type-2 `permitAndPull` or `pullAll`!
        let lane2 = if let (Some(s2), Some(s2_nonce)) = (sponsor2, sponsor2_nonce) {
            if let Some(ref p) = signed_permit {
                let p_data = ISafeWrapper::permitAndPullCall {
                    token: cfg.token,
                    victim: victim.address(),
                    value: p.value,
                    deadline: p.deadline,
                    v: p.v,
                    r: p.r,
                    s: p.s,
                }
                .abi_encode();
                let raw2 = build_signed_type2_raw_tx(
                    s2,
                    cfg.chain_id,
                    s2_nonce,
                    cfg.wrapper,
                    p_data.into(),
                    800_000,
                    prio,
                    max_fee,
                )?;
                Some(PrebuiltShot::new_with_meta(&raw2, cfg.sync_rpc, s2_nonce, prio, max_fee)?)
            } else if pre_allowance > U256::ZERO {
                let pull_data = ISafeWrapper::pullAllCall {
                    token: cfg.token,
                    victim: victim.address(),
                }
                .abi_encode();
                let raw2 = build_signed_type2_raw_tx(
                    s2,
                    cfg.chain_id,
                    s2_nonce,
                    cfg.wrapper,
                    pull_data.into(),
                    800_000,
                    prio,
                    max_fee,
                )?;
                Some(PrebuiltShot::new_with_meta(&raw2, cfg.sync_rpc, s2_nonce, prio, max_fee)?)
            } else {
                None
            }
        } else {
            None
        };

        (primary, lane2, label)
    };

    Ok(ArmedDeck {
        primary,
        lane2,
        victim_nonce,
        sponsor_nonce,
        sponsor2_nonce,
        gas_price,
        pre_allowance,
        permit_nonce,
        is_clean_eoa,
        mode_label,
        built_at: Instant::now(),
    })
}

/// Fetches live wallet/sponsor/token state in ONE parallel round-trip (`tokio::join!`).
async fn fetch_live_state<P: Provider>(
    provider: &P,
    cfg: &RescueConfig,
    victim_addr: Address,
    sponsor_addr: Address,
    sponsor2_addr: Option<Address>,
    use_latest_sponsor_nonce: bool,
) -> Result<(u64, u64, Option<u64>, u128, U256, U256, bool)> {
    let erc20 = IERC20::new(cfg.token, provider);

    let (v_res, s_res, s2_opt, gas_res, allow_res, pnonce_res, code_res) = tokio::join!(
        async { provider.get_transaction_count(victim_addr).pending().await },
        async {
            if use_latest_sponsor_nonce {
                provider.get_transaction_count(sponsor_addr).await
            } else {
                provider.get_transaction_count(sponsor_addr).pending().await
            }
        },
        async {
            match sponsor2_addr {
                Some(a) => provider.get_transaction_count(a).pending().await.ok(),
                None => None,
            }
        },
        async { provider.get_gas_price().await },
        async { erc20.allowance(victim_addr, cfg.wrapper).call().await },
        async {
            if cfg.erc2612.is_some() {
                erc20.nonces(victim_addr).call().await.ok()
            } else {
                Some(U256::ZERO)
            }
        },
        async { provider.get_code_at(victim_addr).await },
    );

    let live_v = v_res.context("failed to read live victim nonce")?;
    let live_s = s_res.context("failed to read live sponsor nonce")?;
    let live_gas = gas_res.unwrap_or(100_000_000);
    let live_allow = allow_res.unwrap_or(U256::ZERO);
    let live_pnonce = pnonce_res.unwrap_or(U256::ZERO);
    let live_clean = code_res
        .map(|c| matches!(classify_code(&c), CodeClassification::CleanEoa))
        .unwrap_or(false);

    Ok((live_v, live_s, s2_opt, live_gas, live_allow, live_pnonce, live_clean))
}

/// Runs the full self-healing, multi-wave, keepalive-warmed rescue state machine!
/// Returns the total token amount rescued across completed wave(s).
pub async fn run_armed_rescue_loop(
    cfg: RescueConfig,
    victim: PrivateKeySigner,
    sponsor: PrivateKeySigner,
    sponsor2: Option<PrivateKeySigner>,
) -> Result<U256> {
    let pre = run_preflight(&cfg, &victim, &sponsor, sponsor2.as_ref()).await?;

    // On Ethereum L1 (chain_id == 1), NEVER fan out Flashbots private submissions to a public read RPC!
    let backup_rpcs = if cfg.chain_id == 1 {
        vec![]
    } else {
        vec![cfg.rpc_http.clone()]
    };
    let shooter = SequencerShooter::new(cfg.sequencer_rpc.clone(), backup_rpcs)?;
    shooter.warm_connections().await;
    let keepalive_handle = shooter.spawn_keepalive_loop(20);

    let initial_deck = build_armed_deck(
        &cfg,
        &victim,
        &sponsor,
        sponsor2.as_ref(),
        pre.victim_nonce,
        pre.sponsor_nonce,
        pre.sponsor2_nonce,
        pre.gas_price,
        cfg.priority_wei,
        pre.pre_allowance,
        pre.permit_nonce,
        pre.is_clean_eoa,
        false,
    )?;
    let initial_mode = initial_deck.mode_label;

    let deck_lock = Arc::new(RwLock::new(initial_deck));
    let own_tx_watch: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let own_tx_notify = Arc::new(Notify::new());
    let state_refresh_notify = Arc::new(Notify::new());

    // Background live state tracker: watches for `StateDirty` (nonce bumps / revokes / 7702 changes)
    // AND refreshes every 8s in ONE parallel RPC burst so our armed deck NEVER goes stale!
    let bg_state_handle = {
        let cfg_c = cfg.clone();
        let victim_c = victim.clone();
        let sponsor_c = sponsor.clone();
        let sponsor2_c = sponsor2.clone();
        let deck_c = Arc::clone(&deck_lock);
        let notify_c = Arc::clone(&state_refresh_notify);
        tokio::spawn(async move {
            let Ok(url) = cfg_c.rpc_http.parse() else {
                return;
            };
            let provider = ProviderBuilder::new().connect_http(url);
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(8)) => {}
                    _ = notify_c.notified() => {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                    }
                }
                let Ok((live_v, live_s, live_s2, live_gas, live_allow, live_pnonce, live_clean)) =
                    fetch_live_state(
                        &provider,
                        &cfg_c,
                        victim_c.address(),
                        sponsor_c.address(),
                        sponsor2_c.as_ref().map(|s| s.address()),
                        false,
                    )
                    .await
                else {
                    continue;
                };

                let needs_rebuild = {
                    let g = deck_c.read().unwrap();
                    let gas_spiked = live_gas.saturating_mul(2) > g.gas_price.saturating_mul(3);
                    g.victim_nonce != live_v
                        || g.sponsor_nonce != live_s
                        || g.sponsor2_nonce != live_s2
                        || g.pre_allowance != live_allow
                        || g.permit_nonce != live_pnonce
                        || g.is_clean_eoa != live_clean
                        || gas_spiked
                };
                if needs_rebuild {
                    let t_resign = Instant::now();
                    if let Ok(new_deck) = build_armed_deck(
                        &cfg_c,
                        &victim_c,
                        &sponsor_c,
                        sponsor2_c.as_ref(),
                        live_v,
                        live_s,
                        live_s2,
                        live_gas,
                        cfg_c.priority_wei,
                        live_allow,
                        live_pnonce,
                        live_clean,
                        false,
                    ) {
                        let mode = new_deck.mode_label;
                        let mut g = deck_c.write().unwrap();
                        *g = new_deck;
                        println!(
                            "[STATE-SYNC] Re-signed armed deck ({mode}) in {:.2}ms (v_nonce={live_v}, s_nonce={live_s}, clean={live_clean})",
                            t_resign.elapsed().as_secs_f64() * 1000.0
                        );
                    }
                }
            }
        })
    };

    let (mut feed_rx, _hint_notify) = spawn_feed_pipeline(FeedPipelineConfig {
        sequencer_feed_ws: cfg.sequencer_feed_ws.clone(),
        sequencer_sockets: cfg.sequencer_sockets,
        fast_feed_ws: cfg.fast_feed_ws.clone(),
        fast_feed_key: cfg.fast_feed_key.clone(),
        rpc_http: cfg.rpc_http.clone(),
        rpc_ws: cfg.rpc_ws.clone(),
        token: cfg.token,
        victim: victim.address(),
        wrapper: Some(cfg.wrapper),
        extra_targets: cfg.extra_targets.clone(),
        watch_unpause: cfg.watch_unpause,
        baseline_balance: pre.before_victim,
        backup_poll_ms: cfg.poll_ms,
        own_raw_tx_watch: Some(Arc::clone(&own_tx_watch)),
        own_tx_notify: Some(Arc::clone(&own_tx_notify)),
    });

    println!(
        "\n>>> ARMED ON {} [{}] (token={}, victim_nonce={}, clean_eoa={}, ladder={}, sockets={}, continuous={}) <<<",
        cfg.network_name,
        initial_mode,
        cfg.token.to_checksum(None),
        pre.victim_nonce,
        pre.is_clean_eoa,
        cfg.nonce_ladder,
        cfg.sequencer_sockets,
        cfg.continuous,
    );

    let provider = ProviderBuilder::new().connect_http(cfg.rpc_http.parse()?);
    let erc20 = IERC20::new(cfg.token, &provider);

    let mut current_safe_bal = pre.before_safe;
    let mut total_rescued = U256::ZERO;
    let mut waves_rescued: usize = 0;
    let target_waves = cfg.target_waves.unwrap_or(if cfg.continuous { usize::MAX } else { 1 });
    let deadline = cfg.max_runtime_secs.map(|s| Instant::now() + Duration::from_secs(s));

    let result: Result<U256> = async {
        loop {
            if waves_rescued >= target_waves {
                return Ok(total_rescued);
            }

            let next_ev = if let Some(dl) = deadline {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    bail!("Timed out waiting for trigger (rescued {waves_rescued}/{target_waves} waves)");
                }
                match tokio::time::timeout(rem, feed_rx.recv()).await {
                    Ok(Some(ev)) => ev,
                    Ok(None) => bail!("Feed pipeline closed unexpectedly"),
                    Err(_) => bail!("Timed out waiting for trigger (rescued {waves_rescued}/{target_waves} waves)"),
                }
            } else {
                match feed_rx.recv().await {
                    Some(ev) => ev,
                    None => bail!("Feed pipeline closed unexpectedly"),
                }
            };

            match next_ev {
                FeedEvent::StateDirty { sequence_number } => {
                    println!("[STATE-DIRTY] Detected 7702/approval tx at seq {sequence_number} -> refreshing deck!");
                    state_refresh_notify.notify_one();
                    continue;
                }
                FeedEvent::Hint { .. } | FeedEvent::OwnTxSequenced { .. } => {
                    continue;
                }
                FeedEvent::Trigger(reason) => {
                    if !cfg.broadcast {
                        println!("[DRY-RUN] Trigger hit via {reason:?}! Re-run with --broadcast to transmit.");
                        return Ok(U256::ZERO);
                    }

                    // HOT PATH: Grab pre-signed deck and FIRE BEFORE ANY `println!`!
                    let deck = deck_lock.read().unwrap().clone();
                    {
                        let mut w = own_tx_watch.lock().unwrap();
                        *w = Some(deck.primary.raw_tx_bytes.clone());
                    }

                    let fire_t0 = Instant::now();
                    let lane2_handle = deck.lane2.clone().map(|shot2| {
                        let sh = shooter.clone();
                        tokio::spawn(async move { sh.fire_prebuilt(&shot2).await })
                    });
                    let outcome = shooter.fire_prebuilt(&deck.primary).await?;
                    // Cap Lane 2 await to 250ms so a slow backup RPC never delays reconciliation!
                    let lane2_accepted = if let Some(h) = lane2_handle {
                        match tokio::time::timeout(Duration::from_millis(250), h).await {
                            Ok(Ok(Ok(o2))) => o2.is_accepted(),
                            _ => false,
                        }
                    } else {
                        false
                    };
                    let fire_ms = fire_t0.elapsed().as_secs_f64() * 1000.0;

                    // Safe to log AFTER firing!
                    println!(
                        "[FIRED] Mode={} | Trigger={reason:?} | dispatch={fire_ms:.2}ms | deck_age={:.1}s | outcome={outcome:?} | lane2_ok={lane2_accepted}",
                        deck.mode_label,
                        deck.built_at.elapsed().as_secs_f64()
                    );

                    // Self-healing reconciliation + parallel sub-ms re-sign retry loop!
                    let mut cur_prio = cfg.priority_wei;
                    let mut last_outcome = outcome;
                    let mut last_raw_bytes = deck.primary.raw_tx_bytes.clone();
                    let mut any_accepted = last_outcome.is_accepted() || lane2_accepted;
                    let mut wave_done = false;

                    for attempt in 0..4usize {
                        if let ShotOutcome::InsufficientFunds { ref message } = last_outcome {
                            bail!("ABORTED: SAFE_SPONSOR out of ETH ({message})");
                        }
                        // Fan-out NonceTooLow disambiguation: if our tx ACTUALLY landed on endpoint A
                        // whose response dropped while endpoint B returned "nonce too low", checking
                        // its receipt avoids an unnecessary double-send!
                        if matches!(last_outcome, ShotOutcome::NonceTooLow { .. }) && !last_raw_bytes.is_empty() {
                            let tx_hash = keccak256(&last_raw_bytes);
                            if let Ok(Some(rcpt)) = provider.get_transaction_receipt(tx_hash).await {
                                if rcpt.status() {
                                    any_accepted = true;
                                }
                            }
                        }
                        if any_accepted {
                            // Poll safe_recipient balance for quick confirmation (up to 3.0s),
                            // waking IMMEDIATELY if our tx is observed on the Sequencer Feed!
                            let poll_end = Instant::now() + Duration::from_millis(3000);
                            while Instant::now() < poll_end {
                                if let Ok(now_safe) = erc20.balanceOf(cfg.safe_recipient).call().await {
                                    if now_safe > current_safe_bal {
                                        let gained = now_safe - current_safe_bal;
                                        current_safe_bal = now_safe;
                                        total_rescued += gained;
                                        waves_rescued += 1;
                                        println!(
                                            "[RECOVERED] Wave #{waves_rescued} verified on-chain at SAFE_RECIPIENT: +{gained} (total rescued: {total_rescued})"
                                        );
                                        wave_done = true;
                                        break;
                                    }
                                }
                                tokio::select! {
                                    _ = tokio::time::sleep(Duration::from_millis(180)) => {}
                                    _ = own_tx_notify.notified() => {
                                        tokio::time::sleep(Duration::from_millis(35)).await;
                                    }
                                }
                            }
                            if wave_done {
                                break;
                            }
                        }

                        // Check if victim actually holds a non-zero balance right now before retrying!
                        let live_v_bal = erc20.balanceOf(victim.address()).call().await.unwrap_or(U256::ZERO);
                        if live_v_bal == U256::ZERO {
                            println!("[RE-ARM] Victim balance is 0 after shot (attempt {attempt}); re-arming...");
                            break;
                        }

                        // If Type-2 permitAndPull didn't sweep (e.g. attacker just delegated victim!),
                        // automatically escalate to atomic Type-4 `permitOrSweep`!
                        let force_type4_retry = true;

                        // If last error was `FeeTooLow` (e.g., replacement underpriced), replace the
                        // pending tx at `latest` sponsor nonce with higher priority & max_fee!
                        let use_latest_s = matches!(last_outcome, ShotOutcome::FeeTooLow { .. });

                        let (live_v, live_s, live_s2, live_gas, live_allow, live_pnonce, live_clean) =
                            fetch_live_state(
                                &provider,
                                &cfg,
                                victim.address(),
                                sponsor.address(),
                                sponsor2.as_ref().map(|s| s.address()),
                                use_latest_s,
                            )
                            .await?;

                        cur_prio = ((cur_prio.saturating_mul(3)) / 2)
                            .max(cur_prio.saturating_add(50_000_000))
                            .min(cfg.max_priority_wei.max(cur_prio));

                        let t_rs = Instant::now();
                        let retry_deck = build_armed_deck(
                            &cfg,
                            &victim,
                            &sponsor,
                            sponsor2.as_ref(),
                            live_v,
                            live_s,
                            live_s2,
                            live_gas,
                            cur_prio,
                            live_allow,
                            live_pnonce,
                            live_clean,
                            force_type4_retry,
                        )?;
                        let resign_ms = t_rs.elapsed().as_secs_f64() * 1000.0;

                        // If we already failed once on-chain despite matching nonces, the token may be
                        // paused — simulate via eth_call before burning another retry tx!
                        if attempt >= 1 {
                            let sim_data = ISafeWrapper::pullOrSweepCall {
                                victim: victim.address(),
                                expectedDelegate: cfg.delegate,
                                token: cfg.token,
                            }
                            .abi_encode();
                            let sim_req = alloy::rpc::types::TransactionRequest::default()
                                .from(sponsor.address())
                                .to(cfg.wrapper)
                                .input(sim_data.into());
                            let already_ours = ISafeWrapper::new(cfg.wrapper, &provider)
                                .isDelegatedTo(victim.address(), cfg.delegate)
                                .call()
                                .await
                                .unwrap_or(false);
                            if already_ours && provider.call(sim_req).await.is_err() {
                                println!(
                                    "[PAUSED-GUARD] Victim holds {live_v_bal} tokens but transfer reverted while delegated (likely paused) -> re-arming to wait for Unpaused!"
                                );
                                break;
                            }
                        }

                        last_raw_bytes = retry_deck.primary.raw_tx_bytes.clone();
                        {
                            let mut w = own_tx_watch.lock().unwrap();
                            *w = Some(last_raw_bytes.clone());
                        }
                        last_outcome = shooter.fire_prebuilt(&retry_deck.primary).await?;
                        any_accepted = last_outcome.is_accepted();
                        println!(
                            "[SELF-HEAL#{attempt}] Re-signed {} in {resign_ms:.2}ms (v_nonce={live_v}, s_nonce={live_s}, prio={:.3} gwei) -> {last_outcome:?}",
                            retry_deck.mode_label,
                            cur_prio as f64 / 1e9
                        );
                    }

                    // Always refresh the armed deck in ONE parallel RPC burst before waiting for the next wave!
                    if let Ok((live_v, live_s, live_s2, live_gas, live_allow, live_pnonce, live_clean)) =
                        fetch_live_state(
                            &provider,
                            &cfg,
                            victim.address(),
                            sponsor.address(),
                            sponsor2.as_ref().map(|s| s.address()),
                            false,
                        )
                        .await
                    {
                        if let Ok(fresh_deck) = build_armed_deck(
                            &cfg,
                            &victim,
                            &sponsor,
                            sponsor2.as_ref(),
                            live_v,
                            live_s,
                            live_s2,
                            live_gas,
                            cfg.priority_wei,
                            live_allow,
                            live_pnonce,
                            live_clean,
                            false,
                        ) {
                            let mut g = deck_lock.write().unwrap();
                            *g = fresh_deck;
                        }
                    }

                    // Drain duplicate trigger bursts while preserving any StateDirty signal!
                    let mut saw_dirty = false;
                    while let Ok(ev) = feed_rx.try_recv() {
                        if matches!(ev, FeedEvent::StateDirty { .. }) {
                            saw_dirty = true;
                        }
                    }
                    if saw_dirty {
                        state_refresh_notify.notify_one();
                    }
                }
            }
        }
    }
    .await;

    keepalive_handle.abort();
    bg_state_handle.abort();
    result
}
