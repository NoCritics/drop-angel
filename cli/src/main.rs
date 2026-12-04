mod abi;
mod clean;
mod deploy;
mod deployers;
mod eip7702;
mod erc3009;
mod fastfeed;
mod feed;
mod keys;
mod profile;
mod registry;
mod rescue;
mod shooter;
mod triage;
mod wargame;
mod wizard;

use crate::{
    abi::{IDropAngelDelegate, IERC20, ISafeWrapper},
    eip7702::{build_clear_7702_raw_tx, build_signed_type4_raw_tx, sign_authorization_ladder},
    keys::{confirm_safe_recipient, load_signer},
    registry::{NetworkRegistry, TargetNetwork},
    rescue::{run_armed_rescue_loop, Erc2612PermitParams, Erc3009Params, RescueConfig},
    shooter::{compute_tge_fee_caps, verify_recovery_balance, SequencerShooter},
};
use alloy::{
    primitives::Address,
    providers::{Provider, ProviderBuilder},
    sol_types::SolCall,
};
use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

const GWEI: u128 = 1_000_000_000;

#[derive(Parser, Debug)]
#[command(
    name = "drop-angel",
    version,
    about = "Zero-ETH wallet rescue for Variational Omni (USDC & $VAR). Just run `drop-angel` with no arguments!"
)]
struct Cli {
    /// Optional path to a custom networks.toml registry (defaults to embedded config)
    #[arg(long, global = true, hide = true)]
    registry: Option<PathBuf>,

    /// Target network: mainnet (Arbitrum One), testnet (Arbitrum Sepolia), or ethereum (L1)
    #[arg(long, value_enum, global = true)]
    network: Option<TargetNetwork>,

    /// Optional custom HTTP RPC URL (recommended on Mainnet if the public RPC rate-limits you)
    #[arg(long, global = true)]
    rpc_url: Option<String>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Check your hacked wallet in plain English (read-only, no private keys needed)
    Check,

    #[command(hide = true)]
    Triage {
        /// Public address of the compromised wallet (ZERO private keys required)
        #[arg(long)]
        victim: Address,
        /// Optional clean replacement wallet address to embed in the support template
        #[arg(long)]
        safe_recipient: Option<Address>,
        /// Optional output JSON file for the zero-secret evidence packet
        #[arg(long)]
        export: Option<PathBuf>,
    },

    #[command(hide = true)]
    Deploy {
        #[arg(long)]
        safe_recipient: Address,
        /// Optional second sponsor EOA for dual-lane parallel rescue (Lane A Type-2 + Lane B Type-4)
        #[arg(long)]
        safe_sponsor2: Option<Address>,
        #[arg(long)]
        sponsor_keystore: Option<PathBuf>,
        #[arg(long)]
        yes_recipient: bool,
        /// Must pass --broadcast to actually deploy on-chain (dry-run by default)
        #[arg(long)]
        broadcast: bool,
    },

    #[command(hide = true)]
    WatchDeployers {
        #[arg(long, default_value_t = 15)]
        poll_secs: u64,
    },

    #[command(name = "clear-7702", alias = "clear7702", hide = true)]
    Clear7702 {
        #[arg(long)]
        victim_keystore: Option<PathBuf>,
        #[arg(long)]
        sponsor_keystore: Option<PathBuf>,
        #[arg(long, default_value_t = 2.0)]
        priority_gwei: f64,
        /// Must pass --broadcast to actually transmit on-chain (dry-run by default)
        #[arg(long)]
        broadcast: bool,
    },

    #[command(hide = true)]
    PreApprove {
        #[arg(long)]
        wrapper: Address,
        #[arg(long)]
        delegate: Address,
        /// Token to approve (defaults to network USDC; pass verified $VAR or MockVAR for airdrop)
        #[arg(long)]
        token: Option<Address>,
        #[arg(long)]
        victim_keystore: Option<PathBuf>,
        #[arg(long)]
        sponsor_keystore: Option<PathBuf>,
        #[arg(long, default_value_t = 3)]
        nonce_ladder: u64,
        #[arg(long, default_value_t = 2.0)]
        priority_gwei: f64,
        #[arg(long)]
        broadcast: bool,
    },

    #[command(hide = true)]
    SweepNow {
        #[arg(long)]
        wrapper: Address,
        #[arg(long)]
        delegate: Address,
        #[arg(long)]
        token: Address,
        #[arg(long)]
        safe_recipient: Address,
        #[arg(long)]
        victim_keystore: Option<PathBuf>,
        #[arg(long)]
        sponsor_keystore: Option<PathBuf>,
        #[arg(long, default_value_t = 3)]
        nonce_ladder: u64,
        #[arg(long, default_value_t = 5.0)]
        priority_gwei: f64,
        #[arg(long)]
        sync_rpc: bool,
        #[arg(long)]
        yes_recipient: bool,
        #[arg(long)]
        broadcast: bool,
    },

    #[command(hide = true)]
    BuyFastFeed {
        #[arg(long)]
        sponsor_keystore: Option<PathBuf>,
        /// Number of tickets (rounds) to purchase (default: 1 = 24h on Arbitrum One)
        #[arg(long, default_value_t = 1)]
        tickets: u64,
        /// Optional custom raw API key (if omitted, generates a fresh 32-byte random key locally)
        #[arg(long)]
        api_key: Option<String>,
        /// Must pass --broadcast to actually approve, deposit, and purchase on-chain
        #[arg(long)]
        broadcast: bool,
    },

    #[command(hide = true)]
    Clean {
        #[arg(long)]
        wrapper: Address,
        #[arg(long)]
        delegate: Address,
        #[arg(long)]
        victim_keystore: Option<PathBuf>,
        #[arg(long)]
        sponsor_keystore: Option<PathBuf>,
        /// ERC-20 approval to revoke, formatted as `<TOKEN_ADDRESS>:<SPENDER_ADDRESS>` (repeatable)
        #[arg(long = "revoke")]
        revokes: Vec<String>,
        /// Permit2 AllowanceTransfer approval to lock down, formatted as `<TOKEN_ADDRESS>:<SPENDER_ADDRESS>` (repeatable)
        #[arg(long = "lockdown-permit2")]
        lockdown_permit2: Vec<String>,
        /// Immediately clear EIP-7702 back to 0x0 after revocations so Omni UI works normally
        #[arg(long)]
        clear_7702_after: bool,
        #[arg(long, default_value_t = 2.0)]
        priority_gwei: f64,
        /// Must pass --broadcast to actually transmit on-chain (dry-run by default)
        #[arg(long)]
        broadcast: bool,
    },

    #[command(hide = true)]
    RescueUsdc {
        #[arg(long)]
        wrapper: Address,
        #[arg(long)]
        delegate: Address,
        #[arg(long)]
        safe_recipient: Address,
        /// Optional exact net USDC in raw 6-decimal units (switches from universal ERC-2612 permit
        /// to exact-amount ERC-3009 `executeErc3009OrSweep`). Usually omit to handle any withdrawal amount!
        #[arg(long)]
        expected_net_usdc_raw: Option<u64>,
        /// Force atomic Type-4 `permitOrSweep` (EIP-7702 + ERC-2612) even if victim is currently CleanEoa
        #[arg(long)]
        force_7702: bool,
        #[arg(long)]
        victim_keystore: Option<PathBuf>,
        #[arg(long)]
        sponsor_keystore: Option<PathBuf>,
        /// Optional second sponsor keystore (authorized as SAFE_SPONSOR_2) for dual-lane parallel rescue
        #[arg(long)]
        sponsor2_keystore: Option<PathBuf>,
        /// Optional commercial WSS RPC URL for `eth_subscribe("logs")` internal-transfer fallback
        #[arg(long)]
        rpc_ws: Option<String>,
        /// Enable Profile B --turbo mode using Arbitrum Fast Feed (prompts masked for key if --fast-feed-key omitted)
        #[arg(long)]
        turbo: bool,
        #[arg(long)]
        fast_feed_key: Option<String>,
        /// Number of redundant staggered FREE Sequencer Feed sockets (1..=3, default 2)
        #[arg(long, default_value_t = 2)]
        sockets: usize,
        #[arg(long, default_value_t = 150)]
        poll_ms: u64,
        #[arg(long, default_value_t = 10.0)]
        priority_gwei: f64,
        /// Maximum escalated priority fee cap (gwei) during self-healing retries
        #[arg(long, default_value_t = 50.0)]
        max_priority_gwei: f64,
        #[arg(long)]
        sync_rpc: bool,
        /// Stay armed after rescuing Wave 1 to catch multiple withdrawals
        #[arg(long)]
        continuous: bool,
        #[arg(long)]
        yes_recipient: bool,
        #[arg(long)]
        broadcast: bool,
    },

    #[command(hide = true)]
    RescueVar {
        #[arg(long)]
        wrapper: Address,
        #[arg(long)]
        delegate: Address,
        #[arg(long)]
        safe_recipient: Address,
        /// Verified $VAR token address (required until networks.toml is updated post-announcement; use MockVAR on Sepolia)
        #[arg(long)]
        var_token: Option<Address>,
        /// Optional verified airdrop distributor contract address (triggers instant Hint/Calldata detection)
        #[arg(long)]
        distributor: Option<Address>,
        /// Enable ERC-2612 `permitOrSweep` / `permitAndPull` if $VAR implements EIP-2612
        #[arg(long)]
        use_permit: bool,
        /// Optional EIP-712 version string for --use-permit (defaults to "1")
        #[arg(long, default_value = "1")]
        permit_version: String,
        #[arg(long)]
        victim_keystore: Option<PathBuf>,
        #[arg(long)]
        sponsor_keystore: Option<PathBuf>,
        /// Optional second sponsor keystore (authorized as SAFE_SPONSOR_2) for dual-lane parallel rescue
        #[arg(long)]
        sponsor2_keystore: Option<PathBuf>,
        /// Optional commercial WSS RPC URL for `eth_subscribe("logs")` internal-transfer fallback
        #[arg(long)]
        rpc_ws: Option<String>,
        /// Enable Profile B --turbo mode using Arbitrum Fast Feed (`wss://arb1-txfeed.arbitrum.io/`)
        #[arg(long)]
        turbo: bool,
        #[arg(long)]
        fast_feed_key: Option<String>,
        /// Number of redundant staggered FREE Sequencer Feed sockets (1..=3, default 2)
        #[arg(long, default_value_t = 2)]
        sockets: usize,
        #[arg(long, default_value_t = 3)]
        nonce_ladder: u64,
        #[arg(long, default_value_t = 150)]
        poll_ms: u64,
        #[arg(long, default_value_t = 15.0)]
        priority_gwei: f64,
        /// Maximum escalated priority fee cap (gwei) during self-healing retries
        #[arg(long, default_value_t = 75.0)]
        max_priority_gwei: f64,
        #[arg(long)]
        sync_rpc: bool,
        /// Stay armed after rescuing Wave 1 to catch Wave 2 / subsequent tranches!
        #[arg(long)]
        continuous: bool,
        #[arg(long)]
        yes_recipient: bool,
        #[arg(long)]
        broadcast: bool,
    },

    #[command(hide = true)]
    Wargame {
        /// Path to testnet-only BIP-39 mnemonic file (ONLY allowed on Arbitrum Sepolia 421614!)
        #[arg(long, default_value = "../env.txt")]
        mnemonic_file: PathBuf,
        /// Path to compiled Solidity JSON artifacts directory
        #[arg(long, default_value = "../contracts/out")]
        contracts_out: PathBuf,
    },

    #[command(hide = true)]
    Bench {
        #[arg(long, default_value = "../env.txt")]
        mnemonic_file: PathBuf,
        #[arg(long, default_value = "../contracts/out")]
        contracts_out: PathBuf,
        #[arg(long)]
        wrapper: Address,
        #[arg(long)]
        delegate: Address,
        #[arg(long)]
        mock_var: Address,
        #[arg(long)]
        sweeper: Address,
        #[arg(long, default_value_t = 5)]
        rounds: usize,
    },

    #[command(hide = true)]
    Stress {
        #[arg(long, default_value = "../env.txt")]
        mnemonic_file: PathBuf,
        #[arg(long, default_value = "../contracts/out")]
        contracts_out: PathBuf,
        #[arg(long)]
        mock_var: Address,
        #[arg(long)]
        sweeper: Address,
        /// Optional pre-deployed SafeWrapper v2 address (skips re-deploying)
        #[arg(long)]
        wrapper: Option<Address>,
        /// Optional pre-deployed DropAngelDelegate v2 address (skips re-deploying)
        #[arg(long)]
        delegate: Option<Address>,
        /// Optional pre-deployed MockDistributor address (skips re-deploying)
        #[arg(long)]
        distributor: Option<Address>,
    },

    #[command(hide = true)]
    UsdcLiveTest {
        #[arg(long, default_value = "../env.txt")]
        mnemonic_file: PathBuf,
        #[arg(long)]
        wrapper: Option<Address>,
        #[arg(long)]
        delegate: Option<Address>,
        #[arg(long)]
        sweeper: Address,
    },

    #[command(hide = true)]
    OmniLiveWatch {
        #[arg(long, default_value = "../env.txt")]
        mnemonic_file: PathBuf,
        #[arg(long)]
        wrapper: Address,
        #[arg(long)]
        settlement_pool: Address,
        #[arg(long, default_value_t = 300)]
        timeout_secs: u64,
    },

    #[command(hide = true)]
    OmniLiveRace {
        #[arg(long, default_value = "../env.txt")]
        mnemonic_file: PathBuf,
        #[arg(long)]
        wrapper: Address,
        #[arg(long)]
        sweeper: Address,
        #[arg(long)]
        settlement_pool: Address,
        #[arg(long, default_value_t = 600)]
        timeout_secs: u64,
    },
}

fn gwei_to_wei(gwei: f64) -> Result<u128> {
    if !gwei.is_finite() || gwei < 0.0 || gwei > 100_000.0 {
        bail!("invalid fee value '{gwei}' gwei (must be finite and between 0 and 100000)");
    }
    Ok((gwei * GWEI as f64).round() as u128)
}

fn require_explicit_network(net: Option<TargetNetwork>, cmd_name: &str) -> Result<TargetNetwork> {
    net.with_context(|| {
        format!("`{cmd_name}` requires an explicit `--network mainnet|sepolia|ethereum` flag (or run `drop-angel` with no arguments for the guided flow)")
    })
}

fn main() -> Result<()> {
    std::thread::Builder::new()
        .name("drop-angel-main".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(8 * 1024 * 1024)
                .build()?
                .block_on(async_main())
        })?
        .join()
        .map_err(|_| anyhow::anyhow!("main runtime thread panicked"))?
}

fn resolve_turbo_fast_feed(
    turbo: bool,
    fast_feed_ws_url: &str,
    cli_key: Option<String>,
) -> Result<(Option<String>, Option<String>)> {
    if !turbo {
        return Ok((None, None));
    }
    if fast_feed_ws_url.trim().is_empty() {
        bail!("--turbo (Arbitrum Fast Feed) is not available on this network");
    }
    let key = match cli_key {
        Some(k) if !k.trim().is_empty() => k.trim().to_string(),
        _ => {
            let prompted = rpassword::prompt_password("Enter Arbitrum Fast Feed API key (hidden): ")?;
            let trimmed = prompted.trim().to_string();
            if trimmed.is_empty() {
                bail!("--turbo requires a non-empty Fast Feed API key");
            }
            trimmed
        }
    };
    Ok((Some(fast_feed_ws_url.to_string()), Some(key)))
}

async fn async_main() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();
    let reg = NetworkRegistry::load_or_embedded(cli.registry.as_deref())?;
    let selected_network = cli.network.unwrap_or(TargetNetwork::ArbitrumSepolia);
    let net_cfg = reg.get(selected_network);
    let rpc_http = cli.rpc_url.clone().unwrap_or_else(|| net_cfg.rpc_http.clone());

    let Some(command) = cli.command else {
        Box::pin(wizard::run_guided_flow(&reg, cli.network, cli.rpc_url.as_deref())).await?;
        return Ok(());
    };

    match command {
        Commands::Check => {
            Box::pin(wizard::wizard_check(&reg)).await?;
        }

        Commands::Triage {
            victim,
            safe_recipient,
            export,
        } => {
            triage::run_triage(&reg, victim, safe_recipient, export.as_deref()).await?;
        }

        Commands::Deploy {
            safe_recipient,
            safe_sponsor2,
            sponsor_keystore,
            yes_recipient,
            broadcast,
        } => {
            let net = require_explicit_network(cli.network, "deploy")?;
            let net_cfg = reg.get(net);
            let rpc_http = cli.rpc_url.clone().unwrap_or_else(|| net_cfg.rpc_http.clone());
            confirm_safe_recipient(safe_recipient, yes_recipient)?;
            let sponsor = load_signer("SAFE_SPONSOR", sponsor_keystore.as_deref())?;
            let (wrapper, delegate) = deploy::deploy_user_contracts(
                net_cfg,
                &rpc_http,
                &sponsor,
                safe_recipient,
                safe_sponsor2.unwrap_or(Address::ZERO),
                broadcast,
            )
            .await?;
            if broadcast {
                println!("\nSave these two immutable addresses for advanced commands:");
                println!("  --wrapper  {}", wrapper.to_checksum(None));
                println!("  --delegate {}", delegate.to_checksum(None));
                let mut prof = profile::UserProfile::load_default()?;
                prof.set(net, safe_recipient, wrapper, delegate);
                match prof.save_default() {
                    Ok(p) => println!("  [SAVED] Public setup saved to {}", p.display()),
                    Err(e) => eprintln!("  [WARNING] Deployed on-chain, but failed to save profile: {e}"),
                }
            } else {
                println!("[DRY-RUN] Re-run with --broadcast to deploy on-chain.");
            }
        }

        Commands::WatchDeployers { poll_secs } => {
            deployers::watch_variational_deployers(&reg, poll_secs).await?;
        }

        Commands::Clear7702 {
            victim_keystore,
            sponsor_keystore,
            priority_gwei,
            broadcast,
        } => {
            let net = require_explicit_network(cli.network, "clear-7702")?;
            let net_cfg = reg.get(net);
            let rpc_http = cli.rpc_url.clone().unwrap_or_else(|| net_cfg.rpc_http.clone());
            let victim = load_signer("COMPROMISED_VICTIM", victim_keystore.as_deref())?;
            let sponsor = load_signer("SAFE_SPONSOR", sponsor_keystore.as_deref())?;
            let provider = ProviderBuilder::new().connect_http(rpc_http.parse()?);

            let live_chain_id = provider.get_chain_id().await?;
            if live_chain_id != net_cfg.chain_id {
                bail!("chain_id mismatch: RPC returned {live_chain_id}, expected {}", net_cfg.chain_id);
            }
            let v_nonce = provider.get_transaction_count(victim.address()).pending().await?;
            let s_nonce = provider.get_transaction_count(sponsor.address()).pending().await?;
            let gas_price = provider.get_gas_price().await?;
            let (prio, max_fee) = compute_tge_fee_caps(gas_price, gwei_to_wei(priority_gwei)?);

            let raw = build_clear_7702_raw_tx(
                &victim,
                &sponsor,
                net_cfg.chain_id,
                v_nonce,
                s_nonce,
                prio,
                max_fee,
            )?;

            println!("[CLEAR-7702] Network: {} ({})", net_cfg.name, net_cfg.chain_id);
            println!("  Victim:  {} (nonce {v_nonce}) -> delegate cleared to 0x0000...0000", victim.address().to_checksum(None));
            println!("  Sponsor: {} (nonce {s_nonce}) pays 100% of gas (0 ETH sent to victim)", sponsor.address().to_checksum(None));

            if !broadcast {
                println!("[DRY-RUN] Built signed Type-4 tx ({} bytes). Re-run with --broadcast to transmit.", raw.len() / 2);
                return Ok(());
            }

            let backups = if net_cfg.chain_id == 1 { vec![] } else { vec![rpc_http] };
            let shooter = SequencerShooter::new(net_cfg.sequencer_rpc.clone(), backups)?;
            shooter.fire_raw_tx(&raw, false).await?;
        }

        Commands::PreApprove {
            wrapper,
            delegate,
            token,
            victim_keystore,
            sponsor_keystore,
            nonce_ladder,
            priority_gwei,
            broadcast,
        } => {
            let net = require_explicit_network(cli.network, "pre-approve")?;
            let net_cfg = reg.get(net);
            let rpc_http = cli.rpc_url.clone().unwrap_or_else(|| net_cfg.rpc_http.clone());
            let token_addr = match token {
                Some(t) => net_cfg.resolve_var_token(Some(t))?,
                None => net_cfg.usdc_address()?,
            };
            let victim = load_signer("COMPROMISED_VICTIM", victim_keystore.as_deref())?;
            let sponsor = load_signer("SAFE_SPONSOR", sponsor_keystore.as_deref())?;
            if victim.address() == sponsor.address() {
                bail!("SAFETY ABORT: victim and sponsor cannot be the same address!");
            }
            let provider = ProviderBuilder::new().connect_http(rpc_http.parse()?);

            let wrapper_ro = ISafeWrapper::new(wrapper, &provider);
            let delegate_ro = IDropAngelDelegate::new(delegate, &provider);
            let (live_chain_id, w_recip, w_s1, w_s2, d_recip, d_caller, v_nonce, s_nonce, gas_price) = tokio::try_join!(
                async { provider.get_chain_id().await.context("get_chain_id failed") },
                async { wrapper_ro.SAFE_RECIPIENT().call().await.context("SafeWrapper.SAFE_RECIPIENT failed") },
                async { wrapper_ro.SAFE_SPONSOR().call().await.context("SafeWrapper.SAFE_SPONSOR failed") },
                async { Ok::<_, anyhow::Error>(wrapper_ro.SAFE_SPONSOR_2().call().await.unwrap_or(Address::ZERO)) },
                async { delegate_ro.SAFE_RECIPIENT().call().await.context("DropAngelDelegate.SAFE_RECIPIENT failed") },
                async { delegate_ro.SAFE_CALLER().call().await.context("DropAngelDelegate.SAFE_CALLER failed") },
                async { provider.get_transaction_count(victim.address()).pending().await.context("victim nonce failed") },
                async { provider.get_transaction_count(sponsor.address()).pending().await.context("sponsor nonce failed") },
                async { provider.get_gas_price().await.context("get_gas_price failed") },
            )?;
            if live_chain_id != net_cfg.chain_id {
                bail!("chain_id mismatch: RPC returned {live_chain_id}, expected {}", net_cfg.chain_id);
            }
            if sponsor.address() != w_s1 && (w_s2 == Address::ZERO || sponsor.address() != w_s2) {
                bail!("ABORTED: SAFE_SPONSOR ({}) is NOT authorized on SafeWrapper!", sponsor.address());
            }
            if d_caller != wrapper || d_recip != w_recip {
                bail!("ABORTED: DropAngelDelegate bindings (caller={d_caller}, recipient={d_recip}) do not match SafeWrapper!");
            }
            let (prio, max_fee) = compute_tge_fee_caps(gas_price, gwei_to_wei(priority_gwei)?);

            let auths = sign_authorization_ladder(&victim, net_cfg.chain_id, delegate, v_nonce, nonce_ladder)?;
            let calldata = ISafeWrapper::guardedApprove7702Call {
                victim: victim.address(),
                expectedDelegate: delegate,
                token: token_addr,
            }
            .abi_encode();

            let raw = build_signed_type4_raw_tx(
                &sponsor,
                net_cfg.chain_id,
                s_nonce,
                wrapper,
                calldata.into(),
                auths,
                1_200_000,
                prio,
                max_fee,
            )?;

            println!("[PRE-APPROVE] Token: {} -> Spender (SafeWrapper): {}", token_addr.to_checksum(None), wrapper.to_checksum(None));
            println!("  Remember: run `drop-angel clear-7702` afterward if you still need to log into omni.variational.io!");
            if !broadcast {
                println!("[DRY-RUN] Built signed Type-4 pre-approve tx. Pass --broadcast to transmit.");
                return Ok(());
            }

            let backups = if net_cfg.chain_id == 1 { vec![] } else { vec![rpc_http] };
            let shooter = SequencerShooter::new(net_cfg.sequencer_rpc.clone(), backups)?;
            shooter.fire_raw_tx(&raw, false).await?;
        }

        Commands::SweepNow {
            wrapper,
            delegate,
            token,
            safe_recipient,
            victim_keystore,
            sponsor_keystore,
            nonce_ladder,
            priority_gwei,
            sync_rpc,
            yes_recipient,
            broadcast,
        } => {
            let net = require_explicit_network(cli.network, "sweep-now")?;
            let net_cfg = reg.get(net);
            let rpc_http = cli.rpc_url.clone().unwrap_or_else(|| net_cfg.rpc_http.clone());
            let token_addr = net_cfg.resolve_var_token(Some(token))?;
            confirm_safe_recipient(safe_recipient, yes_recipient)?;

            let victim = load_signer("COMPROMISED_VICTIM", victim_keystore.as_deref())?;
            let sponsor = load_signer("SAFE_SPONSOR", sponsor_keystore.as_deref())?;
            if victim.address() == safe_recipient || victim.address() == sponsor.address() {
                bail!("SAFETY ABORT: victim cannot equal safe_recipient or sponsor!");
            }
            let provider = ProviderBuilder::new().connect_http(rpc_http.parse()?);

            let wrapper_ro = ISafeWrapper::new(wrapper, &provider);
            let delegate_ro = IDropAngelDelegate::new(delegate, &provider);
            let erc20 = IERC20::new(token_addr, &provider);
            let (live_chain_id, w_recip, w_s1, w_s2, d_recip, d_caller, before_safe, victim_bal, v_nonce, s_nonce, gas_price) = tokio::try_join!(
                async { provider.get_chain_id().await.context("get_chain_id failed") },
                async { wrapper_ro.SAFE_RECIPIENT().call().await.context("failed to read SafeWrapper.SAFE_RECIPIENT") },
                async { wrapper_ro.SAFE_SPONSOR().call().await.context("failed to read SafeWrapper.SAFE_SPONSOR") },
                async { Ok::<_, anyhow::Error>(wrapper_ro.SAFE_SPONSOR_2().call().await.unwrap_or(Address::ZERO)) },
                async { delegate_ro.SAFE_RECIPIENT().call().await.context("failed to read DropAngelDelegate.SAFE_RECIPIENT") },
                async { delegate_ro.SAFE_CALLER().call().await.context("failed to read DropAngelDelegate.SAFE_CALLER") },
                async { erc20.balanceOf(safe_recipient).call().await.context("balanceOf(safe) failed") },
                async { erc20.balanceOf(victim.address()).call().await.context("balanceOf(victim) failed") },
                async { provider.get_transaction_count(victim.address()).pending().await.context("victim nonce failed") },
                async { provider.get_transaction_count(sponsor.address()).pending().await.context("sponsor nonce failed") },
                async { provider.get_gas_price().await.context("get_gas_price failed") },
            )?;
            if live_chain_id != net_cfg.chain_id {
                bail!("chain_id mismatch: RPC returned {live_chain_id}, expected {}", net_cfg.chain_id);
            }
            if w_recip != safe_recipient || d_recip != safe_recipient || d_caller != wrapper {
                bail!("ABORTED: SafeWrapper/DropAngelDelegate bindings do not match --safe-recipient / --wrapper!");
            }
            if sponsor.address() != w_s1 && (w_s2 == Address::ZERO || sponsor.address() != w_s2) {
                bail!("ABORTED: SAFE_SPONSOR ({}) is NOT authorized on SafeWrapper!", sponsor.address());
            }

            println!("[SWEEP-NOW] Victim balance: {victim_bal} | SafeRecipient before: {before_safe}");
            let (prio, max_fee) = compute_tge_fee_caps(gas_price, gwei_to_wei(priority_gwei)?);

            let auths = sign_authorization_ladder(&victim, net_cfg.chain_id, delegate, v_nonce, nonce_ladder)?;
            let calldata = ISafeWrapper::pullOrSweepCall {
                victim: victim.address(),
                expectedDelegate: delegate,
                token: token_addr,
            }
            .abi_encode();

            let raw = build_signed_type4_raw_tx(
                &sponsor,
                net_cfg.chain_id,
                s_nonce,
                wrapper,
                calldata.into(),
                auths,
                1_500_000,
                prio,
                max_fee,
            )?;

            if !broadcast {
                println!("[DRY-RUN] Built signed Type-4 pullOrSweep tx. Pass --broadcast to transmit.");
                return Ok(());
            }

            let backups = if net_cfg.chain_id == 1 { vec![] } else { vec![rpc_http.clone()] };
            let shooter = SequencerShooter::new(net_cfg.sequencer_rpc.clone(), backups)?;
            shooter.fire_raw_tx(&raw, sync_rpc).await?;
            verify_recovery_balance(&rpc_http, token_addr, safe_recipient, before_safe, 20).await?;
        }

        Commands::BuyFastFeed {
            sponsor_keystore,
            tickets,
            api_key,
            broadcast,
        } => {
            let net = require_explicit_network(cli.network, "buy-fast-feed")?;
            let net_cfg = reg.get(net);
            let rpc_http = cli.rpc_url.clone().unwrap_or_else(|| net_cfg.rpc_http.clone());
            let sponsor = load_signer("SAFE_SPONSOR", sponsor_keystore.as_deref())?;
            fastfeed::buy_fast_feed_ticket(net_cfg, &rpc_http, &sponsor, tickets, api_key, broadcast)
                .await?;
        }

        Commands::Clean {
            wrapper,
            delegate,
            victim_keystore,
            sponsor_keystore,
            revokes,
            lockdown_permit2,
            clear_7702_after,
            priority_gwei,
            broadcast,
        } => {
            let net = require_explicit_network(cli.network, "clean")?;
            let net_cfg = reg.get(net);
            let rpc_http = cli.rpc_url.clone().unwrap_or_else(|| net_cfg.rpc_http.clone());
            let victim = load_signer("COMPROMISED_VICTIM", victim_keystore.as_deref())?;
            let sponsor = load_signer("SAFE_SPONSOR", sponsor_keystore.as_deref())?;
            clean::run_clean_wallet(
                net_cfg,
                &rpc_http,
                wrapper,
                delegate,
                &victim,
                &sponsor,
                &revokes,
                &lockdown_permit2,
                clear_7702_after,
                gwei_to_wei(priority_gwei)?,
                broadcast,
            )
            .await?;
        }

        Commands::RescueUsdc {
            wrapper,
            delegate,
            safe_recipient,
            expected_net_usdc_raw,
            force_7702,
            victim_keystore,
            sponsor_keystore,
            sponsor2_keystore,
            rpc_ws,
            turbo,
            fast_feed_key,
            sockets,
            poll_ms,
            priority_gwei,
            max_priority_gwei,
            sync_rpc,
            continuous,
            yes_recipient,
            broadcast,
        } => {
            let net = require_explicit_network(cli.network, "rescue-usdc")?;
            let net_cfg = reg.get(net);
            let rpc_http = cli.rpc_url.clone().unwrap_or_else(|| net_cfg.rpc_http.clone());
            let prio_wei = gwei_to_wei(priority_gwei)?;
            let max_prio_wei = gwei_to_wei(max_priority_gwei)?;
            if max_prio_wei < prio_wei {
                bail!("--max-priority-gwei ({max_priority_gwei}) must be >= --priority-gwei ({priority_gwei})");
            }
            let usdc_addr = net_cfg.usdc_address()?;
            confirm_safe_recipient(safe_recipient, yes_recipient)?;

            let victim = load_signer("COMPROMISED_VICTIM", victim_keystore.as_deref())?;
            let sponsor = load_signer("SAFE_SPONSOR", sponsor_keystore.as_deref())?;
            if victim.address() == safe_recipient || victim.address() == sponsor.address() {
                bail!("SAFETY ABORT: victim cannot equal safe_recipient or sponsor!");
            }
            let sponsor2 = match sponsor2_keystore {
                Some(p) => Some(load_signer("SAFE_SPONSOR_2", Some(&p))?),
                None => None,
            };

            let mut extra_targets = Vec::new();
            if let Some(oracle) = net_cfg.oracle_address()? {
                extra_targets.push(oracle);
            }

            let (fast_feed_ws, resolved_ff_key) =
                resolve_turbo_fast_feed(turbo, &net_cfg.fast_feed_ws, fast_feed_key)?;

            // Default: universal ERC-2612 `permitAndPull` (Type-2 ~89k gas when CleanEoa) with
            // automatic Type-4 `permitOrSweep` fallback! If `--expected-net-usdc-raw` is passed,
            // uses exact-amount ERC-3009 `executeErc3009OrSweep` instead.
            let (erc3009, erc2612) = if let Some(exact) = expected_net_usdc_raw {
                (
                    Some(Erc3009Params {
                        eip712_name: net_cfg.usdc_eip712_name.clone(),
                        eip712_version: net_cfg.usdc_eip712_version.clone(),
                        expected_net_raw: exact as u128,
                    }),
                    None,
                )
            } else {
                (
                    None,
                    Some(Erc2612PermitParams {
                        eip712_name: net_cfg.usdc_eip712_name.clone(),
                        eip712_version: net_cfg.usdc_eip712_version.clone(),
                        prefer_type2_when_clean: !force_7702,
                    }),
                )
            };

            let cfg = RescueConfig {
                chain_id: net_cfg.chain_id,
                network_name: net_cfg.name.clone(),
                rpc_http,
                rpc_ws,
                sequencer_rpc: net_cfg.sequencer_rpc.clone(),
                sequencer_feed_ws: net_cfg.sequencer_feed_ws.clone(),
                sequencer_sockets: sockets,
                fast_feed_ws,
                fast_feed_key: resolved_ff_key,
                wrapper,
                delegate,
                safe_recipient,
                token: usdc_addr,
                extra_targets,
                watch_unpause: false,
                nonce_ladder: 3,
                poll_ms,
                priority_wei: prio_wei,
                max_priority_wei: max_prio_wei,
                sync_rpc,
                broadcast,
                continuous,
                target_waves: None,
                max_runtime_secs: None,
                erc3009,
                erc2612,
            };

            run_armed_rescue_loop(cfg, victim, sponsor, sponsor2).await?;
        }

        Commands::RescueVar {
            wrapper,
            delegate,
            safe_recipient,
            var_token,
            distributor,
            use_permit,
            permit_version,
            victim_keystore,
            sponsor_keystore,
            sponsor2_keystore,
            rpc_ws,
            turbo,
            fast_feed_key,
            sockets,
            nonce_ladder,
            poll_ms,
            priority_gwei,
            max_priority_gwei,
            sync_rpc,
            continuous,
            yes_recipient,
            broadcast,
        } => {
            let net = require_explicit_network(cli.network, "rescue-var")?;
            let net_cfg = reg.get(net);
            let rpc_http = cli.rpc_url.clone().unwrap_or_else(|| net_cfg.rpc_http.clone());
            let prio_wei = gwei_to_wei(priority_gwei)?;
            let max_prio_wei = gwei_to_wei(max_priority_gwei)?;
            if max_prio_wei < prio_wei {
                bail!("--max-priority-gwei ({max_priority_gwei}) must be >= --priority-gwei ({priority_gwei})");
            }
            let token_addr = net_cfg.resolve_var_token(var_token)?;
            confirm_safe_recipient(safe_recipient, yes_recipient)?;

            let victim = load_signer("COMPROMISED_VICTIM", victim_keystore.as_deref())?;
            let sponsor = load_signer("SAFE_SPONSOR", sponsor_keystore.as_deref())?;
            if victim.address() == safe_recipient || victim.address() == sponsor.address() {
                bail!("SAFETY ABORT: victim cannot equal safe_recipient or sponsor!");
            }
            let sponsor2 = match sponsor2_keystore {
                Some(p) => Some(load_signer("SAFE_SPONSOR_2", Some(&p))?),
                None => None,
            };

            let mut extra_targets = Vec::new();
            if let Some(dist) = crate::registry::NetworkConfig::parse_opt_addr(&net_cfg.var_distributor)? {
                extra_targets.push(dist);
            }
            if let Some(d) = distributor {
                if !extra_targets.contains(&d) {
                    extra_targets.push(d);
                }
            }

            let (fast_feed_ws, resolved_ff_key) =
                resolve_turbo_fast_feed(turbo, &net_cfg.fast_feed_ws, fast_feed_key)?;

            let erc2612 = if use_permit {
                let provider = ProviderBuilder::new().connect_http(rpc_http.parse()?);
                let token_name = IERC20::new(token_addr, &provider)
                    .name()
                    .call()
                    .await
                    .context("failed to read token.name() for --use-permit")?;
                Some(Erc2612PermitParams {
                    eip712_name: token_name,
                    eip712_version: permit_version,
                    prefer_type2_when_clean: false, // For $VAR push, always arm atomic Type-4 permitOrSweep!
                })
            } else {
                None
            };

            let cfg = RescueConfig {
                chain_id: net_cfg.chain_id,
                network_name: net_cfg.name.clone(),
                rpc_http,
                rpc_ws,
                sequencer_rpc: net_cfg.sequencer_rpc.clone(),
                sequencer_feed_ws: net_cfg.sequencer_feed_ws.clone(),
                sequencer_sockets: sockets,
                fast_feed_ws,
                fast_feed_key: resolved_ff_key,
                wrapper,
                delegate,
                safe_recipient,
                token: token_addr,
                extra_targets,
                watch_unpause: true,
                nonce_ladder,
                poll_ms,
                priority_wei: prio_wei,
                max_priority_wei: max_prio_wei,
                sync_rpc,
                broadcast,
                continuous,
                target_waves: None,
                max_runtime_secs: None,
                erc3009: None,
                erc2612,
            };

            run_armed_rescue_loop(cfg, victim, sponsor, sponsor2).await?;
        }

        Commands::Wargame {
            mnemonic_file,
            contracts_out,
        } => {
            Box::pin(wargame::run_sepolia_wargame(net_cfg, &rpc_http, &mnemonic_file, &contracts_out)).await?;
        }

        Commands::Bench {
            mnemonic_file,
            contracts_out,
            wrapper,
            delegate,
            mock_var,
            sweeper,
            rounds,
        } => {
            Box::pin(wargame::run_sepolia_benchmarks(
                net_cfg,
                &rpc_http,
                &mnemonic_file,
                &contracts_out,
                wrapper,
                delegate,
                mock_var,
                sweeper,
                rounds,
            ))
            .await?;
        }

        Commands::Stress {
            mnemonic_file,
            contracts_out,
            mock_var,
            sweeper,
            wrapper,
            delegate,
            distributor,
        } => {
            Box::pin(wargame::run_sepolia_stress_suite(
                net_cfg,
                &rpc_http,
                &mnemonic_file,
                &contracts_out,
                mock_var,
                sweeper,
                wrapper,
                delegate,
                distributor,
            ))
            .await?;
        }

        Commands::UsdcLiveTest {
            mnemonic_file,
            wrapper,
            delegate,
            sweeper,
        } => {
            Box::pin(wargame::run_sepolia_usdc_suite(
                net_cfg,
                &rpc_http,
                &mnemonic_file,
                wrapper,
                delegate,
                sweeper,
            ))
            .await?;
        }

        Commands::OmniLiveWatch {
            mnemonic_file,
            wrapper,
            settlement_pool,
            timeout_secs,
        } => {
            Box::pin(wargame::run_sepolia_omni_live_watch(
                net_cfg,
                &rpc_http,
                &mnemonic_file,
                wrapper,
                settlement_pool,
                timeout_secs,
            ))
            .await?;
        }

        Commands::OmniLiveRace {
            mnemonic_file,
            wrapper,
            sweeper,
            settlement_pool,
            timeout_secs,
        } => {
            Box::pin(wargame::run_sepolia_omni_live_race(
                net_cfg,
                &rpc_http,
                &mnemonic_file,
                wrapper,
                sweeper,
                settlement_pool,
                timeout_secs,
            ))
            .await?;
        }
    }

    Ok(())
}
