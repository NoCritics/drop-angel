use crate::abi::IERC20;
use alloy::{
    consensus::{SignableTransaction, TxEip1559, TxEnvelope},
    eips::eip2718::Encodable2718,
    primitives::{Address, Bytes, U256},
    providers::ProviderBuilder,
    signers::{local::PrivateKeySigner, SignerSync},
};
use anyhow::{bail, Context, Result};
use bytes::Bytes as RawBytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use reqwest::Client;
use serde_json::{json, Value};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

/// Typed outcome of firing a pre-signed transaction across all configured RPC endpoints.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub enum ShotOutcome {
    Accepted {
        endpoint: String,
        result: Value,
        elapsed_ms: f64,
    },
    AlreadyKnown {
        endpoint: String,
        elapsed_ms: f64,
    },
    Reverted {
        endpoint: String,
        result: Value,
        elapsed_ms: f64,
    },
    NonceTooLow {
        message: String,
    },
    FeeTooLow {
        message: String,
    },
    InsufficientFunds {
        message: String,
    },
    Rejected {
        errors: Vec<String>,
    },
}

impl ShotOutcome {
    pub fn is_accepted(&self) -> bool {
        matches!(self, Self::Accepted { .. } | Self::AlreadyKnown { .. })
    }
}

/// Pre-serialized JSON-RPC HTTP body bytes (`bytes::Bytes`, zero-copy `Arc` clone across endpoints!)
/// ready to write straight onto warmed HTTP/2 + TLS sockets with ZERO serialization on the hot path.
#[derive(Clone)]
#[allow(dead_code)]
pub struct PrebuiltShot {
    pub method: &'static str,
    pub body: RawBytes,
    pub raw_tx_bytes: Vec<u8>,
    pub sponsor_nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
}

impl PrebuiltShot {
    pub fn new(raw_tx_hex: &str, use_sync: bool) -> Result<Self> {
        Self::new_with_meta(raw_tx_hex, use_sync, 0, 0, 0)
    }

    pub fn new_with_meta(
        raw_tx_hex: &str,
        use_sync: bool,
        sponsor_nonce: u64,
        max_priority_fee_per_gas: u128,
        max_fee_per_gas: u128,
    ) -> Result<Self> {
        let method = if use_sync {
            "eth_sendRawTransactionSync"
        } else {
            "eth_sendRawTransaction"
        };
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": [raw_tx_hex]
        }))?;
        let raw_tx_bytes = hex::decode(raw_tx_hex.trim_start_matches("0x"))
            .context("invalid hex in raw_tx_hex")?;
        Ok(Self {
            method,
            body: RawBytes::from(body),
            raw_tx_bytes,
            sponsor_nonce,
            max_priority_fee_per_gas,
            max_fee_per_gas,
        })
    }
}

/// Computes TGE-safe Arbitrum PGA fee caps with base-fee headroom decoupled from the tip:
/// `max_fee = max(gas_price * 20, 2 gwei) + priority_wei` so even a 20x TGE congestion spike
/// never triggers `max fee per gas less than block base fee`!
pub fn compute_tge_fee_caps(gas_price: u128, priority_wei: u128) -> (u128, u128) {
    let min_headroom: u128 = 2_000_000_000; // 2 gwei minimum base-fee buffer
    let base_headroom = gas_price.saturating_mul(20).max(min_headroom);
    let max_fee = base_headroom.saturating_add(priority_wei);
    (priority_wei, max_fee)
}

/// Warmed HTTP/2 + TCP keep-alive JSON-RPC shooter targeting Arbitrum One's Direct Sequencer
/// endpoint (`https://arb1-sequencer.arbitrum.io/rpc`) plus backup RPCs via first-accept-wins fan-out.
#[derive(Clone)]
pub struct SequencerShooter {
    client: Client,
    endpoints: Arc<Vec<String>>,
}

impl SequencerShooter {
    pub fn new(sequencer_url: String, backup_urls: Vec<String>) -> Result<Self> {
        let client = Client::builder()
            .tcp_nodelay(true)
            .tcp_keepalive(Duration::from_secs(15))
            .http2_keep_alive_interval(Duration::from_secs(15))
            .http2_keep_alive_timeout(Duration::from_secs(3))
            .http2_keep_alive_while_idle(true)
            .pool_idle_timeout(Duration::from_secs(300))
            .pool_max_idle_per_host(8)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(12))
            .build()
            .context("failed to build HTTP/2 shooter client")?;

        let mut endpoints = Vec::with_capacity(1 + backup_urls.len());
        if !sequencer_url.trim().is_empty() {
            let trimmed = sequencer_url.trim();
            reqwest::Url::parse(trimmed)
                .with_context(|| format!("invalid primary sequencer RPC URL: {trimmed}"))?;
            endpoints.push(trimmed.to_string());
        }
        for u in backup_urls {
            let trimmed = u.trim();
            if !trimmed.is_empty() && !endpoints.iter().any(|e| e == trimmed) {
                reqwest::Url::parse(trimmed)
                    .with_context(|| format!("invalid backup RPC URL: {trimmed}"))?;
                endpoints.push(trimmed.to_string());
            }
        }
        if endpoints.is_empty() {
            bail!("SequencerShooter requires at least one RPC endpoint");
        }

        Ok(Self {
            client,
            endpoints: Arc::new(endpoints),
        })
    }

    /// Pre-warms TLS + TCP + HTTP/2 sockets for ALL endpoints (primary + every backup) concurrently.
    pub async fn warm_connections(&self) {
        let body = RawBytes::from_static(
            br#"{"jsonrpc":"2.0","id":0,"method":"eth_chainId","params":[]}"#,
        );
        let mut futs = FuturesUnordered::new();
        for url in self.endpoints.iter() {
            let client = self.client.clone();
            let u = url.clone();
            let b = body.clone();
            futs.push(async move {
                if let Ok(resp) = client
                    .post(&u)
                    .header("content-type", "application/json")
                    .body(b)
                    .send()
                    .await
                {
                    // Fully drain response body so the HTTP/2 / HTTP/1.1 connection cleanly
                    // returns to the idle keep-alive pool instead of being reset!
                    let _ = resp.bytes().await;
                }
            });
        }
        while futs.next().await.is_some() {}
    }

    /// Spawns a 20-second background keepalive heartbeat task so every endpoint's TLS/HTTP2 socket
    /// stays warm across multi-hour TGE waits. Abort the returned `JoinHandle` on exit.
    pub fn spawn_keepalive_loop(&self, interval_secs: u64) -> tokio::task::JoinHandle<()> {
        let shooter = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs.max(5)));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                shooter.warm_connections().await;
            }
        })
    }

    /// Fans out a pre-built HTTP JSON-RPC byte buffer to ALL endpoints concurrently.
    /// Returns immediately on the FIRST endpoint that accepts the tx (`"result"` with no `"error"`),
    /// or returns the classified rejection reason (`NonceTooLow`, `FeeTooLow`, `InsufficientFunds`)
    /// so the caller's self-healing loop can re-sign and retry in <1ms!
    pub async fn fire_prebuilt(&self, shot: &PrebuiltShot) -> Result<ShotOutcome> {
        let t0 = Instant::now();
        let mut futs = FuturesUnordered::new();

        let is_sync = shot.method == "eth_sendRawTransactionSync";
        for (idx, url) in self.endpoints.iter().enumerate() {
            let client = self.client.clone();
            let u = url.clone();
            let body = shot.body.clone(); // zero-copy Arc bump!
            futs.push(async move {
                let res = post_raw_endpoint(&client, &u, body).await;
                (idx, u, res)
            });
        }

        let mut errors = Vec::new();
        let mut nonce_low: Option<String> = None;
        let mut fee_low: Option<String> = None;
        let mut insuff_funds: Option<String> = None;
        let mut reverted: Option<(String, Value, f64)> = None;
        let mut primary_classified_at: Option<Instant> = None;

        loop {
            let next_item = if let Some(t_err) = primary_classified_at {
                // Primary Direct Sequencer already returned a definitive error (e.g. NonceTooLow /
                // FeeTooLow / InsufficientFunds); cap waiting on slow backups to 250ms so a hanging
                // backup RPC NEVER stalls our <1ms self-healing retry loop for 12s!
                let rem = Duration::from_millis(250).saturating_sub(t_err.elapsed());
                if rem.is_zero() {
                    break;
                }
                match tokio::time::timeout(rem, futs.next()).await {
                    Ok(Some(item)) => item,
                    _ => break,
                }
            } else {
                match futs.next().await {
                    Some(item) => item,
                    None => break,
                }
            };

            let (idx, endpoint, res) = next_item;
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            match res {
                Ok(json_val) => {
                    if let Some(err_obj) = json_val.get("error") {
                        let msg = err_obj
                            .get("message")
                            .and_then(|m| m.as_str())
                            .unwrap_or(&err_obj.to_string())
                            .to_string();
                        let lower = msg.to_ascii_lowercase();
                        let mut classified = false;
                        if lower.contains("already known") || lower.contains("already imported") {
                            return Ok(ShotOutcome::AlreadyKnown {
                                endpoint,
                                elapsed_ms,
                            });
                        } else if lower.contains("nonce too low") {
                            nonce_low = Some(format!("{endpoint}: {msg}"));
                            classified = true;
                        } else if lower.contains("insufficient funds") {
                            insuff_funds = Some(format!("{endpoint}: {msg}"));
                            classified = true;
                        } else if !lower.contains("priority fee per gas higher than max fee")
                            && (lower.contains("underpriced")
                                || lower.contains("fee cap less than block base fee")
                                || lower.contains("max fee per gas less than block base fee")
                                || lower.contains("gas price too low"))
                        {
                            fee_low = Some(format!("{endpoint}: {msg}"));
                            classified = true;
                        }
                        if idx == 0 && classified && primary_classified_at.is_none() {
                            primary_classified_at = Some(Instant::now());
                        }
                        errors.push(format!("{endpoint}: {msg}"));
                    } else if let Some(result) = json_val.get("result").cloned() {
                        if result.is_null() {
                            errors.push(format!("{endpoint}: null JSON-RPC result"));
                            continue;
                        }
                        if is_sync {
                            if let Some(status_str) = result.get("status").and_then(|s| s.as_str()) {
                                if status_str == "0x0" || status_str == "0" {
                                    reverted = Some((endpoint, result, elapsed_ms));
                                    if idx == 0 && primary_classified_at.is_none() {
                                        primary_classified_at = Some(Instant::now());
                                    }
                                    continue;
                                }
                            }
                        }
                        return Ok(ShotOutcome::Accepted {
                            endpoint,
                            result,
                            elapsed_ms,
                        });
                    } else {
                        errors.push(format!("{endpoint}: unexpected RPC body {json_val}"));
                    }
                }
                Err(e) => {
                    errors.push(format!("{endpoint}: {e}"));
                }
            }
        }

        if let Some((endpoint, result, elapsed_ms)) = reverted {
            return Ok(ShotOutcome::Reverted {
                endpoint,
                result,
                elapsed_ms,
            });
        }
        if let Some(message) = insuff_funds {
            return Ok(ShotOutcome::InsufficientFunds { message });
        }
        if let Some(message) = nonce_low {
            return Ok(ShotOutcome::NonceTooLow { message });
        }
        if let Some(message) = fee_low {
            return Ok(ShotOutcome::FeeTooLow { message });
        }
        Ok(ShotOutcome::Rejected { errors })
    }

    /// Convenience helper for non-hot-path submissions (returns `Err` if all endpoints rejected!).
    pub async fn fire_raw_tx(&self, raw_tx_hex: &str, use_sync: bool) -> Result<ShotOutcome> {
        let shot = PrebuiltShot::new(raw_tx_hex, use_sync)?;
        let outcome = self.fire_prebuilt(&shot).await?;
        match &outcome {
            ShotOutcome::Accepted {
                endpoint,
                result,
                elapsed_ms,
            } => {
                println!(
                    "[SHOOTER] {} ACCEPTED by {} in {elapsed_ms:.2}ms: {result}",
                    shot.method, endpoint
                );
            }
            ShotOutcome::AlreadyKnown {
                endpoint,
                elapsed_ms,
            } => {
                println!(
                    "[SHOOTER] {} ALREADY KNOWN at {} in {elapsed_ms:.2}ms",
                    shot.method, endpoint
                );
            }
            other => {
                bail!("RPC rejected {}: {other:?}", shot.method);
            }
        }
        Ok(outcome)
    }
}

async fn post_raw_endpoint(client: &Client, url: &str, body: RawBytes) -> Result<Value> {
    let resp = client
        .post(url)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .with_context(|| format!("POST failed to {url}"))?;
    let status = resp.status();
    let json: Value = resp
        .json()
        .await
        .with_context(|| format!("non-JSON RPC response (HTTP {status}) from {url}"))?;
    Ok(json)
}

/// Builds a pre-signed EIP-1559 Type-2 (`0x02`) raw transaction from `sponsor_signer`.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_type2_raw_tx(
    sponsor_signer: &PrivateKeySigner,
    chain_id: u64,
    sponsor_nonce: u64,
    to: Address,
    calldata: Bytes,
    gas_limit: u64,
    max_priority_fee_per_gas: u128,
    max_fee_per_gas: u128,
) -> Result<String> {
    if max_fee_per_gas < max_priority_fee_per_gas {
        bail!("max_fee_per_gas must be >= max_priority_fee_per_gas for Arbitrum PGA");
    }

    let tx = TxEip1559 {
        chain_id,
        nonce: sponsor_nonce,
        gas_limit,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        to: alloy::primitives::TxKind::Call(to),
        value: U256::ZERO, // STRICT INVARIANT: ZERO ETH ever sent!
        access_list: Default::default(),
        input: calldata,
    };

    let sig = sponsor_signer.sign_hash_sync(&tx.signature_hash())?;
    let envelope = TxEnvelope::Eip1559(tx.into_signed(sig));
    let mut encoded = Vec::new();
    envelope.encode_2718(&mut encoded);
    Ok(format!("0x{}", hex::encode(encoded)))
}

/// True on-chain outcome reconciliation!
pub async fn verify_recovery_balance(
    rpc_http: &str,
    token: Address,
    safe_recipient: Address,
    before_balance: U256,
    timeout_secs: u64,
) -> Result<U256> {
    let provider = ProviderBuilder::new().connect_http(rpc_http.parse()?);
    let erc20 = IERC20::new(token, &provider);
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);

    while Instant::now() < deadline {
        if let Ok(now_bal) = erc20.balanceOf(safe_recipient).call().await {
            if now_bal > before_balance {
                let gained = now_bal - before_balance;
                println!(
                    "\n[RECOVERED] Verified on-chain balance increase at SAFE_RECIPIENT ({}): +{gained} (total: {now_bal})",
                    safe_recipient.to_checksum(None)
                );
                return Ok(gained);
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    bail!(
        "RECONCILIATION FAILED: SAFE_RECIPIENT ({}) balance did not increase above {before_balance} within {timeout_secs}s! Re-check victim nonce, code, and balances before retrying.",
        safe_recipient.to_checksum(None)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tge_fee_caps_decouple_headroom_from_small_tip() {
        // 0.02 gwei gas price + 0.05 gwei tip -> max_fee should still be >= 2.05 gwei (survives 100x spike!)
        let (prio, max_fee) = compute_tge_fee_caps(20_000_000, 50_000_000);
        assert_eq!(prio, 50_000_000);
        assert_eq!(max_fee, 2_050_000_000);

        // 0.5 gwei gas price + 15 gwei tip -> 20x * 0.5 = 10 gwei + 15 gwei = 25 gwei
        let (prio2, max_fee2) = compute_tge_fee_caps(500_000_000, 15_000_000_000);
        assert_eq!(prio2, 15_000_000_000);
        assert_eq!(max_fee2, 25_000_000_000);
    }
}
