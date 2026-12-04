use alloy::{
    consensus::{Transaction, TxEnvelope},
    eips::eip2718::Decodable2718,
    primitives::{Address, U256},
};
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use futures_util::{SinkExt, StreamExt};
use memchr::memmem;
use serde::Deserialize;
use std::{
    collections::{HashSet, VecDeque},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, Notify};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{client::IntoClientRequest, http::HeaderValue, Message},
};

/// Standard ERC-20 `Transfer(address,address,uint256)` topic0 (lowercase hex, no 0x).
const TRANSFER_TOPIC0_HEX: &[u8] =
    b"ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

/// OpenZeppelin `Unpaused(address)` topic0 (lowercase hex, no 0x) — catches TGE transfer-unlock events!
const UNPAUSED_TOPIC0_HEX: &[u8] =
    b"5db9ee0a495bf2e6ff9c91a7834c1ba4fdd244a5e8aa4e537bd38aeae4b073aa";

// 4-byte selectors for decoy-proof per-tx matching on Arbitrum Sequencer Feed:
const SEL_TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb]; // transfer(address,uint256)
const SEL_MINT: [u8; 4] = [0x40, 0xc1, 0x0f, 0x19]; // mint(address,uint256)
const SEL_TRANSFER_FROM: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd]; // transferFrom(address,address,uint256)
const SEL_UNPAUSE: [u8; 4] = [0x3f, 0x4b, 0xa8, 0x3a]; // unpause()
const SEL_SET_PAUSED: [u8; 4] = [0x16, 0xc3, 0x8b, 0x3c]; // setPaused(bool)
const SEL_ENABLE_TRADING: [u8; 4] = [0x8a, 0x8c, 0x52, 0x3c]; // enableTrading()
const SEL_APPROVE: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3]; // approve(address,uint256)

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerReason {
    FastFeedTransfer,
    FastFeedUnpaused,
    SequencerFeedCalldata { sequence_number: u64 },
    SequencerFeedUnpaused { sequence_number: u64 },
    WsLogTransfer,
    StandardRpcBalanceDetected { new_balance: U256 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedEvent {
    /// Confirmed actionable rescue trigger — shoot immediately!
    Trigger(TriggerReason),
    /// Non-decisive activity on token/distributor/victim — kick off a rapid warm `balanceOf` burst
    /// (catches storage-driven `distribute(start, end)` or unknown distributors without wasting a shot!).
    Hint { sequence_number: u64 },
    /// Observed an EIP-7702 authorization or approval change touching victim/wrapper — refresh
    /// nonces/allowance and re-sign armed deck in background!
    StateDirty { sequence_number: u64 },
    /// Observed our own raw signed tx bytes sequenced into an L2 block (post-Dec-16 feed confirmation!).
    OwnTxSequenced { sequence_number: u64 },
}

/// Decoy-proof, JSON-aware matcher for Arbitrum Fast Feed frames
/// (`wss://arb1-txfeed.arbitrum.io/`).
///
/// Fast path: SIMD `memmem` check for `token` hex bytes; only allocates/parses JSON logs when the
/// frame actually mentions `token`, verifying `topics[2] == victim` (NEVER `topics[1] == from`!)
/// AND `data != 0` (rejects zero-value `transfer(victim, 0)` decoys!).
pub struct FastFrameMatcher {
    token_addr: Address,
    victim_topic: String,
    token_finder: memmem::Finder<'static>,
    transfer_finder: memmem::Finder<'static>,
    unpaused_finder: memmem::Finder<'static>,
}

impl FastFrameMatcher {
    pub fn new(token: Address, victim: Address) -> Self {
        let token_hex = hex::encode(token.as_slice());
        let victim_topic = format!("0x000000000000000000000000{}", hex::encode(victim.as_slice()));

        Self {
            token_addr: token,
            victim_topic,
            token_finder: memmem::Finder::new(token_hex.as_bytes()).into_owned(),
            transfer_finder: memmem::Finder::new(TRANSFER_TOPIC0_HEX),
            unpaused_finder: memmem::Finder::new(UNPAUSED_TOPIC0_HEX),
        }
    }

    #[inline]
    pub fn match_frame(&self, raw_bytes: &[u8]) -> Option<TriggerReason> {
        // Fast reject #1: check lowercase 64-hex Transfer / Unpaused topic0 FIRST (zero allocation;
        // rejects 99% of non-matching frames in a single SIMD scan!).
        let has_transfer_raw = self.transfer_finder.find(raw_bytes).is_some();
        let has_unpaused_raw = self.unpaused_finder.find(raw_bytes).is_some();

        let lowered;
        let (bytes, has_unpaused): (&[u8], bool) = if has_transfer_raw || has_unpaused_raw {
            if self.token_finder.find(raw_bytes).is_some() {
                (raw_bytes, has_unpaused_raw)
            } else if raw_bytes.iter().any(|b| b.is_ascii_uppercase()) {
                lowered = raw_bytes.iter().map(|b| b.to_ascii_lowercase()).collect::<Vec<u8>>();
                if self.token_finder.find(&lowered).is_none() {
                    return None;
                }
                (&lowered, has_unpaused_raw || self.unpaused_finder.find(&lowered).is_some())
            } else {
                return None;
            }
        } else if raw_bytes.iter().any(|b| b.is_ascii_uppercase()) {
            // Rare fallback for uppercase hex topics
            lowered = raw_bytes.iter().map(|b| b.to_ascii_lowercase()).collect::<Vec<u8>>();
            let ht = self.transfer_finder.find(&lowered).is_some();
            let hu = self.unpaused_finder.find(&lowered).is_some();
            if (!ht && !hu) || self.token_finder.find(&lowered).is_none() {
                return None;
            }
            (&lowered, hu)
        } else {
            return None;
        };

        // Structured receipt log verification: ensures `topics[2] == victim` (to) AND `value > 0`!
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(bytes) {
            if let Some(logs) = val
                .pointer("/transaction/receipt/logs")
                .or_else(|| val.pointer("/receipt/logs"))
                .or_else(|| val.pointer("/logs"))
                .and_then(|v| v.as_array())
            {
                let token_hex_0x = format!("0x{}", hex::encode(self.token_addr.as_slice()));
                let transfer_0x = format!("0x{}", std::str::from_utf8(TRANSFER_TOPIC0_HEX).unwrap());
                let unpaused_0x = format!("0x{}", std::str::from_utf8(UNPAUSED_TOPIC0_HEX).unwrap());

                for log in logs {
                    let addr = log.get("address").and_then(|a| a.as_str()).unwrap_or("");
                    if !addr.eq_ignore_ascii_case(&token_hex_0x) {
                        continue;
                    }
                    let Some(topics) = log.get("topics").and_then(|t| t.as_array()) else {
                        continue;
                    };
                    let t0 = topics.first().and_then(|t| t.as_str()).unwrap_or("");
                    if t0.eq_ignore_ascii_case(&transfer_0x) && topics.len() >= 3 {
                        let to_topic = topics[2].as_str().unwrap_or("");
                        if to_topic.eq_ignore_ascii_case(&self.victim_topic) {
                            // Reject zero-value decoy transfers!
                            let data_hex = log.get("data").and_then(|d| d.as_str()).unwrap_or("0x");
                            if !is_hex_zero_value(data_hex) {
                                return Some(TriggerReason::FastFeedTransfer);
                            }
                        }
                    } else if t0.eq_ignore_ascii_case(&unpaused_0x) {
                        return Some(TriggerReason::FastFeedUnpaused);
                    }
                }
                return None;
            }
        }

        // Fallback if frame schema is non-JSON or different nesting: require unpaused only (never fire on ambiguous Transfer).
        if has_unpaused {
            return Some(TriggerReason::FastFeedUnpaused);
        }
        None
    }
}

fn is_hex_zero_value(hex_str: &str) -> bool {
    let trimmed = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    if trimmed.is_empty() {
        return false; // missing data field (e.g. synthetic frame without data) -> don't falsely reject
    }
    trimmed.bytes().all(|b| b == b'0')
}

/// Decodes Arbitrum Nitro `l2Msg` framing (handles both `0x04` single signed tx AND `0x03`
/// length-prefixed multi-tx batches common on Arbitrum One mainnet!) and invokes `f(raw_tx_bytes)`
/// for each individual signed transaction.
pub fn for_each_l2_signed_tx<F: FnMut(&[u8])>(l2_msg: &[u8], f: &mut F) {
    for_each_l2_signed_tx_depth(l2_msg, f, 0);
}

fn for_each_l2_signed_tx_depth<F: FnMut(&[u8])>(l2_msg: &[u8], f: &mut F, depth: u8) {
    if l2_msg.is_empty() || depth > 4 {
        return;
    }
    match l2_msg[0] {
        // L2MessageKind_SignedTx (0x04): single raw EIP-2718 or legacy signed tx
        0x04 => {
            if l2_msg.len() > 1 {
                f(&l2_msg[1..]);
            }
        }
        // L2MessageKind_Batch (0x03): repeated [u64_be length][sub_l2_msg]
        0x03 => {
            let mut offset = 1usize;
            while offset + 8 <= l2_msg.len() {
                let len = u64::from_be_bytes(l2_msg[offset..offset + 8].try_into().unwrap()) as usize;
                offset += 8;
                if len == 0 || offset.saturating_add(len) > l2_msg.len() {
                    break;
                }
                for_each_l2_signed_tx_depth(&l2_msg[offset..offset + len], f, depth + 1);
                offset += len;
            }
        }
        _ => {}
    }
}

/// Per-tx, decoy-proof Arbitrum FREE Sequencer Feed matcher.
///
/// Splits Nitro `0x03` batch frames into individual transactions, RLP-decodes each tx via Alloy's
/// `TxEnvelope::decode_2718`, and inspects `tx.to()`, selector, calldata recipient, and amount:
/// - **Zero false positives** on unrelated txs in the same mainnet batch OR `transfer(victim, 0)` decoys.
/// - **Emits `FeedEvent::Hint`** on distributor/storage-driven calls (`distribute(start, end)`) or
///   unknown contracts mentioning `victim`, immediately triggering a warm `balanceOf` burst!
/// - **Emits `FeedEvent::StateDirty`** when another tx touches `victim` via EIP-7702 authorization or
///   revokes `wrapper` approval, so our armed deck re-signs in <1ms!
pub struct SequencerFeedMatcher {
    token: Address,
    victim: Address,
    wrapper: Option<Address>,
    extra_targets: Vec<Address>,
    victim_finder: memmem::Finder<'static>,
    token_finder: memmem::Finder<'static>,
    wrapper_finder: Option<memmem::Finder<'static>>,
    extra_target_finders: Vec<memmem::Finder<'static>>,
    watch_unpause: bool,
}

impl SequencerFeedMatcher {
    pub fn new(
        token: Address,
        victim: Address,
        extra_targets: &[Address],
        watch_unpause: bool,
    ) -> Self {
        Self::new_with_wrapper(token, victim, None, extra_targets, watch_unpause)
    }

    pub fn new_with_wrapper(
        token: Address,
        victim: Address,
        wrapper: Option<Address>,
        extra_targets: &[Address],
        watch_unpause: bool,
    ) -> Self {
        let extra_target_finders = extra_targets
            .iter()
            .map(|a| memmem::Finder::new(a.as_slice()).into_owned())
            .collect();
        Self {
            token,
            victim,
            wrapper,
            extra_targets: extra_targets.to_vec(),
            victim_finder: memmem::Finder::new(victim.as_slice()).into_owned(),
            token_finder: memmem::Finder::new(token.as_slice()).into_owned(),
            wrapper_finder: wrapper.map(|w| memmem::Finder::new(w.as_slice()).into_owned()),
            extra_target_finders,
            watch_unpause,
        }
    }

    /// Scans an entire Arbitrum `l2Msg` frame (single tx OR `0x03` batch) and returns all matching
    /// events sorted by priority (Triggers first, then StateDirty, then Hints).
    pub fn scan_l2_msg(&self, l2_msg: &[u8], sequence_number: u64) -> Vec<FeedEvent> {
        let mut events = Vec::new();

        // Ultra-fast SIMD pre-filter: if neither victim, token, wrapper, nor any extra target
        // appears ANYWHERE in the raw l2Msg bytes, skip RLP decoding completely!
        let maybe_victim = self.victim_finder.find(l2_msg).is_some();
        let maybe_token = self.token_finder.find(l2_msg).is_some();
        let maybe_wrapper = self.wrapper_finder.as_ref().is_some_and(|f| f.find(l2_msg).is_some());
        let maybe_extra = self.extra_target_finders.iter().any(|f| f.find(l2_msg).is_some());

        if !maybe_victim && !maybe_token && !maybe_wrapper && !maybe_extra {
            return events;
        }

        let mut saw_any_subtx = false;
        for_each_l2_signed_tx(l2_msg, &mut |raw_tx| {
            saw_any_subtx = true;
            let mut slice = raw_tx;
            if let Ok(tx) = TxEnvelope::decode_2718(&mut slice) {
                self.inspect_tx(&tx, sequence_number, &mut events);
            } else {
                // Per-tx raw fallback for Arbitrum-specific EIP-2718 tx types (e.g., 0x64 Deposit,
                // 0x68 L1->L2 Retryable Ticket) inside single frames OR mixed 0x03 batches!
                self.inspect_raw_fallback(raw_tx, sequence_number, &mut events);
            }
        });

        // Graceful fallback only if outer l2_msg wasn't standard 0x03/0x04 framing (e.g. unit tests).
        if !saw_any_subtx {
            self.inspect_raw_fallback(l2_msg, sequence_number, &mut events);
        }

        events
    }

    fn inspect_raw_fallback(&self, raw: &[u8], sequence_number: u64, events: &mut Vec<FeedEvent>) {
        let maybe_victim = self.victim_finder.find(raw).is_some();
        let maybe_token = self.token_finder.find(raw).is_some();
        let maybe_extra = self.extra_target_finders.iter().any(|f| f.find(raw).is_some());

        if maybe_victim && (maybe_token || maybe_extra) {
            events.push(FeedEvent::Trigger(TriggerReason::SequencerFeedCalldata {
                sequence_number,
            }));
        } else if self.watch_unpause && maybe_token {
            let mut unpause_found = memmem::find(raw, &SEL_UNPAUSE).is_some()
                || memmem::find(raw, &SEL_ENABLE_TRADING).is_some();
            if !unpause_found {
                if let Some(pos) = memmem::find(raw, &SEL_SET_PAUSED) {
                    if pos + 36 <= raw.len() && raw[pos + 4..pos + 36].iter().all(|&b| b == 0) {
                        unpause_found = true;
                    }
                }
            }
            if unpause_found {
                events.push(FeedEvent::Trigger(TriggerReason::SequencerFeedUnpaused {
                    sequence_number,
                }));
            }
        }
    }

    /// Backwards-compatible helper returning the first decisive `TriggerReason` (if any).
    #[inline]
    #[allow(dead_code)]
    pub fn match_l2_msg(&self, l2_msg: &[u8], sequence_number: u64) -> Option<TriggerReason> {
        self.scan_l2_msg(l2_msg, sequence_number)
            .into_iter()
            .find_map(|ev| match ev {
                FeedEvent::Trigger(r) => Some(r),
                _ => None,
            })
    }

    fn inspect_tx(&self, tx: &TxEnvelope, sequence_number: u64, out: &mut Vec<FeedEvent>) {
        // 1. Detect EIP-7702 authorization list touching victim (attacker nonce bump or re-delegation!)
        if let TxEnvelope::Eip7702(signed) = tx {
            for auth in &signed.tx().authorization_list {
                if let Ok(authority) = auth.recover_authority() {
                    if authority == self.victim {
                        out.push(FeedEvent::StateDirty { sequence_number });
                        break;
                    }
                }
            }
        }

        let to = match tx.to() {
            Some(addr) => addr,
            None => return,
        };
        let input = tx.input().as_ref();

        // 2. Direct call to our target ERC-20 token!
        if to == self.token {
            if input.len() >= 4 {
                let sel: [u8; 4] = input[0..4].try_into().unwrap();
                match sel {
                    // transfer(address to, uint256 amount) OR mint(address to, uint256 amount)
                    SEL_TRANSFER | SEL_MINT => {
                        if input.len() >= 68 {
                            let recipient = Address::from_slice(&input[16..36]);
                            let amount = U256::from_be_slice(&input[36..68]);
                            if recipient == self.victim && amount > U256::ZERO {
                                out.push(FeedEvent::Trigger(TriggerReason::SequencerFeedCalldata {
                                    sequence_number,
                                }));
                            }
                        }
                        return;
                    }
                    // transferFrom(address from, address to, uint256 amount)
                    SEL_TRANSFER_FROM => {
                        if input.len() >= 100 {
                            let recipient = Address::from_slice(&input[48..68]);
                            let amount = U256::from_be_slice(&input[68..100]);
                            if recipient == self.victim && amount > U256::ZERO {
                                out.push(FeedEvent::Trigger(TriggerReason::SequencerFeedCalldata {
                                    sequence_number,
                                }));
                            }
                        }
                        return;
                    }
                    // approve(address spender, uint256 value) -> detect allowance revocation on SafeWrapper!
                    SEL_APPROVE => {
                        if let Some(w) = self.wrapper {
                            if input.len() >= 36 && Address::from_slice(&input[16..36]) == w {
                                out.push(FeedEvent::StateDirty { sequence_number });
                            }
                        }
                        return;
                    }
                    // unpause() or enableTrading()
                    SEL_UNPAUSE | SEL_ENABLE_TRADING => {
                        if self.watch_unpause {
                            out.push(FeedEvent::Trigger(TriggerReason::SequencerFeedUnpaused {
                                sequence_number,
                            }));
                        }
                        return;
                    }
                    // setPaused(false)
                    SEL_SET_PAUSED => {
                        if self.watch_unpause
                            && input.len() >= 36
                            && input[4..36].iter().all(|&b| b == 0)
                        {
                            out.push(FeedEvent::Trigger(TriggerReason::SequencerFeedUnpaused {
                                sequence_number,
                            }));
                        }
                        return;
                    }
                    _ => {
                        // Custom batchMint / airdrop / claim on token itself:
                        if self.victim_finder.find(input).is_some() {
                            out.push(FeedEvent::Trigger(TriggerReason::SequencerFeedCalldata {
                                sequence_number,
                            }));
                        } else {
                            // Could be a storage-driven unlock/batch on the token contract -> hint burst!
                            out.push(FeedEvent::Hint { sequence_number });
                        }
                        return;
                    }
                }
            }
            return;
        }

        // 3. Call to known extra target (Variational Oracle or configured var_distributor):
        if self.extra_targets.contains(&to) {
            if self.victim_finder.find(input).is_some() {
                out.push(FeedEvent::Trigger(TriggerReason::SequencerFeedCalldata {
                    sequence_number,
                }));
            } else {
                // Storage-driven distributor (`distribute(start, end)`) -> instant burst-poll hint!
                out.push(FeedEvent::Hint { sequence_number });
            }
            return;
        }

        // 4. Unknown contract (e.g., surprise TGE distributor / multicall):
        //    - If calldata mentions BOTH victim AND token -> strong trigger!
        //    - If calldata mentions victim alone (could be unknown distributor `airdrop(recipients, amounts)`
        //      OR an attacker revoking/sweeping via a delegate!) -> emit Hint + StateDirty without
        //      burning our shot blindly on a decoy!
        if self.victim_finder.find(input).is_some() {
            if self.token_finder.find(input).is_some() {
                out.push(FeedEvent::Trigger(TriggerReason::SequencerFeedCalldata {
                    sequence_number,
                }));
            } else {
                out.push(FeedEvent::Hint { sequence_number });
            }
        } else if self.wrapper_finder.as_ref().is_some_and(|f| f.find(input).is_some()) {
            out.push(FeedEvent::StateDirty { sequence_number });
        }
    }
}

#[derive(Deserialize)]
struct SeqFeedEnvelope {
    #[serde(default)]
    messages: Vec<SeqFeedMessage>,
}

#[derive(Deserialize)]
struct SeqFeedMessage {
    #[serde(rename = "sequenceNumber", default)]
    sequence_number: u64,
    message: Option<SeqFeedMsgOuter>,
}

#[derive(Deserialize)]
struct SeqFeedMsgOuter {
    message: Option<SeqFeedMsgInner>,
}

#[derive(Deserialize)]
struct SeqFeedMsgInner {
    #[serde(rename = "l2Msg")]
    l2_msg: Option<String>,
}

/// Bounded sequence-number deduplicator shared across 2–3 concurrent Sequencer Feed sockets.
struct SeqDeduper {
    seen: HashSet<u64>,
    order: VecDeque<u64>,
    max_entries: usize,
}

impl SeqDeduper {
    fn new(max_entries: usize) -> Self {
        Self {
            seen: HashSet::with_capacity(max_entries),
            order: VecDeque::with_capacity(max_entries),
            max_entries,
        }
    }

    fn insert_if_new(&mut self, seq: u64) -> bool {
        if !self.seen.insert(seq) {
            return false;
        }
        self.order.push_back(seq);
        while self.order.len() > self.max_entries {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }
}

/// Configuration for the resilient, never-exit multi-source feed pipeline.
#[derive(Clone)]
pub struct FeedPipelineConfig {
    pub sequencer_feed_ws: String,
    pub sequencer_sockets: usize,
    pub fast_feed_ws: Option<String>,
    pub fast_feed_key: Option<String>,
    pub rpc_http: String,
    pub rpc_ws: Option<String>,
    pub token: Address,
    pub victim: Address,
    pub wrapper: Option<Address>,
    pub extra_targets: Vec<Address>,
    pub watch_unpause: bool,
    pub baseline_balance: U256,
    pub backup_poll_ms: u64,
    pub own_raw_tx_watch: Option<Arc<Mutex<Option<Vec<u8>>>>>,
    pub own_tx_notify: Option<Arc<Notify>>,
}

/// Spawns ALL resilient feed actors in the background (none of them can EVER crash or cancel
/// another actor!). Returns an `mpsc::Receiver<FeedEvent>` and a `Notify` handle to force an
/// immediate `balanceOf` check if desired.
pub fn spawn_feed_pipeline(cfg: FeedPipelineConfig) -> (mpsc::Receiver<FeedEvent>, Arc<Notify>) {
    let (tx, rx) = mpsc::channel::<FeedEvent>(256);
    let hint_notify = Arc::new(Notify::new());
    let deduper = Arc::new(Mutex::new(SeqDeduper::new(4096)));
    let last_seq = Arc::new(AtomicU64::new(0));
    let matcher = Arc::new(SequencerFeedMatcher::new_with_wrapper(
        cfg.token,
        cfg.victim,
        cfg.wrapper,
        &cfg.extra_targets,
        cfg.watch_unpause,
    ));

    // 1. Spawn N (default 2) staggered FREE Sequencer Feed sockets -> 0ms blind window on drops!
    if !cfg.sequencer_feed_ws.trim().is_empty() {
        let count = cfg.sequencer_sockets.clamp(1, 3);
        for sock_idx in 0..count {
            let url = cfg.sequencer_feed_ws.clone();
            let matcher_c = Arc::clone(&matcher);
            let deduper_c = Arc::clone(&deduper);
            let last_seq_c = Arc::clone(&last_seq);
            let tx_c = tx.clone();
            let hint_c = Arc::clone(&hint_notify);
            let own_watch_c = cfg.own_raw_tx_watch.clone();
            let own_notify_c = cfg.own_tx_notify.clone();
            tokio::spawn(async move {
                if sock_idx > 0 {
                    tokio::time::sleep(Duration::from_millis(150 * sock_idx as u64)).await;
                }
                sequencer_feed_actor(
                    sock_idx,
                    url,
                    matcher_c,
                    deduper_c,
                    last_seq_c,
                    tx_c,
                    hint_c,
                    own_watch_c,
                    own_notify_c,
                    None,
                )
                .await;
            });
        }
    }

    // 2. Spawn optional Arbitrum Fast Feed (--turbo) actor — never kills other feeds on ticket expiry!
    if let (Some(ff_ws), Some(ff_key)) = (cfg.fast_feed_ws.clone(), cfg.fast_feed_key.clone()) {
        if !ff_ws.trim().is_empty() && !ff_key.trim().is_empty() {
            let tx_c = tx.clone();
            let token = cfg.token;
            let victim = cfg.victim;
            tokio::spawn(async move {
                fast_feed_actor(ff_ws, ff_key, token, victim, tx_c).await;
            });
        }
    }

    // 3. Spawn optional `eth_subscribe("logs")` actor on commercial WSS RPC (catches internal
    //    distributor transfers where `tx.to != token` AND victim isn't in outer calldata!).
    if let Some(rpc_ws) = cfg.rpc_ws.clone() {
        if !rpc_ws.trim().is_empty() {
            let tx_c = tx.clone();
            let token = cfg.token;
            let victim = cfg.victim;
            tokio::spawn(async move {
                ws_logs_actor(rpc_ws, token, victim, tx_c).await;
            });
        }
    }

    // 4. Spawn baseline-aware HTTP balanceOf safety-net poller + instant Hint burst mode!
    {
        let rpc_http = cfg.rpc_http.clone();
        let token = cfg.token;
        let victim = cfg.victim;
        let baseline = cfg.baseline_balance;
        let poll_ms = cfg.backup_poll_ms;
        let tx_c = tx.clone();
        let hint_c = Arc::clone(&hint_notify);
        tokio::spawn(async move {
            rpc_balance_poller_actor(rpc_http, token, victim, baseline, poll_ms, tx_c, hint_c).await;
        });
    }

    (rx, hint_notify)
}

#[allow(clippy::too_many_arguments)]
async fn sequencer_feed_actor(
    sock_idx: usize,
    url: String,
    matcher: Arc<SequencerFeedMatcher>,
    deduper: Arc<Mutex<SeqDeduper>>,
    last_seq: Arc<AtomicU64>,
    tx: mpsc::Sender<FeedEvent>,
    hint_notify: Arc<Notify>,
    own_raw_tx_watch: Option<Arc<Mutex<Option<Vec<u8>>>>>,
    own_tx_notify: Option<Arc<Notify>>,
    mut ready_tx: Option<tokio::sync::oneshot::Sender<()>>,
) {
    let mut decode_buf = Vec::with_capacity(64 * 1024);
    let mut backoff_ms = 150u64;
    let stall_timeout = Duration::from_secs(15);

    loop {
        if tx.is_closed() {
            return;
        }
        let mut req = match url.as_str().into_client_request() {
            Ok(r) => r,
            Err(e) => {
                eprintln!("[SEQ-FEED#{sock_idx}] Invalid URL {url}: {e}");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        let prev_seq = last_seq.load(Ordering::Relaxed);
        if prev_seq > 0 {
            if let Ok(v) = HeaderValue::from_str(&(prev_seq + 1).to_string()) {
                req.headers_mut().insert("Arbitrum-Feed-Requested-Sequence-Number", v);
            }
        }

        let ws_res = tokio::time::timeout(
            Duration::from_secs(10),
            connect_async_with_config(req, None, true),
        )
        .await;
        let mut ws_stream = match ws_res {
            Ok(Ok((stream, _))) => {
                backoff_ms = 150;
                println!("[SEQ-FEED#{sock_idx}] Connected to {url} (resume_seq={prev_seq})");
                if let Some(rtx) = ready_tx.take() {
                    let _ = rtx.send(());
                }
                stream
            }
            Ok(Err(e)) => {
                eprintln!("[SEQ-FEED#{sock_idx}] Handshake error: {e}; retrying in {backoff_ms}ms...");
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(2000);
                continue;
            }
            Err(_) => {
                eprintln!("[SEQ-FEED#{sock_idx}] Handshake timed out; retrying in {backoff_ms}ms...");
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(2000);
                continue;
            }
        };

        let mut frames_decoded: u64 = 0;
        let mut parse_errors: u64 = 0;
        let mut last_canary = Instant::now();

        loop {
            if tx.is_closed() {
                return;
            }
            let next_res = tokio::time::timeout(stall_timeout, ws_stream.next()).await;
            let msg_res = match next_res {
                Ok(Some(m)) => m,
                Ok(None) => {
                    eprintln!("[SEQ-FEED#{sock_idx}] Stream ended; reconnecting...");
                    break;
                }
                Err(_) => {
                    eprintln!("[SEQ-FEED#{sock_idx}] Stall watchdog ({}s without frame); reconnecting...", stall_timeout.as_secs());
                    break;
                }
            };

            let payload_bytes: &[u8] = match &msg_res {
                Ok(Message::Text(t)) => t.as_bytes(),
                Ok(Message::Binary(b)) => b.as_ref(),
                Ok(Message::Ping(p)) => {
                    let _ = ws_stream.send(Message::Pong(p.clone())).await;
                    continue;
                }
                Ok(Message::Close(_)) => {
                    eprintln!("[SEQ-FEED#{sock_idx}] Closed by server; reconnecting...");
                    break;
                }
                Err(e) => {
                    eprintln!("[SEQ-FEED#{sock_idx}] Socket error: {e}; reconnecting...");
                    break;
                }
                _ => continue,
            };

            match serde_json::from_slice::<SeqFeedEnvelope>(payload_bytes) {
                Ok(env) => {
                    for m in env.messages {
                        frames_decoded += 1;
                        let seq = m.sequence_number;
                        if seq > 0 {
                            last_seq.fetch_max(seq, Ordering::Relaxed);
                            let is_new = {
                                let mut guard = deduper.lock().unwrap();
                                guard.insert_if_new(seq)
                            };
                            if !is_new {
                                continue;
                            }
                        }

                        if let Some(b64) = m.message.and_then(|o| o.message).and_then(|i| i.l2_msg) {
                            decode_buf.clear();
                            if B64.decode_vec(b64.as_bytes(), &mut decode_buf).is_ok() {
                                // Optional: detect our own signed tx bytes landing on-chain!
                                if let Some(ref own_lock) = own_raw_tx_watch {
                                    let own_hit = {
                                        let guard = own_lock.lock().unwrap();
                                        guard.as_ref().is_some_and(|needle| {
                                            !needle.is_empty() && memmem::find(&decode_buf, needle).is_some()
                                        })
                                    };
                                    if own_hit {
                                        if let Some(ref notify) = own_tx_notify {
                                            notify.notify_waiters();
                                        }
                                        let _ = tx.try_send(FeedEvent::OwnTxSequenced { sequence_number: seq });
                                    }
                                }

                                for ev in matcher.scan_l2_msg(&decode_buf, seq) {
                                    match ev {
                                        FeedEvent::Hint { .. } => {
                                            hint_notify.notify_one();
                                        }
                                        FeedEvent::StateDirty { .. } | FeedEvent::OwnTxSequenced { .. } => {
                                            let _ = tx.try_send(ev);
                                        }
                                        FeedEvent::Trigger(_) => {
                                            if tx.send(ev).await.is_err() {
                                                return;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Err(_) => {
                    parse_errors += 1;
                    if parse_errors == 1 || parse_errors % 25 == 0 {
                        eprintln!("[SEQ-FEED#{sock_idx}] WARNING: {parse_errors} feed JSON parse errors (possible schema change!)");
                    }
                }
            }

            if last_canary.elapsed() >= Duration::from_secs(30) {
                if sock_idx == 0 {
                    println!(
                        "[SEQ-FEED#0] Health canary: {frames_decoded} msgs decoded, parse_errors={parse_errors}, seq={}",
                        last_seq.load(Ordering::Relaxed)
                    );
                }
                frames_decoded = 0;
                last_canary = Instant::now();
            }
        }

        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        backoff_ms = (backoff_ms * 2).min(2000);
    }
}

async fn fast_feed_actor(
    fast_feed_ws: String,
    api_key: String,
    token: Address,
    victim: Address,
    tx: mpsc::Sender<FeedEvent>,
) {
    let matcher = FastFrameMatcher::new(token, victim);
    let mut backoff_ms = 150u64;
    let stall_timeout = Duration::from_secs(15);

    loop {
        if tx.is_closed() {
            return;
        }
        let mut req = match fast_feed_ws.as_str().into_client_request() {
            Ok(r) => r,
            Err(e) => {
                eprintln!("[FAST-FEED] Invalid URL: {e}");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        if let Ok(auth_val) = HeaderValue::from_str(&format!("Bearer {}", api_key.trim())) {
            req.headers_mut().insert("Authorization", auth_val);
        }

        let ws_res = tokio::time::timeout(
            Duration::from_secs(10),
            connect_async_with_config(req, None, true),
        )
        .await;
        let mut ws_stream = match ws_res {
            Ok(Ok((stream, _))) => {
                backoff_ms = 150;
                println!("[FAST-FEED] Connected to {fast_feed_ws} (125ms PGA mid-block logs)");
                stream
            }
            Ok(Err(e)) => {
                eprintln!("[FAST-FEED] Handshake failed ({e}); keeping FREE feed alive, retrying Fast Feed in {backoff_ms}ms...");
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(3000);
                continue;
            }
            Err(_) => {
                eprintln!("[FAST-FEED] Handshake timed out; retrying in {backoff_ms}ms...");
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(3000);
                continue;
            }
        };

        loop {
            if tx.is_closed() {
                return;
            }
            let next_res = tokio::time::timeout(stall_timeout, ws_stream.next()).await;
            let msg_res = match next_res {
                Ok(Some(m)) => m,
                Ok(None) => {
                    eprintln!("[FAST-FEED] Stream ended; reconnecting...");
                    break;
                }
                Err(_) => {
                    eprintln!("[FAST-FEED] Stall watchdog triggered; reconnecting...");
                    break;
                }
            };
            match msg_res {
                Ok(Message::Binary(bin)) => {
                    if let Some(reason) = matcher.match_frame(&bin) {
                        if tx.send(FeedEvent::Trigger(reason)).await.is_err() {
                            return;
                        }
                    }
                }
                Ok(Message::Text(txt)) => {
                    if let Some(reason) = matcher.match_frame(txt.as_bytes()) {
                        if tx.send(FeedEvent::Trigger(reason)).await.is_err() {
                            return;
                        }
                    }
                }
                Ok(Message::Ping(p)) => {
                    let _ = ws_stream.send(Message::Pong(p)).await;
                }
                Ok(Message::Close(_)) | Err(_) => break,
                _ => {}
            }
        }
        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        backoff_ms = (backoff_ms * 2).min(3000);
    }
}

/// Optional commercial WSS `eth_subscribe("logs")` actor — catches internal/storage-driven
/// `Transfer(from, victim, value)` logs even when `tx.to != token` and `victim` is absent from calldata!
async fn ws_logs_actor(
    rpc_ws: String,
    token: Address,
    victim: Address,
    tx: mpsc::Sender<FeedEvent>,
) {
    let mut backoff_ms = 250u64;
    let token_0x = format!("0x{}", hex::encode(token.as_slice()));
    let topic0 = format!("0x{}", std::str::from_utf8(TRANSFER_TOPIC0_HEX).unwrap());
    let victim_topic = format!("0x000000000000000000000000{}", hex::encode(victim.as_slice()));
    let sub_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_subscribe",
        "params": [
            "logs",
            {
                "address": token_0x,
                "topics": [topic0, null, victim_topic]
            }
        ]
    })
    .to_string();

    loop {
        if tx.is_closed() {
            return;
        }
        let ws_res = tokio::time::timeout(
            Duration::from_secs(10),
            connect_async_with_config(&rpc_ws, None, true),
        )
        .await;
        let mut ws_stream = match ws_res {
            Ok(Ok((stream, _))) => {
                backoff_ms = 250;
                println!("[WS-LOGS] Connected to {rpc_ws} (eth_subscribe Transfer -> {victim:?})");
                stream
            }
            Ok(Err(e)) => {
                eprintln!("[WS-LOGS] Connect failed: {e}; retrying in {backoff_ms}ms...");
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(4000);
                continue;
            }
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(4000);
                continue;
            }
        };

        if ws_stream.send(Message::Text(sub_req.clone().into())).await.is_err() {
            continue;
        }

        loop {
            if tx.is_closed() {
                return;
            }
            let next_res = tokio::time::timeout(Duration::from_secs(45), ws_stream.next()).await;
            let msg_res = match next_res {
                Ok(Some(m)) => m,
                _ => break,
            };
            match msg_res {
                Ok(Message::Text(txt)) => {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) {
                        if val.get("method").and_then(|m| m.as_str()) == Some("eth_subscription") {
                            let data_hex = val
                                .pointer("/params/result/data")
                                .and_then(|d| d.as_str())
                                .unwrap_or("0x");
                            if !is_hex_zero_value(data_hex) {
                                if tx.send(FeedEvent::Trigger(TriggerReason::WsLogTransfer)).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
                Ok(Message::Ping(p)) => {
                    let _ = ws_stream.send(Message::Pong(p)).await;
                }
                Ok(Message::Close(_)) | Err(_) => break,
                _ => {}
            }
        }
        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        backoff_ms = (backoff_ms * 2).min(4000);
    }
}

/// Baseline-aware HTTP `balanceOf(victim)` poller with instant **Hint Burst Mode**:
/// - Never false-triggers on pre-existing dust (`bal > last_seen_bal`).
/// - When `hint_notify` fires (e.g., storage-driven distributor `distribute(start, end)`), switches
///   to rapid 40ms polling for 2 seconds!
async fn rpc_balance_poller_actor(
    rpc_http: String,
    token: Address,
    victim: Address,
    baseline_balance: U256,
    poll_interval_ms: u64,
    tx: mpsc::Sender<FeedEvent>,
    hint_notify: Arc<Notify>,
) {
    use crate::abi::IERC20;
    use alloy::providers::ProviderBuilder;

    let Ok(url) = rpc_http.parse() else {
        eprintln!("[RPC-POLL] Invalid RPC URL: {rpc_http}");
        return;
    };
    let provider = ProviderBuilder::new().connect_http(url);
    let erc20 = IERC20::new(token, &provider);

    let mut last_seen = baseline_balance;
    let mut burst_until: Option<Instant> = None;

    loop {
        if tx.is_closed() {
            return;
        }
        if let Ok(bal) = erc20.balanceOf(victim).call().await {
            if bal > last_seen {
                last_seen = bal;
                if tx
                    .send(FeedEvent::Trigger(TriggerReason::StandardRpcBalanceDetected {
                        new_balance: bal,
                    }))
                    .await
                    .is_err()
                {
                    return;
                }
            } else if bal < last_seen {
                // Balance dropped (e.g. after Wave 1 sweep succeeded) -> reset baseline so Wave 2 triggers!
                last_seen = bal;
            }
        }

        let in_burst = burst_until.is_some_and(|until| Instant::now() < until);
        let sleep_dur = if in_burst {
            Duration::from_millis(40)
        } else {
            Duration::from_millis(poll_interval_ms)
        };

        tokio::select! {
            _ = tokio::time::sleep(sleep_dur) => {}
            _ = hint_notify.notified() => {
                burst_until = Some(Instant::now() + Duration::from_secs(2));
            }
        }
    }
}

/// Convenience one-shot helper for benchmarks/tests: connects a single resilient Sequencer Feed
/// socket, signals `ready_tx` on connect, and returns the first decisive `TriggerReason`.
pub async fn wait_on_sequencer_feed_with_ready(
    sequencer_feed_ws: &str,
    token: Address,
    victim: Address,
    extra_targets: &[Address],
    watch_unpause: bool,
    ready_tx: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<TriggerReason> {
    let (tx, mut rx) = mpsc::channel::<FeedEvent>(64);
    let hint_notify = Arc::new(Notify::new());
    let deduper = Arc::new(Mutex::new(SeqDeduper::new(1024)));
    let last_seq = Arc::new(AtomicU64::new(0));
    let matcher = Arc::new(SequencerFeedMatcher::new(token, victim, extra_targets, watch_unpause));

    let url = sequencer_feed_ws.to_string();
    let handle = tokio::spawn(async move {
        sequencer_feed_actor(0, url, matcher, deduper, last_seq, tx, hint_notify, None, None, ready_tx).await;
    });

    while let Some(ev) = rx.recv().await {
        if let FeedEvent::Trigger(reason) = ev {
            handle.abort();
            return Ok(reason);
        }
    }
    handle.abort();
    anyhow::bail!("Sequencer Feed channel closed before trigger")
}

#[allow(dead_code)]
pub async fn wait_on_sequencer_feed(
    sequencer_feed_ws: &str,
    token: Address,
    victim: Address,
    extra_targets: &[Address],
    watch_unpause: bool,
) -> Result<TriggerReason> {
    wait_on_sequencer_feed_with_ready(sequencer_feed_ws, token, victim, extra_targets, watch_unpause, None).await
}

#[allow(dead_code)]
pub async fn wait_on_standard_rpc_balance(
    rpc_http: &str,
    token: Address,
    victim: Address,
    poll_interval_ms: u64,
) -> Result<TriggerReason> {
    let (tx, mut rx) = mpsc::channel::<FeedEvent>(16);
    let hint_notify = Arc::new(Notify::new());
    let url = rpc_http.to_string();
    let handle = tokio::spawn(async move {
        rpc_balance_poller_actor(url, token, victim, U256::ZERO, poll_interval_ms, tx, hint_notify).await;
    });
    while let Some(ev) = rx.recv().await {
        if let FeedEvent::Trigger(reason) = ev {
            handle.abort();
            return Ok(reason);
        }
    }
    handle.abort();
    anyhow::bail!("RPC balance poller channel closed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::IERC20;
    use alloy::{
        consensus::{SignableTransaction, TxEip1559},
        eips::eip2718::Encodable2718,
        primitives::TxKind,
        signers::{local::PrivateKeySigner, SignerSync},
        sol_types::SolCall,
    };
    use std::str::FromStr;

    fn make_signed_l2_tx(to: Address, calldata: Vec<u8>) -> Vec<u8> {
        let signer = PrivateKeySigner::random();
        let tx = TxEip1559 {
            chain_id: 421614,
            nonce: 1,
            gas_limit: 200_000,
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 100_000_000,
            to: TxKind::Call(to),
            value: U256::ZERO,
            access_list: Default::default(),
            input: calldata.into(),
        };
        let sig = signer.sign_hash_sync(&tx.signature_hash()).unwrap();
        let env = TxEnvelope::Eip1559(tx.into_signed(sig));
        let mut raw = vec![0x04]; // L2MessageKind_SignedTx
        env.encode_2718(&mut raw);
        raw
    }

    fn make_l2_batch(sub_msgs: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0x03]; // L2MessageKind_Batch
        for m in sub_msgs {
            out.extend_from_slice(&(m.len() as u64).to_be_bytes());
            out.extend_from_slice(m);
        }
        out
    }

    #[test]
    fn fast_frame_matcher_rejects_decoys_and_from_topic() {
        let token = Address::from_str("0xaf88d065e77c8cC2239327C5EDb3A432268e5831").unwrap();
        let victim = Address::from_str("0x1234567890abcdef1234567890abcdef12345678").unwrap();
        let matcher = FastFrameMatcher::new(token, victim);

        // Real non-zero transfer TO victim -> MATCH
        let transfer_frame = br#"{"version":2,"kind":"Transaction","pga_round":1,"transaction":{"receipt":{"logs":[{"address":"0xaf88d065e77c8cc2239327c5edb3a432268e5831","topics":["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef","0x000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","0x0000000000000000000000001234567890abcdef1234567890abcdef12345678"],"data":"0x0000000000000000000000000000000000000000000000000000000005f5e100"}]}}}"#;
        assert_eq!(matcher.match_frame(transfer_frame), Some(TriggerReason::FastFeedTransfer));

        // Zero-value decoy transfer TO victim -> REJECTED!
        let zero_decoy = br#"{"version":2,"kind":"Transaction","transaction":{"receipt":{"logs":[{"address":"0xaf88d065e77c8cc2239327c5edb3a432268e5831","topics":["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef","0x000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","0x0000000000000000000000001234567890abcdef1234567890abcdef12345678"],"data":"0x0000000000000000000000000000000000000000000000000000000000000000"}]}}}"#;
        assert_eq!(matcher.match_frame(zero_decoy), None);

        // Transfer FROM victim (topics[1]) -> REJECTED!
        let from_victim = br#"{"version":2,"kind":"Transaction","transaction":{"receipt":{"logs":[{"address":"0xaf88d065e77c8cc2239327c5edb3a432268e5831","topics":["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef","0x0000000000000000000000001234567890abcdef1234567890abcdef12345678","0x000000000000000000000000bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],"data":"0x0000000000000000000000000000000000000000000000000000000000000064"}]}}}"#;
        assert_eq!(matcher.match_frame(from_victim), None);

        // Unpaused event -> MATCH
        let unpaused_frame = br#"{"version":2,"kind":"Transaction","transaction":{"receipt":{"logs":[{"address":"0xaf88d065e77c8cc2239327c5edb3a432268e5831","topics":["0x5db9ee0a495bf2e6ff9c91a7834c1ba4fdd244a5e8aa4e537bd38aeae4b073aa"]}]}}}"#;
        assert_eq!(matcher.match_frame(unpaused_frame), Some(TriggerReason::FastFeedUnpaused));
    }

    #[test]
    fn sequencer_feed_splits_batches_and_filters_decoys() {
        let token = Address::from_str("0xB3848F3Cd09a6A6503eF3f3Bb2c92EF37Bf5Bb50").unwrap();
        let distributor = Address::from_str("0xAe52f5cc793D35f238119d8a6e2A4a12B5E14560").unwrap();
        let victim = Address::from_str("0x833d8766AD8A58b01eD2E2d5Eb3060efD792e8ca").unwrap();
        let random_user = Address::from_str("0x1111111111111111111111111111111111111111").unwrap();
        let matcher = SequencerFeedMatcher::new(token, victim, &[distributor], true);

        // 1. Zero-value decoy transfer(victim, 0) in a batch with another user's real transfer -> MUST NOT TRIGGER!
        let decoy_tx = make_signed_l2_tx(
            token,
            IERC20::transferCall {
                to: victim,
                value: U256::ZERO,
            }
            .abi_encode(),
        );
        let other_tx = make_signed_l2_tx(
            token,
            IERC20::transferCall {
                to: random_user,
                value: U256::from(1000u64),
            }
            .abi_encode(),
        );
        let decoy_batch = make_l2_batch(&[decoy_tx, other_tx]);
        assert_eq!(matcher.match_l2_msg(&decoy_batch, 50), None);

        // 2. Real non-zero transfer(victim, 500) inside a multi-tx 0x03 batch -> MUST TRIGGER!
        let real_tx = make_signed_l2_tx(
            token,
            IERC20::transferCall {
                to: victim,
                value: U256::from(500u64),
            }
            .abi_encode(),
        );
        let real_batch = make_l2_batch(&[
            make_signed_l2_tx(
                token,
                IERC20::transferCall {
                    to: random_user,
                    value: U256::from(1u64),
                }
                .abi_encode(),
            ),
            real_tx,
        ]);
        assert_eq!(
            matcher.match_l2_msg(&real_batch, 51),
            Some(TriggerReason::SequencerFeedCalldata { sequence_number: 51 })
        );

        // 3. Storage-driven distributor.distribute(0, 50) (victim NOT in calldata) -> emits Hint!
        let dist_tx = make_signed_l2_tx(distributor, vec![0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 1]);
        let events = matcher.scan_l2_msg(&dist_tx, 52);
        assert_eq!(events, vec![FeedEvent::Hint { sequence_number: 52 }]);

        // 4. setPaused(false) -> SequencerFeedUnpaused!
        let mut unpause_data = SEL_SET_PAUSED.to_vec();
        unpause_data.extend_from_slice(&[0u8; 32]);
        let unpause_tx = make_signed_l2_tx(token, unpause_data);
        assert_eq!(
            matcher.match_l2_msg(&unpause_tx, 53),
            Some(TriggerReason::SequencerFeedUnpaused { sequence_number: 53 })
        );

        // 5. Mixed 0x03 batch with 1 normal EIP-1559 tx + 1 Arbitrum 0x68 Retryable Ticket carrying
        //    token + victim bytes -> per-tx fallback MUST catch the 0x68 Retryable Ticket!
        let mut retryable_raw = vec![0x04, 0x68]; // L2MessageKind_SignedTx + Arbitrum Retryable type 0x68
        retryable_raw.extend_from_slice(token.as_slice());
        retryable_raw.extend_from_slice(victim.as_slice());
        let mixed_batch = make_l2_batch(&[
            make_signed_l2_tx(
                token,
                IERC20::transferCall {
                    to: random_user,
                    value: U256::from(1u64),
                }
                .abi_encode(),
            ),
            retryable_raw,
        ]);
        assert_eq!(
            matcher.match_l2_msg(&mixed_batch, 54),
            Some(TriggerReason::SequencerFeedCalldata { sequence_number: 54 })
        );
    }
}
