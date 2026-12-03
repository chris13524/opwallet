//! Transactions held back until gas is cheap.
//!
//! Instead of paying whatever the next few blocks cost, a transaction can
//! wait for the cheapest price of the last day or week. [`target`] reads the
//! chain's base fee over that window (`eth_feeHistory`, sampled where the
//! window is too long to read whole) and takes a low point of it: the
//! [`LOW_PERCENTILE`]th percentile, a price gas was at or below for that
//! share of the window. The single lowest block can be a one-off dip
//! that does not come back for days; this one recurs about as often. The
//! transaction is signed once with a max fee one block's worth of base-fee
//! rise (12.5%) above it plus a low tip, and kept in `queue.json`. [`tick`]
//! broadcasts it at once, though it cannot be mined yet: a node keeps it
//! and includes it whenever the base fee comes down that far, even while
//! no queue is running. Nodes drop such transactions when their pools fill,
//! so it is rebroadcast hourly while the price is above it, and every few
//! minutes once the price allows, until its nonce is used.
//!
//! Only the signed transaction is stored; no key or seed is needed to
//! broadcast. A queued transaction holds its account's nonce, so later
//! transactions from the same account on that chain wait behind it.

use std::{collections::HashMap, path::Path};

use alloy_primitives::{Address, U256, keccak256};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{eth::RpcClient, store::FileLock};

const QUEUE_FILE: &str = "queue.json";
const LOCK_NAME: &str = "queue";
const VERSION: u32 = 0;
/// Most `eth_feeHistory` calls one target may make; a longer window is sampled.
const MAX_HISTORY_CALLS: u64 = 48;
/// Blocks per `eth_feeHistory` call (the common node limit).
const HISTORY_CHUNK: u64 = 1024;
/// `eth_feeHistory` calls in flight at once.
const PARALLEL_HISTORY_CALLS: usize = 8;
/// Rebroadcast a sent transaction this often while the price allows it.
pub const REBROADCAST_SECS: u64 = 300;
/// Rebroadcast interval while the price is still above the transaction's.
pub const EARLY_REBROADCAST_SECS: u64 = 3600;
/// Finished entries are listed this long, then forgotten.
const KEEP_DONE_SECS: u64 = 86_400;

/// How long a transaction may wait for a low price.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Wait {
    Day,
    Week,
}

impl Wait {
    pub fn seconds(self) -> u64 {
        match self {
            Wait::Day => 86_400,
            Wait::Week => 7 * 86_400,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Wait::Day => "day",
            Wait::Week => "week",
        }
    }
}

/// Percentile of the window's base fees a transaction waits for: gas was
/// this cheap 5% of the time (about 70 minutes of a day, 8 hours of a week).
pub const LOW_PERCENTILE: usize = 5;

/// The `percentile`th percentile of `fees` (nearest rank). `None` if empty.
pub fn percentile(mut fees: Vec<u128>, percentile: usize) -> Option<u128> {
    if fees.is_empty() {
        return None;
    }
    fees.sort_unstable();
    let rank = (fees.len() * percentile).div_ceil(100).max(1);
    Some(fees[rank - 1])
}

/// The price a transaction waits for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The window's [`LOW_PERCENTILE`]th-percentile base fee.
    pub low_base_fee: u128,
    pub priority_fee: u128,
    /// What the transaction is signed with.
    pub max_fee: u128,
    /// Next block's base fee right now.
    pub current_base_fee: u128,
    /// Blocks read, of the blocks in the window.
    pub blocks_read: u64,
    pub blocks_in_window: u64,
}

/// Max fee for a target base fee and a tip: room for one full block's rise.
pub fn max_fee_for(base_fee: u128, priority_fee: u128) -> u128 {
    base_fee + base_fee / 8 + priority_fee
}

/// Whether a transaction signed with these fees gets into the next block.
pub fn affordable(max_fee: u128, priority_fee: u128, next_base_fee: u128) -> bool {
    next_base_fee.saturating_add(priority_fee) <= max_fee
}

fn quantity(v: &Value) -> Option<u128> {
    let s = v.as_str()?;
    u128::from_str_radix(s.strip_prefix("0x")?, 16).ok()
}

fn call_quantity(rpc: &RpcClient, chain: u64, method: &str, params: Value) -> Result<u128> {
    let v = rpc.call(chain, method, params)?;
    quantity(&v).with_context(|| format!("{method} returned {v}, not a quantity"))
}

/// Base fees of `count` blocks up to `newest`, then the block after it.
/// `newest` is a block number, or `None` for the latest block.
fn base_fees(rpc: &RpcClient, chain: u64, count: u64, newest: Option<u64>) -> Result<Vec<u128>> {
    let newest = newest.map(|n| format!("0x{n:x}")).unwrap_or_else(|| "latest".into());
    let v = rpc.call(chain, "eth_feeHistory", json!([format!("0x{count:x}"), newest, []]))?;
    let fees: Vec<u128> = v["baseFeePerGas"]
        .as_array()
        .context("eth_feeHistory returned no baseFeePerGas")?
        .iter()
        .map(|f| quantity(f).context("eth_feeHistory returned a bad base fee"))
        .collect::<Result<_>>()?;
    if fees.iter().all(|f| *f == 0) {
        bail!("chain {chain} has no EIP-1559 base fee, which waiting for low gas needs");
    }
    Ok(fees)
}

/// Where to read: `(newest block, count)` per call, spread evenly over the
/// `window` blocks ending at `latest`, each call reading up to a chunk.
pub fn sample_plan(latest: u64, window: u64) -> Vec<(u64, u64)> {
    let window = window.clamp(1, latest + 1);
    let calls = window.div_ceil(HISTORY_CHUNK).min(MAX_HISTORY_CALLS);
    let stride = window / calls;
    (0..calls)
        .map(|i| {
            let newest = latest - i * stride;
            let count = HISTORY_CHUNK.min(stride.max(1)).min(newest + 1);
            (newest, count)
        })
        .collect()
}

fn block_time(rpc: &RpcClient, chain: u64, latest: u64) -> Result<f64> {
    let back = latest.min(10_000);
    if back == 0 {
        return Ok(12.0);
    }
    let stamp = |n: u64| -> Result<u128> {
        let b = rpc.call(chain, "eth_getBlockByNumber", json!([format!("0x{n:x}"), false]))?;
        quantity(&b["timestamp"]).with_context(|| format!("block {n} has no timestamp"))
    };
    let span = stamp(latest)?.saturating_sub(stamp(latest - back)?);
    Ok((span as f64 / back as f64).max(0.05))
}

/// Work out the low price of the last `wait` on `chain`.
pub fn target(rpc: &RpcClient, chain: u64, wait: Wait) -> Result<Target> {
    let latest = call_quantity(rpc, chain, "eth_blockNumber", json!([]))? as u64;
    let window = (wait.seconds() as f64 / block_time(rpc, chain, latest)?) as u64;
    let plan = sample_plan(latest, window);
    let mut seen = Vec::new();
    let mut current = 0;
    let mut read = 0;
    // Read the samples a few at a time in parallel: a week is 48 calls.
    let mut fetched: Vec<Result<Vec<u128>>> = Vec::with_capacity(plan.len());
    for batch in plan.chunks(PARALLEL_HISTORY_CALLS) {
        fetched.extend(std::thread::scope(|s| {
            let handles: Vec<_> = batch
                .iter()
                .map(|&(newest, count)| s.spawn(move || base_fees(rpc, chain, count, Some(newest))))
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| Err(anyhow::anyhow!("fee history read panicked")))
                })
                .collect::<Vec<_>>()
        }));
    }
    for (i, (&(_, count), fees)) in plan.iter().zip(fetched).enumerate() {
        let fees = fees?;
        if i == 0 {
            current = *fees.last().unwrap_or(&0);
        }
        // The last entry is the block after `newest`, which only exists
        // for the newest call.
        let blocks = if i == 0 { &fees[..] } else { &fees[..fees.len().saturating_sub(1)] };
        seen.extend_from_slice(blocks);
        read += count;
    }
    let low = percentile(seen, LOW_PERCENTILE).context("eth_feeHistory returned no blocks")?;
    let priority = low_tip(rpc, chain)?;
    Ok(Target {
        low_base_fee: low,
        priority_fee: priority,
        max_fee: max_fee_for(low, priority),
        current_base_fee: current,
        blocks_read: read,
        blocks_in_window: window.min(latest + 1),
    })
}

/// The lowest tip offered: block builders have no reason to include a
/// transaction that pays them nothing, and when the 10th percentile is zero
/// (common on a quiet mainnet) a zero tip can wait forever.
pub const MIN_TIP: u128 = 10_000_000; // 0.01 gwei

/// A tip low-priority transactions get in with: the median over recent
/// blocks of the 10th-percentile tip paid.
fn low_tip(rpc: &RpcClient, chain: u64) -> Result<u128> {
    let v = rpc.call(chain, "eth_feeHistory", json!(["0x14", "latest", [10]]))?;
    let mut tips: Vec<u128> = v["reward"]
        .as_array()
        .map(|rows| rows.iter().filter_map(|r| quantity(&r[0])).collect())
        .unwrap_or_default();
    tips.sort_unstable();
    Ok(tips.get(tips.len() / 2).copied().unwrap_or(0).max(MIN_TIP))
}

/// Where a queued transaction stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", tag = "state")]
pub enum State {
    /// The price has not come down to it yet (it may have been broadcast
    /// early: `broadcasts`).
    Waiting,
    /// Broadcast at a price it can be mined at, not mined yet.
    Sent,
    Mined {
        block: u64,
        success: bool,
    },
    /// Its nonce was used by another transaction.
    Replaced,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Queued {
    pub hash: String,
    pub chain: u64,
    pub from: Address,
    /// Wallet (1Password item) name, for display.
    pub wallet: String,
    pub nonce: u64,
    /// The signed transaction, EIP-2718 hex.
    pub raw: String,
    pub to: String,
    pub value: U256,
    #[serde(with = "u128_string")]
    pub max_fee: u128,
    #[serde(with = "u128_string")]
    pub priority_fee: u128,
    pub wait: Wait,
    /// Unix seconds.
    pub created: u64,
    #[serde(flatten)]
    pub state: State,
    #[serde(default)]
    pub broadcasts: u32,
    #[serde(default)]
    pub last_broadcast: Option<u64>,
    /// Next block's base fee when last checked.
    #[serde(default, with = "opt_u128_string")]
    pub seen_base_fee: Option<u128>,
    #[serde(default)]
    pub done_at: Option<u64>,
}

impl Queued {
    pub fn done(&self) -> bool {
        matches!(self.state, State::Mined { .. } | State::Replaced)
    }

    /// The signed transaction, decoded.
    fn envelope(&self) -> Result<alloy_consensus::TxEnvelope> {
        use alloy_eips::eip2718::Decodable2718;
        let raw =
            alloy_primitives::hex::decode(&self.raw).context("queued transaction is not hex")?;
        alloy_consensus::TxEnvelope::decode_2718(&mut raw.as_slice())
            .context("queued transaction does not decode")
    }

    pub fn gas_limit(&self) -> Option<u64> {
        use alloy_consensus::Transaction;
        self.envelope().ok().map(|t| t.gas_limit())
    }

    /// The transaction as signed, to sign again with other fees.
    pub fn unsigned(&self) -> Result<alloy_consensus::TxEip1559> {
        match self.envelope()? {
            alloy_consensus::TxEnvelope::Eip1559(t) => Ok(t.tx().clone()),
            _ => bail!("queued transaction {} is not EIP-1559", self.hash),
        }
    }
}

/// Fees to send `q` in the next blocks instead of waiting: twice the next
/// base fee plus the chain's suggested tip, and at least the 10% rise over
/// both of `q`'s fees that nodes require to replace a transaction they hold.
pub fn fees_now(rpc: &RpcClient, q: &Queued) -> Result<((u128, u128), u128)> {
    let base = *base_fees(rpc, q.chain, 1, None)?.last().unwrap_or(&0);
    let suggested = call_quantity(rpc, q.chain, "eth_maxPriorityFeePerGas", json!([])).unwrap_or(0);
    let bump = |old: u128| old + old / 10 + 1;
    let tip = suggested.max(MIN_TIP).max(bump(q.priority_fee));
    let max_fee = (2 * base + tip).max(bump(q.max_fee));
    Ok(((max_fee, tip), base))
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct QueueFile {
    pub version: u32,
    pub items: Vec<Queued>,
}

mod u128_string {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &u128, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
        String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
    }
}

mod opt_u128_string {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &Option<u128>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(v) => s.serialize_some(&v.to_string()),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u128>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|s| s.parse().map_err(serde::de::Error::custom))
            .transpose()
    }
}

/// The queue in a state directory, locked while this value lives.
pub struct Queue {
    lock: FileLock,
    pub file: QueueFile,
}

impl Queue {
    pub fn open(dir: &Path) -> Result<Self> {
        let lock = FileLock::acquire(dir, LOCK_NAME)?;
        let file: QueueFile = lock
            .read_json(QUEUE_FILE)
            .with_context(|| format!("could not read the gas queue in {}", dir.display()))?
            .unwrap_or_default();
        if file.version > VERSION {
            bail!("{QUEUE_FILE} was written by a newer opwallet (version {})", file.version);
        }
        Ok(Self { lock, file })
    }

    pub fn save(&self) -> Result<()> {
        self.lock.save_json(QUEUE_FILE, &self.file)
    }

    /// Unfinished transactions from `from` on `chain`.
    pub fn pending_for(&self, chain: u64, from: Address) -> impl Iterator<Item = &Queued> {
        self.file.items.iter().filter(move |q| q.chain == chain && q.from == from && !q.done())
    }

    /// The nonce after every unfinished queued one from `from` on `chain`.
    pub fn next_nonce(&self, chain: u64, from: Address) -> Option<u64> {
        self.pending_for(chain, from).map(|q| q.nonce + 1).max()
    }

    pub fn add(&mut self, item: Queued) -> Result<()> {
        if self.pending_for(item.chain, item.from).any(|q| q.nonce == item.nonce) {
            bail!(
                "another queued transaction already uses nonce {} for {} on chain {}",
                item.nonce,
                item.from,
                item.chain
            );
        }
        self.file.items.push(item);
        self.save()
    }

    /// Remove a transaction by hash (or a unique prefix of it). Returns it.
    pub fn drop_item(&mut self, hash: &str) -> Result<Queued> {
        let i = self.find(hash)?;
        let item = self.file.items.remove(i);
        self.save()?;
        Ok(item)
    }

    /// Index of the one item whose hash starts with `hash`.
    fn find(&self, hash: &str) -> Result<usize> {
        let hash = hash.trim().to_ascii_lowercase();
        let hits: Vec<usize> = (0..self.file.items.len())
            .filter(|&i| self.file.items[i].hash.to_ascii_lowercase().starts_with(&hash))
            .collect();
        match hits[..] {
            [i] => Ok(i),
            [] => bail!("no queued transaction {hash}"),
            _ => bail!("{hash} matches {} queued transactions; give more of it", hits.len()),
        }
    }

    /// The one item whose hash starts with `hash`.
    pub fn get(&self, hash: &str) -> Result<Queued> {
        Ok(self.file.items[self.find(hash)?].clone())
    }

    /// Record that the item `hash` was signed again with these fees and
    /// broadcast as `raw`: it keeps its place, under its new hash.
    pub fn replace_sent(
        &mut self,
        hash: &str,
        raw: &[u8],
        max_fee: u128,
        tip: u128,
    ) -> Result<Queued> {
        let i = self.find(hash)?;
        let q = &mut self.file.items[i];
        q.hash = tx_hash(raw);
        q.raw = alloy_primitives::hex::encode_prefixed(raw);
        q.max_fee = max_fee;
        q.priority_fee = tip;
        q.state = State::Sent;
        q.broadcasts += 1;
        q.last_broadcast = Some(now());
        let q = q.clone();
        self.save()?;
        Ok(q)
    }
}

/// The hash a signed transaction will have on chain.
pub fn tx_hash(raw: &[u8]) -> String {
    format!("{:#x}", keccak256(raw))
}

/// Something [`tick`] did, for the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// `early`: the base fee is still above what the transaction pays.
    Broadcast {
        hash: String,
        chain: u64,
        base_fee: u128,
        again: bool,
        early: bool,
    },
    Mined {
        hash: String,
        chain: u64,
        block: u64,
        success: bool,
    },
    Replaced {
        hash: String,
        chain: u64,
        nonce: u64,
    },
    Failed {
        hash: String,
        chain: u64,
        error: String,
    },
}

impl std::fmt::Display for Event {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Event::Broadcast { hash, chain, base_fee, again, early } => write!(
                f,
                "gas queue: {}{} {hash} on eip155:{chain} (base fee {} gwei{})",
                if *again { "rebroadcast" } else { "broadcast" },
                if *early { " early" } else { "" },
                gwei(*base_fee),
                if *early { "; nodes hold it until gas comes down" } else { "" }
            ),
            Event::Mined { hash, chain, block, success: true } => {
                write!(f, "gas queue: {hash} on eip155:{chain} mined in block {block}")
            }
            Event::Mined { hash, chain, block, success: false } => {
                write!(f, "gas queue: {hash} on eip155:{chain} mined in block {block} but REVERTED")
            }
            Event::Replaced { hash, chain, nonce } => write!(
                f,
                "gas queue: {hash} on eip155:{chain} will never be mined: another transaction used nonce {nonce}"
            ),
            Event::Failed { hash, chain, error } => {
                write!(f, "gas queue: could not broadcast {hash} on eip155:{chain}: {error}")
            }
        }
    }
}

/// Gwei with up to three decimals.
pub fn gwei(wei: u128) -> String {
    let whole = wei / 1_000_000_000;
    let milli = (wei % 1_000_000_000) / 1_000_000;
    if milli == 0 {
        whole.to_string()
    } else {
        format!("{whole}.{milli:03}").trim_end_matches('0').to_string()
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Errors a node gives for a transaction it already has.
pub(crate) fn already_known(e: &str) -> bool {
    let e = e.to_ascii_lowercase();
    e.contains("already known") || e.contains("known transaction") || e.contains("already imported")
}

/// One pass over the queue: settle what was mined, broadcast what is new
/// or now affordable, rebroadcast what is due, forget what finished long ago.
/// Per chain, one base-fee read; per account, one nonce read.
pub fn tick(items: &mut Vec<Queued>, rpc: &RpcClient) -> Vec<Event> {
    let now = now();
    let mut events = Vec::new();
    let mut base_fee: HashMap<u64, Result<u128, String>> = HashMap::new();
    let mut mined_nonce: HashMap<(u64, Address), Result<u64, String>> = HashMap::new();
    for q in items.iter_mut().filter(|q| !q.done()) {
        let used = mined_nonce
            .entry((q.chain, q.from))
            .or_insert_with(|| {
                call_quantity(rpc, q.chain, "eth_getTransactionCount", json!([q.from, "latest"]))
                    .map(|n| n as u64)
                    .map_err(|e| format!("{e:#}"))
            })
            .clone();
        if let Ok(used) = used
            && used > q.nonce
        {
            let receipt = rpc.call(q.chain, "eth_getTransactionReceipt", json!([q.hash]));
            match receipt {
                Ok(r) if r.is_object() => {
                    let block = quantity(&r["blockNumber"]).unwrap_or(0) as u64;
                    let success = r["status"] != "0x0";
                    q.state = State::Mined { block, success };
                    events.push(Event::Mined {
                        hash: q.hash.clone(),
                        chain: q.chain,
                        block,
                        success,
                    });
                }
                Ok(_) => {
                    q.state = State::Replaced;
                    events.push(Event::Replaced {
                        hash: q.hash.clone(),
                        chain: q.chain,
                        nonce: q.nonce,
                    });
                }
                // Try again next time rather than guess.
                Err(_) => continue,
            }
            q.done_at = Some(now);
            continue;
        }
        let fee = base_fee
            .entry(q.chain)
            .or_insert_with(|| {
                base_fees(rpc, q.chain, 1, None)
                    .map(|f| *f.last().unwrap_or(&0))
                    .map_err(|e| format!("{e:#}"))
            })
            .clone();
        let Ok(fee) = fee else { continue };
        q.seen_base_fee = Some(fee);
        let low = affordable(q.max_fee, q.priority_fee, fee);
        let every = if low { REBROADCAST_SECS } else { EARLY_REBROADCAST_SECS };
        let due = q.last_broadcast.is_none_or(|t| now >= t + every)
            // The price just came down: tell nodes now, in case they dropped it.
            || (low && q.state == State::Waiting);
        if !due {
            continue;
        }
        let again = q.broadcasts > 0;
        match rpc.call(q.chain, "eth_sendRawTransaction", json!([q.raw])) {
            Ok(_) => {}
            Err(e) if already_known(&format!("{e:#}")) => {}
            Err(e) => {
                events.push(Event::Failed {
                    hash: q.hash.clone(),
                    chain: q.chain,
                    error: format!("{e:#}"),
                });
                q.last_broadcast = Some(now);
                continue;
            }
        }
        if low {
            q.state = State::Sent;
        }
        q.broadcasts += 1;
        q.last_broadcast = Some(now);
        events.push(Event::Broadcast {
            hash: q.hash.clone(),
            chain: q.chain,
            base_fee: fee,
            again,
            early: !low,
        });
    }
    items.retain(|q| q.done_at.is_none_or(|t| now < t + KEEP_DONE_SECS));
    events
}

/// [`tick`] the queue in `dir` without holding its lock across the chain
/// calls: snapshot, tick, then merge into whatever the file holds by then
/// (entries added meanwhile stay; entries dropped meanwhile stay dropped).
/// Returns what happened and the queue as it now stands.
pub fn tick_dir(dir: &Path, rpc: &RpcClient) -> Result<(Vec<Event>, Vec<Queued>)> {
    let before = Queue::open(dir)?.file.items;
    if before.is_empty() {
        return Ok((Vec::new(), before));
    }
    let mut after = before.clone();
    let events = tick(&mut after, rpc);
    let mut queue = Queue::open(dir)?;
    queue.file.items.retain_mut(|q| {
        if let Some(new) = after.iter().find(|a| a.hash == q.hash) {
            *q = new.clone();
            true
        } else {
            // Forgotten by the tick, or new since the snapshot.
            !before.iter().any(|b| b.hash == q.hash)
        }
    });
    queue.save()?;
    Ok((events, queue.file.items.clone()))
}

/// What the background worker reports after each pass.
#[derive(Debug, Default)]
pub struct Update {
    pub events: Vec<Event>,
    pub items: Vec<Queued>,
    pub error: Option<String>,
    /// USD per ETH, for pricing what is waiting, when known.
    pub usd: Option<f64>,
}

/// How often the worker reads the ETH price again.
const PRICE_REFRESH: std::time::Duration = std::time::Duration::from_secs(600);

/// Tick the queue in `dir` every `interval`, and at once whenever the
/// returned sender is poked, reporting each pass. Stops when either end of
/// the channels is dropped. Chain calls happen here, off the caller's thread.
pub fn spawn_worker(
    dir: std::path::PathBuf,
    rpc: RpcClient,
    interval: std::time::Duration,
) -> (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<Update>) {
    use std::sync::mpsc;
    let (wake_tx, wake_rx) = mpsc::channel::<()>();
    let (update_tx, update_rx) = mpsc::channel::<Update>();
    std::thread::spawn(move || {
        let mut usd: Option<(f64, std::time::Instant)> = None;
        loop {
            let mut update = match tick_dir(&dir, &rpc) {
                Ok((events, items)) => Update { events, items, ..Default::default() },
                Err(e) => Update { error: Some(format!("{e:#}")), ..Default::default() },
            };
            let priced =
                update.items.iter().any(|q| !q.done() && super::price::pays_in_eth(q.chain));
            if priced
                && usd.is_none_or(|(_, at)| at.elapsed() >= PRICE_REFRESH)
                && let Ok(p) = super::price::eth_usd(&rpc)
            {
                usd = Some((p, std::time::Instant::now()));
            }
            update.usd = usd.map(|(p, _)| p);
            if update_tx.send(update).is_err() {
                return;
            }
            match wake_rx.recv_timeout(interval) {
                Ok(()) => while wake_rx.try_recv().is_ok() {},
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            }
        }
    });
    (wake_tx, update_rx)
}

/// One line per queued transaction, for listings.
pub fn describe(q: &Queued) -> String {
    let state = match &q.state {
        State::Waiting if q.broadcasts > 0 => format!("waiting, sent early ({}x)", q.broadcasts),
        State::Waiting => "waiting".to_string(),
        State::Sent => format!("sent ({}x)", q.broadcasts),
        State::Mined { block, success: true } => format!("mined in block {block}"),
        State::Mined { block, success: false } => format!("REVERTED in block {block}"),
        State::Replaced => "replaced (nonce used by another transaction)".to_string(),
    };
    let price = match q.seen_base_fee {
        Some(f) if !q.done() => format!(
            "base fee {} gwei, sends at ≤ {} gwei",
            gwei(f),
            gwei(q.max_fee.saturating_sub(q.priority_fee))
        ),
        _ => format!("max fee {} gwei", gwei(q.max_fee)),
    };
    format!(
        "{state:<10} eip155:{} {} nonce {} → {} {} ETH · {price} · cheapest of the {} · {}",
        q.chain,
        q.wallet,
        q.nonce,
        q.to,
        super::eth::format_ether(q.value),
        q.wait.label(),
        super::explorer::tx_url(q.chain, &q.hash).unwrap_or_else(|| q.hash.clone())
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fees_leave_one_block_of_rise() {
        assert_eq!(max_fee_for(8_000_000_000, 1_000_000), 9_001_000_000);
        assert!(affordable(9_001_000_000, 1_000_000, 9_000_000_000));
        assert!(!affordable(9_001_000_000, 1_000_000, 9_000_000_001));
        assert!(!affordable(1, 0, u128::MAX), "no overflow");
    }

    #[test]
    fn the_low_point_ignores_a_short_dip() {
        assert_eq!(percentile(vec![], 5), None);
        assert_eq!(percentile(vec![7], 5), Some(7));
        // 100 blocks: 4 at 1, the rest climbing from 10; the 5th lowest is 10.
        let mut fees: Vec<u128> = (10..106).collect();
        fees.extend([1, 1, 1, 1]);
        assert_eq!(percentile(fees.clone(), 5), Some(10));
        fees.extend([1, 1]);
        assert_eq!(percentile(fees, 5), Some(1), "6 of 102: now it counts");
        assert_eq!(percentile((1..=1000).rev().collect(), 5), Some(50));
    }

    #[test]
    fn sample_plan_covers_short_windows_and_samples_long_ones() {
        // A day of 12s blocks: read whole, back to back.
        let plan = sample_plan(20_000_000, 7_200);
        assert_eq!(plan.len(), 8);
        assert_eq!(plan[0], (20_000_000, 900));
        assert_eq!(plan[1], (20_000_000 - 900, 900));
        assert_eq!(plan.iter().map(|p| p.1).sum::<u64>(), 7_200);
        // A week of quarter-second blocks: capped, evenly spread.
        let plan = sample_plan(300_000_000, 2_419_200);
        assert_eq!(plan.len() as u64, MAX_HISTORY_CALLS);
        assert!(plan.iter().all(|p| p.1 == HISTORY_CHUNK));
        let oldest = plan.last().unwrap().0;
        assert!(300_000_000 - oldest > 2_300_000, "reaches back across the week");
        // A young chain: never before block 0.
        let plan = sample_plan(500, 7_200);
        assert_eq!(plan, vec![(500, 501)]);
    }

    #[test]
    fn gwei_formatting() {
        assert_eq!(gwei(9_000_000_000), "9");
        assert_eq!(gwei(9_120_000_000), "9.12");
        assert_eq!(gwei(1_000_000), "0.001");
    }

    fn item(nonce: u64) -> Queued {
        Queued {
            hash: format!("0x{nonce:064x}"),
            chain: 1,
            from: Address::repeat_byte(1),
            wallet: "main".into(),
            nonce,
            raw: "0x02".into(),
            to: "0x0".into(),
            value: U256::ZERO,
            max_fee: u128::MAX - 1,
            priority_fee: 7,
            wait: Wait::Day,
            created: 0,
            state: State::Waiting,
            broadcasts: 0,
            last_broadcast: None,
            seen_base_fee: Some(5),
            done_at: None,
        }
    }

    #[test]
    fn queue_file_round_trips_and_guards_nonces() {
        let dir = std::env::temp_dir().join(format!("opwallet-queue-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let mut q = Queue::open(&dir).unwrap();
            q.add(item(4)).unwrap();
            q.add(item(5)).unwrap();
            assert!(q.add(item(5)).is_err(), "nonce taken");
            assert_eq!(q.next_nonce(1, Address::repeat_byte(1)), Some(6));
            assert_eq!(q.next_nonce(2, Address::repeat_byte(1)), None);
        }
        let mut q = Queue::open(&dir).unwrap();
        assert_eq!(q.file.items, vec![item(4), item(5)], "u128s survive the file");
        q.file.items[1].state = State::Mined { block: 9, success: true };
        assert_eq!(q.next_nonce(1, Address::repeat_byte(1)), Some(5));
        assert!(q.drop_item("0x00").is_err(), "ambiguous prefix");
        let gone = q.drop_item(&item(4).hash).unwrap();
        assert_eq!(gone.nonce, 4);
        drop(q);
        assert_eq!(Queue::open(&dir).unwrap().file.items.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
