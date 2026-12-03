//! A JSON-RPC chain stand-in with a fee market: block history with base
//! fees, a next-block base fee the test moves, and a pool that mines raw
//! transactions in nonce order, one account at a time.

use std::{
    collections::{BTreeMap, HashMap},
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
    thread,
};

use alloy_consensus::{Transaction, TxEnvelope, transaction::SignableTransaction};
use alloy_eips::eip2718::Decodable2718;
use alloy_primitives::{Address, hex, keccak256};
use serde_json::{Value, json};

pub const GWEI: u128 = 1_000_000_000;
pub const LATEST: u64 = 1_000_000;
/// Seconds per block.
pub const BLOCK_TIME: u64 = 12;

#[derive(Default)]
pub struct State {
    /// Base fee of the block after the latest: what a transaction pays now.
    pub next_base_fee: u128,
    /// (first, last, fee): blocks in the range had this base fee; others 20 gwei.
    pub dips: Vec<(u64, u64, u128)>,
    /// Every raw transaction sent, in order.
    pub sent: Vec<String>,
    /// Nonces used per account (the `latest` transaction count).
    pub used: HashMap<Address, u64>,
    /// Waiting for an earlier nonce: (account, nonce) → hash.
    pool: BTreeMap<(Address, u64), String>,
    /// Mined: hash → block.
    pub mined: HashMap<String, u64>,
    pub calls: Vec<String>,
}

impl State {
    pub fn base_fee(&self, block: u64) -> u128 {
        if block > LATEST {
            return self.next_base_fee;
        }
        self.dips
            .iter()
            .find(|(a, b, _)| (*a..=*b).contains(&block))
            .map(|d| d.2)
            .unwrap_or(20 * GWEI)
    }

    /// Spend `account`'s next nonce on a transaction this test never saw.
    pub fn use_nonce_elsewhere(&mut self, account: Address) {
        *self.used.entry(account).or_default() += 1;
    }

    fn accept(&mut self, raw: &str) -> Result<String, String> {
        let bytes = hex::decode(raw).map_err(|e| e.to_string())?;
        let tx = TxEnvelope::decode_2718(&mut bytes.as_slice()).map_err(|e| e.to_string())?;
        let from = match &tx {
            TxEnvelope::Legacy(t) => {
                t.signature().recover_address_from_prehash(&t.tx().signature_hash())
            }
            TxEnvelope::Eip1559(t) => {
                t.signature().recover_address_from_prehash(&t.tx().signature_hash())
            }
            _ => return Err("unsupported transaction type".into()),
        }
        .map_err(|e| e.to_string())?;
        let hash = format!("{:#x}", keccak256(&bytes));
        if self.mined.contains_key(&hash) || self.pool.values().any(|h| *h == hash) {
            return Err("already known".into());
        }
        let used = *self.used.get(&from).unwrap_or(&0);
        if tx.nonce() < used {
            return Err("nonce too low".into());
        }
        if tx.max_fee_per_gas() < self.next_base_fee + tx.max_priority_fee_per_gas().unwrap_or(0) {
            // A real pool keeps it but cannot mine it; this one refuses, so
            // a test sees a broadcast at the wrong price.
            return Err(format!(
                "max fee per gas {} below block base fee {}",
                tx.max_fee_per_gas(),
                self.next_base_fee
            ));
        }
        self.sent.push(raw.to_string());
        self.pool.insert((from, tx.nonce()), hash.clone());
        // Mine whatever is now in nonce order.
        loop {
            let next = *self.used.get(&from).unwrap_or(&0);
            let Some(h) = self.pool.remove(&(from, next)) else { break };
            self.mined.insert(h, LATEST + 1);
            self.used.insert(from, next + 1);
        }
        Ok(hash)
    }
}

fn q(n: u128) -> Value {
    json!(format!("0x{n:x}"))
}

fn block_arg(v: &Value) -> u64 {
    match v.as_str() {
        Some("latest") | Some("pending") | None => LATEST,
        Some(s) => u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap(),
    }
}

fn answer(state: &Mutex<State>, req: &Value) -> Result<Value, String> {
    let mut s = state.lock().unwrap();
    let p = &req["params"];
    let method = req["method"].as_str().unwrap();
    s.calls.push(method.to_string());
    Ok(match method {
        "eth_blockNumber" => q(LATEST as u128),
        "eth_getBlockByNumber" => {
            let n = block_arg(&p[0]);
            json!({ "number": q(n as u128), "timestamp": q((n * BLOCK_TIME) as u128),
                    "baseFeePerGas": q(s.base_fee(n)) })
        }
        "eth_feeHistory" => {
            let count = block_arg(&p[0]);
            let newest = block_arg(&p[1]);
            assert!(count <= 1024, "asked for {count} blocks at once");
            let first = newest + 1 - count;
            let fees: Vec<Value> = (first..=newest + 1).map(|b| q(s.base_fee(b))).collect();
            let mut out = json!({ "oldestBlock": q(first as u128), "baseFeePerGas": fees });
            if p[2].as_array().is_some_and(|a| !a.is_empty()) {
                // Tips: 0.1 gwei at the 10th percentile.
                out["reward"] = json!(vec![json!([q(GWEI / 10)]); count as usize]);
            }
            out
        }
        "eth_getTransactionCount" => {
            let a: Address = p[0].as_str().unwrap().parse().unwrap();
            q(*s.used.get(&a).unwrap_or(&0) as u128)
        }
        "eth_estimateGas" => q(21_000),
        "eth_maxPriorityFeePerGas" => q(GWEI),
        "eth_gasPrice" => q(s.next_base_fee + GWEI),
        "eth_sendRawTransaction" => json!(s.accept(p[0].as_str().unwrap())?),
        "eth_getTransactionReceipt" => match s.mined.get(p[0].as_str().unwrap()) {
            Some(b) => json!({ "blockNumber": q(*b as u128), "status": "0x1" }),
            None => Value::Null,
        },
        other => panic!("unexpected chain call {other}"),
    })
}

/// Start the chain; returns its URL and its state.
pub fn start(next_base_fee: u128, dips: Vec<(u64, u64, u128)>) -> (String, Arc<Mutex<State>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let state = Arc::new(Mutex::new(State { next_base_fee, dips, ..Default::default() }));
    let shared = state.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let state = shared.clone();
            thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let req: Value = serde_json::from_slice(&body).unwrap();
                let reply = match answer(&state, &req) {
                    Ok(result) => json!({ "jsonrpc": "2.0", "id": req["id"], "result": result }),
                    Err(message) => json!({ "jsonrpc": "2.0", "id": req["id"],
                                            "error": { "code": -32000, "message": message } }),
                };
                let body = reply.to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    (url, state)
}
