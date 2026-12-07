//! Execution of Ethereum JSON-RPC requests received over a session: message
//! and typed-data signing, transaction preparation/signing/broadcast.
//!
//! Every signing operation opens the wallet (fetch from 1Password, derive,
//! verify address), signs, and drops the key again immediately.

use std::collections::HashMap;

use alloy_consensus::{TxEip1559, TxEnvelope, TxLegacy, transaction::SignableTransaction};
use alloy_dyn_abi::TypedData;
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256, hex};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};

use super::{
    price,
    queue::{self, Queue, Queued, Wait},
    session::RpcError,
    tenderly::{self, SimulationRequest, TenderlyProject},
    ui::{SendChoice, Ui, run_busy},
    verify::Deferred,
};
use crate::wallet::Wallet;

/// A wallet taking part in the session: its 1Password item title and address.
#[derive(Debug, Clone)]
pub struct Account {
    pub name: String,
    pub address: Address,
}

/// Opens a wallet's key material on demand (fetch, derive, verify).
pub trait Opener {
    fn open(&self, name: &str) -> Result<Wallet>;
    /// Open `account`'s wallet. A store that can find an item by its public
    /// address overrides this, so an item renamed during a session is still
    /// found; the new name is then reported by [`Opener::take_renames`].
    fn open_account(&self, account: &Account) -> Result<Wallet> {
        self.open(&account.name)
    }
    /// Items found under a new name since last asked: (address, new name).
    fn take_renames(&self) -> Vec<(Address, String)> {
        Vec::new()
    }
}

impl<F: Fn(&str) -> Result<Wallet>> Opener for F {
    fn open(&self, name: &str) -> Result<Wallet> {
        self(name)
    }
}

/// JSON-RPC client for chain reads and broadcasts.
#[derive(Clone)]
pub struct RpcClient {
    project_id: String,
    overrides: HashMap<u64, String>,
    agent: ureq::Agent,
}

impl RpcClient {
    pub fn new(project_id: &str, overrides: HashMap<u64, String>) -> Self {
        Self {
            project_id: project_id.to_string(),
            overrides,
            // Bounded, so a hung endpoint cannot freeze the dashboard.
            agent: ureq::Agent::config_builder()
                .timeout_global(Some(std::time::Duration::from_secs(30)))
                .build()
                .into(),
        }
    }

    pub fn url(&self, chain_id: u64) -> String {
        self.overrides.get(&chain_id).cloned().unwrap_or_else(|| {
            format!(
                "https://rpc.walletconnect.com/v1?chainId=eip155:{chain_id}&projectId={}",
                self.project_id
            )
        })
    }

    pub fn call(&self, chain_id: u64, method: &str, params: Value) -> Result<Value> {
        if self.project_id.is_empty() && !self.overrides.contains_key(&chain_id) {
            bail!(
                "{method} needs a JSON-RPC endpoint for chain {chain_id}: pass \
                 --rpc {chain_id}=URL or a WalletConnect project ID"
            );
        }
        let url = self.url(chain_id);
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let mut response = self
            .agent
            .post(&url)
            .send_json(&body)
            .with_context(|| format!("RPC {method} to chain {chain_id} failed"))?;
        let v: Value = response.body_mut().read_json().context("RPC returned invalid JSON")?;
        if let Some(err) = v.get("error") {
            bail!("RPC {method} error: {err}");
        }
        v.get("result").cloned().ok_or_else(|| anyhow!("RPC {method} returned no result"))
    }
}

/// Everything a request handler needs.
pub struct RequestContext<'a> {
    /// Name of the dapp asking, shown in every approval prompt.
    pub dapp: &'a str,
    pub accounts: &'a [Account],
    /// Index into `accounts` of the account requests default to.
    pub active: usize,
    pub chain_id: u64,
    pub opener: &'a (dyn Opener + Sync),
    pub rpc: &'a RpcClient,
    /// Tenderly project that simulation links open in.
    pub tenderly: Option<&'a TenderlyProject>,
    /// Where the request came from per WalletConnect Verify, shown in
    /// prompts; `None` for requests not from a dapp (WalletConnect Pay).
    pub verify: Option<Deferred<'a>>,
    /// Unix time after which the dapp no longer waits for an answer
    /// (`request.expiryTimestamp`). Approving after it would act on a
    /// request whose sender has given up and may already have retried.
    pub expiry: Option<u64>,
    /// When the request arrived: a dapp that sets no expiry still gives up
    /// after [`DAPP_PATIENCE_SECS`], and the prompt says how long is left.
    pub asked: std::time::Instant,
    /// A WalletConnect Pay payment rather than a dapp request: `expiry` is
    /// when the payment expires, and no dapp is waiting on an answer.
    pub payment: bool,
    /// The gas queue, offered for `eth_sendTransaction`. `None` hides it.
    pub queue: Option<QueueAccess<'a>>,
    pub ui: &'a mut dyn Ui,
}

/// Where queued transactions go, and how to tell whoever broadcasts them.
#[derive(Clone, Copy)]
pub struct QueueAccess<'a> {
    pub dir: &'a std::path::Path,
    pub wake: &'a dyn Fn(),
}

/// How long a dapp that sets no `expiryTimestamp` waits for an answer: the
/// WalletConnect sign client's default request expiry. Past it the dapp has
/// dropped the request, so a later answer reaches nobody.
pub const DAPP_PATIENCE_SECS: u64 = 300;

/// The prompt line saying how long the dapp still waits for an answer.
fn patience_line(dapp: &str, expiry: Option<u64>, asked: std::time::Instant) -> String {
    let left = match expiry {
        Some(e) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            e.saturating_sub(now)
        }
        None => DAPP_PATIENCE_SECS.saturating_sub(asked.elapsed().as_secs()),
    };
    let minutes = duration;
    if left > 0 {
        format!(
            "{dapp} waits about {} more for an answer; past that it no longer shows the result.",
            minutes(left)
        )
    } else {
        format!(
            "{dapp} asked {} ago and has probably stopped waiting: approving still signs (and \
             sends), but {dapp} will not show the result.",
            minutes(asked.elapsed().as_secs())
        )
    }
}

/// "1 minute", "45 minutes", "3 hours", "2 days": `secs`, rounded up.
fn duration(secs: u64) -> String {
    let plural = |n: u64, unit: &str| {
        if n == 1 { format!("1 {unit}") } else { format!("{n} {unit}s") }
    };
    match secs.div_ceil(60) {
        m if m <= 120 => plural(m, "minute"),
        m if m <= 48 * 60 => plural(m.div_ceil(60), "hour"),
        m => plural(m.div_ceil(24 * 60), "day"),
    }
}

/// The prompt line for a WalletConnect Pay payment's deadline.
fn payment_deadline_line(expiry: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if expiry > now {
        format!("This payment expires in {}.", duration(expiry - now))
    } else {
        "This payment has expired.".to_string()
    }
}

/// Offer a sent (or queued) transaction's hash to copy, and log its block
/// explorer page, which shows it even before it is mined.
pub fn tx_links(ui: &mut dyn Ui, chain: u64, hash: &str) {
    ui.copyable(&format!("tx hash on eip155:{chain}"), hash);
    if let Some(url) = super::explorer::tx_url(chain, hash) {
        ui.log(&format!("view it at {url}"));
        ui.copyable(&format!("explorer link (eip155:{chain})"), &url);
    }
}

/// Sign API error code for a request that expired.
pub const ERR_REQUEST_EXPIRED: i64 = 8000;

fn expired(expiry: Option<u64>) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    expiry.is_some_and(|e| e <= now)
}

fn expired_error() -> RpcError {
    RpcError::new(ERR_REQUEST_EXPIRED, "Request expired before it was approved.")
}

fn internal(e: anyhow::Error) -> RpcError {
    RpcError::internal(format!("{e:#}"))
}

/// Ask the user, with the dapp's name and verified origin in front.
/// A request that expires while the prompt is open is refused even if the
/// user says yes.
fn confirm(ctx: &mut RequestContext<'_>, title: &str, body: &str) -> Result<bool, RpcError> {
    ask(ctx, title, body, |ui, t, b| ui.confirm(t, b), |yes| *yes)
}

/// [`confirm`] for a transaction to send, which may also wait for low gas.
fn confirm_send(
    ctx: &mut RequestContext<'_>,
    title: &str,
    body: &str,
) -> Result<SendChoice, RpcError> {
    ask(ctx, title, body, |ui, t, b| ui.confirm_send(t, b), |c| *c != SendChoice::Reject)
}

fn ask<T>(
    ctx: &mut RequestContext<'_>,
    title: &str,
    body: &str,
    prompt: impl FnOnce(&mut dyn Ui, &str, &str) -> Result<T>,
    approved: impl Fn(&T) -> bool,
) -> Result<T, RpcError> {
    if expired(ctx.expiry) {
        return Err(expired_error());
    }
    let deadline = match (ctx.payment, ctx.expiry) {
        (true, Some(e)) => payment_deadline_line(e),
        (true, None) => String::new(),
        (false, _) => patience_line(ctx.dapp, ctx.expiry, ctx.asked),
    };
    let body = if deadline.is_empty() { body.to_string() } else { format!("{deadline}\n\n{body}") };
    let title = format!("{}: {title}", ctx.dapp);
    let (title, body) = match ctx.verify.as_mut() {
        Some(v) => v.decorate(ctx.ui, &title, &body),
        None => (title, body),
    };
    let answer = prompt(ctx.ui, &title, &body).map_err(internal)?;
    if approved(&answer) && expired(ctx.expiry) {
        ctx.ui.warn(&format!("{}: the request expired while waiting; not signing", ctx.dapp));
        return Err(expired_error());
    }
    Ok(answer)
}

fn hex_quantity<T: TryFrom<u128>>(v: &Value, name: &str) -> Result<Option<T>, RpcError> {
    let Some(v) = v.get(name) else { return Ok(None) };
    if v.is_null() {
        return Ok(None);
    }
    let n: u128 = match v {
        Value::String(s) => {
            let s = s.trim();
            match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                Some("") => 0,
                Some(h) => u128::from_str_radix(h, 16)
                    .map_err(|_| RpcError::invalid_params(format!("{name} is not valid hex")))?,
                None => s
                    .parse()
                    .map_err(|_| RpcError::invalid_params(format!("{name} is not a number")))?,
            }
        }
        Value::Number(n) => n
            .as_u64()
            .map(u128::from)
            .ok_or_else(|| RpcError::invalid_params(format!("{name} is not a number")))?,
        _ => return Err(RpcError::invalid_params(format!("{name} has the wrong type"))),
    };
    T::try_from(n).map(Some).map_err(|_| RpcError::invalid_params(format!("{name} is too large")))
}

fn parse_address(v: &Value, name: &str) -> Result<Option<Address>, RpcError> {
    match v.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.is_empty() => Ok(None),
        Some(Value::String(s)) => s
            .parse()
            .map(Some)
            .map_err(|_| RpcError::invalid_params(format!("{name} is not a valid address"))),
        Some(_) => Err(RpcError::invalid_params(format!("{name} has the wrong type"))),
    }
}

fn parse_bytes(v: &Value) -> Result<Vec<u8>, RpcError> {
    match v {
        Value::Null => Ok(Vec::new()),
        Value::String(s) => {
            hex::decode(s).map_err(|_| RpcError::invalid_params("data is not valid hex"))
        }
        _ => Err(RpcError::invalid_params("data has the wrong type")),
    }
}

/// Wei to a human ETH string ("1.5", "0.000021").
pub fn format_ether(wei: U256) -> String {
    format_units(wei, 18)
}

fn format_gwei(wei: u128) -> String {
    format_units(U256::from(wei), 9)
}

fn format_units(v: U256, decimals: usize) -> String {
    let s = v.to_string();
    if s.len() <= decimals {
        let frac = format!("{s:0>width$}", width = decimals);
        let frac = frac.trim_end_matches('0');
        if frac.is_empty() { "0".into() } else { format!("0.{frac}") }
    } else {
        let (whole, frac) = s.split_at(s.len() - decimals);
        let frac = frac.trim_end_matches('0');
        if frac.is_empty() { whole.into() } else { format!("{whole}.{frac}") }
    }
}

/// Bytes a dapp asked us to sign, plus how to show them to the user.
fn message_bytes(v: &Value) -> Result<(Vec<u8>, String), RpcError> {
    let s = v.as_str().ok_or_else(|| RpcError::invalid_params("message must be a string"))?;
    let bytes = if let Some(h) = s.strip_prefix("0x") {
        hex::decode(h).unwrap_or_else(|_| s.as_bytes().to_vec())
    } else {
        s.as_bytes().to_vec()
    };
    let display = match std::str::from_utf8(&bytes) {
        Ok(text) if text.chars().all(|c| !c.is_control() || c == '\n' || c == '\t') => {
            text.to_string()
        }
        _ => hex::encode_prefixed(&bytes),
    };
    Ok((bytes, display))
}

fn truncate(text: &str, max: usize) -> String {
    if text.len() <= max { text.to_string() } else { format!("{}…", &text[..max]) }
}

/// Handle one session request. Returns the JSON-RPC result or an error the
/// dapp will receive.
pub fn handle(
    method: &str,
    params: &Value,
    ctx: &mut RequestContext<'_>,
) -> Result<Value, RpcError> {
    match method {
        "eth_accounts" | "eth_requestAccounts" => {
            Ok(json!(ordered_addresses(ctx.accounts, ctx.active)))
        }
        "eth_chainId" => Ok(json!(format!("0x{:x}", ctx.chain_id))),
        "wallet_switchEthereumChain" | "wallet_addEthereumChain" => Ok(Value::Null),
        "personal_sign" | "eth_sign" => sign_message(method, params, ctx),
        "eth_signTypedData" | "eth_signTypedData_v3" | "eth_signTypedData_v4" => {
            sign_typed_data(params, ctx)
        }
        "eth_signTransaction" => transaction(params, ctx, false),
        "eth_sendTransaction" => transaction(params, ctx, true),
        "eth_sendRawTransaction" => send_raw(params, ctx),
        other => Err(RpcError::new(
            super::session::ERR_UNSUPPORTED_METHODS,
            format!("Method {other} is not supported"),
        )),
    }
}

/// Addresses with the active account first (dapps treat index 0 as selected).
pub fn ordered_addresses(accounts: &[Account], active: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(accounts.len());
    if let Some(a) = accounts.get(active) {
        out.push(a.address.to_string());
    }
    for (i, a) in accounts.iter().enumerate() {
        if i != active {
            out.push(a.address.to_string());
        }
    }
    out
}

/// Pick the connected account a request is for.
fn resolve_account<'a>(
    ctx: &'a RequestContext<'_>,
    requested: Option<Address>,
) -> Result<&'a Account, RpcError> {
    match requested {
        Some(a) => ctx.accounts.iter().find(|acc| acc.address == a).ok_or_else(|| {
            RpcError::invalid_params(format!("{a} is not one of the connected accounts"))
        }),
        None => ctx
            .accounts
            .get(ctx.active)
            .or(ctx.accounts.first())
            .ok_or_else(|| RpcError::internal("no accounts connected")),
    }
}

fn with_wallet<T>(
    ctx: &mut RequestContext<'_>,
    account: &Account,
    f: impl FnOnce(&Wallet) -> Result<T>,
) -> Result<T, RpcError> {
    let opener = ctx.opener;
    let wallet = run_busy(
        ctx.ui,
        &format!("Waiting for 1Password to unlock {:?}", account.name),
        move || opener.open_account(account),
    )
    .map_err(internal)?;
    if wallet.address() != account.address {
        return Err(RpcError::internal(format!(
            "1Password item {:?} no longer derives {}",
            account.name, account.address
        )));
    }
    let out = f(&wallet).map_err(internal);
    drop(wallet);
    out
}

fn sign_message(
    method: &str,
    params: &Value,
    ctx: &mut RequestContext<'_>,
) -> Result<Value, RpcError> {
    let list =
        params.as_array().ok_or_else(|| RpcError::invalid_params("params must be an array"))?;
    // personal_sign is [message, address]; eth_sign is [address, message].
    // Be tolerant: pick whichever element parses as an address.
    let (msg, addr) = match list.as_slice() {
        [a, b] => {
            let is_addr = |v: &Value| v.as_str().is_some_and(|s| s.parse::<Address>().is_ok());
            if is_addr(a) && (method == "eth_sign" || !is_addr(b)) { (b, a) } else { (a, b) }
        }
        [a] => (a, &Value::Null),
        _ => return Err(RpcError::invalid_params("expected [message, address]")),
    };
    let account = resolve_account(ctx, addr.as_str().and_then(|s| s.parse().ok()))?.clone();
    let (bytes, display) = message_bytes(msg)?;

    let title = format!("Sign message ({} bytes) with {}", bytes.len(), account.name);
    let body = format!("account: {}\n\n{}", account.address, truncate(&display, 4000));
    if !confirm(ctx, &title, &body)? {
        return Err(RpcError::user_rejected());
    }
    let sig = with_wallet(ctx, &account, |w| w.sign_message(&bytes))?;
    Ok(json!(sig))
}

/// EIP-712 typed data (a JSON object, or a string holding one), parsed and
/// hashed: returns the JSON object, its primary type and the digest to sign.
pub fn typed_data_digest(data: &Value) -> Result<(Value, String, B256), RpcError> {
    let data: Value = match data {
        Value::String(s) => serde_json::from_str(s)
            .map_err(|e| RpcError::invalid_params(format!("typed data is not valid JSON: {e}")))?,
        other => other.clone(),
    };
    let typed: TypedData = serde_json::from_value(data.clone())
        .map_err(|e| RpcError::invalid_params(format!("invalid EIP-712 typed data: {e}")))?;
    let hash: B256 = typed
        .eip712_signing_hash()
        .map_err(|e| RpcError::invalid_params(format!("cannot hash typed data: {e}")))?;
    Ok((data, typed.primary_type, hash))
}

/// Hex signature over EIP-712 typed data, as `eth_signTypedData_v4` returns it.
pub fn sign_typed_digest(wallet: &Wallet, hash: &B256) -> Result<String> {
    Ok(hex::encode_prefixed(wallet.sign_hash(hash)?.as_bytes()))
}

fn sign_typed_data(params: &Value, ctx: &mut RequestContext<'_>) -> Result<Value, RpcError> {
    let list =
        params.as_array().ok_or_else(|| RpcError::invalid_params("params must be an array"))?;
    let (addr, data) = match list.as_slice() {
        [a, d] => (parse_address(&json!({ "a": a }), "a")?, d),
        _ => return Err(RpcError::invalid_params("expected [address, typedData]")),
    };
    let account = resolve_account(ctx, addr)?.clone();
    let (data, primary_type, hash) = typed_data_digest(data)?;

    let msg = serde_json::to_string_pretty(&data["message"]).unwrap_or_default();
    let title = format!("Sign EIP-712 typed data with {}", account.name);
    let body = format!(
        "account:      {}\ndomain:       {}\nprimary type: {}\nmessage:\n{}\ndigest:       {hash}",
        account.address,
        truncate(&data["domain"].to_string(), 500),
        primary_type,
        truncate(&msg, 4000)
    );
    if !confirm(ctx, &title, &body)? {
        return Err(RpcError::user_rejected());
    }
    let sig = with_wallet(ctx, &account, |w| sign_typed_digest(w, &hash))?;
    Ok(json!(sig))
}

/// A transaction with every field filled in, ready to sign.
pub enum Prepared {
    Legacy(TxLegacy),
    Eip1559(TxEip1559),
}

/// Turn an `eth_sendTransaction`-style object into a complete transaction
/// from `from_addr`, asking the chain for whatever it leaves out (nonce, gas
/// limit, fees). A missing nonce is at least `nonce_floor`: the nonce after
/// the account's transactions waiting in the gas queue, which the chain
/// does not know about yet.
pub fn prepare_transaction(
    tx: &Value,
    rpc: &RpcClient,
    chain_id: u64,
    from_addr: Address,
    nonce_floor: Option<u64>,
) -> Result<Prepared, RpcError> {
    let to = parse_address(tx, "to")?;
    let value: U256 = match tx.get("value") {
        None | Some(Value::Null) => U256::ZERO,
        Some(Value::String(s)) => {
            let s = s.trim();
            match s.strip_prefix("0x") {
                Some("") => U256::ZERO,
                Some(h) => U256::from_str_radix(h, 16)
                    .map_err(|_| RpcError::invalid_params("value is not valid hex"))?,
                None => s.parse().map_err(|_| RpcError::invalid_params("value is not a number"))?,
            }
        }
        Some(_) => return Err(RpcError::invalid_params("value has the wrong type")),
    };
    let data = parse_bytes(tx.get("data").or_else(|| tx.get("input")).unwrap_or(&Value::Null))?;
    let requested_chain: Option<u64> = hex_quantity(tx, "chainId")?;
    if let Some(c) = requested_chain
        && c != chain_id
    {
        return Err(RpcError::invalid_params(format!(
            "transaction chainId {c} does not match session chain {}",
            chain_id
        )));
    }
    let nonce: u64 = match hex_quantity(tx, "nonce")? {
        Some(n) => n,
        None => {
            let v = rpc
                .call(chain_id, "eth_getTransactionCount", json!([from_addr, "pending"]))
                .map_err(internal)?;
            let n: u64 = hex_quantity(&json!({ "n": v }), "n")?
                .ok_or_else(|| RpcError::internal("bad nonce"))?;
            n.max(nonce_floor.unwrap_or(0))
        }
    };
    let gas_limit: u64 = match hex_quantity(tx, "gas")?.or(hex_quantity(tx, "gasLimit")?) {
        Some(g) => g,
        None => {
            let mut call = json!({ "from": from_addr, "value": format!("0x{value:x}"), "data": hex::encode_prefixed(&data) });
            if let Some(to) = to {
                call["to"] = json!(to);
            }
            let v = rpc.call(chain_id, "eth_estimateGas", json!([call])).map_err(internal)?;
            let est: u64 = hex_quantity(&json!({ "g": v }), "g")?
                .ok_or_else(|| RpcError::internal("bad gas estimate"))?;
            est + est / 5 // 20% headroom
        }
    };

    let gas_price: Option<u128> = hex_quantity(tx, "gasPrice")?;
    let max_fee: Option<u128> = hex_quantity(tx, "maxFeePerGas")?;
    let max_priority: Option<u128> = hex_quantity(tx, "maxPriorityFeePerGas")?;
    let tx_type: Option<u8> = hex_quantity(tx, "type")?;

    let input = Bytes::from(data);
    let to_kind = to.map(TxKind::Call).unwrap_or(TxKind::Create);
    let gas_price_call = || -> Result<u128, RpcError> {
        let v = rpc.call(chain_id, "eth_gasPrice", json!([])).map_err(internal)?;
        hex_quantity(&json!({ "p": v }), "p")?.ok_or_else(|| RpcError::internal("bad gas price"))
    };
    let legacy_tx = |gas_price: u128, input: Bytes| {
        Prepared::Legacy(TxLegacy {
            chain_id: Some(chain_id),
            nonce,
            gas_price,
            gas_limit,
            to: to_kind,
            value,
            input,
        })
    };

    let legacy = gas_price.is_some() && max_fee.is_none() || tx_type == Some(0);
    if legacy {
        let gas_price = match gas_price {
            Some(p) => p,
            None => gas_price_call()?,
        };
        return Ok(legacy_tx(gas_price, input));
    }

    let (max_fee, max_priority) = match (max_fee, max_priority) {
        (Some(f), Some(p)) => (f, p),
        (Some(f), None) => (f, f.min(1_000_000_000)),
        (None, prio) => {
            let block = rpc
                .call(chain_id, "eth_getBlockByNumber", json!(["latest", false]))
                .map_err(internal)?;
            match hex_quantity::<u128>(&block, "baseFeePerGas")? {
                Some(base) => {
                    let prio = match prio {
                        Some(p) => p,
                        None => rpc
                            .call(chain_id, "eth_maxPriorityFeePerGas", json!([]))
                            .ok()
                            .and_then(|v| {
                                hex_quantity::<u128>(&json!({ "p": v }), "p").ok().flatten()
                            })
                            .unwrap_or(1_000_000_000),
                    };
                    (base * 2 + prio, prio)
                }
                // Pre-London chain: fall back to a legacy transaction.
                None => return Ok(legacy_tx(gas_price_call()?, input)),
            }
        }
    };
    Ok(Prepared::Eip1559(TxEip1559 {
        chain_id,
        nonce,
        gas_limit,
        max_fee_per_gas: max_fee,
        max_priority_fee_per_gas: max_priority,
        to: to_kind,
        value,
        access_list: Default::default(),
        input,
    }))
}

/// What a prepared transaction does, for an approval prompt.
pub fn describe(p: &Prepared, chain_id: u64, from: &Account) -> String {
    let (nonce, gas, to, value, input, fee_line, max_fee) = match p {
        Prepared::Legacy(t) => (
            t.nonce,
            t.gas_limit,
            t.to,
            t.value,
            &t.input,
            format!("gas price {} gwei (legacy)", format_gwei(t.gas_price)),
            t.gas_price,
        ),
        Prepared::Eip1559(t) => (
            t.nonce,
            t.gas_limit,
            t.to,
            t.value,
            &t.input,
            format!(
                "max fee {} gwei, priority {} gwei (EIP-1559)",
                format_gwei(t.max_fee_per_gas),
                format_gwei(t.max_priority_fee_per_gas)
            ),
            t.max_fee_per_gas,
        ),
    };
    let to = match to {
        TxKind::Call(a) => a.to_string(),
        TxKind::Create => "<contract creation>".to_string(),
    };
    let data = if input.is_empty() {
        "none".to_string()
    } else if input.len() >= 4 {
        format!("{} bytes, selector {}", input.len(), hex::encode_prefixed(&input[..4]))
    } else {
        hex::encode_prefixed(input)
    };
    let max_cost = U256::from(gas) * U256::from(max_fee) + value;
    format!(
        "chain:     eip155:{chain_id}\nfrom:      {} ({})\nto:        {to}\nvalue:     {} ETH\ndata:      {data}\ngas limit: {gas}\nfees:      {fee_line}\nnonce:     {nonce}\nmax cost:  {} ETH (value + gas)",
        from.address,
        from.name,
        format_ether(value),
        format_ether(max_cost)
    )
}

impl Prepared {
    pub fn nonce(&self) -> u64 {
        match self {
            Prepared::Legacy(t) => t.nonce,
            Prepared::Eip1559(t) => t.nonce,
        }
    }

    /// The most per gas this transaction may pay.
    pub fn max_fee(&self) -> u128 {
        match self {
            Prepared::Legacy(t) => t.gas_price,
            Prepared::Eip1559(t) => t.max_fee_per_gas,
        }
    }

    fn summary(&self) -> (String, U256) {
        let (to, value) = match self {
            Prepared::Legacy(t) => (t.to, t.value),
            Prepared::Eip1559(t) => (t.to, t.value),
        };
        let to = match to {
            TxKind::Call(a) => a.to_string(),
            TxKind::Create => "<contract creation>".to_string(),
        };
        (to, value)
    }

    /// The same transaction priced for the gas queue: an EIP-1559
    /// transaction with `target`'s fees, never above what was approved.
    pub fn with_target(self, target: &queue::Target) -> Prepared {
        let cap = self.max_fee();
        let max_fee = target.max_fee.min(cap);
        let priority = target.priority_fee.min(max_fee);
        let (chain_id, nonce, gas_limit, to, value, input) = match self {
            Prepared::Legacy(t) => {
                (t.chain_id.unwrap_or_default(), t.nonce, t.gas_limit, t.to, t.value, t.input)
            }
            Prepared::Eip1559(t) => (t.chain_id, t.nonce, t.gas_limit, t.to, t.value, t.input),
        };
        Prepared::Eip1559(TxEip1559 {
            chain_id,
            nonce,
            gas_limit,
            max_fee_per_gas: max_fee,
            max_priority_fee_per_gas: priority,
            to,
            value,
            access_list: Default::default(),
            input,
        })
    }
}

/// What waiting for `wait`'s cheapest gas looks like, for the user.
pub fn describe_target(target: &queue::Target, wait: Wait, p: &Prepared) -> String {
    let sends_at = p.max_fee().saturating_sub(match p {
        Prepared::Eip1559(t) => t.max_priority_fee_per_gas,
        Prepared::Legacy(_) => 0,
    });
    let sampled = if target.blocks_read < target.blocks_in_window {
        format!(" (sampled {} of {} blocks)", target.blocks_read, target.blocks_in_window)
    } else {
        String::new()
    };
    format!(
        "low base fee of the last {} (gas was this cheap {}% of the time): {} gwei{sampled}; now {} gwei.\n\
         Signed with max fee {} gwei, tip {} gwei; it is broadcast now and can be mined once the base fee is at or below {} gwei.",
        wait.label(),
        queue::LOW_PERCENTILE,
        queue::gwei(target.low_base_fee),
        queue::gwei(target.current_base_fee),
        queue::gwei(p.max_fee()),
        queue::gwei(match p {
            Prepared::Eip1559(t) => t.max_priority_fee_per_gas,
            Prepared::Legacy(t) => t.gas_price,
        }),
        queue::gwei(sends_at),
    )
}

/// The account's unfinished queued transactions: how many, and the nonce
/// after them.
pub fn queued_ahead(
    dir: &std::path::Path,
    chain: u64,
    from: Address,
) -> Result<(usize, Option<u64>)> {
    let q = Queue::open(dir)?;
    Ok((q.pending_for(chain, from).count(), q.next_nonce(chain, from)))
}

/// A note for the approval prompt when `n` queued transactions come first.
pub fn waits_behind(n: usize) -> String {
    format!("\nqueue:     goes after {n} transaction(s) from this account waiting in the gas queue")
}

/// Sign `p` priced for `wait` and put it in the queue at `dir`.
pub fn queue_transaction(
    dir: &std::path::Path,
    p: Prepared,
    chain: u64,
    from: &Account,
    wait: Wait,
    sign: impl FnOnce(Prepared) -> Result<Vec<u8>>,
) -> Result<Queued> {
    let (to, value) = p.summary();
    let nonce = p.nonce();
    let (max_fee, priority_fee) = match &p {
        Prepared::Eip1559(t) => (t.max_fee_per_gas, t.max_priority_fee_per_gas),
        Prepared::Legacy(t) => (t.gas_price, t.gas_price),
    };
    let raw = sign(p)?;
    let item = Queued {
        hash: queue::tx_hash(&raw),
        chain,
        from: from.address,
        wallet: from.name.clone(),
        nonce,
        raw: hex::encode_prefixed(&raw),
        to,
        value,
        max_fee,
        priority_fee,
        wait,
        created: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        state: queue::State::Waiting,
        broadcasts: 0,
        last_broadcast: None,
        seen_base_fee: None,
        done_at: None,
    };
    Queue::open(dir)?.add(item.clone())?;
    Ok(item)
}

/// Link that opens `p` pre-filled in Tenderly's simulator (none for
/// contract creation, which the simulator cannot take).
fn tenderly_link(p: &Prepared, from: Address, project: Option<&TenderlyProject>) -> Option<String> {
    let (chain_id, to, value, input, gas_limit, gas_price) = match p {
        Prepared::Legacy(t) => {
            (t.chain_id.unwrap_or_default(), t.to, t.value, &t.input, t.gas_limit, t.gas_price)
        }
        Prepared::Eip1559(t) => {
            (t.chain_id, t.to, t.value, &t.input, t.gas_limit, t.max_fee_per_gas)
        }
    };
    let req =
        SimulationRequest { chain_id, from, to: *to.to()?, value, input, gas_limit, gas_price };
    Some(tenderly::simulator_link(&req, project))
}

/// Sign a prepared transaction: the EIP-2718 encoded raw transaction.
pub fn sign_transaction(p: Prepared, wallet: &Wallet) -> Result<Vec<u8>> {
    let sign = |hash: B256| -> Result<Signature> { wallet.sign_hash(&hash) };
    let envelope: TxEnvelope = match p {
        Prepared::Legacy(t) => {
            let sig = sign(t.signature_hash())?;
            TxEnvelope::Legacy(t.into_signed(sig))
        }
        Prepared::Eip1559(t) => {
            let sig = sign(t.signature_hash())?;
            TxEnvelope::Eip1559(t.into_signed(sig))
        }
    };
    Ok(envelope.encoded_2718())
}

fn sign_prepared(
    p: Prepared,
    ctx: &mut RequestContext<'_>,
    account: &Account,
) -> Result<Vec<u8>, RpcError> {
    with_wallet(ctx, account, |w| sign_transaction(p, w))
}

/// What sending queued `item` now at `fees` (max fee, tip) means, for the
/// confirmation.
pub fn describe_send_now(
    item: &Queued,
    fees: (u128, u128),
    base_fee: u128,
    usd: Option<f64>,
) -> String {
    let (max_fee, tip) = fees;
    let usd = if price::pays_in_eth(item.chain) { usd } else { None };
    let gas = item.gas_limit().unwrap_or(0);
    format!(
        "{}\n\nSign it again with max fee {} gwei, tip {} gwei and send it now: likely {}, at \
         most {}, instead of {} once gas comes down.\n\nThe dapp was given {}; the new \
         transaction replaces it under a new hash.",
        queue::describe(item),
        queue::gwei(max_fee),
        queue::gwei(tip),
        price::cost(gas, (base_fee + tip).min(max_fee), usd),
        price::cost(gas, max_fee, usd),
        price::cost(gas, item.max_fee, usd),
        item.hash,
    )
}

/// Sign queued `item` again with `fees` (max fee, tip), broadcast it, and
/// record it in the queue in `dir` under its new hash.
pub fn send_queued_now(
    dir: &std::path::Path,
    rpc: &RpcClient,
    item: &Queued,
    fees: (u128, u128),
    wallet: &Wallet,
) -> Result<Queued> {
    if wallet.address() != item.from {
        bail!("1Password item {:?} no longer derives {}", item.wallet, item.from);
    }
    let mut tx = item.unsigned()?;
    (tx.max_fee_per_gas, tx.max_priority_fee_per_gas) = fees;
    let raw = sign_transaction(Prepared::Eip1559(tx), wallet)?;
    match rpc.call(item.chain, "eth_sendRawTransaction", json!([hex::encode_prefixed(&raw)])) {
        Ok(_) => {}
        Err(e) if queue::already_known(&format!("{e:#}")) => {}
        Err(e) => return Err(e.context("the node refused it; the queued transaction is unchanged")),
    }
    Queue::open(dir)?.replace_sent(&item.hash, &raw, fees.0, fees.1)
}

/// The prices a send can wait for, read before the prompt so it can show
/// what each choice costs. Anything that cannot be read is left out.
pub struct GasOptions {
    pub day: Option<queue::Target>,
    pub week: Option<queue::Target>,
    /// USD per unit of the chain's gas token, when known.
    pub usd: Option<f64>,
}

impl GasOptions {
    /// Read the day's and the week's low and the dollar price, in parallel.
    pub fn read(rpc: &RpcClient, chain: u64) -> Self {
        std::thread::scope(|s| {
            let day = s.spawn(|| queue::target(rpc, chain, Wait::Day).ok());
            let week = s.spawn(|| queue::target(rpc, chain, Wait::Week).ok());
            let usd =
                s.spawn(|| if price::pays_in_eth(chain) { price::eth_usd(rpc).ok() } else { None });
            GasOptions {
                day: day.join().ok().flatten(),
                week: week.join().ok().flatten(),
                usd: usd.join().ok().flatten(),
            }
        })
    }

    pub fn target(&self, wait: Wait) -> Option<&queue::Target> {
        match wait {
            Wait::Day => self.day.as_ref(),
            Wait::Week => self.week.as_ref(),
        }
    }

    /// One line per choice: what it is likely to pay per gas, and in total.
    pub fn describe(&self, p: &Prepared) -> String {
        let (gas, tip) = match p {
            Prepared::Legacy(t) => (t.gas_limit, None),
            Prepared::Eip1559(t) => (t.gas_limit, Some(t.max_priority_fee_per_gas)),
        };
        let current = self.day.as_ref().or(self.week.as_ref()).map(|t| t.current_base_fee);
        let now = match (tip, current) {
            (Some(tip), Some(base)) => (base + tip).min(p.max_fee()),
            _ => p.max_fee(),
        };
        let mut out = format!("gas options (gas limit {gas}), likely cost:");
        let line = |key: char, label: &str, per_gas: u128| {
            format!(
                "\n  {key}  {label:<15} {:>9} gwei   {}",
                queue::gwei(per_gas),
                price::cost(gas, per_gas, self.usd)
            )
        };
        out.push_str(&line('y', "now", now));
        for (key, wait, label) in
            [('d', Wait::Day, "today's low"), ('w', Wait::Week, "this week's low")]
        {
            match self.target(wait) {
                Some(t) => out.push_str(&line(
                    key,
                    label,
                    t.low_base_fee.min(t.current_base_fee) + t.priority_fee,
                )),
                None => out.push_str(&format!("\n  {key}  {label:<15} unavailable")),
            }
        }
        out
    }
}

fn transaction(
    params: &Value,
    ctx: &mut RequestContext<'_>,
    broadcast: bool,
) -> Result<Value, RpcError> {
    let tx = params
        .as_array()
        .and_then(|a| a.first())
        .filter(|v| v.is_object())
        .ok_or_else(|| RpcError::invalid_params("expected [transaction]"))?;
    let account = resolve_account(ctx, parse_address(tx, "from")?)?.clone();
    let (rpc, chain_id) = (ctx.rpc, ctx.chain_id);
    let queue = if broadcast { ctx.queue } else { None };
    let (ahead, floor) = match queue {
        Some(q) => queued_ahead(q.dir, chain_id, account.address).map_err(internal)?,
        None => (0, None),
    };
    let prepared = run_busy(ctx.ui, "Fetching nonce, gas and fees from the chain", || {
        prepare_transaction(tx, rpc, chain_id, account.address, floor)
    })?;
    let verb = if broadcast { "Send" } else { "Sign" };
    let title = format!("{verb} transaction from {}", account.name);
    let mut body = describe(&prepared, ctx.chain_id, &account);
    if ahead > 0 {
        body.push_str(&waits_behind(ahead));
    }
    let options = match queue {
        Some(_) => Some(
            run_busy(ctx.ui, "Reading today's and this week's gas prices", || {
                Ok::<_, anyhow::Error>(GasOptions::read(rpc, chain_id))
            })
            .map_err(internal)?,
        ),
        None => None,
    };
    if let Some(o) = &options {
        body.push_str("\n\n");
        body.push_str(&o.describe(&prepared));
    }
    if let Some(link) = tenderly_link(&prepared, account.address, ctx.tenderly) {
        ctx.ui.copyable(&format!("Tenderly simulation link (eip155:{})", ctx.chain_id), &link);
        body.push_str(&format!("\n\nsimulate this transaction in Tenderly:\n{link}"));
    }
    let choice = match queue {
        Some(_) => confirm_send(ctx, &title, &body)?,
        None if confirm(ctx, &title, &body)? => SendChoice::Now,
        None => SendChoice::Reject,
    };
    let wait = match choice {
        SendChoice::Reject => return Err(RpcError::user_rejected()),
        SendChoice::Now => None,
        SendChoice::Wait(w) => Some(w),
    };
    if let (Some(wait), Some(q)) = (wait, queue) {
        let known = options.as_ref().and_then(|o| o.target(wait)).cloned();
        let target = match known {
            Some(t) => t,
            None => run_busy(
                ctx.ui,
                &format!("Reading the last {} of gas prices", wait.label()),
                || queue::target(rpc, chain_id, wait),
            )
            .map_err(|e| {
                internal(e.context("could not work out a low gas price; nothing was signed"))
            })?,
        };
        let priced = prepared.with_target(&target);
        let plan = describe_target(&target, wait, &priced);
        let opener = ctx.opener;
        let wallet =
            run_busy(ctx.ui, &format!("Waiting for 1Password to unlock {:?}", account.name), {
                let account = &account;
                move || opener.open_account(account)
            })
            .map_err(internal)?;
        if wallet.address() != account.address {
            return Err(RpcError::internal(format!(
                "1Password item {:?} no longer derives {}",
                account.name, account.address
            )));
        }
        let item = queue_transaction(q.dir, priced, chain_id, &account, wait, |p| {
            sign_transaction(p, &wallet)
        })
        .map_err(internal)?;
        drop(wallet);
        ctx.ui.log(&format!("queued transaction {} for low gas: {plan}", item.hash));
        tx_links(ctx.ui, chain_id, &item.hash);
        (q.wake)();
        return Ok(json!(item.hash));
    }
    let raw = sign_prepared(prepared, ctx, &account)?;
    let raw_hex = hex::encode_prefixed(&raw);
    if !broadcast {
        ctx.ui.copyable(&format!("signed transaction for eip155:{}", ctx.chain_id), &raw_hex);
        return Ok(json!(raw_hex));
    }
    let hash = run_busy(ctx.ui, "Broadcasting transaction", || {
        rpc.call(chain_id, "eth_sendRawTransaction", json!([raw_hex]))
    })
    .map_err(internal)?;
    ctx.ui.log(&format!("broadcast transaction {hash}"));
    if let Some(h) = hash.as_str() {
        tx_links(ctx.ui, ctx.chain_id, h);
    }
    Ok(hash)
}

fn send_raw(params: &Value, ctx: &mut RequestContext<'_>) -> Result<Value, RpcError> {
    let raw = params
        .as_array()
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("expected [rawTransaction]"))?;
    let title = format!("Broadcast pre-signed transaction on eip155:{}", ctx.chain_id);
    let body = format!("{} hex characters\n{}", raw.len(), truncate(raw, 2000));
    if !confirm(ctx, &title, &body)? {
        return Err(RpcError::user_rejected());
    }
    let (rpc, chain_id) = (ctx.rpc, ctx.chain_id);
    run_busy(ctx.ui, "Broadcasting transaction", || {
        rpc.call(chain_id, "eth_sendRawTransaction", json!([raw]))
    })
    .map_err(internal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompts_say_how_long_the_dapp_still_waits() {
        use std::time::{Duration, Instant};
        let now = Instant::now();
        let line = patience_line("Dapp", None, now);
        assert!(line.contains("waits about 5 minutes more"), "{line}");
        let line = patience_line("Dapp", None, now - Duration::from_secs(250));
        assert!(line.contains("waits about 1 minute more"), "{line}");
        let line = patience_line("Dapp", None, now - Duration::from_secs(24 * 60));
        assert!(line.contains("asked 24 minutes ago and has probably stopped waiting"), "{line}");
        let unix =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        // The dapp's own expiry wins over the default.
        let line = patience_line("Dapp", Some(unix + 3600), now - Duration::from_secs(600));
        assert!(line.contains("waits about 60 minutes more"), "{line}");
        let line = patience_line("Dapp", Some(unix + 3 * 3600), now);
        assert!(line.contains("waits about 3 hours more"), "{line}");
        assert_eq!(payment_deadline_line(unix + 600), "This payment expires in 10 minutes.");
        assert_eq!(payment_deadline_line(unix + 30 * 86400), "This payment expires in 30 days.");
        assert_eq!(payment_deadline_line(unix - 1), "This payment has expired.");
    }

    #[test]
    fn unit_formatting() {
        assert_eq!(format_ether(U256::from(1_500_000_000_000_000_000u128)), "1.5");
        assert_eq!(format_ether(U256::from(21_000_000_000_000u128)), "0.000021");
        assert_eq!(format_ether(U256::ZERO), "0");
        assert_eq!(format_ether(U256::from(10u8).pow(U256::from(18))), "1");
        assert_eq!(format_gwei(1_000_000_000), "1");
        assert_eq!(format_gwei(1_250_000_000), "1.25");
    }

    #[test]
    fn quantities_and_messages() {
        let v = json!({ "a": "0x10", "b": "16", "c": 16, "d": "0x", "e": null, "f": "0xzz" });
        assert_eq!(hex_quantity::<u64>(&v, "a").unwrap(), Some(16));
        assert_eq!(hex_quantity::<u64>(&v, "b").unwrap(), Some(16));
        assert_eq!(hex_quantity::<u64>(&v, "c").unwrap(), Some(16));
        assert_eq!(hex_quantity::<u64>(&v, "d").unwrap(), Some(0));
        assert_eq!(hex_quantity::<u64>(&v, "e").unwrap(), None);
        assert_eq!(hex_quantity::<u64>(&v, "missing").unwrap(), None);
        assert!(hex_quantity::<u64>(&v, "f").is_err());
        assert!(hex_quantity::<u8>(&json!({ "x": "0x1ff" }), "x").is_err());

        let (b, d) = message_bytes(&json!("0x68656c6c6f")).unwrap();
        assert_eq!(b, b"hello");
        assert_eq!(d, "hello");
        let (b, d) = message_bytes(&json!("0x00ff")).unwrap();
        assert_eq!(b, [0, 0xff]);
        assert_eq!(d, "0x00ff");
        let (b, _) = message_bytes(&json!("plain text")).unwrap();
        assert_eq!(b, b"plain text");
    }
}
