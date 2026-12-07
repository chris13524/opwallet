//! WalletConnect Pay: pay a merchant's payment link from a 1Password wallet.
//!
//! The Gateway API is reached through yttrium's `pay` client, the Rust core
//! the official Pay SDKs wrap, authenticated by a WCP ID (`App-Id`): no
//! secret API key. The flow is the SDK's: payment options for every
//! wallet on every chain Pay accepts → the user picks one → any data the
//! merchant must collect → the option's wallet RPC actions, each approved
//! through the same prompts and signing code as a dapp request
//! ([`super::eth::handle`]) → confirm, which waits for a final status.

use alloy_primitives::Address;
use anyhow::{Context, Result, anyhow, bail};
use serde_json::Value;
use yttrium::pay::{
    CollectDataFieldResult, CollectDataFieldType, JsonValue, PayAmount, PaymentOption,
    PaymentStatus, SdkConfig, WalletConnectPay,
};

use super::{
    eth::{self, Account, Opener, RequestContext, RpcClient},
    tenderly::TenderlyProject,
    ui::{self, Ui},
};

/// opwallet's WCP ID (WalletConnect Pay's public app identifier, sent as
/// `App-Id`; it is not a secret, unlike a merchant API key).
pub const DEFAULT_PAY_ID: &str = "fe3c74280f71d8858dccdd8965fe4dbd";
/// The Gateway API.
pub const DEFAULT_PAY_URL: &str = "https://api.pay.walletconnect.com";

/// EVM chains WalletConnect Pay accepts payments on; every wallet is
/// offered on each, so the merchant can quote whatever it holds.
pub const PAY_CHAINS: [u64; 10] = [1, 10, 56, 137, 143, 4663, 5042, 8453, 42161, 42220];

/// How long to wait for a confirmed payment to reach a final status.
const CONFIRM_WAIT_MS: i64 = 120_000;

/// Whether `s` is a WalletConnect Pay link: a `pay.walletconnect.com` URL,
/// a `wc:` URI carrying one in `pay=`, or a bare `pay_...` ID.
pub fn is_pay_link(s: &str) -> bool {
    let s = s.trim();
    if s.starts_with("pay_") && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return true;
    }
    if let Some(rest) = s.strip_prefix("wc:") {
        return rest
            .split_once('?')
            .is_some_and(|(_, q)| q.split('&').any(|kv| kv.starts_with("pay=")));
    }
    let Some(rest) = s.strip_prefix("https://") else { return false };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    host == "pay.walletconnect.com" || host.ends_with(".pay.walletconnect.com")
}

/// How to reach WalletConnect Pay.
#[derive(Clone, Debug)]
pub struct PayConfig {
    pub app_id: String,
    pub base_url: String,
}

impl Default for PayConfig {
    fn default() -> Self {
        Self { app_id: DEFAULT_PAY_ID.into(), base_url: DEFAULT_PAY_URL.into() }
    }
}

/// What paying needs from its host (the dashboard or `opwallet pay`).
pub struct PayContext<'a> {
    pub config: &'a PayConfig,
    pub accounts: &'a [Account],
    pub opener: &'a (dyn Opener + Sync),
    pub rpc: &'a RpcClient,
    pub tenderly: Option<&'a TenderlyProject>,
    pub ui: &'a mut dyn Ui,
}

/// A blocking face on yttrium's async client.
struct Client {
    runtime: tokio::runtime::Runtime,
    pay: WalletConnectPay,
}

impl Client {
    fn new(config: &PayConfig) -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("could not start the WalletConnect Pay runtime")?;
        let pay = WalletConnectPay::new(SdkConfig {
            base_url: config.base_url.clone(),
            project_id: None,
            sdk_name: "opwallet".into(),
            sdk_version: env!("CARGO_PKG_VERSION").into(),
            sdk_platform: "cli".into(),
            bundle_id: "opwallet".into(),
            api_key: None,
            app_id: Some(config.app_id.clone()),
            client_id: None,
        })
        .map_err(gateway_error)?;
        Ok(Self { runtime, pay })
    }

    fn block<F: std::future::Future>(&self, f: F) -> F::Output {
        self.runtime.block_on(f)
    }
}

/// A Gateway failure in words: the server's own message rather than the
/// client's wrapping of it, and a hint where the cause is known.
fn gateway_error(e: impl std::fmt::Display) -> anyhow::Error {
    let text = e.to_string();
    // "HTTP error: Invalid Response Payload (b\"<server text>\"): <parse error>"
    let server = text
        .split_once("(b\"")
        .and_then(|(_, rest)| rest.split_once("\")"))
        .map(|(inner, _)| inner.replace("\\\"", "\""));
    let message = server.as_deref().unwrap_or(&text);
    if message.contains("Invalid URL") {
        return anyhow!(
            "WalletConnect Pay does not recognize this payment link ({message}); check that it \
             was copied whole"
        );
    }
    if message.contains("invalid_api_key") {
        return anyhow!("WalletConnect Pay refused the WCP ID (--pay-id): {message}");
    }
    anyhow!("WalletConnect Pay: {message}")
}

/// `value` base units of an asset with `decimals`, as a decimal string.
fn units(value: &str, decimals: i32) -> String {
    let digits = value.trim_start_matches('0');
    let decimals = decimals.max(0) as usize;
    if decimals == 0 {
        return if digits.is_empty() { "0".into() } else { digits.into() };
    }
    let padded = format!("{digits:0>width$}", width = decimals + 1);
    let (whole, frac) = padded.split_at(padded.len() - decimals);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() { whole.to_string() } else { format!("{whole}.{frac}") }
}

/// "12.5 USDC" (plus the network when the amount names one).
pub fn amount(a: &PayAmount) -> String {
    let mut out = format!("{} {}", units(&a.value, a.display.decimals), a.display.asset_symbol);
    if let Some(net) = a.display.network_name.as_deref().filter(|n| !n.is_empty()) {
        out.push_str(&format!(" on {net}"));
    }
    out
}

/// The chain and address of a CAIP-10 `eip155:<chain>:<address>` account.
fn parse_account(caip10: &str) -> Option<(u64, Address)> {
    let mut parts = caip10.split(':');
    (parts.next()? == "eip155").then_some(())?;
    let chain = parts.next()?.parse().ok()?;
    let address = parts.next()?.parse().ok()?;
    parts.next().is_none().then_some((chain, address))
}

fn status_word(s: &PaymentStatus) -> &'static str {
    match s {
        PaymentStatus::RequiresAction => "waiting for action",
        PaymentStatus::Processing => "processing",
        PaymentStatus::Succeeded => "succeeded",
        PaymentStatus::Failed => "failed",
        PaymentStatus::Expired => "expired",
        PaymentStatus::Cancelled => "cancelled",
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Pay `link`. Returns `Ok(false)` when the user backed out before anything
/// was signed, `Ok(true)` once the payment succeeded.
pub fn pay(link: &str, ctx: PayContext<'_>) -> Result<bool> {
    let PayContext { config, accounts, opener, rpc, tenderly, ui } = ctx;
    let client = Client::new(config)?;
    let caip10: Vec<String> = accounts
        .iter()
        .flat_map(|a| PAY_CHAINS.iter().map(move |c| format!("eip155:{c}:{}", a.address)))
        .collect();
    let link = link.trim().to_string();
    let response = ui::run_busy(ui, "Asking WalletConnect Pay for payment options", || {
        client.block(client.pay.get_payment_options(link.clone(), caip10, true))
    })
    .map_err(gateway_error)?;
    let payment_id = response.payment_id.clone();

    let (merchant, expires) = match &response.info {
        Some(info) => {
            if !matches!(info.status, PaymentStatus::RequiresAction) {
                bail!("this payment is already {}", status_word(&info.status));
            }
            let expires = (info.expires_at > 0).then_some(info.expires_at as u64);
            ui.log(&format!(
                "payment {payment_id}: {} to {}",
                amount(&info.amount),
                info.merchant.name
            ));
            (info.merchant.name.clone(), expires)
        }
        None => ("the merchant".to_string(), None),
    };
    if response.options.is_empty() {
        bail!(
            "WalletConnect Pay offered no way to pay this from the selected wallet(s); \
             they may not hold a token {merchant} accepts"
        );
    }

    let option = choose(ui, &merchant, &response.options, accounts)?;
    let Some(option) = option else { return Ok(false) };
    let (chain_id, address) = parse_account(&option.account)
        .ok_or_else(|| anyhow!("unsupported payment account {:?}", option.account))?;
    let account = accounts
        .iter()
        .find(|a| a.address == address)
        .cloned()
        .ok_or_else(|| anyhow!("WalletConnect Pay chose an account not offered: {address}"))?;

    let collected = match &option.collect_data {
        Some(c) if !c.fields.is_empty() => match collect(ui, &merchant, &c.fields)? {
            Some(fields) => Some(fields),
            None => return Ok(false),
        },
        Some(c) => {
            // A form only the merchant's web page can show: it submits the
            // answers itself, so open it and wait for the user.
            let Some(url) = c.url.as_deref() else {
                bail!("{merchant} asks for information opwallet cannot collect")
            };
            if let Err(e) = ui::open_in_browser(url) {
                ui.warn(&format!("could not open the browser ({e:#})"));
            }
            ui.copyable("WalletConnect Pay form", url);
            let body = format!(
                "{merchant} needs some information before this payment. Fill in the form \
                 opened in your browser, then come back and continue.\n\n{url}"
            );
            if !ui.confirm("WalletConnect Pay: information required", &body)? {
                return Ok(false);
            }
            None
        }
        None => None,
    };

    let (pid, oid) = (payment_id.clone(), option.id.clone());
    let actions = ui::run_busy(ui, "Fetching what to sign", || {
        client.block(client.pay.get_required_payment_actions(pid, oid))
    })
    .map_err(gateway_error)?;
    if actions.is_empty() {
        bail!("WalletConnect Pay returned nothing to sign");
    }

    let dapp = format!("{merchant} (WalletConnect Pay)");
    let one = [account.clone()];
    let mut results = Vec::with_capacity(actions.len());
    for (i, action) in actions.iter().enumerate() {
        let rpc_action = &action.wallet_rpc;
        let chain = rpc_action
            .chain_id
            .strip_prefix("eip155:")
            .and_then(|c| c.parse::<u64>().ok())
            .ok_or_else(|| anyhow!("unsupported payment chain {:?}", rpc_action.chain_id))?;
        if chain != chain_id {
            ui.warn(&format!("action {} is on eip155:{chain}, not eip155:{chain_id}", i + 1));
        }
        let params: Value = serde_json::from_str(&rpc_action.params)
            .with_context(|| format!("unreadable parameters for {}", rpc_action.method))?;
        if actions.len() > 1 {
            ui.log(&format!(
                "WalletConnect Pay step {} of {}: {}",
                i + 1,
                actions.len(),
                rpc_action.method
            ));
        }
        let mut request = RequestContext {
            dapp: &dapp,
            accounts: &one,
            active: 0,
            chain_id: chain,
            opener,
            rpc,
            tenderly,
            verify: None,
            expiry: expires,
            asked: std::time::Instant::now(),
            payment: true,
            queue: None,
            ui,
        };
        match eth::handle(&rpc_action.method, &params, &mut request) {
            Ok(result) => results.push(JsonValue(result)),
            Err(e) if e.code == super::session::ERR_USER_REJECTED => {
                if i > 0 {
                    ui.warn(
                        "stopped after an earlier step was already sent; nothing was paid, \
                         but that step (such as a token approval) stays on chain",
                    );
                }
                return Ok(false);
            }
            Err(e) => bail!("{}: {e}", rpc_action.method),
        }
    }

    if expires.is_some_and(|e| e <= now()) {
        bail!("the payment expired before it was confirmed");
    }
    let oid = option.id.clone();
    let confirmed = ui::run_busy(ui, "Confirming the payment", || {
        client.block(client.pay.confirm_payment(
            payment_id.clone(),
            oid,
            results,
            collected,
            Some(CONFIRM_WAIT_MS),
        ))
    })
    .map_err(gateway_error)?;
    let tx = confirmed.info.as_ref().map(|i| i.tx_id.clone()).filter(|t| !t.is_empty());
    match confirmed.status {
        PaymentStatus::Succeeded => {
            let paid = confirmed.info.as_ref().map(|i| amount(&i.option_amount));
            ui.log(&format!(
                "paid {merchant}{}",
                paid.map(|p| format!(" {p}")).unwrap_or_default()
            ));
            if let Some(tx) = &tx {
                eth::tx_links(ui, chain_id, tx);
            }
            Ok(true)
        }
        other => bail!(
            "payment {}{}",
            status_word(&other),
            tx.map(|t| format!(" (transaction {t})")).unwrap_or_default()
        ),
    }
}

/// The option to pay with: asked when there are several.
fn choose(
    ui: &mut dyn Ui,
    merchant: &str,
    options: &[PaymentOption],
    accounts: &[Account],
) -> Result<Option<PaymentOption>> {
    let label = |o: &PaymentOption| {
        let wallet = parse_account(&o.account)
            .and_then(|(_, a)| accounts.iter().find(|x| x.address == a))
            .map(|a| a.name.as_str())
            .unwrap_or(&o.account);
        let eta = if o.eta_s > 0 { format!(" · about {}s", o.eta_s) } else { String::new() };
        let form = if o.collect_data.is_some() { " · asks for your details" } else { "" };
        format!("{} from {wallet}{eta}{form}", amount(&o.amount))
    };
    if let [only] = options {
        let body = format!("Pay {merchant} {}?", label(only));
        return Ok(ui.confirm("WalletConnect Pay", &body)?.then(|| only.clone()));
    }
    let items: Vec<String> = options.iter().map(label).collect();
    loop {
        let picked = ui.select_many(&format!("Pay {merchant} with (pick one)"), &items, &[0])?;
        match picked.as_slice() {
            [] => return Ok(None),
            [i] => return Ok(Some(options[*i].clone())),
            _ => ui.warn("pick a single way to pay"),
        }
    }
}

/// Ask for each field the merchant must collect. `None` when cancelled.
fn collect(
    ui: &mut dyn Ui,
    merchant: &str,
    fields: &[yttrium::pay::CollectDataField],
) -> Result<Option<Vec<CollectDataFieldResult>>> {
    ui.log(&format!("{merchant} asks for some details before you pay"));
    let mut out = Vec::new();
    for f in fields {
        let hint = match f.field_type {
            CollectDataFieldType::Date => " (YYYY-MM-DD)",
            CollectDataFieldType::Checkbox => " (yes/no)",
            CollectDataFieldType::Text => "",
        };
        let optional = if f.required { "" } else { ", optional" };
        loop {
            let Some(v) = ui.input(&format!("{}{hint}{optional}", f.name))? else {
                return Ok(None);
            };
            let v = v.trim().to_string();
            if v.is_empty() && f.required {
                ui.warn(&format!("{} is required", f.name));
                continue;
            }
            let v = match f.field_type {
                CollectDataFieldType::Checkbox => match v.to_ascii_lowercase().as_str() {
                    "y" | "yes" | "true" => "true".to_string(),
                    "n" | "no" | "false" | "" => "false".to_string(),
                    _ => {
                        ui.warn("answer yes or no");
                        continue;
                    }
                },
                _ => v,
            };
            if !v.is_empty() {
                out.push(CollectDataFieldResult { id: f.id.clone(), value: v });
            }
            break;
        }
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_pay_links_and_nothing_else() {
        for yes in [
            "pay_01abc",
            "https://pay.walletconnect.com/pay_123",
            "https://pay.walletconnect.com/?pid=pay_123",
            "https://staging.pay.walletconnect.com/pay_123",
            "wc:abc@2?pay=https%3A%2F%2Fpay.walletconnect.com%2F%3Fpid%3Dpay_123",
            "  pay_123  ",
        ] {
            assert!(is_pay_link(yes), "{yes}");
        }
        for no in [
            "wc:abc@2?relay-protocol=irn&symKey=00",
            "https://evilpay.walletconnect.com.example/pay_1",
            "https://pay.walletconnect.com.example/pay_1",
            "http://pay.walletconnect.com/pay_1",
            "pay_1; rm",
            "",
        ] {
            assert!(!is_pay_link(no), "{no}");
        }
    }

    #[test]
    fn gateway_errors_read_as_the_server_put_them() {
        let e = gateway_error(
            "HTTP error: Invalid Response Payload (b\"Invalid URL: Unsupported version\"): \
             expected value at line 1 column 1",
        );
        assert!(e.to_string().starts_with("WalletConnect Pay does not recognize this payment link (Invalid URL: Unsupported version)"), "{e}");
        let e = gateway_error("Payment expired: pay_1");
        assert_eq!(e.to_string(), "WalletConnect Pay: Payment expired: pay_1");
    }

    #[test]
    fn amounts_in_display_units() {
        assert_eq!(units("12500000", 6), "12.5");
        assert_eq!(units("1", 6), "0.000001");
        assert_eq!(units("1000000", 6), "1");
        assert_eq!(units("0", 18), "0");
        assert_eq!(units("42", 0), "42");
    }

    #[test]
    fn accounts_parse_from_caip10() {
        let a = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
        assert_eq!(parse_account(&format!("eip155:8453:{a}")), Some((8453, a.parse().unwrap())));
        assert_eq!(parse_account(&format!("solana:x:{a}")), None);
        assert_eq!(parse_account("eip155:1"), None);
    }
}
