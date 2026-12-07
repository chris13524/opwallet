//! WalletConnect Pay end to end: `opwallet pay` against a stand-in Gateway
//! API, signing with a wallet from the fake `op` CLI.

use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use serde_json::{Value, json};

static COUNTER: AtomicUsize = AtomicUsize::new(0);
const PAYMENT: &str = "pay_0123456789abcdef0123456789abcdef01";
const MERCHANT: &str = "Corner Coffee";

/// A request the stand-in Gateway received.
#[derive(Debug, Clone)]
struct Seen {
    path: String,
    headers: HashMap<String, String>,
    body: Value,
}

/// A Gateway that answers `options` with `options` and `confirm` with
/// success, recording every request.
fn gateway(options: Value) -> (String, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                continue;
            }
            let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
            let mut headers = HashMap::new();
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                let h = h.trim_end();
                if h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }
            let len: usize =
                headers.get("content-length").and_then(|l| l.parse().ok()).unwrap_or(0);
            let mut body = vec![0; len];
            reader.read_exact(&mut body).unwrap();
            let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
            log.lock().unwrap().push(Seen { path: path.clone(), headers, body });
            let reply = if path.contains("/options") {
                options.clone()
            } else if path.contains("/confirm") {
                json!({
                    "status": "succeeded",
                    "isFinal": true,
                    "info": {
                        "txId": "0x00000000000000000000000000000000000000000000000000000000000000aa",
                        "optionAmount": usdc("4500000")
                    }
                })
            } else {
                json!({"code": "not_found", "message": "no such route"})
            };
            let text = reply.to_string();
            let status = if path.contains("/options") || path.contains("/confirm") {
                "200 OK"
            } else {
                "404 Not Found"
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{text}",
                text.len()
            );
        }
    });
    (url, seen)
}

fn usdc(value: &str) -> Value {
    json!({
        "unit": "caip19/eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "value": value,
        "display": {
            "assetName": "USD Coin",
            "assetSymbol": "USDC",
            "decimals": 6,
            "networkName": "Base"
        }
    })
}

/// USDC's `ReceiveWithAuthorization`, as the Gateway asks a wallet to sign.
fn authorization(from: &str) -> String {
    json!({
        "domain": {
            "name": "USD Coin",
            "version": "2",
            "chainId": "0x2105",
            "verifyingContract": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
        },
        "types": {
            "EIP712Domain": [
                {"type": "string", "name": "name"},
                {"type": "string", "name": "version"},
                {"type": "uint256", "name": "chainId"},
                {"type": "address", "name": "verifyingContract"}
            ],
            "ReceiveWithAuthorization": [
                {"type": "address", "name": "from"},
                {"type": "address", "name": "to"},
                {"type": "uint256", "name": "value"},
                {"type": "uint256", "name": "validAfter"},
                {"type": "uint256", "name": "validBefore"},
                {"type": "bytes32", "name": "nonce"}
            ]
        },
        "primaryType": "ReceiveWithAuthorization",
        "message": {
            "from": from,
            "to": "0x00000000000000000000000000000000000000cc",
            "value": "0x44aa20",
            "validAfter": "0x0",
            "validBefore": "0xffffffff",
            "nonce": "0x00000000000000000000000000000000000000000000000000000000000000ab"
        }
    })
    .to_string()
}

/// Two ways to pay 4.50 USDC: on Ethereum (no actions given) or on Base.
fn options(address: &str) -> Value {
    json!({
        "paymentId": PAYMENT,
        "info": {
            "status": "requires_action",
            "amount": usdc("4500000"),
            "expiresAt": 4_000_000_000u64,
            "merchant": {"name": MERCHANT}
        },
        "options": [
            {
                "id": "opt_eth",
                "account": format!("eip155:1:{address}"),
                "amount": {
                    "unit": "caip19/eip155:1/erc20:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                    "value": "4500000",
                    "display": {"assetName": "USD Coin", "assetSymbol": "USDC", "decimals": 6, "networkName": "Ethereum"}
                },
                "etaS": 60,
                "actions": []
            },
            {
                "id": "opt_base",
                "account": format!("eip155:8453:{address}"),
                "amount": usdc("4500000"),
                "etaS": 5,
                "actions": [{
                    "type": "walletRpc",
                    "data": {
                        "chain_id": "eip155:8453",
                        "method": "eth_signTypedData_v4",
                        "params": [address, authorization(address)]
                    }
                }],
                "collectData": {
                    "fields": [{"id": "fullName", "name": "Full name", "required": true, "type": "text"}],
                    "url": "https://pay.walletconnect.com/ic/form",
                    "schema": {"type": "object", "required": ["fullName"]}
                }
            }
        ]
    })
}

struct Env {
    dir: PathBuf,
}

impl Env {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("opwallet-pay-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let env = Self { dir };
        assert!(env.run(&["create", "-n", "w"], "").status.success());
        env
    }

    fn run(&self, args: &[&str], stdin: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_opwallet"))
            .args(args)
            .env("OPWALLET_OP_BIN", Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fake-op/op"))
            .env("FAKE_OP_DIR", &self.dir)
            .env("OPWALLET_STATE_DIR", self.dir.join("state"))
            .env_remove("OPWALLET_VAULT")
            .env_remove("OPWALLET_NAME")
            .env_remove("OPWALLET_PROJECT_ID")
            .env_remove("OPWALLET_WC_PROJECT_ID")
            .env_remove("OPWALLET_PAY_ID")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    }

    fn address(&self) -> String {
        let out = self.run(&["address", "-n", "w"], "");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

#[test]
fn pays_a_link_with_the_option_picked_and_the_details_asked_for() {
    let env = Env::new();
    let address = env.address();
    let (url, seen) = gateway(options(&address));
    let link = format!("https://pay.walletconnect.com/{PAYMENT}");
    // Pick the Base option (2), give a name, approve the signature.
    let out =
        env.run(&["pay", "--plain", "-n", "w", "--pay-url", &url, &link], "2\nAda Lovelace\ny\n");
    let log = text(&out);
    assert!(out.status.success(), "{log}");
    assert!(log.contains("4.5 USDC on Base to Corner Coffee"), "{log}");
    assert!(
        log.contains("Corner Coffee (WalletConnect Pay): Sign EIP-712 typed data with w"),
        "{log}"
    );
    assert!(log.contains("This payment expires in "), "{log}");
    assert!(!log.contains("waits about"), "{log}");
    assert!(log.contains("paid Corner Coffee 4.5 USDC on Base"), "{log}");
    assert!(log.contains("https://basescan.org/tx/0x"), "{log}");

    let seen = seen.lock().unwrap().clone();
    let options_req = seen.iter().find(|s| s.path.contains("/options")).expect("options");
    assert!(
        options_req.path.starts_with(&format!("/v1/gateway/payment/{PAYMENT}/options")),
        "{}",
        options_req.path
    );
    // Authenticated by the WCP ID alone: no API key.
    assert_eq!(options_req.headers.get("app-id").map(String::as_str), Some(opwallet_pay_id()));
    assert!(!options_req.headers.contains_key("api-key"), "{:?}", options_req.headers);
    // The wallet is offered on every chain Pay takes.
    let accounts = options_req.body["accounts"].as_array().unwrap();
    for chain in [1, 10, 137, 8453, 42161] {
        assert!(accounts.contains(&json!(format!("eip155:{chain}:{address}"))), "{accounts:?}");
    }

    let confirm = seen.iter().find(|s| s.path.contains("/confirm")).expect("confirmed");
    assert_eq!(confirm.body["optionId"], "opt_base");
    assert_eq!(
        confirm.body["collectedData"]["fields"],
        json!([{"id": "fullName", "value": "Ada Lovelace"}])
    );
    // The result is the signature `sign-typed-data` makes for the same data.
    let expected = env.run(&["sign-typed-data", "-n", "w", "--data", &authorization(&address)], "");
    let signature = String::from_utf8_lossy(&expected.stdout).trim().to_string();
    assert_eq!(signature.len(), 132, "{}", text(&expected));
    assert_eq!(confirm.body["results"], json!([{"type": "walletRpc", "data": [signature]}]));
}

#[test]
fn rejecting_the_signature_pays_nothing() {
    let env = Env::new();
    let address = env.address();
    let (url, seen) = gateway(options(&address));
    let _ = fs::remove_file(env.dir.join("calls.log"));
    let out = env.run(&["pay", "--plain", "-n", "w", "--pay-url", &url, PAYMENT], "2\nAda\nn\n");
    let log = text(&out);
    assert!(!out.status.success(), "{log}");
    assert!(log.contains("payment cancelled"), "{log}");
    assert!(!seen.lock().unwrap().iter().any(|s| s.path.contains("/confirm")));
    // No seed was read for a signature never given.
    let calls = fs::read_to_string(env.dir.join("calls.log")).unwrap_or_default();
    assert!(!calls.contains("--reveal"), "{calls}");
}

#[test]
fn refuses_what_is_not_a_payment_link() {
    let env = Env::new();
    let out =
        env.run(&["pay", "--plain", "-n", "w", "https://pay.walletconnect.com.example/pay_1"], "");
    assert!(!out.status.success());
    assert!(text(&out).contains("not a WalletConnect Pay link"), "{}", text(&out));
}

fn opwallet_pay_id() -> &'static str {
    opwallet::walletconnect::pay::DEFAULT_PAY_ID
}
