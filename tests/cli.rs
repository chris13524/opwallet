//! End-to-end tests driving the real binary against a fake `op` CLI
//! (tests/fake-op/op) that persists items to a temp dir.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct Env {
    dir: PathBuf,
}

impl Env {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("opwallet-test-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn fake_op() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fake-op/op")
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_with(args, &[])
    }

    fn run_with(&self, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_opwallet"));
        cmd.args(args)
            .env("OPWALLET_OP_BIN", Self::fake_op())
            .env("FAKE_OP_DIR", &self.dir)
            .env("OPWALLET_STATE_DIR", self.dir.join("state"))
            .env_remove("OPWALLET_VAULT")
            .env_remove("OPWALLET_NAME")
            .env_remove("OPWALLET_PROJECT_ID")
            .env_remove("OPWALLET_WC_PROJECT_ID");
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().expect("failed to run opwallet")
    }

    fn calls(&self) -> String {
        fs::read_to_string(self.dir.join("calls.log")).unwrap_or_default()
    }

    /// Stored items as raw JSON (what 1Password would hold).
    fn items(&self) -> Vec<serde_json::Value> {
        let mut out = vec![];
        for e in fs::read_dir(&self.dir).unwrap() {
            let p = e.unwrap().path();
            if p.extension().is_some_and(|x| x == "json") {
                out.push(serde_json::from_str(&fs::read_to_string(p).unwrap()).unwrap());
            }
        }
        out
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}
fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}
fn field<'a>(item: &'a serde_json::Value, label: &str) -> &'a str {
    item["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["label"] == label)
        .unwrap_or_else(|| panic!("no field {label}"))["value"]
        .as_str()
        .unwrap()
}

#[test]
fn create_stores_crypto_wallet_item_and_verifies_roundtrip() {
    let env = Env::new();
    let out = env.run(&["create", "--name", "Main wallet"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("Created wallet \"Main wallet\""), "{text}");
    assert!(text.contains("Address: 0x"), "{text}");
    assert!(text.contains("stored in 1Password only"), "{text}");

    let items = env.items();
    assert_eq!(items.len(), 1);
    let item = &items[0];
    // How op 2.39 reports a Crypto Wallet.
    assert_eq!(
        (&item["category"], &item["category_id"]),
        (&serde_json::json!("CUSTOM"), &serde_json::json!("115"))
    );
    assert_eq!(item["title"], "Main wallet");
    assert_eq!(item["tags"], serde_json::json!(["opwallet"]));

    let phrase = field(item, "recovery phrase");
    assert_eq!(phrase.split_whitespace().count(), 12);
    // Template field was reused (id from template) and forced concealed.
    let f = item["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["label"] == "recovery phrase")
        .unwrap();
    assert_eq!(f["id"], "recoveryPhrase");
    assert_eq!(f["type"], "CONCEALED");

    let address = field(item, "wallet address");
    assert!(address.starts_with("0x") && address.len() == 42);
    assert_eq!(field(item, "derivation path"), "m/44'/60'/0'/0/0");

    // The address printed must be the stored one, and the seed must never
    // appear on the op command line.
    assert!(text.contains(address));
    for word in phrase.split_whitespace() {
        assert!(!env.calls().contains(&format!("\"{word}")), "seed word leaked onto argv");
    }
    // The category goes by name as a flag, and the item JSON arrives on a
    // pipe (fd 3), which op opens as its template.
    let create =
        env.calls().lines().find(|l| l.contains(r#""item", "create""#)).unwrap().to_string();
    assert!(create.contains(r#""--category", "Crypto Wallet""#), "{create}");
    #[cfg(unix)]
    assert!(create.contains(r#""--template", "/dev/fd/3""#), "{create}");

    // `address` re-derives and agrees.
    let out = env.run(&["address", "--name", "Main wallet"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), address);
    assert!(stderr(&out).contains("verified"));
}

#[test]
fn create_with_24_words_custom_path_and_reveal() {
    let env = Env::new();
    let out = env.run(&[
        "create",
        "--name",
        "cold",
        "--words",
        "24",
        "--path",
        "m/44'/60'/0'/0/3",
        "--reveal",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let item = env.items().remove(0);
    let phrase = field(&item, "recovery phrase");
    assert_eq!(phrase.split_whitespace().count(), 24);
    assert!(stdout(&out).contains(phrase));
    assert_eq!(field(&item, "derivation path"), "m/44'/60'/0'/0/3");

    // verify honours the stored derivation path.
    let out = env.run(&["verify", "--name", "cold"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("m/44'/60'/0'/0/3"));
}

#[test]
fn create_refuses_duplicate_name() {
    let env = Env::new();
    assert!(env.run(&["create", "--name", "dup"]).status.success());
    let out = env.run(&["create", "--name", "dup"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("already exists"), "{}", stderr(&out));
    assert_eq!(env.items().len(), 1);
}

#[test]
fn create_rejects_invalid_word_count() {
    let env = Env::new();
    let out = env.run(&["create", "--name", "x", "--words", "13"]);
    assert!(!out.status.success());
    assert!(env.items().is_empty());
}

#[test]
fn verify_detects_tampered_address_and_phrase() {
    let env = Env::new();
    assert!(env.run(&["create", "--name", "w"]).status.success());
    let item = env.items().remove(0);
    let path = env.dir.join(format!("{}.json", item["id"].as_str().unwrap()));

    // Tamper with the address field.
    let mut tampered = item.clone();
    for f in tampered["fields"].as_array_mut().unwrap() {
        if f["label"] == "wallet address" {
            f["value"] = serde_json::json!("0x70997970C51812dc3A010C7d01b50e0d17dc79C8");
        }
    }
    fs::write(&path, tampered.to_string()).unwrap();
    for cmd in ["verify", "address", "sign"] {
        let mut args = vec![cmd, "--name", "w"];
        if cmd == "sign" {
            args.extend(["--message", "hi"]);
        }
        let out = env.run(&args);
        assert!(!out.status.success(), "{cmd} should fail");
        assert!(stderr(&out).contains("ADDRESS MISMATCH"), "{}", stderr(&out));
        assert!(stdout(&out).trim().is_empty(), "{cmd} must not print output on mismatch");
    }

    // Tamper with the phrase (bad checksum) instead.
    let mut tampered = item.clone();
    for f in tampered["fields"].as_array_mut().unwrap() {
        if f["label"] == "recovery phrase" {
            f["value"] = serde_json::json!(
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
            );
        }
    }
    fs::write(&path, tampered.to_string()).unwrap();
    let out = env.run(&["verify", "--name", "w"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("checksum is invalid"), "{}", stderr(&out));
}

#[test]
fn sign_produces_recoverable_signature() {
    use alloy_primitives::{Signature, hex};
    let env = Env::new();
    let out = env.run(&["create", "--name", "signer"]);
    assert!(out.status.success());
    let address: alloy_primitives::Address =
        field(&env.items()[0], "wallet address").parse().unwrap();

    let out = env.run(&["sign", "--name", "signer", "--message", "hello world"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let sig = Signature::from_raw(&hex::decode(stdout(&out).trim()).unwrap()).unwrap();
    assert_eq!(sig.recover_address_from_msg(b"hello world").unwrap(), address);

    let out = env.run(&["sign", "--name", "signer", "--message", "0xdeadbeef"]);
    assert!(out.status.success());
    let sig = Signature::from_raw(&hex::decode(stdout(&out).trim()).unwrap()).unwrap();
    assert_eq!(sig.recover_address_from_msg([0xde, 0xad, 0xbe, 0xef]).unwrap(), address);
}

#[test]
fn list_shows_wallets_without_fetching_seeds() {
    let env = Env::new();
    let out = env.run(&["list"]);
    assert!(out.status.success());
    assert!(stdout(&out).contains("No Crypto Wallet items"));

    assert!(env.run(&["create", "--name", "two", "--vault", "Work"]).status.success());
    assert!(env.run(&["create", "--name", "one"]).status.success());
    let _ = fs::remove_file(env.dir.join("calls.log"));

    let out = env.run(&["list"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("one") && text.contains("two"), "{text}");
    assert!(text.find("one").unwrap() < text.find("two").unwrap(), "sorted by name:\n{text}");
    assert!(text.contains("Private") && text.contains("Work"), "{text}");
    for item in env.items() {
        assert!(text.contains(field(&item, "wallet address")));
    }
    // Listing only ever asks op for the address field, never the full item.
    for line in env.calls().lines() {
        let call: Vec<String> = serde_json::from_str(line).unwrap();
        if call.starts_with(&["item".into(), "get".into()]) {
            assert!(call.iter().any(|a| a == "label=wallet address"), "{line}");
        }
    }

    // The listing fetched every address in a single batched `op item get -` call.
    let gets: Vec<String> = env
        .calls()
        .lines()
        .filter(|l| l.starts_with("[\"item\", \"get\""))
        .map(str::to_string)
        .collect();
    assert_eq!(gets.len(), 1, "{gets:?}");
    assert!(gets[0].contains("\"-\""), "{gets:?}");

    // Vault filtering.
    let out = env.run(&["list", "--vault", "Work"]);
    let text = stdout(&out);
    assert!(text.contains("two") && !text.contains("one"), "{text}");
}

#[test]
fn doctor_reports_signed_out() {
    let env = Env::new();
    let out = env.run(&["doctor"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("test@example.com"));

    let out = env.run_with(&["doctor"], &[("FAKE_OP_SIGNED_OUT", "1")]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("Integrate with 1Password CLI"), "{}", stderr(&out));
}

#[test]
fn no_op_account_is_reported_before_op_can_prompt() {
    let env = Env::new();
    let out = env.run_with(&["list"], &[("FAKE_OP_NO_ACCOUNTS", "1")]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("no account to use"), "{}", stderr(&out));
    // Only the account listing ran; op never got a command it would prompt on.
    assert_eq!(env.calls().trim(), r#"["account", "list", "--format", "json"]"#);
}

#[test]
fn missing_op_binary_gives_install_hint() {
    let env = Env::new();
    let out = env.run_with(&["doctor"], &[("OPWALLET_OP_BIN", "/nonexistent/op")]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("1Password CLI installed"), "{}", stderr(&out));
}

#[test]
fn connect_rejects_bad_uri_and_unreachable_relay() {
    let env = Env::new();
    let out = env.run(&["connect", "--name", "w", "--project-id", "p", "nope"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("not a WalletConnect URI"), "{}", stderr(&out));

    assert!(env.run(&["create", "--name", "w"]).status.success());
    let uri = format!("wc:{}@2?relay-protocol=irn&symKey={}", "a".repeat(64), "b".repeat(64));
    let out = env.run(&[
        "connect",
        "--name",
        "w",
        "--project-id",
        "p",
        "--relay-url",
        "ws://127.0.0.1:1",
        &uri,
    ]);
    assert!(!out.status.success());
    assert!(stdout(&out).contains("wallet \"w\": 0x"), "{}", stdout(&out));
    assert!(stderr(&out).contains("could not connect to relay"), "{}", stderr(&out));

    let out = env.run(&["connect", "--name", "w", "--project-id", "p", "--rpc", "bogus", &uri]);
    assert!(stderr(&out).contains("CHAIN_ID=URL"), "{}", stderr(&out));
}

#[test]
fn seed_reads_sign_the_cli_out_unless_disabled() {
    let env = Env::new();
    assert!(env.run(&["create", "--name", "w"]).status.success());
    // create reads the item back once after storing it.
    assert_eq!(env.calls().lines().filter(|l| *l == "[\"signout\"]").count(), 1);

    let out = env.run(&["verify", "--name", "w"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(env.calls().lines().filter(|l| *l == "[\"signout\"]").count(), 2);
    // The signout follows the secret read, never a listing.
    let calls = env.calls();
    let lines: Vec<&str> = calls.lines().collect();
    let last_get = lines.iter().rposition(|l| l.starts_with("[\"item\", \"get\"")).unwrap();
    assert_eq!(lines[last_get + 1], "[\"signout\"]");

    let out = env.run(&["verify", "--name", "w", "--no-relock"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(env.calls().lines().filter(|l| *l == "[\"signout\"]").count(), 2);
    assert!(
        !env.calls()
            .lines()
            .filter(|l| l.starts_with("[\"item\", \"list\""))
            .any(|l| l.contains("signout"))
    );
}

#[test]
fn project_id_comes_from_env_when_flag_is_absent() {
    let env = Env::new();
    let out = env.run(&["connect", "--name", "w", "nope"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("OPWALLET_PROJECT_ID"), "{}", stderr(&out));

    let out = env.run_with(&["connect", "--name", "w", "nope"], &[("OPWALLET_PROJECT_ID", "p")]);
    assert!(stderr(&out).contains("not a WalletConnect URI"), "{}", stderr(&out));

    // The previous variable name keeps working.
    let out = env.run_with(&["connect", "--name", "w", "nope"], &[("OPWALLET_WC_PROJECT_ID", "p")]);
    assert!(stderr(&out).contains("not a WalletConnect URI"), "{}", stderr(&out));
}

#[test]
fn bare_invocation_without_a_terminal_serves_saved_sessions_only() {
    let env = Env::new();
    // No terminal and nothing saved: nothing to do, and no project ID needed.
    let out = env.run(&[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("No saved sessions"), "{}", stdout(&out));
    assert!(env.calls().is_empty(), "1Password is not touched: {}", env.calls());

    let out = env.run(&["sessions"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("No saved sessions"), "{}", stdout(&out));

    let out = env.run(&["disconnect"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("--all"), "{}", stderr(&out));
    let out = env.run(&["disconnect", "--all"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = env.run(&["disconnect", "nope"]);
    assert!(stderr(&out).contains("no saved session matches"), "{}", stderr(&out));
}

const TYPED_DATA: &str = r#"{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"chainId","type":"uint256"}],"Note":[{"name":"text","type":"string"}]},"primaryType":"Note","domain":{"name":"Test","chainId":1},"message":{"text":"hi"}}"#;

/// `op item get` calls that fetched a whole item (so its seed phrase),
/// rather than only the public address field.
fn seed_reads(env: &Env) -> usize {
    env.calls()
        .lines()
        .filter_map(|l| serde_json::from_str::<Vec<String>>(l).ok())
        .filter(|c| c.starts_with(&["item".into(), "get".into()]))
        .filter(|c| !c.iter().any(|a| a == "label=wallet address"))
        .count()
}

#[test]
fn sign_typed_data_signs_the_eip712_digest() {
    use alloy_dyn_abi::TypedData;
    use alloy_primitives::{Signature, hex};
    let env = Env::new();
    assert!(env.run(&["create", "--name", "w"]).status.success());
    let address: alloy_primitives::Address =
        field(&env.items()[0], "wallet address").parse().unwrap();

    let out = env.run(&["sign-typed-data", "-n", "w", "--data", TYPED_DATA]);
    assert!(out.status.success(), "{}", stderr(&out));
    let typed: TypedData = serde_json::from_str(TYPED_DATA).unwrap();
    let digest = typed.eip712_signing_hash().unwrap();
    let sig = Signature::from_raw(&hex::decode(stdout(&out).trim()).unwrap()).unwrap();
    assert_eq!(sig.recover_address_from_prehash(&digest).unwrap(), address);

    // From a file, too; malformed typed data is refused before the seed is read.
    // Not in the fake op's directory, which treats every .json as an item.
    fs::create_dir_all(env.dir.join("files")).unwrap();
    let file = env.dir.join("files/typed.json");
    fs::write(&file, TYPED_DATA).unwrap();
    let out = env.run(&["sign-typed-data", "-n", "w", "-d", &format!("@{}", file.display())]);
    assert_eq!(stdout(&out).trim(), hex::encode_prefixed(sig.as_bytes()), "{}", stderr(&out));
    let _ = fs::remove_file(env.dir.join("calls.log"));
    let out = env.run(&["sign-typed-data", "-n", "w", "-d", r#"{"types":{}}"#]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("typed data"), "{}", stderr(&out));
    assert_eq!(seed_reads(&env), 0, "{}", env.calls());
}

#[test]
fn sign_tx_builds_signs_and_never_needs_the_chain_when_every_field_is_given() {
    use alloy_consensus::{Transaction, TxEnvelope, transaction::SignableTransaction};
    use alloy_eips::eip2718::Decodable2718;
    use alloy_primitives::{U256, hex};
    let env = Env::new();
    assert!(env.run(&["create", "--name", "w"]).status.success());
    let address: alloy_primitives::Address =
        field(&env.items()[0], "wallet address").parse().unwrap();
    let to = "0x00000000000000000000000000000000000000bb";

    let common = ["-n", "w", "--to", to, "--nonce", "3", "--gas", "21000"];
    let out = env.run(
        &[
            &["sign-tx", "--chain", "10", "--value", "0.5eth"][..],
            &common,
            &["--max-fee", "30gwei", "--priority-fee", "1gwei"],
        ]
        .concat(),
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).contains("chain:     eip155:10"), "summary on stderr: {}", stderr(&out));
    let raw = hex::decode(stdout(&out).trim()).unwrap();
    let TxEnvelope::Eip1559(signed) = TxEnvelope::decode_2718(&mut raw.as_slice()).unwrap() else {
        panic!("expected an EIP-1559 transaction")
    };
    let tx = signed.tx();
    assert_eq!((tx.chain_id, tx.nonce, tx.gas_limit), (10, 3, 21_000));
    assert_eq!(tx.value, U256::from(500_000_000_000_000_000u128));
    assert_eq!((tx.max_fee_per_gas, tx.max_priority_fee_per_gas), (30_000_000_000, 1_000_000_000));
    assert_eq!(tx.to().unwrap().to_string().to_lowercase(), to);
    let signer = signed.signature().recover_address_from_prehash(&tx.signature_hash()).unwrap();
    assert_eq!(signer, address);

    // --gas-price makes it a legacy transaction.
    let out = env.run(&[&["sign-tx"][..], &common, &["--gas-price", "2gwei"]].concat());
    assert!(out.status.success(), "{}", stderr(&out));
    let raw = hex::decode(stdout(&out).trim()).unwrap();
    let envelope = TxEnvelope::decode_2718(&mut raw.as_slice()).unwrap();
    assert!(matches!(envelope, TxEnvelope::Legacy(_)), "{envelope:?}");
    assert_eq!(envelope.chain_id(), Some(1));
}

#[test]
fn sign_tx_that_needs_the_chain_says_so_before_reading_the_seed() {
    let env = Env::new();
    assert!(env.run(&["create", "--name", "w"]).status.success());
    let _ = fs::remove_file(env.dir.join("calls.log"));
    // No nonce, no --rpc, no project ID: nothing to ask the chain with.
    let out =
        env.run(&["send-tx", "-n", "w", "--to", "0x00000000000000000000000000000000000000bb"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("--rpc 1=URL"), "{}", stderr(&out));
    assert_eq!(seed_reads(&env), 0, "the seed is read only to sign: {}", env.calls());

    let out = env.run(&["sign-tx", "-n", "w", "--value", "1.5"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("1.5eth"), "a bare fraction suggests a unit: {}", stderr(&out));
    let out = env.run(&["sign-tx", "-n", "w", "--gas-price", "1", "--max-fee", "1"]);
    assert!(!out.status.success(), "legacy and EIP-1559 fees conflict");
}

#[test]
fn list_and_sessions_print_json() {
    let env = Env::new();
    let out = env.run(&["list", "--json"]);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&stdout(&out)).unwrap(),
        serde_json::json!([])
    );
    assert!(env.run(&["create", "--name", "w"]).status.success());
    let out = env.run(&["list", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v[0]["name"], "w");
    assert_eq!(v[0]["address"], field(&env.items()[0], "wallet address"));
    let out = env.run(&["sessions", "--json"]);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&stdout(&out)).unwrap(),
        serde_json::json!([])
    );
}

/// A one-route stand-in for GitHub's API: answers every request with
/// `status` and `body`, and counts the requests.
fn fake_github(status: u16, body: String) -> (String, std::sync::Arc<AtomicUsize>) {
    let (url, hits, _) = fake_github_paths(status, body);
    (url, hits)
}

/// [`fake_github`], also recording each request's path.
#[allow(clippy::type_complexity)]
fn fake_github_paths(
    status: u16,
    body: String,
) -> (String, std::sync::Arc<AtomicUsize>, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let hits = std::sync::Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let paths = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = paths.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]);
            assert!(request.starts_with("GET /compare/"), "{request}");
            assert!(request.contains("...main "), "{request}");
            counter.fetch_add(1, Ordering::SeqCst);
            seen.lock().unwrap().push(request.split(' ').nth(1).unwrap_or("").to_string());
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (url, hits, paths)
}

#[test]
fn startup_offers_an_update_with_its_changelog_once() {
    let env = Env::new();
    let body = serde_json::json!({
        "status": "ahead",
        "ahead_by": 2,
        "commits": [
            { "sha": "1".repeat(40), "commit": { "message": "First new thing\n\ndetails" } },
            { "sha": "2".repeat(40), "commit": { "message": "Second new thing" } },
        ]
    })
    .to_string();
    let (url, hits) = fake_github(200, body);
    let with = [("OPWALLET_UPDATE_URL", url.as_str())];

    let o = env.run_with(&["list"], &with);
    assert!(o.status.success(), "{}", stderr(&o));
    let err = stderr(&o);
    assert!(err.contains("A newer opwallet is available (2 new commits on main)"), "{err}");
    assert!(err.find("Second new thing").unwrap() < err.find("First new thing").unwrap());
    assert!(!err.contains("details"), "subjects only: {err}");
    assert!(
        err.contains("cargo install --locked --force --git https://github.com/chris13524/opwallet"),
        "{err}"
    );

    // Declined: not asked again for the same version, though still checked.
    let o = env.run_with(&["list"], &with);
    assert!(!stderr(&o).contains("A newer opwallet"), "{}", stderr(&o));
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // Turned off: not even checked.
    let o = env.run_with(&["list"], &[with[0], ("OPWALLET_NO_UPDATE_CHECK", "1")]);
    assert!(o.status.success());
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[test]
fn startup_says_nothing_when_up_to_date_or_unknown_to_github() {
    let env = Env::new();
    for (status, body) in [
        (200, r#"{"status":"identical","ahead_by":0,"commits":[]}"#),
        (200, r#"{"status":"behind","ahead_by":0,"behind_by":3,"commits":[]}"#),
        (404, r#"{"message":"Not Found"}"#),
    ] {
        let (url, hits) = fake_github(status, body.to_string());
        let o = env.run_with(&["list"], &[("OPWALLET_UPDATE_URL", url.as_str())]);
        assert!(o.status.success(), "{}", stderr(&o));
        assert!(!stderr(&o).contains("newer"), "{}", stderr(&o));
        assert!(!stderr(&o).contains("update check"), "{}", stderr(&o));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }
}

/// What `cargo install` recorded is what is installed: a binary that cargo
/// installed from a newer commit than the one its build script saw (a
/// reused build) must not offer that same commit forever.
#[cfg(unix)]
#[test]
fn update_check_asks_about_the_commit_cargo_installed() {
    let env = Env::new();
    // An install root of its own (`--root`, `install.root`), not CARGO_HOME:
    // cargo keeps the record beside the `bin` it installs into.
    let cargo_home = env.dir.join("install-root");
    fs::create_dir_all(cargo_home.join("bin")).unwrap();
    let exe = cargo_home.join("bin/opwallet");
    copy_exe(&exe);
    // The record agrees with the build (a real install); a disagreement is
    // a stale build, tested below.
    // Abbreviated, so the record's commit is told apart from the build's.
    let installed =
        option_env!("OPWALLET_GIT_COMMIT").map(|c| c[..12].to_string()).unwrap_or("c".repeat(40));
    let record = serde_json::json!({ "installs": {
        "something-else 1.0.0 (git+https://github.com/example/other#aaaaaaa)": { "bins": ["opwallet"] },
        format!("opwallet 0.1.0 (git+https://github.com/chris13524/opwallet#{installed})"):
            { "bins": ["opwallet", "wcapp"] },
    }});
    fs::write(cargo_home.join(".crates2.json"), record.to_string()).unwrap();
    let (url, _, paths) =
        fake_github_paths(200, r#"{"status":"identical","ahead_by":0,"commits":[]}"#.into());
    let o = Command::new(&exe)
        .arg("list")
        .env("CARGO_HOME", env.dir.join("elsewhere"))
        .env("OPWALLET_UPDATE_URL", &url)
        .env("OPWALLET_OP_BIN", Env::fake_op())
        .env("FAKE_OP_DIR", &env.dir)
        .env("OPWALLET_STATE_DIR", env.dir.join("state"))
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(*paths.lock().unwrap(), vec![format!("/compare/{installed}...main")]);

    // Not installed by cargo (here: run from the build directory): the
    // build's own commit.
    let (url, _, paths) =
        fake_github_paths(200, r#"{"status":"identical","ahead_by":0,"commits":[]}"#.into());
    let o = env.run_with(
        &["list"],
        &[("OPWALLET_UPDATE_URL", url.as_str()), ("CARGO_HOME", cargo_home.to_str().unwrap())],
    );
    assert!(o.status.success(), "{}", stderr(&o));
    let path = paths.lock().unwrap()[0].clone();
    assert_ne!(path, format!("/compare/{installed}...main"));
}

/// Copy the opwallet binary to `exe`. Another test thread forking while the
/// copy's write handle is open briefly holds it too, and running it then
/// fails with "text file busy"; wait that out.
fn copy_exe(exe: &Path) {
    fs::copy(env!("CARGO_BIN_EXE_opwallet"), exe).unwrap();
    for _ in 0..100 {
        match Command::new(exe).arg("--help").output() {
            Err(e) if e.raw_os_error() == Some(26) => {
                std::thread::sleep(std::time::Duration::from_millis(20))
            }
            r => return drop(r.unwrap()),
        }
    }
    panic!("{} stayed busy", exe.display());
}

/// cargo recorded installing one commit, but the binary was built from
/// another: it reused an earlier build. Say so and offer a clean reinstall
/// rather than an update that would install the same stale build again.
#[test]
fn a_build_cargo_reused_under_a_newer_commit_is_detected() {
    let Some(built) = option_env!("OPWALLET_GIT_COMMIT") else { return };
    let env = Env::new();
    let root = env.dir.join("install-root");
    fs::create_dir_all(root.join("bin")).unwrap();
    let exe = root.join("bin/opwallet");
    copy_exe(&exe);
    let recorded = if built.starts_with('e') { "f" } else { "e" }.repeat(40);
    let record = serde_json::json!({ "installs": {
        format!("opwallet 0.1.0 (git+https://github.com/chris13524/opwallet#{recorded})"):
            { "bins": ["opwallet", "wcapp"] },
    }});
    fs::write(root.join(".crates2.json"), record.to_string()).unwrap();
    let (url, _, paths) =
        fake_github_paths(200, r#"{"status":"identical","ahead_by":0,"commits":[]}"#.into());
    let run = || {
        Command::new(&exe)
            .arg("list")
            .env("OPWALLET_UPDATE_URL", &url)
            .env("OPWALLET_OP_BIN", Env::fake_op())
            .env("FAKE_OP_DIR", &env.dir)
            .env("OPWALLET_STATE_DIR", env.dir.join("state"))
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap()
    };
    let o = run();
    assert!(o.status.success(), "{}", stderr(&o));
    let err = stderr(&o);
    assert!(err.contains(&format!("built from {}", &built[..7])), "{err}");
    assert!(err.contains(&format!("cargo recorded installing {}", &recorded[..7])), "{err}");
    assert!(err.contains("--force"), "{err}");
    assert!(paths.lock().unwrap().is_empty(), "no update offered on top of a stale build");
    // Declined: not asked again for the same record.
    let o = run();
    assert!(!stderr(&o).contains("reused"), "{}", stderr(&o));
}

/// After `cargo install` says it is done, the running binary must actually
/// have been replaced; when cargo put it elsewhere, say so instead of
/// claiming an update that the next run will offer again.
#[cfg(unix)]
#[test]
fn update_says_when_cargo_did_not_replace_the_running_binary() {
    use std::{io::Write, os::unix::fs::PermissionsExt};
    let env = Env::new();
    let root = env.dir.join("copy");
    fs::create_dir_all(root.join("bin")).unwrap();
    let exe = root.join("bin/opwallet");
    copy_exe(&exe);
    let body = serde_json::json!({
        "status": "ahead", "ahead_by": 1,
        "commits": [{ "sha": "d".repeat(40), "commit": { "message": "A change" } }]
    })
    .to_string();
    let fake_bin = env.dir.join("fake-bin");
    fs::create_dir_all(&fake_bin).unwrap();
    let run = |cargo_script: &str| {
        let cargo = fake_bin.join("cargo");
        fs::write(&cargo, cargo_script).unwrap();
        fs::set_permissions(&cargo, fs::Permissions::from_mode(0o755)).unwrap();
        let (url, _) = fake_github(200, body.clone());
        let path = format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap());
        let mut child = Command::new(&exe)
            .arg("list")
            .env("PATH", path)
            .env("OPWALLET_UPDATE_URL", &url)
            .env("OPWALLET_OP_BIN", Env::fake_op())
            .env("FAKE_OP_DIR", &env.dir)
            .env("OPWALLET_STATE_DIR", env.dir.join("state"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"y\n").unwrap();
        child.wait_with_output().unwrap()
    };

    // cargo "installs" somewhere else: this copy is untouched.
    // A shared build-dir holding this package's stale build and others'.
    let build = env.dir.join("shared-build");
    for keep in ["release/build/serde/abc", "release/.fingerprint/serde-abc"] {
        fs::create_dir_all(build.join(keep)).unwrap();
    }
    for stale in ["release/build/opwallet/abc", "release/.fingerprint/opwallet-abc"] {
        fs::create_dir_all(build.join(stale)).unwrap();
    }
    let o = run(&format!(
        "#!/bin/sh\n\
         if [ \"$1\" = metadata ]; then\n\
           echo '{{\"target_directory\":\"/elsewhere\",\"build_directory\":\"{}\"}}'; exit 0\n\
         fi\n\
         echo \"$@\" > \"$(dirname \"$0\")/args\"\n",
        build.display()
    ));
    assert!(o.status.success(), "{}", stderr(&o));
    let err = stderr(&o);
    assert!(err.contains("was not replaced"), "{err}");
    assert!(err.contains(&exe.display().to_string()), "{err}");
    assert!(!err.contains("Updated."), "{err}");
    assert!(stdout(&o).contains("No Crypto Wallet items"), "carries on: {}", stdout(&o));
    let args = fs::read_to_string(fake_bin.join("args")).unwrap();
    assert_eq!(
        args.trim(),
        "install --locked --force --git https://github.com/chris13524/opwallet"
    );
    assert!(!build.join("release/build/opwallet").exists(), "stale build kept");
    assert!(!build.join("release/.fingerprint/opwallet-abc").exists(), "stale build kept");
    assert!(build.join("release/build/serde/abc").exists(), "other packages' builds kept");
    assert!(build.join("release/.fingerprint/serde-abc").exists());

    // cargo replaces it: updated, and the command stops there.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let script = format!("#!/bin/sh\ntouch '{}'\n", exe.display());
    let o = run(&script);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("Updated. Run opwallet again"), "{}", stderr(&o));
    assert!(stdout(&o).is_empty(), "{}", stdout(&o));
}
