//! The gas queue end to end: `send-tx --cheapest` signs for a low base
//! fee of the window and broadcasts it at once, where a node holds it until
//! the base fee comes down; `queue --watch` rebroadcasts and settles it.

mod common;

use std::{
    fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

use alloy_consensus::{Transaction, TxEnvelope};
use alloy_eips::eip2718::Decodable2718;
use alloy_primitives::{Address, hex};
use common::chain::{self, GWEI, LATEST};
use serde_json::Value;

static COUNTER: AtomicUsize = AtomicUsize::new(0);
const TO: &str = "0x00000000000000000000000000000000000000bb";

struct Env {
    dir: PathBuf,
    rpc: String,
}

impl Env {
    fn new(chain_url: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("opwallet-queue-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self { dir, rpc: format!("1={chain_url}") }
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_opwallet"));
        cmd.args(args)
            .env("OPWALLET_OP_BIN", Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fake-op/op"))
            .env("FAKE_OP_DIR", &self.dir)
            .env("OPWALLET_STATE_DIR", self.dir.join("state"))
            .env_remove("OPWALLET_VAULT")
            .env_remove("OPWALLET_NAME")
            .env_remove("OPWALLET_PROJECT_ID")
            .env_remove("OPWALLET_WC_PROJECT_ID");
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }

    fn send(&self, extra: &[&str]) -> Output {
        let base = ["send-tx", "-n", "w", "--to", TO, "--value", "0.01eth", "--rpc", &self.rpc];
        self.run(&[&base[..], extra].concat())
    }

    fn queue(&self) -> Vec<Value> {
        let out = ok(&self.run(&["queue", "--json"]));
        serde_json::from_str::<Vec<Value>>(&out).unwrap()
    }

    fn seed_reads(&self) -> usize {
        fs::read_to_string(self.dir.join("calls.log"))
            .unwrap_or_default()
            .lines()
            .filter(|l| l.contains("--reveal"))
            .count()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn ok(o: &Output) -> String {
    assert!(
        o.status.success(),
        "exit {:?}\nstdout: {}\nstderr: {}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn decode(raw: &str) -> TxEnvelope {
    TxEnvelope::decode_2718(&mut hex::decode(raw).unwrap().as_slice()).unwrap()
}

fn gwei_str(v: &Value) -> u128 {
    v.as_str().unwrap().parse().unwrap()
}

/// A day's dip to 6 gwei and, further back, a week's dip to 3 gwei, each
/// long enough to be the window's 5th percentile; and a 1 gwei blip too
/// short to be. The chain costs 20 gwei now.
fn market() -> (String, std::sync::Arc<std::sync::Mutex<chain::State>>) {
    chain::start(
        20 * GWEI,
        vec![
            (LATEST - 1_000, LATEST - 980, GWEI),
            (LATEST - 3_000, LATEST - 2_500, 6 * GWEI),
            (LATEST - 30_000, LATEST - 26_000, 3 * GWEI),
        ],
    )
}

#[test]
fn waits_for_the_cheapest_gas_of_the_window_then_sends() {
    let (url, chain) = market();
    let env = Env::new(&url);
    ok(&env.run(&["create", "--name", "w"]));
    let from: Address = ok(&env.run(&["address", "--name", "w"])).parse().unwrap();
    let reads_before = env.seed_reads();

    // Cheapest of the day: signed for 6 gwei + one block's rise + tip, and
    // broadcast at once; the node holds it.
    let out = env.send(&["--cheapest", "day"]);
    let day_hash = ok(&out);
    assert!(
        err(&out)
            .contains("low base fee of the last day (gas was this cheap 5% of the time): 6 gwei"),
        "{}",
        err(&out)
    );
    assert!(err(&out).contains("now 20 gwei"), "{}", err(&out));
    assert!(err(&out).contains(&format!("broadcast early {day_hash}")), "{}", err(&out));
    assert!(err(&out).contains("rebroadcasts it hourly"), "{}", err(&out));
    assert_eq!(chain.lock().unwrap().sent.len(), 1, "broadcast at once");
    assert!(chain.lock().unwrap().mined.is_empty(), "mined at 20 gwei");
    assert_eq!(env.seed_reads(), reads_before + 1, "signed once, up front");

    // Cheapest of the week finds the older, deeper dip, and takes the next nonce.
    let out = env.send(&["--cheapest", "week"]);
    let week_hash = ok(&out);
    assert!(
        err(&out)
            .contains("low base fee of the last week (gas was this cheap 5% of the time): 3 gwei"),
        "{}",
        err(&out)
    );
    assert!(err(&out).contains("sampled"), "a week is too long to read whole: {}", err(&out));

    let queued = env.queue();
    assert_eq!(queued.len(), 2);
    let day = &queued[0];
    assert_eq!(day["hash"], day_hash.as_str());
    assert_eq!(day["state"], "waiting");
    assert_eq!(day["broadcasts"], 1);
    assert_eq!(day["nonce"], 0);
    assert_eq!(day["wait"], "day");
    let tip = GWEI / 10;
    assert_eq!(gwei_str(&day["max_fee"]), 6 * GWEI + 6 * GWEI / 8 + tip);
    assert_eq!(gwei_str(&day["priority_fee"]), tip);
    let tx = decode(day["raw"].as_str().unwrap());
    assert_eq!(tx.max_fee_per_gas(), 6 * GWEI + 6 * GWEI / 8 + tip);
    assert_eq!(tx.nonce(), 0);
    assert_eq!(
        format!(
            "{:#x}",
            alloy_primitives::keccak256(hex::decode(day["raw"].as_str().unwrap()).unwrap())
        ),
        day_hash
    );
    assert_eq!(queued[1]["nonce"], 1);
    assert_eq!(gwei_str(&queued[1]["max_fee"]), 3 * GWEI + 3 * GWEI / 8 + tip);
    let listing = ok(&env.run(&["queue"]));
    assert!(listing.contains("waiting, sent early (1x)"), "{listing}");
    assert!(listing.contains("cheapest of the week"), "{listing}");

    // A normal send now goes after them, and says so.
    let out = env.send(&[]);
    ok(&out);
    assert!(err(&out).contains("goes after 2 transaction(s)"), "{}", err(&out));
    assert_eq!(decode(chain.lock().unwrap().sent.last().unwrap()).nonce(), 2);

    // The price falls to 6.5 gwei: the node mines the day's transaction on
    // its own, with no queue running.
    chain.lock().unwrap().next_base_fee = 6_500_000_000;
    chain.lock().unwrap().mine();
    assert!(chain.lock().unwrap().mined.contains_key(&day_hash));
    assert!(!chain.lock().unwrap().mined.contains_key(&week_hash), "week mined at 6.5 gwei");

    // The watcher settles it; 3 gwei lets the week's (and the normal send
    // behind it) be mined too.
    let mut watch = env
        .cmd(&["queue", "--watch", "--interval", "1", "--rpc", &env.rpc])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(watch.stdout.take().unwrap()).lines();
    let first = lines.next().unwrap().unwrap();
    assert!(first.contains(&format!("{day_hash} on eip155:1 mined")), "{first}");
    std::thread::sleep(Duration::from_millis(2500));
    assert!(!chain.lock().unwrap().mined.contains_key(&week_hash), "week sent at 6.5 gwei");
    chain.lock().unwrap().next_base_fee = 3 * GWEI;
    let rest: Vec<String> = lines.map(Result::unwrap).collect();
    assert!(rest.iter().any(|l| l.contains(&format!("{week_hash} on eip155:1 mined"))), "{rest:?}");
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(s) = watch.try_wait().unwrap() {
            break s;
        }
        assert!(Instant::now() < deadline, "watch never finished");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success());
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut watch.stderr.take().unwrap(), &mut stderr).unwrap();
    assert!(stderr.contains("nothing left waiting"), "{stderr}");

    // All three mined, in nonce order; the queue keeps the finished ones for a while.
    let state = chain.lock().unwrap();
    assert_eq!(state.used[&from], 3);
    assert_eq!(state.sent.len(), 3, "each sent once: {:?}", state.sent);
    assert!(state.pool_is_empty());
    drop(state);
    let queued = env.queue();
    assert!(queued.iter().all(|q| q["state"] == "mined"), "{queued:?}");
    assert_eq!(env.seed_reads(), reads_before + 3, "broadcasting read no seed");
}

#[test]
fn a_queued_transaction_whose_nonce_is_used_elsewhere_is_settled_as_replaced() {
    let (url, chain) = market();
    let env = Env::new(&url);
    ok(&env.run(&["create", "--name", "w"]));
    let from: Address = ok(&env.run(&["address", "--name", "w"])).parse().unwrap();
    let hash = ok(&env.send(&["--cheapest", "day"]));
    chain.lock().unwrap().use_nonce_elsewhere(from);
    let out = env.run(&["queue", "--watch", "--interval", "1", "--rpc", &env.rpc]);
    let stdout = ok(&out);
    assert!(stdout.contains(&format!("{hash} on eip155:1 will never be mined")), "{stdout}");
    assert_eq!(env.queue()[0]["state"], "replaced");
    assert!(chain.lock().unwrap().mined.is_empty());
}

#[test]
fn queued_transactions_can_be_dropped_and_gas_already_low_sends_at_once() {
    let (url, chain) = market();
    // A node that refuses a transaction it cannot mine yet: the early
    // broadcast fails, and nothing holds the nonce.
    chain.lock().unwrap().refuse_below_base_fee = true;
    let env = Env::new(&url);
    ok(&env.run(&["create", "--name", "w"]));
    let out = env.send(&["--cheapest", "week"]);
    let hash = ok(&out);
    assert!(err(&out).contains(&format!("could not broadcast {hash}")), "{}", err(&out));
    assert!(err(&out).contains("rebroadcasts it hourly"), "{}", err(&out));
    let out = env.run(&["queue", "--drop", &hash[..10]]);
    ok(&out);
    assert!(err(&out).contains(&format!("dropped {hash}")), "{}", err(&out));
    assert!(!err(&out).contains("may still be mined"), "never accepted: {}", err(&out));
    assert!(env.queue().is_empty());
    assert_eq!(ok(&env.run(&["queue"])), "The gas queue is empty.");
    let out = env.run(&["queue", "--drop", "0xdead"]);
    assert!(!out.status.success() && err(&out).contains("no queued transaction"));

    // Gas at the week's low already: queued and broadcast in the same command,
    // reusing the dropped transaction's nonce.
    chain.lock().unwrap().next_base_fee = 2 * GWEI;
    let out = env.send(&["--cheapest", "week"]);
    let hash = ok(&out);
    assert!(err(&out).contains(&format!("broadcast {hash}")), "{}", err(&out));
    assert!(!err(&out).contains("queue --watch"), "{}", err(&out));
    assert!(!err(&out).contains("early"), "{}", err(&out));
    let state = chain.lock().unwrap();
    assert_eq!(state.sent.len(), 1);
    assert_eq!(decode(&state.sent[0]).nonce(), 0);
}

#[test]
fn a_chain_without_a_base_fee_refuses_before_signing() {
    let (url, chain) = chain::start(0, vec![(0, LATEST, 0)]);
    let env = Env::new(&url);
    ok(&env.run(&["create", "--name", "w"]));
    let reads = env.seed_reads();
    let out = env.send(&["--cheapest", "day"]);
    assert!(!out.status.success());
    assert!(err(&out).contains("no EIP-1559 base fee"), "{}", err(&out));
    assert_eq!(env.seed_reads(), reads);
    assert!(env.queue().is_empty());
    assert!(chain.lock().unwrap().sent.is_empty());
}

#[test]
fn a_transaction_a_node_refused_early_is_broadcast_once_gas_is_low() {
    let (url, chain) = market();
    chain.lock().unwrap().refuse_below_base_fee = true;
    let env = Env::new(&url);
    ok(&env.run(&["create", "--name", "w"]));
    let hash = ok(&env.send(&["--cheapest", "day"]));
    assert!(chain.lock().unwrap().sent.is_empty());
    assert_eq!(env.queue()[0]["broadcasts"], 0);
    chain.lock().unwrap().next_base_fee = 6 * GWEI;
    let out = env.run(&["queue", "--watch", "--interval", "1", "--rpc", &env.rpc]);
    let stdout = ok(&out);
    assert!(stdout.contains(&format!("broadcast {hash}")), "{stdout}");
    assert!(stdout.contains(&format!("{hash} on eip155:1 mined")), "{stdout}");
}

/// An early broadcast a node accepted is not repeated within the hour; one
/// the node then forgot is sent again once the price allows.
#[test]
fn an_early_broadcast_is_repeated_when_the_price_comes_down() {
    let (url, chain) = market();
    let env = Env::new(&url);
    ok(&env.run(&["create", "--name", "w"]));
    let hash = ok(&env.send(&["--cheapest", "day"]));
    // Within the hour, at 20 gwei: nothing to do.
    let mut watch = env
        .cmd(&["queue", "--watch", "--interval", "1", "--rpc", &env.rpc])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(chain.lock().unwrap().sent.len(), 1, "rebroadcast within the hour");
    // The node's pool filled and it dropped the transaction; then gas falls.
    {
        let mut c = chain.lock().unwrap();
        c.forget_pool();
        c.next_base_fee = 6 * GWEI;
    }
    let mut lines = BufReader::new(watch.stdout.take().unwrap()).lines();
    let line = lines.next().unwrap().unwrap();
    assert!(line.contains(&format!("rebroadcast {hash}")), "{line}");
    assert!(!line.contains("early"), "{line}");
    let line = lines.next().unwrap().unwrap();
    assert!(line.contains(&format!("{hash} on eip155:1 mined")), "{line}");
    assert!(watch.wait().unwrap().success());
}

/// Stop waiting: `queue --send-now` signs the queued transaction again at
/// today's fees, the node replaces the one it held, and it is mined.
#[test]
fn a_queued_transaction_can_be_sent_now_at_todays_price() {
    let (url, chain) = market();
    let env = Env::new(&url);
    ok(&env.run(&["create", "--name", "w"]));
    let held = ok(&env.send(&["--cheapest", "week"]));
    let reads = env.seed_reads();
    let out = env.run(&["queue", "--send-now", &held[..12], "--rpc", &env.rpc]);
    let now = ok(&out);
    assert_ne!(now, held);
    let note = err(&out);
    // 21000 gas with 20% headroom at 20 gwei + 1 gwei tip; ETH at $3000.
    assert!(note.contains("likely 0.0005292 ETH ($1.59)"), "{note}");
    assert!(note.contains(&format!("The dapp was given {held}")), "{note}");
    assert!(note.contains(&format!("sent {held} now as {now}")), "{note}");
    assert_eq!(env.seed_reads(), reads + 1);

    let c = chain.lock().unwrap();
    assert!(c.mined.contains_key(&now), "mined at today's price");
    assert!(!c.mined.contains_key(&held));
    let tx = decode(c.sent.last().unwrap());
    assert_eq!(tx.nonce(), 0, "the same nonce: it replaces the held one");
    assert_eq!(tx.max_priority_fee_per_gas(), Some(GWEI));
    assert_eq!(tx.max_fee_per_gas(), 2 * 20 * GWEI + GWEI);
    drop(c);
    let queued = env.queue();
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0]["hash"], now.as_str());
    assert_eq!(queued[0]["state"], "sent");
    let out = env.run(&["queue", "--watch", "--interval", "1", "--rpc", &env.rpc]);
    assert!(ok(&out).contains(&format!("{now} on eip155:1 mined")));

    // Nothing left to send now.
    let out = env.run(&["queue", "--send-now", &held[..12], "--rpc", &env.rpc]);
    assert!(!out.status.success() && err(&out).contains("no queued transaction"), "{}", err(&out));
}
