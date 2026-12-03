//! What gas costs in dollars: the ETH/USD price from Chainlink's feed on
//! Ethereum mainnet, read with `eth_call` through the RPC opwallet already
//! uses, so no price service is involved.

use alloy_primitives::hex;
use anyhow::{Context, Result, bail};
use serde_json::json;

use super::eth::RpcClient;

/// Chainlink's ETH / USD price feed (proxy) on Ethereum mainnet.
pub const ETH_USD_FEED: &str = "0x5f4eC3Df9cbd43714FE2740f5E3616155c5b8419";
/// `latestRoundData()`.
pub const LATEST_ROUND_DATA: &str = "0xfeaf968c";
/// The feed updates at least hourly; older than this is not a price.
const MAX_AGE_SECS: u64 = 86_400;

/// Mainnets whose gas is paid in ETH. Testnets and other gas tokens get no
/// dollar figure rather than a wrong one.
pub fn pays_in_eth(chain: u64) -> bool {
    matches!(chain, 1 | 10 | 130 | 324 | 8453 | 42161 | 42170 | 59144 | 81457 | 534352)
}

/// USD per ETH.
pub fn eth_usd(rpc: &RpcClient) -> Result<f64> {
    let v = rpc.call(
        1,
        "eth_call",
        json!([{ "to": ETH_USD_FEED, "data": LATEST_ROUND_DATA }, "latest"]),
    )?;
    let raw = hex::decode(v.as_str().context("eth_call returned no data")?)
        .context("eth_call returned bad hex")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    parse_round(&raw, now)
}

/// Read `(roundId, answer, startedAt, updatedAt, answeredInRound)`: the
/// answer has 8 decimals.
pub fn parse_round(raw: &[u8], now: u64) -> Result<f64> {
    if raw.len() < 5 * 32 {
        bail!("the price feed answered {} bytes", raw.len());
    }
    let word = |i: usize| &raw[i * 32..(i + 1) * 32];
    let small = |w: &[u8]| -> Option<u128> {
        w[..16].iter().all(|b| *b == 0).then(|| u128::from_be_bytes(w[16..].try_into().unwrap()))
    };
    let answer = small(word(1)).filter(|a| *a > 0).context("the price feed gave no price")?;
    let updated = small(word(3)).unwrap_or(0) as u64;
    if now.saturating_sub(updated) > MAX_AGE_SECS {
        bail!("the price feed was last updated {}s ago", now.saturating_sub(updated));
    }
    Ok(answer as f64 / 1e8)
}

/// Dollars, to the cent, with small amounts shown as such.
pub fn format_usd(usd: f64) -> String {
    if usd > 0.0 && usd < 0.01 { "<$0.01".to_string() } else { format!("${usd:.2}") }
}

/// What `gas` units at `per_gas` wei cost, briefly: dollars when known,
/// otherwise ETH.
pub fn cost_short(gas: u64, per_gas: u128, usd: Option<f64>) -> String {
    let eth = gas as f64 * per_gas as f64 / 1e18;
    match usd {
        Some(price) => format_usd(eth * price),
        None => format!("{} ETH", format!("{eth:.6}").trim_end_matches('0').trim_end_matches('.')),
    }
}

/// What `gas` units at `per_gas` wei cost: ETH, and dollars when known.
pub fn cost(gas: u64, per_gas: u128, usd: Option<f64>) -> String {
    let eth = gas as f64 * per_gas as f64 / 1e18;
    let eth_text = format!("{eth:.8}");
    let eth_text = eth_text.trim_end_matches('0').trim_end_matches('.');
    match usd {
        Some(price) => format!("{eth_text} ETH ({})", format_usd(eth * price)),
        None => format!("{eth_text} ETH"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round(answer: u128, updated: u64) -> Vec<u8> {
        let mut raw = vec![0u8; 5 * 32];
        raw[32 + 16..64].copy_from_slice(&answer.to_be_bytes());
        raw[96 + 24..128].copy_from_slice(&updated.to_be_bytes());
        raw
    }

    #[test]
    fn reads_a_fresh_price_and_refuses_a_stale_or_bad_one() {
        assert_eq!(parse_round(&round(301_234_000_000, 1000), 1500).unwrap(), 3012.34);
        assert!(parse_round(&round(300_000_000_000, 1000), 1000 + 86_401).is_err());
        assert!(parse_round(&round(0, 1000), 1000).is_err());
        let mut negative = round(1, 1000);
        negative[32] = 0xff;
        assert!(parse_round(&negative, 1000).is_err());
        assert!(parse_round(&[0; 64], 0).is_err());
    }

    #[test]
    fn prices_gas() {
        assert_eq!(cost(21_000, 7_000_000_000, Some(3000.0)), "0.000147 ETH ($0.44)");
        assert_eq!(cost(21_000, 7_000_000_000, None), "0.000147 ETH");
        assert_eq!(cost(21_000, 0, None), "0 ETH");
    }

    #[test]
    fn formats_dollars() {
        assert_eq!(format_usd(1.266), "$1.27");
        assert_eq!(format_usd(0.004), "<$0.01");
        assert_eq!(format_usd(0.0), "$0.00");
    }
}
