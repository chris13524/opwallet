//! Block explorer links for transactions.

/// The explorer's page for transaction `hash` on `chain`, for chains whose
/// explorer is known. Etherscan-style explorers also show a transaction
/// still waiting in the mempool, and keep checking until one appears.
pub fn tx_url(chain: u64, hash: &str) -> Option<String> {
    let base = match chain {
        1 => "https://etherscan.io",
        10 => "https://optimistic.etherscan.io",
        56 => "https://bscscan.com",
        100 => "https://gnosisscan.io",
        130 => "https://uniscan.xyz",
        137 => "https://polygonscan.com",
        324 => "https://era.zksync.network",
        8453 => "https://basescan.org",
        17000 => "https://holesky.etherscan.io",
        42161 => "https://arbiscan.io",
        42170 => "https://nova.arbiscan.io",
        43114 => "https://snowtrace.io",
        59144 => "https://lineascan.build",
        81457 => "https://blastscan.io",
        84532 => "https://sepolia.basescan.org",
        534352 => "https://scrollscan.com",
        11155111 => "https://sepolia.etherscan.io",
        _ => return None,
    };
    Some(format!("{base}/tx/{hash}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_chains_link_and_unknown_ones_do_not() {
        assert_eq!(tx_url(1, "0xab").as_deref(), Some("https://etherscan.io/tx/0xab"));
        assert_eq!(tx_url(8453, "0xab").as_deref(), Some("https://basescan.org/tx/0xab"));
        assert_eq!(tx_url(999_999, "0xab"), None);
    }
}
