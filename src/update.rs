//! Startup check for a newer build on the repository's `main`.
//!
//! The build records its commit (`build.rs`); the check asks GitHub how far
//! `main` has moved past it and offers the `cargo install` command that
//! updates both programs, with the new commits as the changelog. It runs
//! only where someone can answer (a terminal), asks once per new version,
//! and never stops the program it runs in when anything about it fails.

use std::{
    io::{BufRead, IsTerminal, Write},
    path::Path,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use serde_json::Value;

pub const REPOSITORY: &str = "https://github.com/chris13524/opwallet";
const API: &str = "https://api.github.com/repos/chris13524/opwallet";
/// Commit this build came from, when built from a git checkout. Only a
/// fallback: a build cargo reused from an earlier install keeps the commit
/// its build script saw then (see [`installed_commit`]).
pub const BUILT_COMMIT: Option<&str> = option_env!("OPWALLET_GIT_COMMIT");
/// Changelog lines shown before "and N more".
const CHANGELOG_LINES: usize = 20;
const DECLINED_FILE: &str = "update-declined";

/// The command that installs the latest `main`, both programs.
pub fn install_command() -> String {
    format!("cargo install --locked --force --git {REPOSITORY}")
}

/// Whether two commit hashes (either possibly abbreviated) name the same commit.
pub fn same_commit(a: &str, b: &str) -> bool {
    let n = a.len().min(b.len());
    n >= 7 && a[..n].eq_ignore_ascii_case(&b[..n])
}

#[derive(Debug, PartialEq, Eq)]
pub struct Update {
    /// The commit `main` is at.
    pub latest: String,
    /// Commits since this build, oldest first: (short hash, subject).
    pub commits: Vec<(String, String)>,
    pub total: usize,
}

/// Read GitHub's compare answer for `built...main`. `None` unless `main`
/// is strictly ahead: a build of an unpushed or newer commit is not behind.
pub fn parse_compare(v: &Value) -> Option<Update> {
    if v["status"] != "ahead" {
        return None;
    }
    let total = v["ahead_by"].as_u64()? as usize;
    let commits: Vec<(String, String)> = v["commits"]
        .as_array()?
        .iter()
        .filter_map(|c| {
            let sha = c["sha"].as_str()?;
            let subject = c["commit"]["message"].as_str()?.lines().next()?.trim().to_string();
            Some((sha.chars().take(7).collect(), subject))
        })
        .collect();
    let latest = v["commits"].as_array()?.last()?["sha"].as_str()?.to_string();
    (total > 0).then_some(Update { latest, commits, total })
}

/// Ask `api` (GitHub's repository API) what `main` has past `built`.
pub fn check(api: &str, built: &str) -> Result<Option<Update>> {
    let agent: ureq::Agent =
        ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(4))).build().into();
    let url = format!("{}/compare/{built}...main", api.trim_end_matches('/'));
    let mut response = match agent
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .header("User-Agent", "opwallet-update-check")
        .call()
    {
        Ok(r) => r,
        // A commit GitHub has never seen: a local build. Nothing to say.
        Err(ureq::Error::StatusCode(404)) => return Ok(None),
        Err(e) => return Err(e).context("could not reach GitHub"),
    };
    let v: Value = response.body_mut().read_json().context("GitHub answered with invalid JSON")?;
    Ok(parse_compare(&v))
}

/// The commit `cargo install` recorded for `program`, when the running
/// binary is one it installed: cargo keeps `.crates2.json` in the install
/// root, beside the `bin` directory it installs into (`$CARGO_HOME`, or
/// `--root` / `install.root`). That record is what `cargo install` itself
/// compares against, so asking about it never offers an update cargo would
/// refuse as already installed.
pub fn installed_commit(program: &str) -> Option<String> {
    let exe = std::env::current_exe().ok()?.canonicalize().ok()?;
    let bin = exe.parent()?;
    if bin.file_name()? != "bin" {
        return None;
    }
    let record = std::fs::read_to_string(bin.parent()?.join(".crates2.json")).ok()?;
    commit_in_record(&serde_json::from_str(&record).ok()?, program)
}

/// Find `program` installed from this repository in a `.crates2.json`.
pub fn commit_in_record(record: &Value, program: &str) -> Option<String> {
    let source = format!("(git+{REPOSITORY}");
    record["installs"].as_object()?.iter().find_map(|(id, install)| {
        let bins = install["bins"].as_array()?;
        if !id.contains(&source) || !bins.iter().any(|b| b == program) {
            return None;
        }
        let rev = id.rsplit_once('#')?.1.trim_end_matches(')');
        (rev.len() >= 7 && rev.bytes().all(|b| b.is_ascii_hexdigit())).then(|| rev.to_string())
    })
}

/// What the prompt shows: the changelog and the command.
pub fn describe(program: &str, update: &Update) -> String {
    let mut out = format!(
        "A newer {program} is available ({} new commit{} on main):\n",
        update.total,
        if update.total == 1 { "" } else { "s" }
    );
    // Newest first, like a changelog.
    for (sha, subject) in update.commits.iter().rev().take(CHANGELOG_LINES) {
        out.push_str(&format!("  {sha} {subject}\n"));
    }
    let shown = update.commits.len().min(CHANGELOG_LINES);
    if update.total > shown {
        out.push_str(&format!("  ... and {} more\n", update.total - shown));
    }
    out.push_str(&format!("Update with:\n  {}\n", install_command()));
    out
}

/// Run the startup check for `program` and offer the update. Environment
/// (`{prefix}_`): `NO_UPDATE_CHECK` turns it off; `UPDATE_URL` points it at
/// another API (tests), which also runs it without a terminal.
pub fn on_startup(program: &str, prefix: &str, state_dir: &Path) {
    let set = |name: &str| std::env::var_os(format!("{prefix}_{name}")).filter(|v| !v.is_empty());
    if set("NO_UPDATE_CHECK").is_some() {
        return;
    }
    let api = set("UPDATE_URL").map(|v| v.to_string_lossy().into_owned());
    let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    if api.is_none() && !interactive {
        return;
    }
    let installed = installed_commit(program);
    // cargo recorded one commit but the binary was built from another: it
    // reused an earlier build (a shared target directory, a compiler cache).
    // Updating the usual way would install the same stale build again.
    let stale = match (&installed, BUILT_COMMIT) {
        (Some(i), Some(b)) if !same_commit(i, b) => Some((i.clone(), b.to_string())),
        _ => None,
    };
    let (offer, latest) = if let Some((recorded, built)) = &stale {
        let short = |c: &str| c.chars().take(7).collect::<String>();
        (
            format!(
                "This {program} was built from {}, although cargo recorded installing {}: \
                 cargo reused an earlier build.\nReinstall with a clean build:\n  {}\n",
                short(built),
                short(recorded),
                install_command()
            ),
            format!("stale:{recorded}"),
        )
    } else {
        let Some(built) = installed.or(BUILT_COMMIT.map(str::to_string)) else {
            return;
        };
        match check(api.as_deref().unwrap_or(API), &built) {
            Ok(Some(u)) => (describe(program, &u), u.latest),
            Ok(None) => return,
            Err(e) => {
                eprintln!("note: update check skipped: {e:#}");
                return;
            }
        }
    };
    let declined = state_dir.join(DECLINED_FILE);
    if std::fs::read_to_string(&declined).is_ok_and(|s| s.trim() == latest) {
        return;
    }
    eprint!("{offer}Run it now? [y/N] ");
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    let _ = std::io::stdin().lock().read_line(&mut answer);
    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        eprintln!("Not asking again until there is a newer version.\n");
        if std::fs::create_dir_all(state_dir).is_ok() {
            let _ = std::fs::write(&declined, &latest);
        }
        return;
    }
    let exe = std::env::current_exe().ok();
    let stamp = |exe: &Option<std::path::PathBuf>| {
        exe.as_ref().and_then(|e| std::fs::metadata(e).and_then(|m| m.modified()).ok())
    };
    let before = stamp(&exe);
    match install() {
        Ok(()) if before.is_some() && stamp(&exe) == before => {
            let at = exe.as_ref().map(|e| e.display().to_string()).unwrap_or_default();
            eprintln!(
                "cargo finished, but the {program} you are running ({at}) was not replaced: \
                 cargo installs somewhere else. Remove this copy, or put cargo's bin \
                 directory first in PATH (`which -a {program}` lists them).\n"
            );
        }
        Ok(()) => {
            eprintln!("Updated. Run {program} again to use the new version.");
            std::process::exit(0);
        }
        Err(e) => eprintln!("update failed: {e:#}; continuing with this version\n"),
    }
}

/// Install the latest `main`. `--force` because cargo otherwise skips a
/// commit it believes is installed. Before that, [`forget_cached_build`].
fn install() -> Result<()> {
    forget_cached_build();
    let status = std::process::Command::new("cargo")
        .args(["install", "--locked", "--force", "--git", REPOSITORY])
        .status()
        .context("could not run cargo")?;
    if !status.success() {
        bail!("cargo install exited with {status}");
    }
    Ok(())
}

/// cargo builds a `cargo install --git` package as a workspace member,
/// keyed by its path relative to the checkout, which is the same at every
/// commit. With a shared `build.build-dir` (or target dir) it then calls
/// the previous build fresh and reinstalls it under the new commit's record
/// (rust-lang/cargo#13259, open). Removing just this package's entries makes
/// cargo compile it again while every dependency stays cached. Best effort:
/// nothing here stops the install.
fn forget_cached_build() {
    let Some(build_dir) = configured_build_dir() else { return };
    let release = build_dir.join("release");
    // The build-dir layout files units under build/<package>/<hash>; the
    // older one keeps fingerprints in .fingerprint/<package>-<hash>.
    let _ = std::fs::remove_dir_all(release.join("build/opwallet"));
    if let Ok(entries) = std::fs::read_dir(release.join(".fingerprint")) {
        for e in entries.flatten() {
            if e.file_name().to_string_lossy().starts_with("opwallet-") {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
}

/// The build directory cargo would use, when it is configured apart from
/// the target directory (`build.build-dir`); asked of cargo itself, on an
/// empty package, so every config file and environment variable counts.
fn configured_build_dir() -> Option<std::path::PathBuf> {
    let probe = std::env::temp_dir().join(format!("opwallet-probe-{}", std::process::id()));
    let ask = || -> Option<std::path::PathBuf> {
        std::fs::create_dir_all(probe.join("src")).ok()?;
        std::fs::write(
            probe.join("Cargo.toml"),
            "[package]\nname = \"opwallet-probe\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
        )
        .ok()?;
        std::fs::write(probe.join("src/lib.rs"), "").ok()?;
        let out = std::process::Command::new("cargo")
            .args(["metadata", "--format-version", "1", "--no-deps", "--offline"])
            .arg("--manifest-path")
            .arg(probe.join("Cargo.toml"))
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        let v: Value = serde_json::from_slice(&out.stdout).ok()?;
        let build = v["build_directory"].as_str()?;
        (Some(build) != v["target_directory"].as_str()).then(|| build.into())
    };
    let found = ask();
    let _ = std::fs::remove_dir_all(&probe);
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn commit(sha: &str, message: &str) -> Value {
        json!({ "sha": sha, "commit": { "message": message } })
    }

    #[test]
    fn finds_this_repository_in_cargos_install_record() {
        let record = json!({ "installs": {
            "other 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)": { "bins": ["opwallet"] },
            "fork 0.1.0 (git+https://github.com/someone/opwallet#1111111)": { "bins": ["opwallet"] },
            format!("opwallet 0.1.0 (git+{REPOSITORY}#c87a278a03ab26609636c4bf037dbf87c43f5c6d)"):
                { "bins": ["opwallet", "wcapp"] },
        }});
        let want = Some("c87a278a03ab26609636c4bf037dbf87c43f5c6d".to_string());
        assert_eq!(commit_in_record(&record, "opwallet"), want);
        assert_eq!(commit_in_record(&record, "wcapp"), want);
        assert_eq!(commit_in_record(&record, "cargo-upgrade"), None);
        // Installed from a checkout: no commit recorded.
        let local = json!({ "installs": { "opwallet 0.1.0 (path+file:///src/opwallet)": { "bins": ["opwallet"] } } });
        assert_eq!(commit_in_record(&local, "opwallet"), None);
    }

    #[test]
    fn only_a_main_strictly_ahead_is_an_update() {
        let commits = json!([
            commit(&"a".repeat(40), "Older change\n\nBody text"),
            commit(&"b".repeat(40), "Newest change"),
        ]);
        let ahead = json!({ "status": "ahead", "ahead_by": 2, "commits": commits });
        let u = parse_compare(&ahead).unwrap();
        assert_eq!(u.latest, "b".repeat(40));
        assert_eq!(u.commits[0], ("aaaaaaa".into(), "Older change".into()));
        for status in ["identical", "behind", "diverged"] {
            let v = json!({ "status": status, "ahead_by": 2, "commits": commits });
            assert_eq!(parse_compare(&v), None, "{status}");
        }
        assert_eq!(parse_compare(&json!({ "message": "Not Found" })), None);
    }

    #[test]
    fn changelog_is_newest_first_and_capped() {
        let commits: Vec<(String, String)> =
            (0..25).map(|i| (format!("{i:07}"), format!("change {i}"))).collect();
        let u = Update { latest: "x".into(), commits, total: 30 };
        let text = describe("opwallet", &u);
        assert!(text.starts_with("A newer opwallet is available (30 new commits on main)"));
        let first = text.find("change 24").unwrap();
        assert!(first < text.find("change 23").unwrap());
        assert!(!text.contains("change 4\n"), "capped at {CHANGELOG_LINES}: {text}");
        assert!(text.contains("... and 10 more"));
        assert!(text.contains(&install_command()));
        assert!(install_command().contains("--git https://github.com/"));
    }
}
