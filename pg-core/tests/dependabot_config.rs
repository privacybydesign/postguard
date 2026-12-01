//! Pins the shape of `.github/dependabot.yml` (#448, graduated from #254).
//!
//! Dependabot is hosted, so nothing in this tree runs it; the only backstop
//! against a well-meaning edit widening or dropping a rule is this test. It
//! took over from the test on `renovate.json` when the repository moved to the
//! privacybydesign organization, which runs Dependabot. What is pinned is the
//! rule this repo owns: the wire-compat gate's published readers, in
//! `pg-compat/Cargo.toml` and `pg-compat-js/package.json`, are not a bot's to
//! bump (`pg-compat/tests/support_window.rs`'s
//! `no_two_pinned_readers_share_a_minor_line` is the other side of that gate).
//!
//! The old test also asserted that no rule set `automerge: true`. Dependabot
//! has no such setting: it opens pull requests and the rulesets decide what
//! merges, so there is nothing left for that assertion to read.
//!
//! No YAML parser: `pg-core` has none among its dependencies and this is not a
//! reason to add one. The file is split on its `- package-ecosystem:` entries
//! and each entry is read as text, which is enough for "the entry for this
//! directory names that dependency under `ignore:`".
//!
//! ```text
//! cargo test --manifest-path pg-core/Cargo.toml --test dependabot_config
//! ```

use std::fs;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn config_path() -> PathBuf {
    repo_root().join(".github/dependabot.yml")
}

/// One `updates:` entry: its ecosystem, the directories it covers, the
/// dependency names it ignores and its commit-message prefix.
#[derive(Debug)]
struct Entry {
    ecosystem: String,
    directories: Vec<String>,
    ignored: Vec<String>,
    commit_prefix: Option<String>,
}

fn unquote(value: &str) -> String {
    value.trim().trim_matches(['"', '\'']).to_owned()
}

/// Every entry under `updates:`, comment lines dropped first so the header's
/// prose cannot be read as configuration.
fn entries() -> Vec<Entry> {
    let path = config_path();
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect();

    let mut entries: Vec<Entry> = Vec::new();
    for line in lines {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("- package-ecosystem:") {
            let ecosystem = rest.split('#').next().unwrap_or_default();
            entries.push(Entry {
                ecosystem: unquote(ecosystem),
                directories: Vec::new(),
                ignored: Vec::new(),
                commit_prefix: None,
            });
            continue;
        }
        let Some(entry) = entries.last_mut() else {
            continue;
        };
        // `commit-message: { prefix: "..." }` on one line, or `prefix:` on a
        // line of its own under a block-style `commit-message:`. No other key
        // in this file is spelled `prefix:` (`prefix-development:` is not).
        let prefix_value = trimmed
            .strip_prefix("commit-message:")
            .and_then(|rest| rest.split_once("prefix:"))
            .map(|(_, value)| value.trim().trim_end_matches('}'))
            .or_else(|| trimmed.strip_prefix("prefix:"));
        if let Some(value) = prefix_value {
            entry.commit_prefix = Some(unquote(value));
        } else if let Some(rest) = trimmed.strip_prefix("directory:") {
            entry.directories.push(unquote(rest));
        } else if let Some(rest) = trimmed.strip_prefix("directories:") {
            let list = rest.trim().trim_start_matches('[').trim_end_matches(']');
            entry.directories.extend(list.split(',').map(unquote));
        } else if let Some(rest) = trimmed.strip_prefix("- dependency-name:") {
            entry.ignored.push(unquote(rest));
        }
    }

    assert!(
        !entries.is_empty(),
        "{} has no `- package-ecosystem:` entry this test can read; either the file is empty or \
         its layout changed and this parser has to follow it",
        path.display()
    );
    entries
}

/// The single entry of `ecosystem` that covers `directory`.
fn entry_for(ecosystem: &str, directory: &str) -> Entry {
    let mut found: Vec<Entry> = entries()
        .into_iter()
        .filter(|e| e.ecosystem == ecosystem && e.directories.iter().any(|d| d == directory))
        .collect();
    assert_eq!(
        found.len(),
        1,
        "expected exactly one `{ecosystem}` entry covering `{directory}` in {}, found {}",
        config_path().display(),
        found.len()
    );
    found.remove(0)
}

/// `pg-compat`'s `=`-exact pins on published `pg-core` releases are the
/// wire-compat gate's readers, and a routine bump there would silently move
/// what HEAD is checked against.
#[test]
fn pg_compat_leaves_its_pg_core_pins_alone() {
    let entry = entry_for("cargo", "/pg-compat");

    for name in ["pg-core", "pg-core-*"] {
        assert!(
            entry.ignored.iter().any(|i| i == name),
            "the cargo entry for /pg-compat in {} no longer ignores `{name}` -- without it a \
             routine bump can move the wire-compat gate's published readers out from under \
             `no_two_pinned_readers_share_a_minor_line`",
            config_path().display(),
        );
    }
    assert_eq!(
        entry.directories,
        ["/pg-compat"],
        "the cargo entry that ignores pg-core covers more than /pg-compat, so the ignore now \
         reaches crates it was never meant for",
    );
}

/// The same rule for the JavaScript readers: `pg-compat-js/package.json` pins
/// published `@e4a/pg-wasm` and `@e4a/pg-js` releases under aliases.
#[test]
fn pg_compat_js_leaves_its_reader_pins_alone() {
    let entry = entry_for("npm", "/pg-compat-js");

    for name in ["@e4a/*", "pg-js-*", "pg-wasm-*"] {
        assert!(
            entry.ignored.iter().any(|i| i == name),
            "the npm entry for /pg-compat-js in {} no longer ignores `{name}` -- without it a \
             routine bump can move the published readers the JavaScript half of the wire-compat \
             gate opens HEAD's bytes with",
            config_path().display(),
        );
    }
}

/// rand majors are held on the workspace entry for as long as pg-core is on
/// rand 0.8, and no longer. pg-core hands the caller's RNG to the curve crates
/// (ibs, pg-curve, ff, group, elliptic-curve), which take rand_core 0.6 traits,
/// so a rand major cannot compile until they move (#469, #509). rand_chacha
/// majors are held with them: the sample sealer seeds a `ChaCha20Rng` through
/// rand 0.8's `SeedableRng`, and rand_chacha 0.3 is the last on rand_core 0.6
/// (#516). Once pg-core is off 0.8 the holds only block updates that would now
/// work, so this fails in that direction too, and the holds go in the same
/// change that ends their reason.
#[test]
fn rand_majors_are_held_exactly_while_pg_core_is_on_rand_0_8() {
    let manifest_path = repo_root().join("pg-core/Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", manifest_path.display()));
    let rand_lines: Vec<&str> = manifest
        .lines()
        .map(str::trim_start)
        .filter(|line| line.starts_with("rand =") || line.starts_with("rand="))
        .collect();
    assert!(
        !rand_lines.is_empty(),
        "{} declares no `rand` dependency this test can read; if pg-core dropped rand, drop the \
         hold in .github/dependabot.yml and this test with it",
        manifest_path.display(),
    );
    let on_rand_0_8 = rand_lines.iter().any(|line| line.contains("\"0.8"));

    for name in ["rand", "rand_chacha"] {
        let held = entry_for("cargo", "/").ignored.iter().any(|i| i == name);
        assert_eq!(
            held,
            on_rand_0_8,
            "pg-core is {}on rand 0.8 ({rand_lines:?}) but the cargo entry for / in {} {} \
             {name}: {}",
            if on_rand_0_8 { "" } else { "no longer " },
            config_path().display(),
            if held {
                "still ignores"
            } else {
                "does not ignore"
            },
            if on_rand_0_8 {
                "without the hold Dependabot opens majors on a newer rand_core, which cannot \
                 compile against the rand_core 0.6 that rand 0.8 and the curve crates use"
            } else {
                "the reason for the hold is gone, so remove the ignore and let the updates in"
            },
        );
    }
}

/// The `pr-title` check rejects a title that is not a Conventional Commit, a
/// Dependabot pull request's title is its commit message, and a squash merge
/// makes that title the commit subject on main. Left to itself, Dependabot
/// guesses the style from each directory's history: it guessed `chore(deps):`
/// for cargo, docker and actions and plain `Bump` for `/pg-dotnet`, so every
/// NuGet pull request arrived with `pr-title` red. An entry added later
/// without the prefix would repeat that.
#[test]
fn every_entry_sets_the_conventional_commit_prefix() {
    for entry in entries() {
        assert_eq!(
            entry.commit_prefix.as_deref(),
            Some("chore(deps)"),
            "the `{}` entry for {:?} in {} does not set `commit-message: {{ prefix: \"chore(deps)\" }}` \
             -- without it Dependabot guesses the title style from history, and a `Bump ...` title \
             fails the `pr-title` check",
            entry.ecosystem,
            entry.directories,
            config_path().display(),
        );
    }
}

/// A directory that does not exist is an entry that updates nothing, and
/// Dependabot reports that on a page nobody reads.
#[test]
fn every_directory_exists() {
    for entry in entries() {
        for directory in &entry.directories {
            // A trailing `/*` is Dependabot's glob for "each subdirectory".
            let literal = directory.trim_end_matches("/*").trim_start_matches('/');
            let path = repo_root().join(literal);
            assert!(
                path.is_dir(),
                "the `{}` entry in {} names `{directory}`, and {} is not a directory",
                entry.ecosystem,
                config_path().display(),
                path.display(),
            );
        }
    }
}
