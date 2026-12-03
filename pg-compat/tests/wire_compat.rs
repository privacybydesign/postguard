//! The gate itself: HEAD-sealed bytes must open with every published
//! `pg-core` in the support window, and the containers in a format a published
//! reader predates must be refused by it cleanly.
//!
//! ```text
//! cargo run -p pg-core --features stream,test --example seal-samples -- target/wire-compat/artifacts
//! PG_COMPAT_ARTIFACTS=$PWD/target/wire-compat/artifacts \
//!   cargo test --manifest-path pg-compat/Cargo.toml --locked
//! ```
//!
//! The two questions are two tests in this one file on purpose. libtest runs
//! every test in a binary whatever the others did, while `cargo test` stops at
//! the first test *binary* that fails. Kept in one binary, a red opening run
//! cannot hide the refusal verdict, nor the other way round.

use std::fs;
use std::path::{Path, PathBuf};

use pg_compat::{
    artifacts_dir, expectation, read_manifest, readers, run_case, run_refusal_case, Expectation,
    Manifest,
};

/// The per-case child. Cargo builds it before this test runs.
const CASE_RUNNER: &str = env!("CARGO_BIN_EXE_pg-compat-case");

/// The sample set, with an absolute path for the children, which run elsewhere.
fn sample_set() -> (PathBuf, Manifest) {
    let dir = artifacts_dir();
    let manifest = read_manifest(&dir);
    let dir = fs::canonicalize(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));

    (dir, manifest)
}

/// Where the children run, so that a core dump from an aborting reader lands
/// under target/ rather than in the working tree.
fn scratch() -> PathBuf {
    let scratch = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cases");
    fs::create_dir_all(&scratch).unwrap_or_else(|e| panic!("{}: {e}", scratch.display()));

    scratch
}

#[test]
fn published_readers_open_the_head_sealed_sample_set() {
    let (dir, manifest) = sample_set();
    let scratch = scratch();

    let readers = readers();
    assert!(!readers.is_empty(), "no published readers configured");

    let runner = Path::new(CASE_RUNNER);
    let mut failures = Vec::new();
    for reader in &readers {
        let mut opened = 0;
        for case in &manifest.cases {
            if expectation(reader.wire_version, case) != Expectation::Open {
                continue;
            }
            failures.extend(run_case(runner, &dir, &scratch, reader.version, &case.name));
            opened += 1;
        }

        // A reader with nothing to open is a reader nothing tests: the set lost
        // the format it speaks, or the reader left the window.
        if opened == 0 {
            failures.push(format!(
                "pg-core {}: the sample set holds no case in format {}, the one this reader \
                 speaks, so it is not being tested",
                reader.version, reader.wire_version,
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "HEAD-sealed containers do not open with published pg-core:\n  {}\n\nA wire change that \
         old readers cannot follow is not additive: make it additive, or roll readers out before \
         writers.",
        failures.join("\n  "),
    );

    let versions: Vec<&str> = readers.iter().map(|r| r.version).collect();
    println!(
        "opened by published pg-core {}: every case in a format it speaks",
        versions.join(", "),
    );
}

/// #341: a published reader meeting a container format it predates must fail
/// with a version error, in its child process, and must not die on the bytes.
/// [`run_refusal_case`] is what keeps those apart; an assertion that the case
/// merely did not open would pass both.
#[test]
fn published_readers_refuse_newer_formats_cleanly() {
    let (dir, manifest) = sample_set();
    let scratch = scratch();

    let readers = readers();
    assert!(!readers.is_empty(), "no published readers configured");

    let runner = Path::new(CASE_RUNNER);
    let mut failures = Vec::new();
    let mut refused = Vec::new();
    for reader in &readers {
        let mut modes = Vec::new();
        for case in &manifest.cases {
            if expectation(reader.wire_version, case) == Expectation::Open {
                continue;
            }
            let case_failures = run_refusal_case(runner, &dir, &scratch, reader.version, case);
            if case_failures.is_empty() {
                refused.push(format!("pg-core {}: {}", reader.version, case.name));
            }
            failures.extend(case_failures);
            modes.push(case.mode.as_str());
        }

        // Without a newer-format case per mode, nothing here holds that
        // reader's version check to anything, and this test passes empty.
        for mode in ["memory", "stream"] {
            if !modes.contains(&mode) {
                failures.push(format!(
                    "pg-core {}: the sample set holds no {mode}-mode case in a format this reader \
                     predates, so nothing checks that it refuses one cleanly",
                    reader.version,
                ));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "published pg-core does not refuse a container format it predates cleanly:\n  {}\n\n\
         A published reader has to fail with a version error on a newer format. Aborting on \
         the bytes, or failing somewhere past the version field, means the format change \
         reaches installed readers as something other than \"too new\".",
        failures.join("\n  "),
    );

    println!("refused cleanly: {}", refused.join(", "));
}
