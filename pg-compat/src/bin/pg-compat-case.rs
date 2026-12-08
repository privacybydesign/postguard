//! Opens one case of the sample set with one published `pg-core`.
//!
//! ```text
//! pg-compat-case <artifacts-dir> <pg-core-version> <case-name>
//! ```
//!
//! For a case the reader must open, it prints one line per failure and exits
//! 1, or exits 0 when the case opens. For a case the reader must refuse (one in
//! a container format the reader predates, or one the manifest says a reader
//! of its format must refuse), it prints one `refused cleanly` line per
//! recipient and exits 0 when every recipient was refused the way
//! [`pg_compat::Expectation`] requires, or prints the failures and exits 1. The
//! gate (`tests/wire_compat.rs`) runs one of these per case so that a reader
//! that aborts on a shifted header only loses its own case, and so that the
//! abort is told apart from a clean refusal.

use std::path::PathBuf;
use std::process::ExitCode;

use pg_compat::{expectation, read_manifest, reader, Expectation};

const USAGE: &str = "usage: pg-compat-case <artifacts-dir> <pg-core-version> <case-name>";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, version, case_name] = args.as_slice() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let dir = PathBuf::from(dir);

    let Some(reader) = reader(version) else {
        eprintln!("no reader configured for pg-core {version}");
        return ExitCode::from(2);
    };

    let manifest = read_manifest(&dir);

    let Some(case) = manifest.cases.iter().find(|c| &c.name == case_name) else {
        eprintln!("the sample set has no case named {case_name}");
        return ExitCode::from(2);
    };

    let failures = match expectation(reader.wire_versions, case) {
        Expectation::Open => (reader.verify_case)(&dir, &manifest, case),
        want => {
            let mut failures = Vec::new();
            for verdict in (reader.verify_refusal)(&dir, &manifest, case, &want) {
                match verdict {
                    Ok(confirmed) => println!("{confirmed}"),
                    Err(failure) => failures.push(failure),
                }
            }
            failures
        }
    };

    for failure in &failures {
        println!("{failure}");
    }

    if failures.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
