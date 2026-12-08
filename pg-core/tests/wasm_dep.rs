//! Pins that `pg-wasm` depends on `pg-core` by path alone, with no `version`.
//!
//! Cargo checks the `version` of a path dependency against the local copy.
//! `pg-wasm` is on the root manifest's `exclude` list, so release-plz, which
//! rewrites that requirement in every workspace member when it bumps
//! `pg-core`, never touches this one. The requirement read `"0.6.0"`, which
//! every 0.6.x satisfied and 0.7.0 does not: the release that bumps `pg-core`
//! to 0.7.0 would have left `pg-wasm` unresolvable. The browser tests are not
//! a required check, so the release pull request could still merge, and
//! `publish-wasm` would then fail after crates.io and NuGet had published that
//! version.
//!
//! `pg-wasm` is not on crates.io. It ships to npm at `pg-core`'s version, built
//! from the same commit, so the requirement had nothing to say that the path
//! does not. Its `[dev-dependencies]` entry never carried one.
//!
//! Read as text, not parsed TOML, for the reason given in `release_config.rs`.

use std::fs;
use std::path::PathBuf;

fn pg_wasm_manifest() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("pg-wasm")
        .join("Cargo.toml");
    fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
        .replace("\r\n", "\n")
}

#[test]
fn pg_wasm_depends_on_pg_core_by_path_alone() {
    let manifest = pg_wasm_manifest();
    let dependencies: Vec<&str> = manifest
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("pg-core") && line.contains('='))
        .collect();

    assert!(
        !dependencies.is_empty(),
        "pg-wasm/Cargo.toml no longer depends on pg-core"
    );

    for dependency in dependencies {
        assert!(
            dependency.contains(r#"path = "../pg-core""#),
            "pg-wasm's pg-core dependency is no longer the path copy: `{dependency}`. \
             @e4a/pg-wasm is published at pg-core's version on the premise that it is built \
             from the same commit"
        );
        assert!(
            !dependency.contains("version"),
            "pg-wasm's pg-core dependency carries a `version` requirement: `{dependency}`. \
             Cargo checks it against the path copy and release-plz does not rewrite it, \
             because pg-wasm is outside the workspace, so the first pg-core release outside \
             that range stops pg-wasm from resolving. Remove the `version` key"
        );
    }
}
