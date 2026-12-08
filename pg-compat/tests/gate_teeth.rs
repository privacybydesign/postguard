//! Does the Rust half of the gate actually go red?
//!
//! `wire_compat.rs` only ever asserts that a good sample set opens, which is an
//! assertion a harness that has stopped reading also satisfies. This test hands
//! a published reader a copy of the set whose `manifest.json` promises the
//! *raw*, non-canonical sender value, and requires a failure naming the
//! mismatch.
//!
//! It is the counterpart of `pg-compat-js/test/gate-teeth.test.mjs`, and it
//! guards the newer of the two assertions: the JS half has compared the
//! recovered sender policy since #261, the Rust half only since #355.
//!
//! The refusal half (#341) gets the same treatment: a reader that predates
//! format 3 must refuse a format-3 case with *the* version error, so a case the
//! reader opens, and one it refuses with another error, each have to come back
//! as a failure. The third outcome, a reader that dies, cannot be provoked from
//! bytes the sealer did not sign, so `src/lib.rs`'s unit tests pin it with a
//! child that aborts.
//!
//! A reader that opens format 3 is held to the manifest's `refusal` instead,
//! and gets the same two teeth: a container it opens where the manifest says
//! refuse, and one it refuses with an error other than the one named.

use std::fs;
use std::path::{Path, PathBuf};

use pg_compat::{
    artifacts_dir, read_manifest, readers, run_case, run_refusal_case, Case, REFUSED_CLEANLY,
};

/// The per-case child. Cargo builds it before this test runs.
const CASE_RUNNER: &str = env!("CARGO_BIN_EXE_pg-compat-case");

/// The value `sample_set.rs` hands the sealer. `manifest.json` promises
/// `canonicalize` of it, so writing this back into the manifest is what a
/// sealer that stopped canonicalizing on its way to the wire would have
/// produced.
const RAW_SENDER: &str = " Sender@Sample.TEST ";

/// A throwaway copy of the sample set for `damage` to rewrite.
///
/// Under `CARGO_TARGET_TMPDIR` rather than a random temp directory, so a
/// failing run leaves the damaged copy where a reviewer can look at it and no
/// dev-dependency is needed for the naming.
fn with_damaged_set(name: &str, damage: impl FnOnce(&Path), body: impl FnOnce(&Path)) {
    let source = artifacts_dir();
    // Fail with read_manifest's "seal the sample set first" message rather than
    // an ENOENT from the copy loop below.
    read_manifest(&source);
    let source = fs::canonicalize(&source).unwrap_or_else(|e| panic!("{}: {e}", source.display()));

    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));

    for entry in fs::read_dir(&source).unwrap_or_else(|e| panic!("{}: {e}", source.display())) {
        let entry = entry.unwrap_or_else(|e| panic!("{}: {e}", source.display()));
        if entry.path().is_file() {
            let to = dir.join(entry.file_name());
            fs::copy(entry.path(), &to).unwrap_or_else(|e| panic!("{}: {e}", to.display()));
        }
    }

    damage(&dir);
    body(&dir);
}

/// Rewrite `manifest.json` in place.
fn edit_manifest(dir: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
    let path = dir.join("manifest.json");
    let raw = fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));

    edit(&mut manifest);

    fs::write(
        &path,
        serde_json::to_vec_pretty(&manifest).expect("serialize the manifest"),
    )
    .unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
}

/// The reader the teeth are checked with: the newest pin, so a failure here is
/// about the assertion rather than about an old release.
fn newest_reader() -> String {
    let readers = readers();
    let reader = readers.first().expect("no published readers configured");

    reader.version.to_string()
}

/// The newest pin that predates container format 3, for the teeth of the
/// version refusal: a reader that opens format 3 has no version to refuse here.
fn newest_reader_that_predates_format_3() -> String {
    readers()
        .into_iter()
        .find(|r| !r.wire_versions.contains(&3))
        .expect("no pinned reader predates format 3, so nothing tests the version refusal")
        .version
        .to_string()
}

/// The newest pin that opens container format 3, for the teeth of the
/// manifest's `refusal`.
fn newest_reader_that_opens_format_3() -> String {
    readers()
        .into_iter()
        .find(|r| r.wire_versions.contains(&3))
        .expect("no pinned reader opens format 3, so nothing tests the named refusal")
        .version
        .to_string()
}

/// Set the `refusal` the manifest names for one case.
fn set_refusal(dir: &Path, name: &str, refusal: Option<&str>) {
    edit_manifest(dir, |manifest| {
        let case = manifest["cases"]
            .as_array_mut()
            .expect("the manifest has no case list")
            .iter_mut()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("the manifest has no case named {name}"));
        case["refusal"] = match refusal {
            Some(refusal) => serde_json::Value::from(refusal),
            None => serde_json::Value::Null,
        };
    });
}

fn scratch() -> PathBuf {
    let scratch = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cases");
    fs::create_dir_all(&scratch).unwrap_or_else(|e| panic!("{}: {e}", scratch.display()));

    scratch
}

/// The assertion #355 added: a manifest promising the raw sender value must not
/// agree with the canonical policy the container carries.
#[test]
fn a_manifest_promising_the_raw_sender_value_is_reported() {
    let version = newest_reader();

    with_damaged_set(
        "raw-sender",
        |dir| {
            edit_manifest(dir, |manifest| {
                let attribute = &mut manifest["sender"]["public"]["con"][0]["v"];
                assert!(
                    attribute.is_string(),
                    "the manifest has no sender.public conjunction to rewrite",
                );
                *attribute = serde_json::Value::String(RAW_SENDER.to_string());
            });
        },
        |dir| {
            let failures = run_case(Path::new(CASE_RUNNER), dir, &scratch(), &version, "mem");

            assert!(
                !failures.is_empty(),
                "a manifest promising {RAW_SENDER:?} was reported as opening cleanly",
            );
            assert!(
                failures
                    .iter()
                    .all(|f| f.contains("public signing policy is")),
                "{failures:?}",
            );
            // One per recipient, each naming which one it was.
            assert!(
                failures.iter().any(|f| f.contains("mem/alice")),
                "{failures:?}"
            );
            assert!(
                failures.iter().any(|f| f.contains("mem/bob")),
                "{failures:?}"
            );
        },
    );
}

/// The private half is guarded by a separate statement in the sealer
/// (`with_priv_signing_key`), so it needs its own tooth.
#[test]
fn a_manifest_promising_the_wrong_private_sender_value_is_reported() {
    let version = newest_reader();

    with_damaged_set(
        "wrong-private-sender",
        |dir| {
            edit_manifest(dir, |manifest| {
                let con = manifest["sender"]["private"]["con"]
                    .as_array_mut()
                    .expect("the manifest has no sender.private conjunction to rewrite");
                let attribute = con
                    .iter_mut()
                    .find(|a| a["t"] == "pbdf.sidn-pbdf.mobilenumber.mobilenumber")
                    .expect("sender.private carries no mobile number");
                attribute["v"] = serde_json::Value::String("+31 (0)6 1234 5678".to_string());
            });
        },
        |dir| {
            let failures = run_case(
                Path::new(CASE_RUNNER),
                dir,
                &scratch(),
                &version,
                "mem-privsig",
            );

            assert!(
                !failures.is_empty(),
                "a manifest promising a non-canonical private value was reported as opening \
                 cleanly",
            );
            assert!(
                failures
                    .iter()
                    .all(|f| f.contains("private signing policy is")),
                "{failures:?}",
            );
        },
    );
}

/// The case named `name` in the (possibly damaged) set at `dir`.
fn case(dir: &Path, name: &str) -> Case {
    read_manifest(dir)
        .cases
        .into_iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("the sample set has no case named {name}"))
}

/// Set the `wireVersion` the manifest claims for one case.
fn relabel(dir: &Path, name: &str, wire_version: u16) {
    edit_manifest(dir, |manifest| {
        let case = manifest["cases"]
            .as_array_mut()
            .expect("the manifest has no case list")
            .iter_mut()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("the manifest has no case named {name}"));
        case["wireVersion"] = serde_json::Value::from(wire_version);
    });
}

/// A published reader that opens a case it was meant to refuse is a failure.
/// A format-2 container the manifest calls format 3 is the reachable version of
/// that: the reader opens it, which is right for the bytes and wrong for what
/// the gate was told, and the gate has to notice the difference.
#[test]
fn a_case_the_reader_opens_where_it_must_refuse_is_reported() {
    let version = newest_reader_that_predates_format_3();

    with_damaged_set(
        "opened-not-refused",
        |dir| relabel(dir, "mem", 3),
        |dir| {
            let failures = run_refusal_case(
                Path::new(CASE_RUNNER),
                dir,
                &scratch(),
                &version,
                &case(dir, "mem"),
            );

            assert_eq!(failures.len(), 2, "one per recipient: {failures:?}");
            assert!(
                failures
                    .iter()
                    .all(|f| f.contains("opened, where it must be refused")),
                "{failures:?}",
            );
        },
    );
}

/// The version error, not any error. A format-3 container whose prelude is
/// broken is refused too, with `NotPostGuard`, which is a reader stopping for a
/// reason the format did not give it.
#[test]
fn a_newer_format_refused_with_another_error_is_reported() {
    let version = newest_reader_that_predates_format_3();

    with_damaged_set(
        "refused-with-another-error",
        |dir| {
            let path = dir.join("format3-mem.bin");
            let mut bytes = fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            bytes[0] ^= 0xff;
            fs::write(&path, bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        },
        |dir| {
            let failures = run_refusal_case(
                Path::new(CASE_RUNNER),
                dir,
                &scratch(),
                &version,
                &case(dir, "format3-mem"),
            );

            assert_eq!(failures.len(), 2, "one per recipient: {failures:?}");
            assert!(
                failures.iter().all(|f| f.contains("with NotPostGuard")
                    && f.contains("IncorrectVersion { expected: 2, found: 3 }")),
                "{failures:?}",
            );
            assert!(
                failures.iter().all(|f| !f.contains(REFUSED_CLEANLY)),
                "{failures:?}"
            );
        },
    );
}

/// A version error has to be about the right versions. The bytes say format 3;
/// a manifest that says 4 must not be satisfied by a reader that found 3.
#[test]
fn a_version_error_about_another_version_is_reported() {
    let version = newest_reader_that_predates_format_3();

    with_damaged_set(
        "version-error-about-another-version",
        |dir| relabel(dir, "format3-stream", 4),
        |dir| {
            let failures = run_refusal_case(
                Path::new(CASE_RUNNER),
                dir,
                &scratch(),
                &version,
                &case(dir, "format3-stream"),
            );

            assert_eq!(failures.len(), 2, "one per recipient: {failures:?}");
            assert!(
                failures
                    .iter()
                    .all(|f| f.contains("found: 3") && f.contains("found: 4")),
                "{failures:?}",
            );
        },
    );
}

/// A reader that opens format 3 and lets through a container the manifest
/// says it must refuse is a failure. A well-formed format-3 container the
/// manifest marks as carrying a refusal is the reachable version of that: the
/// reader opens it, which is right for the bytes and wrong for what the gate
/// was told.
#[test]
fn a_format_3_case_the_reader_opens_where_the_manifest_says_refuse_is_reported() {
    let version = newest_reader_that_opens_format_3();

    with_damaged_set(
        "format-3-opened-not-refused",
        |dir| set_refusal(dir, "format3-mem", Some("UnknownCriticalExtension")),
        |dir| {
            let failures = run_refusal_case(
                Path::new(CASE_RUNNER),
                dir,
                &scratch(),
                &version,
                &case(dir, "format3-mem"),
            );

            assert_eq!(failures.len(), 2, "one per recipient: {failures:?}");
            assert!(
                failures.iter().all(|f| f
                    .contains("opened, where it must be refused (with UnknownCriticalExtension)")),
                "{failures:?}",
            );
        },
    );
}

/// The error the manifest names, not any error. The critical-extension
/// container is refused, and a manifest that names another variant must not be
/// satisfied by that.
#[test]
fn a_format_3_case_refused_with_another_error_than_the_manifest_names_is_reported() {
    let version = newest_reader_that_opens_format_3();

    with_damaged_set(
        "format-3-refused-with-another-error",
        |dir| {
            set_refusal(
                dir,
                "format3-stream-critical-extension",
                Some("SuiteNotSupported"),
            )
        },
        |dir| {
            let failures = run_refusal_case(
                Path::new(CASE_RUNNER),
                dir,
                &scratch(),
                &version,
                &case(dir, "format3-stream-critical-extension"),
            );

            assert_eq!(failures.len(), 2, "one per recipient: {failures:?}");
            assert!(
                failures
                    .iter()
                    .all(|f| f.contains("with UnknownCriticalExtension")
                        && f.contains("(with SuiteNotSupported)")),
                "{failures:?}",
            );
            assert!(
                failures.iter().all(|f| !f.contains(REFUSED_CLEANLY)),
                "{failures:?}"
            );
        },
    );
}

/// The opening half for format 3: a reader that opens it must not pass on a
/// container it cannot read. The critical-extension container with its
/// `refusal` removed from the manifest is one the reader is told to open and
/// does not.
#[test]
fn a_format_3_case_the_reader_cannot_open_is_reported() {
    let version = newest_reader_that_opens_format_3();

    with_damaged_set(
        "format-3-not-opened",
        |dir| set_refusal(dir, "format3-mem-critical-extension", None),
        |dir| {
            let failures = run_case(
                Path::new(CASE_RUNNER),
                dir,
                &scratch(),
                &version,
                "format3-mem-critical-extension",
            );

            assert_eq!(failures.len(), 2, "one per recipient: {failures:?}");
            assert!(
                failures
                    .iter()
                    .all(|f| f.contains("unknown critical header extension")),
                "{failures:?}",
            );
        },
    );
}
