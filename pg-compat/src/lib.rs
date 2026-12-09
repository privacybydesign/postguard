//! Reader half of the Rust wire-compat gate (issue #260, epic #247).
//!
//! `pg-core`'s `seal-samples` example seals a deterministic sample set with
//! HEAD; this crate opens that set with every **published** `pg-core` in the
//! support window (#252). A failure here means a wire change that looked
//! additive is not: ciphertexts produced after it ship would be unreadable by
//! SDKs already pinned in the field.
//!
//! The artifact layout is documented in `README.md` next to this file. It is
//! also what the Node half of the gate (#261) consumes, so treat the manifest
//! as a contract rather than an implementation detail.
//!
//! Each case is opened in its own process, by the `pg-compat-case` binary this
//! crate also builds. A published reader handed a shifted header does not
//! always return an error: it can read a garbage length prefix, attempt a
//! multi-gigabyte allocation and abort. In-process that takes every remaining
//! case with it, and an abort is not a panic so `catch_unwind` cannot hold it.
//!
//! The set also holds containers in a format the published readers predate
//! (format 3, #341). Those must be *refused*, with a version error, and the
//! child process is what lets the gate tell that apart from a reader that died
//! on the bytes: see [`Expectation`] and [`refusal_failures`].

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output};

use serde::Deserialize;
use serde_json::Value;

pub mod support_window;

/// Manifest schema this reader understands. A newer set is an error, not a
/// skip: silently reading nothing is the one failure mode a gate must not
/// have.
pub const SUPPORTED_SCHEMA_VERSION: u32 = 2;

/// What the child prints, once per recipient, when a reader refused a case the
/// way [`Expectation`] required. A refusal is a failure to open, so exit status
/// 0 on its own would also be what a child that never tried looks like; the
/// parent requires this line for every recipient as well.
pub const REFUSED_CLEANLY: &str = "refused cleanly";

/// Environment variable naming the directory holding the sample set.
pub const ARTIFACTS_ENV: &str = "PG_COMPAT_ARTIFACTS";

/// `manifest.json` — the index of the sample set.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    /// Layout version of the set (see [`SUPPORTED_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// File holding the PKG parameters with the verifying key.
    pub verifying_key: String,
    /// The policies every container in the set was signed under.
    pub sender: Sender,
    /// The sealed containers.
    pub cases: Vec<Case>,
}

/// The sender policies the manifest promises, in the canonical form the sealer
/// wrote them in.
///
/// Held as raw JSON rather than as a `Policy`: every pinned `pg-core` is a
/// distinct crate with a distinct `Policy` type, so naming one of them in the
/// shared manifest would tie it to a single reader. The comparison is
/// structural, through [`describe_policy`].
#[derive(Debug, Deserialize)]
pub struct Sender {
    /// The policy the *header* signature was made under, visible to anyone who
    /// has the bytes.
    pub public: Value,
    /// The policy the *payload* signature was made under in the `*-privsig`
    /// cases. Present for every set; only checked for a case whose
    /// `privateSigning` is true.
    pub private: Option<Value>,
}

/// One sealed container plus everything needed to open and check it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Case {
    /// Stable case name, used in failure messages.
    pub name: String,
    /// `"memory"` or `"stream"`.
    pub mode: String,
    /// The container format the bytes claim at the version field.
    pub wire_version: u16,
    /// File holding the sealed bytes.
    pub ciphertext: String,
    /// File holding the bytes a reader must recover.
    pub plaintext: String,
    /// Whether the payload carries a separate encrypted signing policy.
    pub private_signing: bool,
    /// Header extensions the container carries, by identifier. Format 3 only.
    pub extensions: Vec<u16>,
    /// The error, named as pg-core's `Error` variant, that a reader speaking
    /// `wire_version` must refuse the container with. `None` when it must open
    /// it.
    pub refusal: Option<String>,
    /// Every recipient the container was sealed for.
    pub recipients: Vec<Recipient>,
}

/// What one reader must do with one case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expectation {
    /// Open it for every recipient and recover what the manifest promises.
    Open,
    /// Refuse it with `IncorrectVersion { expected, found }`: the container is
    /// in a format the reader predates. Refusing is what the reader is for
    /// here; aborting on the bytes, or failing with another error, is a break.
    RefuseVersion {
        /// The version the reader's error names: the newest format it opens.
        expected: u16,
        /// The version the container claims.
        found: u16,
    },
    /// Refuse it with this `Error` variant: the reader speaks the format, and
    /// the manifest says why this container must not open.
    Refuse(String),
}

/// What a reader that opens the container formats in `wire_versions` must do
/// with `case`.
///
/// A case in one of those formats must open, or be refused with the error the
/// manifest names. A case in any other format must be refused with a version
/// error, and `expected` in that error is the newest format the reader opens:
/// that is what every release so far reports, the ones that open one format
/// and the ones that open two.
pub fn expectation(wire_versions: &[u16], case: &Case) -> Expectation {
    if !wire_versions.contains(&case.wire_version) {
        let newest = wire_versions.iter().copied().max();
        return Expectation::RefuseVersion {
            expected: newest.expect("a reader opens at least one container format"),
            found: case.wire_version,
        };
    }

    match &case.refusal {
        Some(refusal) => Expectation::Refuse(refusal.clone()),
        None => Expectation::Open,
    }
}

/// The typed error a published reader returned, reduced to what can be
/// compared across versions. Every pinned `pg-core` has its own `Error` type,
/// so the per-version module fills this in and the judging is written once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// Where the reader stopped: `"parse"` or `"unseal"`.
    pub stage: &'static str,
    /// `Some((expected, found))` when the error was `IncorrectVersion`.
    pub version: Option<(u16, u16)>,
    /// The error's `Debug`, which starts with its variant name.
    pub debug: String,
    /// The error's `Display`.
    pub display: String,
}

/// The variant name a derived `Debug` starts with.
fn variant(debug: &str) -> &str {
    debug
        .split(|c: char| c == '(' || c == '{' || c.is_whitespace())
        .next()
        .unwrap_or(debug)
}

/// Hold one recipient's attempt at a case the reader must refuse against what
/// [`Expectation`] required: the confirmation line on a clean refusal, the
/// failure line otherwise.
///
/// "It did not open" is not the check. A reader that fails with some other
/// error stopped somewhere it was not meant to, and only the version error
/// says it stopped where the format told it to.
pub fn judge_refusal(label: &str, want: &Expectation, got: Result<(), Refused>) -> Verdict {
    let refused = match got {
        Ok(()) => {
            return Err(format!(
                "{label}: opened, where it must be refused ({})",
                describe_expectation(want),
            ))
        }
        Err(refused) => refused,
    };

    let matches = match want {
        Expectation::Open => false,
        Expectation::RefuseVersion { expected, found } => {
            refused.version == Some((*expected, *found))
        }
        Expectation::Refuse(name) => variant(&refused.debug) == name,
    };

    if matches {
        Ok(format!(
            "{label}: {REFUSED_CLEANLY} at {}: {}",
            refused.stage, refused.display,
        ))
    } else {
        Err(format!(
            "{label}: refused at {} with {}, where it must be refused ({})",
            refused.stage,
            refused.debug,
            describe_expectation(want),
        ))
    }
}

fn describe_expectation(want: &Expectation) -> String {
    match want {
        Expectation::Open => "it must open".to_string(),
        Expectation::RefuseVersion { expected, found } => format!(
            "IncorrectVersion {{ expected: {expected}, found: {found} }}: the container is format \
             {found} and the newest format this reader opens is {expected}"
        ),
        Expectation::Refuse(name) => format!("with {name}"),
    }
}

/// A recipient of a [`Case`].
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Recipient {
    /// Identifier to pass to `unseal`.
    pub id: String,
    /// File holding that recipient's user secret key, shaped like a PKG key
    /// response.
    pub usk: String,
}

/// Locate the sample set: `$PG_COMPAT_ARTIFACTS`, or the directory the CI job
/// writes it to by default.
pub fn artifacts_dir() -> PathBuf {
    match std::env::var_os(ARTIFACTS_ENV) {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/wire-compat/artifacts"),
    }
}

/// Read `manifest.json` from `dir`, refusing a layout this reader does not
/// understand.
pub fn read_manifest(dir: &Path) -> Manifest {
    let path = dir.join("manifest.json");
    let raw = fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "read {}: {e}\nSeal the sample set first:\n  cargo run -p pg-core --features \
             stream,test --example seal-samples -- {}\nor point {ARTIFACTS_ENV} at an existing set.",
            path.display(),
            dir.display(),
        )
    });
    let manifest: Manifest =
        serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));

    assert_eq!(
        manifest.schema_version, SUPPORTED_SCHEMA_VERSION,
        "artifact schema version {} is not the {SUPPORTED_SCHEMA_VERSION} this reader understands \
         — update pg-compat alongside the sealer",
        manifest.schema_version,
    );
    assert!(
        !manifest.cases.is_empty(),
        "the sample set lists no cases; the gate would pass without reading anything",
    );

    manifest
}

/// Read a file named by the manifest.
pub fn read_file(dir: &Path, name: &str) -> Vec<u8> {
    let path = dir.join(name);
    fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// One recipient's verdict on a case the reader must refuse: the
/// [`REFUSED_CLEANLY`] line, or the failure. See [`judge_refusal`].
pub type Verdict = Result<String, String>;

/// A published `pg-core` that must be able to open the sample set.
pub struct Reader {
    /// Version as it appears on crates.io.
    pub version: &'static str,
    /// The container formats this published reader opens, read out of the
    /// published crate itself. A case in any other format must be refused
    /// with a version error (see [`expectation`]). One format up to 0.6, two
    /// from 0.7.1 on.
    pub wire_versions: &'static [u16],
    /// Opens one case with every recipient, returning one message per failure.
    pub verify_case: fn(&Path, &Manifest, &Case) -> Vec<String>,
    /// Tries one case the reader must refuse with every recipient, returning
    /// [`judge_refusal`]'s verdict for each.
    pub verify_refusal: fn(&Path, &Manifest, &Case, &Expectation) -> Vec<Verdict>,
}

/// Describe a plaintext mismatch.
///
/// Lengths alone are not enough. A wire change that alters the key schedule or
/// the nonce derivation corrupts the content while preserving its length, and
/// that payload-level break is exactly what the multi-segment case exists to
/// catch. This message is only ever printed when the gate is already red, so
/// it is the one place that has to carry information.
pub fn describe_plaintext_mismatch(got: &[u8], want: &[u8]) -> String {
    match got.iter().zip(want).position(|(a, b)| a != b) {
        Some(offset) => format!(
            "recovered {} bytes, expected {}; first difference at offset {offset} \
             (got {:#04x}, expected {:#04x})",
            got.len(),
            want.len(),
            got[offset],
            want[offset],
        ),
        None => format!(
            "recovered {} bytes, expected {}; the shorter is a prefix of the longer",
            got.len(),
            want.len(),
        ),
    }
}

/// A policy as a comparable string: attributes in a fixed order, and a missing
/// value distinguished from an empty one.
///
/// `con` is sorted because the order a reader hands the conjunction back in is
/// not part of the wire contract, and a reordering must not read as a break.
/// `describePolicy` in `pg-compat-js/src/failures.mjs` sorts it on the same
/// grounds, so both halves of the gate rule the same recovered policy a match
/// and name the same fields when they don't. The two texts are not identical:
/// `serde_json` here has no `preserve_order`, so object keys come out
/// alphabetically, while the JS half emits `ts` before `con`.
pub fn describe_policy(policy: &Value) -> String {
    let mut con: Vec<Value> = policy
        .get("con")
        .and_then(Value::as_array)
        .map(|attributes| {
            attributes
                .iter()
                .map(|a| {
                    serde_json::json!({
                        "t": a.get("t").cloned().unwrap_or(Value::Null),
                        "v": a.get("v").cloned().unwrap_or(Value::Null),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    con.sort_by_cached_key(Value::to_string);

    serde_json::json!({
        "ts": policy.get("ts").cloned().unwrap_or(Value::Null),
        "con": con,
    })
    .to_string()
}

/// Compare a signing policy a reader recovered against the one the manifest
/// says was signed.
///
/// Recovering the right plaintext is not enough on its own: `SignatureExt.pol`
/// travels in full and a published reader derives the signer's identity from it,
/// so this is where a canonicalization that stops reaching the wire shows up.
pub fn describe_policy_mismatch(what: &str, got: &Value, want: &Value) -> Option<String> {
    let got = describe_policy(got);
    let want = describe_policy(want);
    if got == want {
        return None;
    }

    Some(format!(
        "{what} signing policy is {got}, manifest says {want}"
    ))
}

/// Open one case in a child process and turn its outcome into failure
/// messages.
///
/// `runner` is the `pg-compat-case` binary; `scratch` is the directory the
/// child runs in, so a core dump from an aborting reader lands under `target/`
/// rather than in the working tree.
pub fn run_case(
    runner: &Path,
    dir: &Path,
    scratch: &Path,
    version: &str,
    case: &str,
) -> Vec<String> {
    let output = Command::new(runner)
        .arg(dir)
        .arg(version)
        .arg(case)
        .current_dir(scratch)
        .output()
        .unwrap_or_else(|e| panic!("run {}: {e}", runner.display()));

    child_failures(&format!("pg-core {version}: {case}"), &output)
}

/// Interpret a finished `pg-compat-case` run.
///
/// A child that exits non-zero with nothing on stdout never got as far as
/// reporting: that is what an allocation abort on a shifted header looks like.
/// Say so, and name the case, so one dead case does not read as a silent pass
/// and the run still lists the others.
pub fn child_failures(label: &str, output: &Output) -> Vec<String> {
    if output.status.success() {
        return Vec::new();
    }

    let reported = stdout_lines(output);
    if !reported.is_empty() {
        return reported;
    }

    vec![died(label, output, "before it could report")]
}

/// Open one case the reader must refuse in a child process, and turn its
/// outcome into failure messages.
///
/// Same child as [`run_case`]; it works out from the manifest that this case is
/// one to refuse. What differs is how the parent reads the result: see
/// [`refusal_failures`].
pub fn run_refusal_case(
    runner: &Path,
    dir: &Path,
    scratch: &Path,
    version: &str,
    case: &Case,
) -> Vec<String> {
    let output = Command::new(runner)
        .arg(dir)
        .arg(version)
        .arg(&case.name)
        .current_dir(scratch)
        .output()
        .unwrap_or_else(|e| panic!("run {}: {e}", runner.display()));

    refusal_failures(
        &format!("pg-core {version}: {}", case.name),
        &output,
        &case.recipients,
    )
}

/// Interpret a finished `pg-compat-case` run for a case the reader must
/// refuse, keeping apart the three things "it did not open" can mean.
///
/// - The reader refused it cleanly: exit 0, and a [`REFUSED_CLEANLY`] line for
///   every recipient. Only this passes.
/// - The reader died: a signal, or a non-zero exit with nothing reported. That
///   is the allocation abort a shifted header causes, and an abort is not a
///   refusal however much it looks like "did not open" from outside.
/// - The reader opened it, or refused it with the wrong error: the child says
///   which, and exits 1.
pub fn refusal_failures(label: &str, output: &Output, recipients: &[Recipient]) -> Vec<String> {
    let reported = stdout_lines(output);

    if !output.status.success() {
        let failures: Vec<String> = reported
            .into_iter()
            .filter(|line| !line.contains(REFUSED_CLEANLY))
            .collect();
        if !failures.is_empty() {
            return failures;
        }
        return vec![died(
            label,
            output,
            "instead of refusing the container with a typed error",
        )];
    }

    // Exit 0 without the lines is a child that never handed the bytes to the
    // reader, which must not read as a refusal either.
    recipients
        .iter()
        .filter(|r| {
            let prefix = format!("{label}/{}: {REFUSED_CLEANLY}", r.id);
            !reported.iter().any(|line| line.starts_with(&prefix))
        })
        .map(|r| {
            format!(
                "{label}/{}: the reader exited 0 without reporting that it refused the container",
                r.id,
            )
        })
        .collect()
}

fn stdout_lines(output: &Output) -> Vec<String> {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

/// A child that ended without saying anything useful on stdout.
fn died(label: &str, output: &Output, what: &str) -> String {
    format!(
        "{label}: reader {} {what}{}",
        exit_description(&output.status),
        stderr_tail(&output.stderr),
    )
}

fn exit_description(status: &ExitStatus) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return format!("died on signal {signal}");
        }
    }
    match status.code() {
        Some(code) => format!("exited with status {code}"),
        None => "exited abnormally".to_string(),
    }
}

/// The last line of the child's stderr that says something, which for an
/// aborting reader is the allocation message and for a panicking one is the
/// panic message. Rust's backtrace hint is dropped: it is the last line of
/// both and it carries nothing.
fn stderr_tail(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let last = text
        .lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty() && !line.starts_with("note: run with `RUST_BACKTRACE"));

    match last {
        Some(line) => format!(": {line}"),
        None => String::new(),
    }
}

/// Generates a reader module bound to one published `pg-core`.
///
/// Every supported version gets its own module because the versions are
/// distinct crates with distinct types; the macro keeps the check itself
/// written once.
///
/// The last argument lists the constants in the published crate's `consts`
/// that name the container formats it opens.
macro_rules! reader {
    ($module:ident, $krate:ident, $version:literal, [$($wire:ident),+ $(,)?]) => {
        pub mod $module {
            use std::path::Path;

            use ::$krate as pg_core;
            use pg_core::api::Parameters;
            use pg_core::artifacts::{UserSecretKey, VerifyingKey};
            use pg_core::client::rust::stream::UnsealerStreamConfig;
            use pg_core::client::rust::UnsealerMemoryConfig;
            use pg_core::client::{Unsealer, VerificationResult};
            // `VERSION_V3` is a deprecated alias for `VERSION_2` in this tree
            // from #339 onwards. Every release from 0.6.5 on ships that
            // deprecation, so for the 0.6 module these two allows are load
            // bearing: without them `pg-compat-lint`'s clippy `-D warnings`
            // makes the lint a hard error on both the import and the use
            // below. 0.5.10 predates it and contains no `#[deprecated]` at
            // all, and the modules from 0.7 on name `VERSION_2` and `VERSION_3`, which
            // are not deprecated, so there they stay inert.
            #[allow(deprecated)]
            use pg_core::consts::{$($wire),+};
            use pg_core::kem::cgw_kv::CGWKV;

            use serde::Deserialize;

            use crate::{
                describe_plaintext_mismatch, describe_policy_mismatch, judge_refusal, read_file,
                Case, Expectation, Manifest, Refused, Verdict,
            };

            /// The crates.io version this module reads with.
            pub const VERSION: &str = $version;

            /// The container formats this published reader opens.
            #[allow(deprecated)]
            pub const WIRE_VERSIONS: &[u16] = &[$($wire),+];

            #[derive(Deserialize)]
            struct UskResponse {
                key: UserSecretKey<CGWKV>,
            }

            /// Open one case with every recipient, collecting a message per
            /// failure so a case reports all of its recipients at once.
            pub fn verify_case(dir: &Path, manifest: &Manifest, case: &Case) -> Vec<String> {
                let mut failures = Vec::new();

                let vk: Parameters<VerifyingKey> =
                    match serde_json::from_slice(&read_file(dir, &manifest.verifying_key)) {
                        Ok(vk) => vk,
                        Err(e) => {
                            failures.push(format!(
                                "pg-core {VERSION}: parse {}: {e}",
                                manifest.verifying_key,
                            ));
                            return failures;
                        }
                    };
                let vk = vk.public_key;

                let ct = read_file(dir, &case.ciphertext);
                let want = read_file(dir, &case.plaintext);

                for recipient in &case.recipients {
                    let usk: UskResponse =
                        match serde_json::from_slice(&read_file(dir, &recipient.usk)) {
                            Ok(usk) => usk,
                            Err(e) => {
                                failures.push(format!(
                                    "pg-core {VERSION}: parse {}: {e}",
                                    recipient.usk,
                                ));
                                continue;
                            }
                        };

                    let opened = match case.mode.as_str() {
                        "memory" => open_memory(&ct, &vk, &recipient.id, &usk.key)
                            .map_err(|r| format!("{}: {}", r.stage, r.display)),
                        "stream" => open_stream(&ct, &vk, &recipient.id, &usk.key)
                            .map_err(|r| format!("{}: {}", r.stage, r.display)),
                        other => Err(format!("unknown mode {other}")),
                    };

                    let label = format!("pg-core {VERSION}: {}/{}", case.name, recipient.id);
                    match opened {
                        Err(e) => failures.push(format!("{label}: {e}")),
                        Ok((plain, verified)) => {
                            if plain != want {
                                failures.push(format!(
                                    "{label}: {}",
                                    describe_plaintext_mismatch(&plain, &want),
                                ));
                            }
                            if verified.private.is_some() != case.private_signing {
                                failures.push(format!(
                                    "{label}: private signature present={}, manifest says {}",
                                    verified.private.is_some(),
                                    case.private_signing,
                                ));
                            }
                            failures.extend(check_sender(&label, &verified, manifest, case));
                        }
                    }
                }

                failures
            }

            /// Hold the recovered sender identity to what the manifest
            /// promises. The policies are serialized back to JSON because this
            /// module's `Policy` is one pinned crate's type and the manifest is
            /// shared by all of them.
            fn check_sender(
                label: &str,
                verified: &VerificationResult,
                manifest: &Manifest,
                case: &Case,
            ) -> Vec<String> {
                let mut failures = Vec::new();

                match serde_json::to_value(&verified.public) {
                    Ok(got) => failures.extend(
                        describe_policy_mismatch("public", &got, &manifest.sender.public)
                            .map(|m| format!("{label}: {m}")),
                    ),
                    Err(e) => {
                        failures.push(format!("{label}: serialize the public signing policy: {e}"))
                    }
                }

                // A `private` the reader did not surface is already reported as
                // a presence mismatch by the caller, so only the both-present
                // case is left to compare.
                if case.private_signing {
                    if let Some(private) = &verified.private {
                        match (serde_json::to_value(private), &manifest.sender.private) {
                            (Ok(got), Some(want)) => failures.extend(
                                describe_policy_mismatch("private", &got, want)
                                    .map(|m| format!("{label}: {m}")),
                            ),
                            (Ok(_), None) => failures.push(format!(
                                "{label}: recovered a private signing policy, the manifest names \
                                 none",
                            )),
                            (Err(e), _) => failures.push(format!(
                                "{label}: serialize the private signing policy: {e}",
                            )),
                        }
                    }
                }

                failures
            }

            /// Try every recipient of a case this reader must refuse, and
            /// judge each attempt against `want`.
            ///
            /// Each recipient is taken the whole way, parse and then unseal, so
            /// a reader that let the container through reports that it opened
            /// rather than only that it parsed.
            pub fn verify_refusal(
                dir: &Path,
                manifest: &Manifest,
                case: &Case,
                want: &Expectation,
            ) -> Vec<Verdict> {
                let vk: Parameters<VerifyingKey> =
                    match serde_json::from_slice(&read_file(dir, &manifest.verifying_key)) {
                        Ok(vk) => vk,
                        Err(e) => {
                            return vec![Err(format!(
                                "pg-core {VERSION}: parse {}: {e}",
                                manifest.verifying_key,
                            ))];
                        }
                    };
                let vk = vk.public_key;
                let ct = read_file(dir, &case.ciphertext);

                case.recipients
                    .iter()
                    .map(|recipient| {
                        let label = format!("pg-core {VERSION}: {}/{}", case.name, recipient.id);
                        let usk: UskResponse =
                            serde_json::from_slice(&read_file(dir, &recipient.usk)).map_err(
                                |e| format!("pg-core {VERSION}: parse {}: {e}", recipient.usk),
                            )?;

                        let attempt = match case.mode.as_str() {
                            "memory" => open_memory(&ct, &vk, &recipient.id, &usk.key),
                            "stream" => open_stream(&ct, &vk, &recipient.id, &usk.key),
                            other => return Err(format!("{label}: unknown mode {other}")),
                        };

                        judge_refusal(&label, want, attempt.map(|_| ()))
                    })
                    .collect()
            }

            /// This version's typed error, reduced to what the harness compares.
            /// `IncorrectVersion` is matched by its fields, which every pinned
            /// release spells the same way, rather than by its message.
            fn refused(stage: &'static str, e: pg_core::error::Error) -> Refused {
                let version = match &e {
                    pg_core::error::Error::IncorrectVersion { expected, found } => {
                        Some((*expected, *found))
                    }
                    _ => None,
                };

                Refused {
                    stage,
                    version,
                    debug: format!("{e:?}"),
                    display: e.to_string(),
                }
            }

            fn open_memory(
                ct: &[u8],
                vk: &VerifyingKey,
                id: &str,
                usk: &UserSecretKey<CGWKV>,
            ) -> Result<(Vec<u8>, VerificationResult), Refused> {
                let unsealer = Unsealer::<Vec<u8>, UnsealerMemoryConfig>::new(ct, vk)
                    .map_err(|e| refused("parse", e))?;
                unsealer.unseal(id, usk).map_err(|e| refused("unseal", e))
            }

            fn open_stream(
                ct: &[u8],
                vk: &VerifyingKey,
                id: &str,
                usk: &UserSecretKey<CGWKV>,
            ) -> Result<(Vec<u8>, VerificationResult), Refused> {
                let mut plain = Vec::new();
                let verified = futures::executor::block_on(async {
                    let mut reader = futures::io::Cursor::new(ct);
                    let unsealer = Unsealer::<_, UnsealerStreamConfig>::new(&mut reader, vk)
                        .await
                        .map_err(|e| refused("parse", e))?;
                    unsealer
                        .unseal(id, usk, &mut plain)
                        .await
                        .map_err(|e| refused("unseal", e))
                })?;

                Ok((plain, verified))
            }
        }
    };
}

reader!(v0_9_0, pg_core_0_9_0, "0.9.0", [VERSION_2, VERSION_3]);
reader!(v0_8_0, pg_core_0_8_0, "0.8.0", [VERSION_2, VERSION_3]);
reader!(v0_7_1, pg_core_0_7_1, "0.7.1", [VERSION_2, VERSION_3]);
reader!(v0_6_16, pg_core_0_6_16, "0.6.16", [VERSION_V3]);
reader!(v0_5_10, pg_core_0_5_10, "0.5.10", [VERSION_V3]);

/// Every published reader in the support window.
pub fn readers() -> Vec<Reader> {
    vec![
        Reader {
            version: v0_9_0::VERSION,
            wire_versions: v0_9_0::WIRE_VERSIONS,
            verify_case: v0_9_0::verify_case,
            verify_refusal: v0_9_0::verify_refusal,
        },
        Reader {
            version: v0_8_0::VERSION,
            wire_versions: v0_8_0::WIRE_VERSIONS,
            verify_case: v0_8_0::verify_case,
            verify_refusal: v0_8_0::verify_refusal,
        },
        Reader {
            version: v0_7_1::VERSION,
            wire_versions: v0_7_1::WIRE_VERSIONS,
            verify_case: v0_7_1::verify_case,
            verify_refusal: v0_7_1::verify_refusal,
        },
        Reader {
            version: v0_6_16::VERSION,
            wire_versions: v0_6_16::WIRE_VERSIONS,
            verify_case: v0_6_16::verify_case,
            verify_refusal: v0_6_16::verify_refusal,
        },
        Reader {
            version: v0_5_10::VERSION,
            wire_versions: v0_5_10::WIRE_VERSIONS,
            verify_case: v0_5_10::verify_case,
            verify_refusal: v0_5_10::verify_refusal,
        },
    ]
}

/// The reader for one published version, by the name it has on crates.io.
pub fn reader(version: &str) -> Option<Reader> {
    readers().into_iter().find(|r| r.version == version)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cargo runs test binaries from the package root, so the aborting child
    /// below has to be pointed elsewhere or it drops a core file in the
    /// working tree.
    fn run(script: &str) -> Output {
        Command::new("sh")
            .arg("-c")
            .arg(script)
            .current_dir(std::env::temp_dir())
            .output()
            .expect("run sh")
    }

    /// The regression this crate's subprocess harness exists for: a published
    /// reader can abort instead of returning an error, and the run has to
    /// survive it with a message naming the case.
    #[cfg(unix)]
    #[test]
    fn an_aborting_case_is_reported_rather_than_taking_the_run_down() {
        let out = run("echo 'memory allocation of 21474836480 bytes failed' >&2; kill -ABRT $$");
        let failures = child_failures("pg-core 0.6.1: mem", &out);

        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].starts_with("pg-core 0.6.1: mem: reader died on signal 6"));
        assert!(failures[0].ends_with("memory allocation of 21474836480 bytes failed"));
    }

    #[test]
    fn a_case_that_reports_failures_passes_them_through() {
        let out = run("echo 'pg-core 0.6.1: mem/alice: parse: bad'; echo; exit 1");
        assert_eq!(
            child_failures("pg-core 0.6.1: mem", &out),
            vec!["pg-core 0.6.1: mem/alice: parse: bad".to_string()],
        );
    }

    #[test]
    fn a_case_that_opens_reports_nothing() {
        assert!(child_failures("pg-core 0.6.1: mem", &run("exit 0")).is_empty());
    }

    /// A silent non-zero exit must not read as a pass either.
    #[test]
    fn a_silent_non_zero_exit_is_still_a_failure() {
        let failures = child_failures("pg-core 0.6.1: mem", &run("exit 2"));
        assert_eq!(
            failures,
            vec!["pg-core 0.6.1: mem: reader exited with status 2 before it could report"],
        );
    }

    /// Equal lengths with different bytes is the payload-level break the
    /// multi-segment case exists to catch, so the message has to say more than
    /// the lengths.
    #[test]
    fn a_same_length_mismatch_names_the_first_differing_offset() {
        let message = describe_plaintext_mismatch(b"abcXe", b"abcde");
        assert!(
            message.contains("first difference at offset 3"),
            "{message}"
        );
        assert!(message.contains("got 0x58, expected 0x64"), "{message}");
    }

    /// The order a reader hands the conjunction back in is not part of the wire
    /// contract, so a reordering must not read as a break.
    #[test]
    fn a_reordered_conjunction_is_not_a_mismatch() {
        let one = serde_json::json!({"ts": 1, "con": [{"t": "a", "v": "1"}, {"t": "b"}]});
        let other =
            serde_json::json!({"ts": 1, "con": [{"t": "b", "v": null}, {"t": "a", "v": "1"}]});

        assert_eq!(describe_policy(&one), describe_policy(&other));
        assert_eq!(describe_policy_mismatch("public", &one, &other), None);
    }

    /// The non-canonical sender fixture (#355) turns on exactly this: the raw
    /// value and the canonical one must not compare equal.
    #[test]
    fn a_non_canonical_value_is_reported_with_both_forms() {
        let raw = serde_json::json!({"ts": 1, "con": [{"t": "e", "v": " Sender@Sample.TEST "}]});
        let canonical =
            serde_json::json!({"ts": 1, "con": [{"t": "e", "v": "sender@sample.test"}]});

        let message = describe_policy_mismatch("public", &canonical, &raw)
            .expect("a raw value must not match its canonical form");
        assert!(
            message.starts_with("public signing policy is "),
            "{message}"
        );
        assert!(message.contains("sender@sample.test"), "{message}");
        assert!(message.contains(" Sender@Sample.TEST "), "{message}");
    }

    /// A missing value is not an empty one: `Attribute.value` is an `Option`,
    /// and `to_hidden` blanks a value to `""` rather than dropping it.
    #[test]
    fn an_absent_value_differs_from_an_empty_one() {
        let absent = serde_json::json!({"ts": 1, "con": [{"t": "e"}]});
        let empty = serde_json::json!({"ts": 1, "con": [{"t": "e", "v": ""}]});

        assert!(describe_policy_mismatch("public", &absent, &empty).is_some());
    }

    fn case(wire_version: u16, refusal: Option<&str>) -> Case {
        Case {
            name: "format3-mem".to_string(),
            mode: "memory".to_string(),
            wire_version,
            ciphertext: "format3-mem.bin".to_string(),
            plaintext: "format3-mem.plain".to_string(),
            private_signing: false,
            extensions: Vec::new(),
            refusal: refusal.map(str::to_string),
            recipients: vec![
                Recipient {
                    id: "alice".to_string(),
                    usk: "usk-alice.json".to_string(),
                },
                Recipient {
                    id: "bob".to_string(),
                    usk: "usk-bob.json".to_string(),
                },
            ],
        }
    }

    fn version_error(expected: u16, found: u16) -> Refused {
        Refused {
            stage: "parse",
            version: Some((expected, found)),
            debug: format!("IncorrectVersion {{ expected: {expected}, found: {found} }}"),
            display: format!("wrong version, expected: {expected}, found: {found}"),
        }
    }

    /// A case in a format the reader does not speak is a refusal whatever else
    /// the manifest says about it, because the reader stops at the version
    /// field before it could tell.
    #[test]
    fn a_newer_format_is_a_version_refusal_and_the_manifests_refusal_is_for_its_readers() {
        assert_eq!(
            expectation(&[2], &case(3, Some("UnknownCriticalExtension"))),
            Expectation::RefuseVersion {
                expected: 2,
                found: 3
            },
        );
        assert_eq!(
            expectation(&[3], &case(3, Some("UnknownCriticalExtension"))),
            Expectation::Refuse("UnknownCriticalExtension".to_string()),
        );
        assert_eq!(expectation(&[3], &case(3, None)), Expectation::Open);
        assert_eq!(expectation(&[2], &case(2, None)), Expectation::Open);
    }

    /// A reader that opens two formats, which is every release from 0.7.1 on,
    /// is held to both: it opens a case in either, it refuses by name where the
    /// manifest says to, and a format newer than both gets the version error
    /// with the newer of its two as `expected`, which is what such a reader
    /// reports.
    #[test]
    fn a_reader_of_two_formats_opens_both_and_names_the_newer_one_when_it_refuses() {
        let both = [2, 3];

        assert_eq!(expectation(&both, &case(2, None)), Expectation::Open);
        assert_eq!(expectation(&both, &case(3, None)), Expectation::Open);
        assert_eq!(
            expectation(&both, &case(3, Some("UnknownCriticalExtension"))),
            Expectation::Refuse("UnknownCriticalExtension".to_string()),
        );
        assert_eq!(
            expectation(&both, &case(4, None)),
            Expectation::RefuseVersion {
                expected: 3,
                found: 4
            },
        );
        // The order the formats are listed in does not decide which is newest.
        assert_eq!(
            expectation(&[3, 2], &case(4, None)),
            Expectation::RefuseVersion {
                expected: 3,
                found: 4
            },
        );
    }

    #[test]
    fn a_version_error_naming_both_versions_is_a_clean_refusal() {
        let want = Expectation::RefuseVersion {
            expected: 2,
            found: 3,
        };
        let line = judge_refusal(
            "pg-core 0.6.1: format3-mem/alice",
            &want,
            Err(version_error(2, 3)),
        )
        .expect("the version error the expectation names is a clean refusal");

        assert!(
            line.starts_with("pg-core 0.6.1: format3-mem/alice: refused cleanly at parse"),
            "{line}"
        );
    }

    /// "Did not open" is not the assertion: any other error, or a version error
    /// about another version, stopped the reader somewhere the format did not.
    #[test]
    fn a_refusal_with_any_other_error_is_a_failure() {
        let want = Expectation::RefuseVersion {
            expected: 2,
            found: 3,
        };

        let other = Refused {
            stage: "parse",
            version: None,
            debug: "NotPostGuard".to_string(),
            display: "the bytestream does not start with the expected prelude".to_string(),
        };
        let failure = judge_refusal("pg-core 0.6.1: format3-mem/alice", &want, Err(other))
            .expect_err("NotPostGuard is not a version refusal");
        assert!(
            failure.contains("refused at parse with NotPostGuard"),
            "{failure}"
        );
        assert!(!failure.contains(REFUSED_CLEANLY), "{failure}");

        judge_refusal("x", &want, Err(version_error(2, 4)))
            .expect_err("a version error about format 4 is not the refusal of a format-3 case");
    }

    #[test]
    fn a_container_that_opens_is_not_a_refusal() {
        let want = Expectation::RefuseVersion {
            expected: 2,
            found: 3,
        };
        let failure = judge_refusal("pg-core 0.6.1: format3-mem/alice", &want, Ok(()))
            .expect_err("opening is the opposite of refusing");
        assert!(
            failure.contains("opened, where it must be refused"),
            "{failure}"
        );
    }

    /// A named refusal is matched on the variant, not on a message that a
    /// release is free to reword.
    #[test]
    fn a_named_refusal_matches_on_the_variant_name() {
        let want = Expectation::Refuse("UnknownCriticalExtension".to_string());
        let refused = |debug: &str| Refused {
            stage: "parse",
            version: None,
            debug: debug.to_string(),
            display: String::new(),
        };

        judge_refusal("x", &want, Err(refused("UnknownCriticalExtension(65535)")))
            .expect("the named variant");
        judge_refusal("x", &want, Err(refused("UnknownCriticalExtensionAlike(1)")))
            .expect_err("a longer name sharing the prefix is another variant");
        judge_refusal("x", &want, Err(refused("SuiteNotSupported(0)")))
            .expect_err("another variant");
    }

    /// The distinction #341 is about. A reader that aborts on a newer format
    /// did not refuse it, and the run must say so rather than count a dead
    /// child as one more case that did not open.
    #[cfg(unix)]
    #[test]
    fn an_aborting_reader_is_not_a_clean_refusal() {
        let out = run("echo 'memory allocation of 21474836480 bytes failed' >&2; kill -ABRT $$");
        let failures = refusal_failures(
            "pg-core 0.6.1: format3-mem",
            &out,
            &case(3, None).recipients,
        );

        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(
            failures[0].starts_with(
                "pg-core 0.6.1: format3-mem: reader died on signal 6 instead of refusing the \
                 container with a typed error"
            ),
            "{failures:?}"
        );
        assert!(
            failures[0].ends_with("memory allocation of 21474836480 bytes failed"),
            "{failures:?}"
        );
    }

    #[test]
    fn a_refusal_confirmed_for_every_recipient_passes() {
        let out = run(
            "echo 'pg-core 0.6.1: format3-mem/alice: refused cleanly at parse: wrong version'; \
             echo 'pg-core 0.6.1: format3-mem/bob: refused cleanly at parse: wrong version'",
        );
        assert!(refusal_failures(
            "pg-core 0.6.1: format3-mem",
            &out,
            &case(3, None).recipients
        )
        .is_empty());
    }

    /// Exit 0 is also what a child that never handed the bytes to a reader
    /// looks like, so a refusal needs its confirmation, per recipient.
    #[test]
    fn a_silent_success_is_not_a_refusal() {
        let out =
            run("echo 'pg-core 0.6.1: format3-mem/alice: refused cleanly at parse: wrong version'");
        assert_eq!(
            refusal_failures(
                "pg-core 0.6.1: format3-mem",
                &out,
                &case(3, None).recipients
            ),
            vec![
                "pg-core 0.6.1: format3-mem/bob: the reader exited 0 without reporting that it \
                 refused the container"
            ],
        );
        assert_eq!(
            refusal_failures(
                "pg-core 0.6.1: format3-mem",
                &run("exit 0"),
                &case(3, None).recipients
            )
            .len(),
            2,
        );
    }

    /// When some recipients refused cleanly and one did not, the failures are
    /// what gets reported, not the confirmations.
    #[test]
    fn a_partly_refused_case_reports_only_its_failures() {
        let out = run(
            "echo 'pg-core 0.6.1: format3-mem/alice: refused cleanly at parse: wrong version'; \
             echo 'pg-core 0.6.1: format3-mem/bob: opened, where it must be refused'; exit 1",
        );
        assert_eq!(
            refusal_failures(
                "pg-core 0.6.1: format3-mem",
                &out,
                &case(3, None).recipients
            ),
            vec!["pg-core 0.6.1: format3-mem/bob: opened, where it must be refused"],
        );
    }

    #[test]
    fn a_truncated_plaintext_says_so() {
        let message = describe_plaintext_mismatch(b"abc", b"abcde");
        assert!(
            message.contains("recovered 3 bytes, expected 5"),
            "{message}"
        );
        assert!(message.contains("prefix"), "{message}");
    }
}
