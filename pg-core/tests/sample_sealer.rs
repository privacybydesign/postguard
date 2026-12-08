//! Guards the wire-compat sample sealer (issue #260).
//!
//! The sealer feeds the `wire-compat-rust` gate, which runs against
//! *published* readers and therefore only ever runs in CI. These tests keep
//! the producer side honest inside `cargo test -p pg-core`: the set must be
//! deterministic, it must round-trip with HEAD, and the manifest must keep
//! naming every file it promises — a manifest that points at a missing file
//! makes the gate green for the wrong reason.
//!
//! HEAD is also the only reader in reach that speaks format 3, so this is
//! where the format-3 cases are held to what the manifest says about them
//! (#341): the critical-extension pair must be refused and the rest opened.
//! Published readers refuse every format-3 case at the version field, before
//! they could tell one extension from another.
//!
//! Needs the `stream` feature for the streaming cases and `test` for the
//! extension writer the sample set uses; CI runs pg-core with
//! `--features test,rust,stream`.
#![cfg(all(feature = "rust", feature = "stream", feature = "test"))]

#[path = "../examples/seal-samples/sample_set.rs"]
mod sample_set;

use std::collections::BTreeMap;

use pg_core::api::Parameters;
use pg_core::artifacts::{UserSecretKey, VerifyingKey};
use pg_core::client::rust::stream::UnsealerStreamConfig;
use pg_core::client::rust::UnsealerMemoryConfig;
use pg_core::client::Unsealer;
use pg_core::consts::{PRELUDE_SIZE, VERSION_2, VERSION_3, VERSION_SIZE};
use pg_core::error::Error;
use pg_core::identity::Policy;
use pg_core::kem::cgw_kv::CGWKV;

use serde::Deserialize;

#[derive(Deserialize)]
struct Manifest {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    #[serde(rename = "verifyingKey")]
    verifying_key: String,
    sender: Sender,
    cases: Vec<Case>,
}

/// The sender policies the manifest promises. Unlike `pg-compat`, this test
/// links against the `pg_core` that wrote them, so it can name `Policy`
/// directly.
#[derive(Deserialize)]
struct Sender {
    public: Policy,
    private: Option<Policy>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    mode: String,
    #[serde(rename = "wireVersion")]
    wire_version: u16,
    ciphertext: String,
    plaintext: String,
    #[serde(rename = "privateSigning")]
    private_signing: bool,
    extensions: Vec<u16>,
    refusal: Option<String>,
    recipients: Vec<Recipient>,
}

#[derive(Deserialize)]
struct Recipient {
    id: String,
    usk: String,
}

#[derive(Deserialize)]
struct UskResponse {
    key: UserSecretKey<CGWKV>,
}

fn manifest(set: &BTreeMap<String, Vec<u8>>) -> Manifest {
    serde_json::from_slice(&set[sample_set::MANIFEST]).expect("parse manifest.json")
}

/// The whole point of a fixed seed: the same tree seals the same bytes. If
/// this fails, the gate can no longer tell "the wire format changed" from
/// "the RNG moved".
#[test]
fn sample_set_is_deterministic() {
    let first = sample_set::build();
    let second = sample_set::build();
    assert_eq!(
        first.keys().collect::<Vec<_>>(),
        second.keys().collect::<Vec<_>>(),
        "sample set file list changed between runs"
    );
    for (name, bytes) in &first {
        assert_eq!(bytes, &second[name], "{name} differs between two runs");
    }
}

/// Every file the manifest names must exist, and every file in the set must
/// be named by the manifest. A reader that cannot find a case skips it, and a
/// gate that skips everything is green and worthless.
#[test]
fn manifest_names_every_file() {
    let set = sample_set::build();
    let m = manifest(&set);

    assert_eq!(m.schema_version, sample_set::SCHEMA_VERSION);
    assert!(!m.cases.is_empty(), "manifest lists no cases");

    let mut named: Vec<String> = vec![sample_set::MANIFEST.to_string(), m.verifying_key.clone()];
    for case in &m.cases {
        assert!(
            matches!(case.mode.as_str(), "memory" | "stream"),
            "{}: unknown mode {}",
            case.name,
            case.mode
        );
        assert!(
            matches!(case.wire_version, VERSION_2 | VERSION_3),
            "{}: wire version {} is not one HEAD seals",
            case.name,
            case.wire_version
        );
        assert!(!case.recipients.is_empty(), "{}: no recipients", case.name);
        named.push(case.ciphertext.clone());
        named.push(case.plaintext.clone());
        named.extend(case.recipients.iter().map(|r| r.usk.clone()));
    }

    named.sort();
    named.dedup();
    let present: Vec<String> = set.keys().cloned().collect();
    assert_eq!(named, present, "manifest and sample set disagree on files");
}

/// What the bytes of a case claim at the version field, bytes 4..6 in every
/// format. The manifest's `wireVersion` is what a reader is told to expect,
/// so it has to agree with what a reader actually finds there.
fn claimed_version(ct: &[u8]) -> u16 {
    u16::from_be_bytes(
        ct[PRELUDE_SIZE..PRELUDE_SIZE + VERSION_SIZE]
            .try_into()
            .unwrap(),
    )
}

/// One case opened with HEAD for one recipient: parse, then unseal.
fn open_with_head(
    case: &Case,
    ct: &[u8],
    vk: &VerifyingKey,
    recipient: &str,
    usk: &UserSecretKey<CGWKV>,
) -> Result<(u16, Vec<u16>, Vec<u8>, pg_core::client::VerificationResult), Error> {
    match case.mode.as_str() {
        "memory" => {
            let unsealer = Unsealer::<Vec<u8>, UnsealerMemoryConfig>::new(ct, vk)?;
            let version = unsealer.version;
            let extensions = unsealer.header.extensions.keys().copied().collect();
            let (plain, verified) = unsealer.unseal(recipient, usk)?;
            Ok((version, extensions, plain, verified))
        }
        "stream" => futures::executor::block_on(async {
            let mut plain = Vec::new();
            let mut reader = futures::io::Cursor::new(ct);
            let unsealer = Unsealer::<_, UnsealerStreamConfig>::new(&mut reader, vk).await?;
            let version = unsealer.version;
            let extensions = unsealer.header.extensions.keys().copied().collect();
            let verified = unsealer.unseal(recipient, usk, &mut plain).await?;
            Ok((version, extensions, plain, verified))
        }),
        other => panic!("{}: unknown mode {other}", case.name),
    }
}

/// HEAD must be able to read back what HEAD sealed, for both recipients of
/// every case — and must refuse the cases the manifest says to refuse. The
/// opening direction is the trivial one, but if it fails, the published
/// readers in the gate have no chance and the failure would be reported
/// against the wrong version. The refusing direction is the one this tree
/// alone can check: published readers stop at the version field of every
/// format-3 case, so whether a reader honours the critical bit is decided
/// here. Removing the criticality check from pg-core turns this red.
#[test]
fn head_reads_back_every_case() {
    let set = sample_set::build();
    let m = manifest(&set);

    let vk: Parameters<VerifyingKey> =
        serde_json::from_slice(&set[&m.verifying_key]).expect("parse the verifying key");
    let vk = vk.public_key;

    for case in &m.cases {
        let ct = &set[&case.ciphertext];
        let want = &set[&case.plaintext];

        assert_eq!(
            claimed_version(ct),
            case.wire_version,
            "{}: the bytes claim another version than the manifest does",
            case.name
        );

        for recipient in &case.recipients {
            let usk: UskResponse =
                serde_json::from_slice(&set[&recipient.usk]).expect("parse a user secret key");
            let label = format!("{}/{}", case.name, recipient.id);
            let opened = open_with_head(case, ct, &vk, &recipient.id, &usk.key);

            if let Some(refusal) = &case.refusal {
                // A refusal that names the right error, not any error: a
                // reader that broke on these bytes for some other reason must
                // not pass for one that honours the critical bit.
                assert_eq!(
                    refusal,
                    sample_set::CRITICAL_EXTENSION_REFUSAL,
                    "{label}: this test does not know the refusal the manifest names",
                );
                match opened {
                    Err(Error::UnknownCriticalExtension(id)) => assert!(
                        case.extensions.contains(&id),
                        "{label}: refused over extension {id:#06x}, which the case does not carry",
                    ),
                    Err(e) => panic!("{label}: refused with {e:?}, expected {refusal}"),
                    Ok(_) => panic!(
                        "{label}: HEAD opened a container carrying an unknown critical extension; \
                         the manifest says it must be refused with {refusal}"
                    ),
                }
                continue;
            }

            let (version, extensions, plain, verified) =
                opened.unwrap_or_else(|e| panic!("{label}: {e}"));

            assert_eq!(version, case.wire_version, "{label}: version");
            // An unknown non-critical extension is ignored, not dropped: the
            // reader opens the container and still reports what it carried.
            assert_eq!(extensions, case.extensions, "{label}: header extensions");
            assert_eq!(&plain, want, "{label}: plaintext");
            assert_eq!(
                verified.private.is_some(),
                case.private_signing,
                "{label}: private signature presence",
            );

            // The sender policies travel in full and a reader derives the
            // signer's identity from them, so what came back has to be what the
            // manifest promises. The sample set signs with deliberately
            // non-canonical values while the manifest records their canonical
            // form (#355), which is what makes this an assertion about
            // canonicalization reaching the wire rather than a tautology.
            assert_eq!(
                verified.public, m.sender.public,
                "{label}: public signing policy",
            );
            if case.private_signing {
                assert_eq!(
                    verified.private.as_ref(),
                    m.sender.private.as_ref(),
                    "{label}: private signing policy",
                );
            }
        }
    }
}

/// The shape #341 asked for, held in place: for each container format, both
/// modes with and without a private signature; for format 3, an unknown
/// non-critical and an unknown critical extension in each mode. A case that
/// quietly left the set would otherwise only show up as one line fewer in a
/// green run.
#[test]
fn the_set_covers_both_formats_modes_and_signing_shapes() {
    let set = sample_set::build();
    let m = manifest(&set);

    for version in [VERSION_2, VERSION_3] {
        for mode in ["memory", "stream"] {
            for private_signing in [false, true] {
                assert!(
                    m.cases.iter().any(|c| c.wire_version == version
                        && c.mode == mode
                        && c.private_signing == private_signing
                        && c.extensions.is_empty()
                        && c.refusal.is_none()),
                    "no plain format-{version} {mode} case with private_signing={private_signing}",
                );
            }
        }
    }

    for mode in ["memory", "stream"] {
        let format_3_in_mode = |c: &&Case| c.wire_version == VERSION_3 && c.mode == mode;
        assert!(
            m.cases
                .iter()
                .filter(format_3_in_mode)
                .any(|c| c.extensions == [sample_set::UNKNOWN_EXTENSION_ID] && c.refusal.is_none()),
            "no format-3 {mode} case with an unknown non-critical extension that must open",
        );
        assert!(
            m.cases.iter().filter(format_3_in_mode).any(|c| c.extensions
                == [sample_set::UNKNOWN_CRITICAL_EXTENSION_ID]
                && c.refusal.as_deref() == Some(sample_set::CRITICAL_EXTENSION_REFUSAL)),
            "no format-3 {mode} case with an unknown critical extension that must be refused",
        );
    }

    // Extensions are format 3 only, and only a critical one is a refusal.
    for case in &m.cases {
        if case.wire_version == VERSION_2 {
            assert!(
                case.extensions.is_empty(),
                "{}: format-2 extensions",
                case.name
            );
            assert!(case.refusal.is_none(), "{}: format-2 refusal", case.name);
        }
    }
}
