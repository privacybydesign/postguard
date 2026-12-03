//! Wire-format tripwire (EPIC issue #211).
//!
//! Pins the VERSION_2 byte format against golden fixtures committed in
//! `testdata/wire-format-v3/` (sealed once by the published `@e4a/pg-wasm`,
//! with the key material to unseal them). If a change to `consts.rs`, the
//! bincode framing, or the header layout breaks these tests, every ciphertext
//! already in the wild — old encrypted emails and files — breaks identically.
//! That must be a deliberate, versioned decision: regenerate fixtures for the
//! NEW version (see the testdata README) and keep the old set decodable.
//!
//! Format 3 has its own set in `testdata/format-3/` (#341), sealed by this
//! tree's sample sealer before any release could write the format. The same
//! rule holds for it from the first release that reads it: those bytes must
//! keep opening, and the one carrying an unknown critical extension must keep
//! being refused.
//!
//! Gated on the default `rust` feature so a plain `cargo test -p pg-core`
//! runs the tripwires; only the streaming-container test additionally needs
//! the `stream` feature (CI runs with `test,rust,stream`, covering all four).
#![cfg(feature = "rust")]

use std::fs;
use std::path::PathBuf;

use pg_core::api::Parameters;
use pg_core::artifacts::{UserSecretKey, VerifyingKey};
use pg_core::client::rust::UnsealerMemoryConfig;
use pg_core::client::Unsealer;
use pg_core::consts::{
    EXTENSION_CRITICAL, HEADER_SIZE_SIZE, PREAMBLE_SIZE, PREAMBLE_SIZE_3, PRELUDE, PRELUDE_SIZE,
    SUITE_SIZE, VERSION_0, VERSION_1, VERSION_2, VERSION_3, VERSION_SIZE,
};
use pg_core::error::Error;
use pg_core::identity::{Attribute, Policy};
use pg_core::kem::cgw_kv::CGWKV;

use serde::Deserialize;

fn testdata(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/wire-format-v3")
        .join(name);
    fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

#[derive(Deserialize)]
struct Meta {
    #[serde(rename = "recipientId")]
    recipient_id: String,
    #[serde(rename = "plaintextB64")]
    plaintext_b64: String,
}

struct Fixture {
    meta: Meta,
    vk: VerifyingKey,
    usk: UserSecretKey<CGWKV>,
    want: Vec<u8>,
}

fn fixture() -> Fixture {
    #[derive(Deserialize)]
    struct UskResponse {
        key: UserSecretKey<CGWKV>,
    }

    let meta: Meta = serde_json::from_slice(&testdata("meta.json")).expect("parse meta.json");
    let vk: Parameters<VerifyingKey> =
        serde_json::from_slice(&testdata("vk.json")).expect("parse vk.json");
    let usk: UskResponse = serde_json::from_slice(&testdata("usk.json")).expect("parse usk.json");
    let want = b64(&meta.plaintext_b64);

    Fixture {
        meta,
        vk: vk.public_key,
        usk: usk.key,
        want,
    }
}

/// The exact byte values of the wire constants. These are literals on
/// purpose: if someone edits `consts.rs`, this must fail — the constants ARE
/// the compatibility contract with every ciphertext ever produced.
#[test]
fn wire_constants_are_pinned() {
    assert_eq!(PRELUDE, [0x14, 0x8A, 0x8E, 0xA7], "PRELUDE bytes changed");
    assert_eq!(VERSION_0, 0, "VERSION_0 changed");
    assert_eq!(VERSION_1, 1, "VERSION_1 changed");
    assert_eq!(VERSION_2, 2, "VERSION_2 changed");
    assert_eq!(PREAMBLE_SIZE, 10, "preamble layout changed");
}

/// The same, for format 3: version at 4..6 as in every format, then the suite, then the header
/// length. The golden vectors in `testdata/format-3/` hold the bytes; these hold the constants
/// that name them.
#[test]
fn format_3_wire_constants_are_pinned() {
    assert_eq!(VERSION_3, 3, "VERSION_3 changed");
    assert_eq!(VERSION_SIZE, 2, "version field size changed");
    assert_eq!(SUITE_SIZE, 2, "suite field size changed");
    assert_eq!(PREAMBLE_SIZE_3, 12, "format-3 preamble layout changed");
    assert_eq!(EXTENSION_CRITICAL, 0x8000, "critical-extension bit changed");
}

/// Each version constant is named after the wire value it holds, and the
/// deprecated `VERSION_V*` aliases still point at the same values they did
/// before the rename. An alias that drifted from its replacement would make
/// an out-of-tree consumer write or accept the wrong version identifier, and
/// no other test would notice.
#[test]
#[allow(deprecated)]
fn deprecated_aliases_match_their_replacements() {
    use pg_core::consts::{VERSION_V1, VERSION_V2, VERSION_V3};

    assert_eq!(VERSION_V1, VERSION_0, "VERSION_V1 is no longer version 0");
    assert_eq!(VERSION_V2, VERSION_1, "VERSION_V2 is no longer version 1");
    assert_eq!(VERSION_V3, VERSION_2, "VERSION_V3 is no longer version 2");
}

/// Both golden containers begin with the documented 10-byte preamble:
/// PRELUDE (4) || VERSION_2 big-endian (2) || header length (4).
#[test]
fn golden_fixtures_carry_the_pinned_preamble() {
    for name in ["stream.bin", "mem.bin"] {
        let ct = testdata(name);
        assert!(ct.len() > PREAMBLE_SIZE, "{name}: too short");
        assert_eq!(&ct[..PRELUDE_SIZE], &PRELUDE, "{name}: prelude mismatch");
        let version = u16::from_be_bytes(
            ct[PRELUDE_SIZE..PRELUDE_SIZE + VERSION_SIZE]
                .try_into()
                .unwrap(),
        );
        assert_eq!(version, VERSION_2, "{name}: version mismatch");
    }
}

/// The in-memory golden container must keep parsing (bincode header framing)
/// and decrypting (KEM + AEAD + signature verification) forever.
#[test]
fn golden_mem_fixture_unseals() {
    let f = fixture();
    let unsealer = Unsealer::<Vec<u8>, UnsealerMemoryConfig>::new(testdata("mem.bin"), &f.vk)
        .expect("parse the golden in-memory container");
    let (plain, _verified) = unsealer
        .unseal(&f.meta.recipient_id, &f.usk)
        .expect("unseal the golden in-memory container");
    assert_eq!(plain, f.want, "decrypted plaintext changed");
}

/// The streaming golden container (what cryptify stores and clients upload)
/// must keep parsing and decrypting forever.
#[test]
#[cfg(feature = "stream")]
fn golden_stream_fixture_unseals() {
    use pg_core::client::rust::stream::UnsealerStreamConfig;

    let f = fixture();
    let ct = testdata("stream.bin");

    let mut plain = Vec::new();
    futures::executor::block_on(async {
        let mut reader = futures::io::Cursor::new(&ct);
        let unsealer = Unsealer::<_, UnsealerStreamConfig>::new(&mut reader, &f.vk)
            .await
            .expect("parse the golden streaming container");
        unsealer
            .unseal(&f.meta.recipient_id, &f.usk, &mut plain)
            .await
            .expect("unseal the golden streaming container");
    });
    assert_eq!(plain, f.want, "decrypted plaintext changed");
}

/// A golden format-3 vector and what a reader must do with it.
struct Vector3 {
    /// File stem in `testdata/format-3/`.
    name: &'static str,
    stream: bool,
    private_signing: bool,
    /// Header extensions it carries, by identifier.
    extensions: &'static [u16],
    /// Whether a reader must refuse it with `UnknownCriticalExtension`.
    refused: bool,
}

/// Every vector in `testdata/format-3/`. Its README says what each one pins.
const FORMAT_3_VECTORS: [Vector3; 9] = [
    Vector3 {
        name: "mem",
        stream: false,
        private_signing: false,
        extensions: &[],
        refused: false,
    },
    Vector3 {
        name: "mem-privsig",
        stream: false,
        private_signing: true,
        extensions: &[],
        refused: false,
    },
    Vector3 {
        name: "stream",
        stream: true,
        private_signing: false,
        extensions: &[],
        refused: false,
    },
    Vector3 {
        name: "stream-privsig",
        stream: true,
        private_signing: true,
        extensions: &[],
        refused: false,
    },
    Vector3 {
        name: "stream-multi-segment",
        stream: true,
        private_signing: false,
        extensions: &[],
        refused: false,
    },
    Vector3 {
        name: "mem-extension",
        stream: false,
        private_signing: false,
        extensions: &[0x7fff],
        refused: false,
    },
    Vector3 {
        name: "stream-extension",
        stream: true,
        private_signing: false,
        extensions: &[0x7fff],
        refused: false,
    },
    Vector3 {
        name: "mem-critical-extension",
        stream: false,
        private_signing: false,
        extensions: &[0xffff],
        refused: true,
    },
    Vector3 {
        name: "stream-critical-extension",
        stream: true,
        private_signing: false,
        extensions: &[0xffff],
        refused: true,
    },
];

fn format_3(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/format-3")
        .join(name);
    fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn format_3_keys() -> (VerifyingKey, UserSecretKey<CGWKV>) {
    #[derive(Deserialize)]
    struct UskResponse {
        key: UserSecretKey<CGWKV>,
    }

    let vk: Parameters<VerifyingKey> =
        serde_json::from_slice(&format_3("vk.json")).expect("parse vk.json");
    let usk: UskResponse =
        serde_json::from_slice(&format_3("usk-alice.json")).expect("parse usk-alice.json");

    (vk.public_key, usk.key)
}

/// The sender every vector's header signature claims, canonical as the sealer wrote it.
fn format_3_sender() -> Policy {
    Policy {
        timestamp: 1_704_067_200,
        con: vec![Attribute::new(
            "pbdf.sidn-pbdf.email.email",
            Some("sender@sample.test"),
        )],
    }
}

/// One vector opened the whole way: parse, then unseal for Alice.
fn open_format_3(
    v: &Vector3,
) -> Result<(u16, Vec<u16>, Vec<u8>, pg_core::client::VerificationResult), Error> {
    let (vk, usk) = format_3_keys();
    let ct = format_3(&format!("{}.bin", v.name));

    if !v.stream {
        let unsealer = Unsealer::<Vec<u8>, UnsealerMemoryConfig>::new(ct, &vk)?;
        let (version, extensions) = (
            unsealer.version,
            unsealer.header.extensions.keys().copied().collect(),
        );
        let (plain, verified) = unsealer.unseal("alice", &usk)?;
        return Ok((version, extensions, plain, verified));
    }

    #[cfg(feature = "stream")]
    {
        use pg_core::client::rust::stream::UnsealerStreamConfig;

        futures::executor::block_on(async {
            let mut plain = Vec::new();
            let mut reader = futures::io::Cursor::new(&ct);
            let unsealer = Unsealer::<_, UnsealerStreamConfig>::new(&mut reader, &vk).await?;
            let (version, extensions) = (
                unsealer.version,
                unsealer.header.extensions.keys().copied().collect(),
            );
            let verified = unsealer.unseal("alice", &usk, &mut plain).await?;
            Ok((version, extensions, plain, verified))
        })
    }

    #[cfg(not(feature = "stream"))]
    unreachable!("streaming vectors are skipped without the stream feature")
}

/// Every vector starts with the 12-byte format-3 preamble: PRELUDE (4) || VERSION_3 (2) ||
/// suite 1 (2) || header length (4), all big-endian.
#[test]
fn golden_format_3_vectors_carry_the_pinned_preamble() {
    for v in &FORMAT_3_VECTORS {
        let ct = format_3(&format!("{}.bin", v.name));
        let name = v.name;

        assert!(ct.len() > PREAMBLE_SIZE_3, "{name}: too short");
        assert_eq!(&ct[..PRELUDE_SIZE], &PRELUDE, "{name}: prelude");
        assert_eq!(
            &ct[4..6],
            &VERSION_3.to_be_bytes(),
            "{name}: version at 4..6"
        );
        assert_eq!(&ct[6..8], &[0, 1], "{name}: suite 1 at 6..8");

        let header_len = u32::from_be_bytes(
            ct[PREAMBLE_SIZE_3 - HEADER_SIZE_SIZE..PREAMBLE_SIZE_3]
                .try_into()
                .unwrap(),
        ) as usize;
        assert!(
            PREAMBLE_SIZE_3 + header_len < ct.len(),
            "{name}: header length {header_len} runs past the container",
        );
    }
}

/// The vectors a reader must open keep opening: plaintext, sender, private signature and the
/// unknown non-critical extension, which is ignored rather than dropped.
#[test]
fn golden_format_3_vectors_unseal() {
    for v in FORMAT_3_VECTORS.iter().filter(|v| !v.refused) {
        if v.stream && cfg!(not(feature = "stream")) {
            continue;
        }
        let name = v.name;

        let (version, extensions, plain, verified) =
            open_format_3(v).unwrap_or_else(|e| panic!("{name}: {e}"));

        assert_eq!(version, VERSION_3, "{name}: version");
        assert_eq!(extensions, v.extensions, "{name}: header extensions");
        assert_eq!(
            plain,
            format_3(&format!("{name}.plain")),
            "{name}: decrypted plaintext changed"
        );
        assert_eq!(verified.public, format_3_sender(), "{name}: public sender");
        assert_eq!(
            verified.private.is_some(),
            v.private_signing,
            "{name}: private signature presence"
        );
    }
}

/// The vectors carrying an unknown critical extension keep being refused, with the error that
/// says why. A reader that opened them would honour a marker it does not understand by ignoring
/// it, which is what the critical bit exists to rule out.
#[test]
fn golden_format_3_critical_extension_is_refused() {
    for v in FORMAT_3_VECTORS.iter().filter(|v| v.refused) {
        if v.stream && cfg!(not(feature = "stream")) {
            continue;
        }
        let name = v.name;

        match open_format_3(v) {
            Err(Error::UnknownCriticalExtension(id)) => {
                assert!(v.extensions.contains(&id), "{name}: refused over {id:#06x}")
            }
            Err(e) => panic!("{name}: refused with {e:?}, expected UnknownCriticalExtension"),
            Ok(_) => panic!("{name}: opened a container with an unknown critical extension"),
        }
    }
}

/// Minimal std-only base64 decoder (standard alphabet, padded) — avoids a
/// dev-dependency for one meta field.
fn b64(s: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let mut buf: u32 = 0;
    let mut bits = 0;
    for &c in s.as_bytes() {
        if c == b'=' {
            break;
        }
        let v = ALPHABET
            .iter()
            .position(|&a| a == c)
            .unwrap_or_else(|| panic!("invalid base64 byte {c}")) as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    out
}
