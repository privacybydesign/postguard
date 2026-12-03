//! PostGuard header definitions.

use crate::artifacts::{deserialize_bin_or_b64, serialize_bin_or_b64};
use crate::artifacts::{MultiRecipientCiphertext, PublicKey, UserSecretKey};
use crate::consts::*;
use crate::error::Error;
use crate::identity::{EncryptionPolicy, HiddenPolicy, Policy};

use ibe::kem::cgw_kv::CGWKV;
use ibe::kem::mkem::MultiRecipient;
use ibe::kem::{SharedSecret, IBKEM};

use ibs::gg::Signature;

use alloc::collections::BTreeMap;
use alloc::fmt::Debug;
use alloc::string::String;
use alloc::vec::Vec;

use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

/// Possible encryption modes.
#[derive(Serialize, Deserialize, Debug, Eq, PartialEq, Clone, Copy)]
pub enum Mode {
    /// The payload is a stream, processed in segments.
    Streaming {
        /// The size of segments.
        segment_size: u32,

        /// Possible size hint about the payload in the form (min, max), defaults to (0, None).
        ///
        /// Can be used to allocate memory beforehand, saving re-allocations.
        size_hint: (u64, Option<u64>),
    },

    /// The payload is processed fully in memory, its size is known beforehand.
    InMemory {
        /// The size of the payload.
        size: u32,
    },
}

impl Default for Mode {
    fn default() -> Self {
        Mode::Streaming {
            segment_size: SYMMETRIC_CRYPTO_DEFAULT_CHUNK,
            size_hint: (0, None),
        }
    }
}

/// An initialization vector (IV).
#[derive(Debug, Eq, PartialEq, Clone, Copy)]
pub struct Iv<const N: usize>(pub [u8; N]);

impl<const N: usize> Iv<N> {
    fn random<R: RngCore + CryptoRng>(r: &mut R) -> Self {
        let mut buf = [0u8; N];
        r.fill_bytes(&mut buf);
        Self(buf)
    }
}

// The IV is not secret but we do want to have the possibility to encode it as human-readable.
impl<const N: usize> Serialize for Iv<N> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serialize_bin_or_b64(&self.0, serializer)
    }
}

impl<'de, const N: usize> Deserialize<'de> for Iv<N> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let mut buf = [0u8; N];
        deserialize_bin_or_b64(&mut buf, deserializer)?;

        Ok(Self(buf))
    }
}

/// Supported symmetric-key encryption algorithms.
// We only target 128-bit security because it more closely matches the security target BLS12-381.
#[derive(Serialize, Deserialize, Debug, Eq, PartialEq, Clone, Copy)]
pub enum Algorithm {
    /// AES-128-GCM.
    // Good performance with hardware acceleration.
    Aes128Gcm(Iv<12>),
}

impl Algorithm {
    fn new_aes128_gcm<R: RngCore + CryptoRng>(r: &mut R) -> Self {
        Self::Aes128Gcm(Iv::random(r))
    }
}

/// The ciphersuite registry: which algorithms a format-3 container runs, as named by the `u16`
/// after the version in its preamble.
///
/// The version says how to parse the bytes and the suite says which algorithms to run on them,
/// so a later algorithm change is a new suite inside the same format rather than a new format.
/// `0` is reserved and never valid, so a zero-filled or truncated buffer fails loudly instead of
/// resolving to a real suite. pg-core allocates the numbers.
///
/// Format 2 has no suite field. It runs the algorithms of suite `1`, but nothing on its wire says
/// so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Suite {
    /// `1`: CGWKV multi-recipient KEM, GG-IBS signatures and AES-128-GCM.
    CgwKvGgIbsAes128Gcm,
}

impl Suite {
    /// The identifier this suite is written as.
    pub(crate) const fn id(self) -> u16 {
        match self {
            Self::CgwKvGgIbsAes128Gcm => 1,
        }
    }

    /// Looks up the suite a preamble names.
    pub(crate) fn from_id(id: u16) -> Result<Self, Error> {
        match id {
            1 => Ok(Self::CgwKvGgIbsAes128Gcm),
            _ => Err(Error::SuiteNotSupported(id)),
        }
    }

    /// The suite that runs `algo`.
    fn of(algo: &Algorithm) -> Self {
        match algo {
            Algorithm::Aes128Gcm(_) => Self::CgwKvGgIbsAes128Gcm,
        }
    }

    /// The nonce this suite's AEAD takes, as the header carries it.
    fn nonce(algo: &Algorithm) -> Vec<u8> {
        match algo {
            Algorithm::Aes128Gcm(iv) => iv.0.to_vec(),
        }
    }

    /// Rebuilds the [`Algorithm`] a format-3 header leaves implicit, checking the nonce against
    /// the length this suite requires.
    fn algorithm(self, nonce: &[u8]) -> Result<Algorithm, Error> {
        match self {
            Self::CgwKvGgIbsAes128Gcm => {
                let iv = <[u8; IV_SIZE]>::try_from(nonce)
                    .map_err(|_e| Error::FormatViolation(String::from("nonce")))?;

                Ok(Algorithm::Aes128Gcm(Iv(iv)))
            }
        }
    }
}

/// A header contains header data for _all_ recipients.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Header {
    /// Map of recipient identifiers to [`RecipientHeader`]s.
    pub recipients: BTreeMap<String, RecipientHeader>,

    /// The symmetric-key encryption algorithm used.
    pub algo: Algorithm,

    /// The encryption mode.
    #[serde(default)]
    pub mode: Mode,

    /// Header extensions by identifier. Format 3 only, so always empty on a format-2 container.
    ///
    /// An identifier with [`EXTENSION_CRITICAL`] set is critical: a reader that does not know it
    /// refuses the container, and one that does not know a non-critical identifier ignores it.
    /// No identifier is allocated yet, so every critical extension is unknown.
    ///
    /// The field is skipped by this type's serde layout, which is the format-2 header on the
    /// wire. Format-2 readers know nothing about criticality and would ignore a critical marker,
    /// so extensions are never written there: sealing format 2 with any set is an error.
    #[serde(skip)]
    pub extensions: BTreeMap<u16, Vec<u8>>,
}

/// A format-3 header as it goes on the wire.
///
/// The format-2 layout is [`Header`]'s own serde shape. This one keeps its field order, carries
/// the nonce as a length-prefixed byte string in place of [`Algorithm`], whose discriminant would
/// restate what the suite in the preamble already says, and appends the extension map. bincode
/// writes both a `Vec<u8>` and a map with a length prefix, so a reader skips an extension it does
/// not know without a new serializer.
#[derive(Serialize, Deserialize)]
struct Header3 {
    recipients: BTreeMap<String, RecipientHeader>,
    nonce: Vec<u8>,
    mode: Mode,
    extensions: BTreeMap<u16, Vec<u8>>,
}

/// Contains header data specific to _one_ recipient.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RecipientHeader {
    /// The [`HiddenPolicy`] associated with this identifier.
    pub policy: HiddenPolicy,

    /// Ciphertext for this specific recipient.
    pub ct: MultiRecipientCiphertext<CGWKV>,
}

impl RecipientHeader {
    /// Decapsulates a [`ibe::kem::SharedSecret`] from a [`RecipientHeader`].
    ///
    /// These bytes can either directly be used for an AEAD, or a key derivation function.
    pub fn decaps(&self, usk: &UserSecretKey<CGWKV>) -> Result<SharedSecret, Error> {
        CGWKV::multi_decaps(None, &usk.0, &self.ct.0).map_err(|_e| Error::KEM)
    }
}

impl Header {
    /// Creates a new [`Header`] using the Master Public Key and the policies.
    pub fn new<R: RngCore + CryptoRng>(
        pk: &PublicKey<CGWKV>,
        policies: &EncryptionPolicy,
        rng: &mut R,
    ) -> Result<(Self, SharedSecret), Error> {
        // Canonicalize before deriving *and* before storing, so the hidden
        // policies that go on the wire carry the same values the identities
        // were derived from.
        //
        // The KEM identities are unaffected either way: `Policy::derive`
        // canonicalizes internally, so `derive_kem` below reaches the same
        // identity from a raw policy. What this call changes is what the
        // *stored* `HiddenPolicy` says, and `to_hidden` blanks the value of
        // every attribute type outside `HINT_TYPES` — so its only observable
        // effect on the wire is the hint a recipient is shown for a hinted
        // type, not what anyone derives. That also means no wire-compat fixture
        // can reach it: a non-canonical recipient value is invisible to every
        // reader. The sender side is where a fixture bites, because
        // `SignatureExt.pol` is a full `Policy` (see `canonical_signing_key`).
        let policies: EncryptionPolicy = policies
            .iter()
            .map(|(rid, policy)| (rid.clone(), policy.canonical()))
            .collect();

        // Map each RecipientPolicy to an IBE identity.
        let ids = policies
            .values()
            .map(Policy::derive_kem::<CGWKV>)
            .collect::<Result<Vec<<CGWKV as IBKEM>::Id>, _>>()?;

        // Generate the shared secret and ciphertexts.
        let (cts, ss) = CGWKV::multi_encaps(&pk.0, &ids[..], rng);

        // Generate all RecipientHeaders.
        let recipient_info: BTreeMap<String, RecipientHeader> = policies
            .iter()
            .zip(cts)
            .map(|((rid, policy), ct)| {
                (
                    rid.clone(),
                    RecipientHeader {
                        policy: policy.to_hidden(),
                        ct: MultiRecipientCiphertext(ct),
                    },
                )
            })
            .collect();

        Ok((
            Header {
                recipients: recipient_info,
                algo: Algorithm::new_aes128_gcm(rng),
                mode: Mode::default(),
                extensions: BTreeMap::new(),
            },
            ss,
        ))
    }

    /// Set the encryption mode.
    pub fn with_mode(mut self, mode: Mode) -> Self {
        self.mode = mode;
        self
    }

    /// Set the encryption algorithm.
    pub fn with_algo(mut self, algo: Algorithm) -> Self {
        self.algo = algo;
        self
    }

    /// Serializes the header in the format-3 layout, with the suite that runs its algorithm.
    pub(crate) fn to_bytes_3(&self) -> Result<(Suite, Vec<u8>), Error> {
        let wire = Header3 {
            recipients: self.recipients.clone(),
            nonce: Suite::nonce(&self.algo),
            mode: self.mode,
            extensions: self.extensions.clone(),
        };

        Ok((
            Suite::of(&self.algo),
            crate::bincode_compat::serialize(&wire)?,
        ))
    }

    /// Parses a header in the format-3 layout, written under `suite`.
    ///
    /// Refuses a nonce of the wrong length for the suite and a critical extension this version
    /// does not know.
    pub(crate) fn from_bytes_3(b: &[u8], suite: Suite) -> Result<Self, Error> {
        let wire: Header3 = crate::bincode_compat::deserialize(b)?;
        let algo = suite.algorithm(&wire.nonce)?;

        // No extension identifier is allocated yet, so a critical one is unknown by definition.
        // An allocated critical identifier gets handled here before this check lets it through.
        if let Some(id) = wire
            .extensions
            .keys()
            .find(|id| **id & EXTENSION_CRITICAL != 0)
        {
            return Err(Error::UnknownCriticalExtension(*id));
        }

        Ok(Header {
            recipients: wire.recipients,
            algo,
            mode: wire.mode,
            extensions: wire.extensions,
        })
    }
}

/// An IBS signature, extended with the identity claims.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureExt {
    /// The identity-based signature.
    pub sig: Signature,

    /// The claimed identity as a [`Policy`] associated with this signature.
    pub pol: Policy,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test::TestSetup;

    #[test]
    fn test_enc_dec_json() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let (header, _ss) = Header::new(&setup.ibe_pk, &setup.policy, &mut rng).unwrap();
        let header2 = header.clone();

        let s = serde_json::to_string(&header).unwrap();
        let decoded: Header = serde_json::from_str(&s).unwrap();

        assert_eq!(decoded.recipients.len(), 2);

        assert_eq!(
            &decoded.recipients.get("Bob").unwrap().policy,
            &setup.policy.get("Bob").unwrap().to_hidden()
        );

        assert_eq!(&decoded.algo, &header2.algo);
        assert_eq!(&decoded.mode, &header2.mode);
    }

    #[test]
    fn test_enc_dec_binary() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let (header, _ss) = Header::new(&setup.ibe_pk, &setup.policy, &mut rng).unwrap();
        let header2 = header.clone();

        let v = crate::bincode_compat::serialize(&header).unwrap();
        let decoded: Header = crate::bincode_compat::deserialize(&v).unwrap();

        assert_eq!(decoded.recipients.len(), 2);
        assert_eq!(
            &decoded.recipients.get("Charlie").unwrap().policy,
            &setup.policy.get("Charlie").unwrap().to_hidden()
        );
        assert_eq!(&decoded.algo, &header2.algo);
        assert_eq!(&decoded.mode, &header2.mode);
    }

    #[test]
    fn test_round() {
        // This test tests that both encoding methods derive the same keys as the sender.

        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        // Take Bob's usk for email + name.
        let test_usk = &setup.usks[2];

        let (header, ss1) = Header::new(&setup.ibe_pk, &setup.policy, &mut rng).unwrap();
        let header2 = header.clone();
        let header3 = header.clone();

        // encode as binary
        let bytes = crate::bincode_compat::serialize(&header).unwrap();

        // encode as JSON
        let json = serde_json::to_string(&header2).unwrap();

        let decoded1: Header = crate::bincode_compat::deserialize(&bytes).unwrap();
        let ss2 = decoded1
            .recipients
            .get("Bob")
            .unwrap()
            .decaps(test_usk)
            .unwrap();

        let decoded2: Header = serde_json::from_str(&json).unwrap();
        let ss3 = decoded2
            .recipients
            .get("Bob")
            .unwrap()
            .decaps(test_usk)
            .unwrap();

        assert_eq!(&decoded1.recipients.len(), &header3.recipients.len());
        assert_eq!(&decoded1.algo, &header3.algo);
        assert_eq!(&decoded1.mode, &header3.mode);

        // Make sure we derive the same keys.
        assert_eq!(&ss1, &ss2);
        assert_eq!(&ss1, &ss3);
    }

    #[test]
    fn test_suite_registry() {
        assert_eq!(Suite::from_id(1).unwrap(), Suite::CgwKvGgIbsAes128Gcm);
        assert_eq!(Suite::CgwKvGgIbsAes128Gcm.id(), 1);

        // 0 is reserved and never valid; the rest is unallocated.
        for id in [0, 2, EXTENSION_CRITICAL, u16::MAX] {
            match Suite::from_id(id) {
                Err(Error::SuiteNotSupported(found)) => assert_eq!(found, id),
                other => panic!("suite {id}: expected SuiteNotSupported, got {other:?}"),
            }
        }
    }

    /// `extensions` is skipped by `Header`'s serde shape, so a format-2 header is exactly the
    /// three fields it always was, whatever the map holds. Sealing format 2 with a non-empty map
    /// is refused before it gets here.
    #[test]
    fn test_format_2_layout_is_unchanged() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let (mut header, _ss) = Header::new(&setup.ibe_pk, &setup.policy, &mut rng).unwrap();

        let expected =
            crate::bincode_compat::serialize(&(&header.recipients, &header.algo, &header.mode))
                .unwrap();
        assert_eq!(crate::bincode_compat::serialize(&header).unwrap(), expected);

        header.extensions.insert(0x0001, b"ext".to_vec());
        assert_eq!(crate::bincode_compat::serialize(&header).unwrap(), expected);

        let decoded: Header = crate::bincode_compat::deserialize(&expected).unwrap();
        assert!(decoded.extensions.is_empty());
    }

    /// Format 3: recipients, the nonce as a length-prefixed byte string, mode, extensions.
    #[test]
    fn test_format_3_layout_round_trips() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let (mut header, _ss) = Header::new(&setup.ibe_pk, &setup.policy, &mut rng).unwrap();
        header.extensions.insert(0x0001, b"ext".to_vec());

        let (suite, bytes) = header.to_bytes_3().unwrap();
        assert_eq!(suite, Suite::CgwKvGgIbsAes128Gcm);

        let Algorithm::Aes128Gcm(iv) = header.algo;
        let expected = crate::bincode_compat::serialize(&(
            &header.recipients,
            &iv.0.to_vec(),
            &header.mode,
            &header.extensions,
        ))
        .unwrap();
        assert_eq!(bytes, expected);

        let decoded = Header::from_bytes_3(&bytes, suite).unwrap();
        assert_eq!(decoded.recipients.len(), header.recipients.len());
        assert_eq!(decoded.algo, header.algo);
        assert_eq!(decoded.mode, header.mode);
        assert_eq!(decoded.extensions, header.extensions);
    }

    /// The header is decoded after its signature verifies, but anyone the PKG issues a signing
    /// key to can sign one. A garbage length prefix on either new field has to come back as a
    /// decode error rather than an allocation the size of the prefix.
    #[test]
    fn test_format_3_layout_rejects_garbage_length_prefixes() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let (header, _ss) = Header::new(&setup.ibe_pk, &setup.policy, &mut rng).unwrap();
        let (suite, bytes) = header.to_bytes_3().unwrap();

        let nonce_at = crate::bincode_compat::serialize(&header.recipients)
            .unwrap()
            .len();
        let extensions_at = bytes.len() - 8;

        for at in [nonce_at, extensions_at] {
            let mut garbage = bytes.clone();
            garbage[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());

            assert!(matches!(
                Header::from_bytes_3(&garbage, suite),
                Err(Error::BincodeDecode(_))
            ));
        }
    }
}
