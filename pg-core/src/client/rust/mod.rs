//! This module utilizes the symmetric primitives provided by [`Rust
//! Crypto`](https://github.com/RustCrypto). The streaming interface, enabled using the feature
//! `stream` is a small wrapper around [`aead_stream`]. This feature enables an interface
//! to encrypt data using asynchronous byte streams, specifically from an
//! [AsyncRead][`futures::io::AsyncRead`] into an [AsyncWrite][`futures::io::AsyncWrite`].

use alloc::string::ToString;
use alloc::vec::Vec;

use crate::artifacts::{PublicKey, UserSecretKey, VerifyingKey};
use crate::client::*;
use crate::error::Error;
use crate::identity::{EncryptionPolicy, Policy};

use aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use ibe::kem::cgw_kv::CGWKV;
use rand::{CryptoRng, RngCore};

#[cfg(feature = "stream")]
pub mod stream;

/// In-memory configuration for a [`Sealer`].
#[derive(Debug)]
pub struct SealerMemoryConfig {
    key: [u8; KEY_SIZE],
    nonce: [u8; IV_SIZE],
    version: u16,
}

/// In-memory configuration for an [`Unsealer`].
#[derive(Debug)]
pub struct UnsealerMemoryConfig {
    message_len: usize,
    aad: Vec<u8>,
}

impl SealerConfig for SealerMemoryConfig {}
impl super::sealed::SealerConfig for SealerMemoryConfig {}

impl UnsealerConfig for UnsealerMemoryConfig {}
impl super::sealed::UnsealerConfig for UnsealerMemoryConfig {}

impl From<aead::Error> for Error {
    fn from(_: aead::Error) -> Self {
        Self::Symmetric
    }
}

impl From<aes_gcm::aes::cipher::InvalidLength> for Error {
    fn from(_: aes_gcm::aes::cipher::InvalidLength) -> Self {
        Self::Symmetric
    }
}

/// The AEAD plaintext as this version writes it.
///
/// `pub_pol` is a copy of the sender's public signing policy, the same value
/// that goes into `h_sig_ext` outside the AEAD. Only the copy in here is
/// covered by the AEAD, so a reader can tell that a party on the wire replaced
/// the header signature block with one made by another signing key.
///
/// The copy is authenticated against the DEM key, not against the sender's
/// signing key, so it covers a party on the wire and nobody who holds the DEM
/// key themselves. Read it as a check against the wire, not as sender
/// authentication. Binding the policy under something only the sender controls
/// is a design change, not this check.
///
/// That describes format 2. In format 3 the header signature block is AEAD
/// associated data and is covered by the message signature, so the copy adds
/// nothing there; it stays so that both formats share one plaintext layout.
#[derive(Debug, Serialize, Deserialize)]
struct MessageAndSignature {
    message: Vec<u8>,
    sig: SignatureExt,
    pub_pol: Policy,
}

/// The part of that plaintext every version writes.
///
/// bincode encodes fields positionally and ignores trailing bytes, so this
/// decodes both a container sealed by this version and one sealed before
/// `pub_pol` existed. The reader decodes this and inspects what follows
/// itself, rather than decoding a shape an older sealer never wrote.
#[derive(Debug, Serialize, Deserialize)]
struct MessageAndSignaturePrefix {
    message: Vec<u8>,
    sig: SignatureExt,
}

impl<'r, R: RngCore + CryptoRng> Sealer<'r, R, SealerMemoryConfig> {
    /// Create a new [`Sealer`].
    pub fn new(
        mpk: &PublicKey<CGWKV>,
        policies: &EncryptionPolicy,
        pub_sign_key: &SigningKeyExt,
        rng: &'r mut R,
    ) -> Result<Self, Error> {
        let (header, ss) = Header::new(mpk, policies, rng)?;
        let Algorithm::Aes128Gcm(iv) = header.algo;

        let mut key = [0u8; KEY_SIZE];
        let mut nonce = [0u8; IV_SIZE];
        key.copy_from_slice(&ss.0[..KEY_SIZE]);
        nonce.copy_from_slice(&iv.0[..IV_SIZE]);

        Ok(Self {
            rng,
            header,
            pub_sign_key: crate::client::canonical_signing_key(pub_sign_key),
            priv_sign_key: None,
            config: SealerMemoryConfig {
                key,
                nonce,
                version: VERSION_2,
            },
        })
    }

    /// Choose the container format to write: [`VERSION_2`], the default, or [`VERSION_3`].
    ///
    /// Format 3 authenticates the preamble and the header-signature block as well (see
    /// [`VERSION_3`]). Only readers from the release that introduced it open it, so opt in only
    /// when every recipient's reader is that recent.
    ///
    /// Errors on a version this sealer cannot write.
    pub fn with_version(mut self, version: u16) -> Result<Self, Error> {
        self.config.version = memory::writable_version(version)?;
        Ok(self)
    }

    /// Adds a format-3 header extension. Test-only.
    ///
    /// No extension identifier is allocated yet, so there is nothing a caller could write
    /// legitimately, and a public writer would let callers claim identifiers pg-core has yet to
    /// allocate. It exists so readers can be tested against extensions a real sealer wrote.
    #[cfg(feature = "test")]
    #[doc(hidden)]
    pub fn with_extension(mut self, id: u16, data: Vec<u8>) -> Self {
        self.header.extensions.insert(id, data);
        self
    }

    /// Seals the entire payload.
    pub fn seal(mut self, message: impl AsRef<[u8]>) -> Result<Vec<u8>, Error> {
        let message = message.as_ref();

        self.header = self.header.with_mode(Mode::InMemory {
            size: message.len().try_into()?,
        });

        let memory::SealPrefix {
            mut out,
            aad_len,
            signer,
        } = memory::seal_prefix(
            self.config.version,
            &self.header,
            &self.pub_sign_key,
            self.rng,
            message.len() + 1024,
        )?;

        let pub_pol = self.pub_sign_key.policy.clone();
        let m_sig_key = self.priv_sign_key.unwrap_or(self.pub_sign_key);
        let m_sig = signer.chain(message).sign(&m_sig_key.key.0, self.rng);

        let aead = Aes128Gcm::new_from_slice(&self.config.key)?;
        let nonce = Nonce::from(self.config.nonce);

        let enc_input = crate::bincode_compat::serialize(&MessageAndSignature {
            message: message.to_vec(),
            sig: SignatureExt {
                sig: m_sig,
                pol: m_sig_key.policy,
            },
            pub_pol,
        })?;

        let ciphertext = aead.encrypt(
            &nonce,
            Payload {
                msg: &enc_input,
                aad: &out[..aad_len],
            },
        )?;

        out.extend_from_slice(&ciphertext);

        Ok(out)
    }
}

impl Unsealer<Vec<u8>, UnsealerMemoryConfig> {
    /// Create a new [`Unsealer`].
    ///
    /// Opens format 2 and format 3, dispatching on the version in the preamble.
    pub fn new(input: impl AsRef<[u8]>, vk: &VerifyingKey) -> Result<Self, Error> {
        let prefix = memory::open_prefix(input.as_ref(), vk)?;

        Ok(Self {
            version: prefix.version,
            header: prefix.header,
            pub_id: prefix.pub_id,
            r: prefix.ct.to_vec(),
            verifier: prefix.verifier,
            vk: vk.clone(),
            config: UnsealerMemoryConfig {
                message_len: prefix.message_len,
                aad: prefix.aad.to_vec(),
            },
        })
    }

    /// Unseals the payload.
    pub fn unseal(
        self,
        ident: &str,
        usk: &UserSecretKey<CGWKV>,
    ) -> Result<(Vec<u8>, VerificationResult), Error> {
        let rec_info = self
            .header
            .recipients
            .get(ident)
            .ok_or_else(|| Error::UnknownIdentifier(ident.to_string()))?;

        let ss = rec_info.decaps(usk)?;
        let key = &ss.0[..KEY_SIZE];

        let Algorithm::Aes128Gcm(iv) = self.header.algo;

        let aead = Aes128Gcm::new_from_slice(key)?;
        let nonce = Nonce::from(iv.0);

        let plain = aead.decrypt(
            &nonce,
            Payload {
                msg: &self.r,
                aad: &self.config.aad,
            },
        )?;

        let (msg, read): (MessageAndSignaturePrefix, usize) =
            crate::bincode_compat::deserialize_with_len(&plain)?;

        // A container sealed by this version carries the sender's public
        // signing policy behind the message signature, under the AEAD. The
        // header signature outside the AEAD claims a policy too; if they
        // disagree, that block was swapped. Nothing following means the sealer
        // predates the copy. Both readings are authenticated against the DEM
        // key and reach no further, so the absence branch is not the safe half
        // of the two — see the note on `MessageAndSignature`.
        if let Some(trailing) = plain.get(read..).filter(|t| !t.is_empty()) {
            let sealed_pub_pol: Policy = crate::bincode_compat::deserialize(trailing)?;

            if sealed_pub_pol != self.pub_id {
                return Err(Error::IncorrectSignature);
            }
        }

        let id = msg.sig.pol.derive_ibs()?;

        if !self
            .verifier
            .chain(&msg.message)
            .verify(&self.vk.0, &msg.sig.sig, &id)
        {
            return Err(Error::IncorrectSignature);
        }

        debug_assert_eq!(self.config.message_len, msg.message.len());

        let private = if self.pub_id == msg.sig.pol {
            None
        } else {
            Some(msg.sig.pol)
        };

        Ok((
            msg.message,
            VerificationResult {
                public: self.pub_id,
                private,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test::TestSetup;
    use crate::util::preamble_checked;
    use ibs::gg::Signer;

    #[test]
    fn test_seal_memory() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        // Alice email
        let pub_sign_key = &setup.signing_keys[0];
        // Alice bsn
        let priv_sign_key = &setup.signing_keys[1];

        let input = b"SECRET DATA";
        let sealed = Sealer::<_, SealerMemoryConfig>::new(
            &setup.ibe_pk,
            &setup.policy,
            pub_sign_key,
            &mut rng,
        )
        .unwrap()
        .with_priv_signing_key(priv_sign_key.clone())
        .seal(input)
        .unwrap();

        // Take Bob's USK for email + name
        let usk = &setup.usks[2];
        let (original, verified_policy) =
            Unsealer::<_, UnsealerMemoryConfig>::new(sealed, &setup.ibs_pk)
                .unwrap()
                .unseal("Bob", usk)
                .unwrap();

        assert_eq!(&input.to_vec(), &original);

        let expected = VerificationResult {
            public: setup.policies[0].clone(),
            private: Some(setup.policies[1].clone()),
        };

        assert_eq!(&verified_policy, &expected);
    }

    #[test]
    fn test_seal_unseal_wrong_usk() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let pub_sign_key = &setup.signing_keys[0];
        let priv_sign_key = &setup.signing_keys[1];

        let input = b"SECRET DATA";
        let sealed = Sealer::<_, SealerMemoryConfig>::new(
            &setup.ibe_pk,
            &setup.policy,
            pub_sign_key,
            &mut rng,
        )
        .unwrap()
        .with_priv_signing_key(priv_sign_key.clone())
        .seal(input)
        .unwrap();

        // Take Charlie's USK for only name.
        let usk = &setup.usks[4];
        let res = Unsealer::<_, UnsealerMemoryConfig>::new(sealed, &setup.ibs_pk)
            .unwrap()
            .unseal("Charlie", usk);

        assert!(matches!(res, Err(Error::KEM)));
    }

    #[test]
    fn test_seal_unseal_wrong_id() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let pub_sign_key = &setup.signing_keys[0];
        let priv_sign_key = &setup.signing_keys[1];

        let input = b"SECRET DATA";
        let sealed = Sealer::<_, SealerMemoryConfig>::new(
            &setup.ibe_pk,
            &setup.policy,
            pub_sign_key,
            &mut rng,
        )
        .unwrap()
        .with_priv_signing_key(priv_sign_key.clone())
        .seal(input)
        .unwrap();

        let usk = &setup.usks[4];
        let res = Unsealer::<_, UnsealerMemoryConfig>::new(sealed, &setup.ibs_pk)
            .unwrap()
            .unseal("Daniel", usk);

        assert!(matches!(res, Err(Error::UnknownIdentifier(_))));
    }

    #[test]
    fn test_unseal_rejects_empty_input() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let res = Unsealer::<_, UnsealerMemoryConfig>::new(&[] as &[u8], &setup.ibs_pk);
        // Must not panic — should surface as NotPostGuard / FormatViolation.
        assert!(res.is_err());
    }

    #[test]
    fn test_unseal_rejects_truncated_after_preamble() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let pub_sign_key = &setup.signing_keys[0];
        let priv_sign_key = &setup.signing_keys[1];

        let sealed = Sealer::<_, SealerMemoryConfig>::new(
            &setup.ibe_pk,
            &setup.policy,
            pub_sign_key,
            &mut rng,
        )
        .unwrap()
        .with_priv_signing_key(priv_sign_key.clone())
        .seal(b"SECRET DATA")
        .unwrap();

        // Keep the full preamble (so header_len parses) but truncate the body.
        let mut truncated = sealed;
        truncated.truncate(PREAMBLE_SIZE + 1);

        let res = Unsealer::<_, UnsealerMemoryConfig>::new(truncated, &setup.ibs_pk);
        match res {
            Err(Error::FormatViolation(_)) => {}
            other => panic!("expected FormatViolation, got {:?}", other),
        }
    }

    #[test]
    fn test_unseal_rejects_garbage_input() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        // 1 KiB of zeros — no valid prelude, no valid lengths.
        let garbage = vec![0u8; 1024];
        let res = Unsealer::<_, UnsealerMemoryConfig>::new(garbage, &setup.ibs_pk);
        assert!(res.is_err());
    }

    fn seal_memory<R: rand::RngCore + rand::CryptoRng>(setup: &TestSetup, rng: &mut R) -> Vec<u8> {
        let pub_sign_key = &setup.signing_keys[0];
        let priv_sign_key = &setup.signing_keys[1];
        Sealer::<_, SealerMemoryConfig>::new(&setup.ibe_pk, &setup.policy, pub_sign_key, rng)
            .unwrap()
            .with_priv_signing_key(priv_sign_key.clone())
            .seal(b"SECRET DATA")
            .unwrap()
    }

    #[test]
    fn test_unseal_rejects_input_shorter_than_preamble() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        // One byte short of a preamble — preamble split must fail cleanly.
        let buf = vec![0u8; PREAMBLE_SIZE - 1];
        match Unsealer::<_, UnsealerMemoryConfig>::new(buf, &setup.ibs_pk) {
            Err(Error::FormatViolation(msg)) => assert!(msg.contains("preamble")),
            other => panic!("expected FormatViolation(preamble), got {:?}", other),
        }
    }

    #[test]
    fn test_unseal_rejects_truncated_inside_header() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let sealed = seal_memory(&setup, &mut rng);

        // Keep preamble intact but drop most of the header.
        let mut truncated = sealed;
        truncated.truncate(PREAMBLE_SIZE + 4);

        match Unsealer::<_, UnsealerMemoryConfig>::new(truncated, &setup.ibs_pk) {
            Err(Error::FormatViolation(msg)) => assert!(msg.contains("header")),
            other => panic!("expected FormatViolation(header), got {:?}", other),
        }
    }

    #[test]
    fn test_unseal_rejects_truncated_before_sig_len() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let sealed = seal_memory(&setup, &mut rng);

        // Parse the header length so we know where the sig length begins,
        // then cut the input right before the sig length bytes.
        let (_, header_len) =
            preamble_checked(&sealed[..PREAMBLE_SIZE]).expect("preamble should parse");
        let cut = PREAMBLE_SIZE + header_len;

        // Ensure we're strictly before the end of the sig-length field.
        assert!(cut + SIG_SIZE_SIZE <= sealed.len());

        let truncated = sealed[..cut + 1].to_vec();

        match Unsealer::<_, UnsealerMemoryConfig>::new(truncated, &setup.ibs_pk) {
            Err(Error::FormatViolation(msg)) => {
                assert!(msg.contains("header signature length"))
            }
            other => panic!(
                "expected FormatViolation(header signature length), got {:?}",
                other
            ),
        }
    }

    #[test]
    fn test_unseal_rejects_truncated_inside_sig_bytes() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let sealed = seal_memory(&setup, &mut rng);

        let (_, header_len) =
            preamble_checked(&sealed[..PREAMBLE_SIZE]).expect("preamble should parse");
        // Keep preamble + header + sig-length + 1 byte of sig — sig is then truncated.
        let cut = PREAMBLE_SIZE + header_len + SIG_SIZE_SIZE + 1;
        assert!(cut < sealed.len(), "sealed output unexpectedly short");

        let truncated = sealed[..cut].to_vec();

        match Unsealer::<_, UnsealerMemoryConfig>::new(truncated, &setup.ibs_pk) {
            Err(Error::FormatViolation(msg)) => {
                assert!(msg.contains("header signature") && !msg.contains("length"))
            }
            other => panic!(
                "expected FormatViolation(header signature), got {:?}",
                other
            ),
        }
    }

    /// Splits a sealed in-memory container into the header bytes, the header
    /// signature block and the ciphertext.
    fn split_container(sealed: &[u8]) -> (&[u8], &[u8], &[u8]) {
        let (_, header_len) =
            preamble_checked(&sealed[..PREAMBLE_SIZE]).expect("preamble should parse");
        let sig_len_at = PREAMBLE_SIZE + header_len;
        let sig_len = u32::from_be_bytes(
            sealed[sig_len_at..sig_len_at + SIG_SIZE_SIZE]
                .try_into()
                .unwrap(),
        ) as usize;
        let sig_at = sig_len_at + SIG_SIZE_SIZE;

        (
            &sealed[PREAMBLE_SIZE..sig_len_at],
            &sealed[sig_at..sig_at + sig_len],
            &sealed[sig_at + sig_len..],
        )
    }

    /// The attack: keep the preamble, header and ciphertext byte for byte, and
    /// replace only the header signature block with one made over the same
    /// header bytes by another signing key, carrying that key's policy.
    fn swap_header_signature<R: rand::RngCore + rand::CryptoRng>(
        sealed: &[u8],
        attacker: &crate::artifacts::SigningKeyExt,
        rng: &mut R,
    ) -> Vec<u8> {
        let (header_bytes, _, ct) = split_container(sealed);

        let h_sig_ext = SignatureExt {
            sig: Signer::new().chain(header_bytes).sign(&attacker.key.0, rng),
            pol: attacker.policy.clone(),
        };
        let h_sig_ext_bytes = crate::bincode_compat::serialize(&h_sig_ext).unwrap();

        let mut out = sealed[..PREAMBLE_SIZE + header_bytes.len()].to_vec();
        out.extend_from_slice(&(h_sig_ext_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&h_sig_ext_bytes);
        out.extend_from_slice(ct);

        out
    }

    /// A container sealed before the AEAD carried a copy of the public signing
    /// policy: same bytes, but with the appended policy cut off the plaintext
    /// and the ciphertext recomputed.
    fn strip_pub_pol(sealed: &[u8], ident: &str, usk: &UserSecretKey<CGWKV>) -> Vec<u8> {
        let (header_bytes, _, ct) = split_container(sealed);
        let header: Header = crate::bincode_compat::deserialize(header_bytes).unwrap();
        let ss = header.recipients.get(ident).unwrap().decaps(usk).unwrap();

        let Algorithm::Aes128Gcm(iv) = header.algo;
        let aead = Aes128Gcm::new_from_slice(&ss.0[..KEY_SIZE]).unwrap();
        let nonce = Nonce::from(iv.0);

        let plain = aead.decrypt(&nonce, ct).unwrap();
        let (_, read): (MessageAndSignaturePrefix, usize) =
            crate::bincode_compat::deserialize_with_len(&plain).unwrap();
        assert!(
            read < plain.len(),
            "the sealer wrote no appended policy — nothing to strip"
        );

        let mut out = sealed[..sealed.len() - ct.len()].to_vec();
        out.extend_from_slice(&aead.encrypt(&nonce, &plain[..read]).unwrap());

        out
    }

    /// Replacing the header signature with one made by another signing key over
    /// the same header bytes must be rejected: the AEAD-protected copy of the
    /// public signing policy no longer matches the one the block claims.
    #[test]
    fn test_unseal_rejects_swapped_header_signature() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let sealed = seal_memory(&setup, &mut rng);

        // Charlie's name-only key — a key the PKG hands to whoever authenticates
        // as Charlie, which is exactly what makes the swap cheap.
        let swapped = swap_header_signature(&sealed, &setup.signing_keys[4], &mut rng);

        let unsealer = Unsealer::<_, UnsealerMemoryConfig>::new(swapped, &setup.ibs_pk)
            .expect("the swapped header signature still verifies — that is the attack");
        assert_eq!(
            unsealer.pub_id, setup.policies[4],
            "the container now claims the attacker as public sender"
        );

        match unsealer.unseal("Bob", &setup.usks[2]) {
            Err(Error::IncorrectSignature) => {}
            other => panic!("expected IncorrectSignature, got {:?}", other),
        }
    }

    /// A container sealed by a pg-core that predates the appended copy carries
    /// nothing behind the message signature. It must still unseal, and report
    /// the same sender it always did.
    #[test]
    fn test_unseal_accepts_container_without_appended_policy() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let sealed = seal_memory(&setup, &mut rng);
        let legacy = strip_pub_pol(&sealed, "Bob", &setup.usks[2]);

        let (plain, verified) = Unsealer::<_, UnsealerMemoryConfig>::new(legacy, &setup.ibs_pk)
            .unwrap()
            .unseal("Bob", &setup.usks[2])
            .expect("a container without the appended policy must still open");

        assert_eq!(&plain, b"SECRET DATA");
        assert_eq!(
            verified,
            VerificationResult {
                public: setup.policies[0].clone(),
                private: Some(setup.policies[1].clone()),
            }
        );
    }

    #[test]
    fn test_unseal_rejects_wrong_prelude() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let mut sealed = seal_memory(&setup, &mut rng);

        // Flip a byte in the prelude — must fall through as NotPostGuard,
        // never panic.
        sealed[0] = sealed[0].wrapping_add(1);

        match Unsealer::<_, UnsealerMemoryConfig>::new(sealed, &setup.ibs_pk) {
            Err(Error::NotPostGuard) => {}
            other => panic!("expected NotPostGuard, got {:?}", other),
        }
    }

    // Format 3. Each mutation test below changes one region of a container the sealer wrote and
    // requires the reader to refuse it. A test that only round-trips would pass just as well if
    // the binding covered nothing.

    const MESSAGE: &[u8] = b"SECRET DATA";

    /// Seals [`MESSAGE`] for Bob and Charlie as format 3, with Alice's email as public and her
    /// BSN as private signing key — the same setup as [`seal_memory`].
    fn seal_3<R: rand::RngCore + rand::CryptoRng>(
        setup: &TestSetup,
        rng: &mut R,
        extensions: &[(u16, &[u8])],
    ) -> Vec<u8> {
        let mut sealer = Sealer::<_, SealerMemoryConfig>::new(
            &setup.ibe_pk,
            &setup.policy,
            &setup.signing_keys[0],
            rng,
        )
        .unwrap()
        .with_priv_signing_key(setup.signing_keys[1].clone())
        .with_version(VERSION_3)
        .unwrap();

        for (id, data) in extensions {
            sealer = sealer.with_extension(*id, data.to_vec());
        }

        sealer.seal(MESSAGE).unwrap()
    }

    /// Opens `ct` as Bob, the whole way: header, AEAD, both signatures.
    fn open(setup: &TestSetup, ct: Vec<u8>) -> Result<(Vec<u8>, VerificationResult), Error> {
        Unsealer::<_, UnsealerMemoryConfig>::new(ct, &setup.ibs_pk)?.unseal("Bob", &setup.usks[2])
    }

    /// Splits a format-3 container into its preamble, header, header-signature block (length
    /// prefix included) and ciphertext.
    fn split_3(sealed: &[u8]) -> (&[u8], &[u8], &[u8], &[u8]) {
        let header_len = u32::from_be_bytes(
            sealed[PREAMBLE_SIZE_3 - HEADER_SIZE_SIZE..PREAMBLE_SIZE_3]
                .try_into()
                .unwrap(),
        ) as usize;
        let sig_len_at = PREAMBLE_SIZE_3 + header_len;
        let sig_len = u32::from_be_bytes(
            sealed[sig_len_at..sig_len_at + SIG_SIZE_SIZE]
                .try_into()
                .unwrap(),
        ) as usize;
        let ct_at = sig_len_at + SIG_SIZE_SIZE + sig_len;

        (
            &sealed[..PREAMBLE_SIZE_3],
            &sealed[PREAMBLE_SIZE_3..sig_len_at],
            &sealed[sig_len_at..ct_at],
            &sealed[ct_at..],
        )
    }

    /// Assembles a format-3 container from the first eight bytes of `preamble`, `header` (the
    /// header length is rewritten to match), a header signature over preamble ‖ header made with
    /// `signer`'s key and carrying `signer`'s policy, and `ct`.
    fn assemble_3<R: rand::RngCore + rand::CryptoRng>(
        preamble: &[u8],
        header: &[u8],
        signer: &crate::artifacts::SigningKeyExt,
        rng: &mut R,
        ct: &[u8],
    ) -> Vec<u8> {
        let mut out = preamble[..PREAMBLE_SIZE_3 - HEADER_SIZE_SIZE].to_vec();
        out.extend_from_slice(&(header.len() as u32).to_be_bytes());
        out.extend_from_slice(header);

        let block = crate::bincode_compat::serialize(&SignatureExt {
            sig: Signer::new().chain(&out).sign(&signer.key.0, rng),
            pol: signer.policy.clone(),
        })
        .unwrap();
        out.extend_from_slice(&(block.len() as u32).to_be_bytes());
        out.extend_from_slice(&block);
        out.extend_from_slice(ct);

        out
    }

    #[test]
    fn test_format_3_round_trip() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let sealed = seal_3(&setup, &mut rng, &[]);

        assert_eq!(&sealed[..PRELUDE_SIZE], &PRELUDE);
        assert_eq!(&sealed[4..6], &VERSION_3.to_be_bytes(), "version at 4..6");
        assert_eq!(&sealed[6..8], &[0, 1], "suite 1 at 6..8");

        let unsealer = Unsealer::<_, UnsealerMemoryConfig>::new(sealed, &setup.ibs_pk).unwrap();
        assert_eq!(unsealer.version, VERSION_3);
        assert!(unsealer.header.extensions.is_empty());

        let (plain, verified) = unsealer.unseal("Bob", &setup.usks[2]).unwrap();
        assert_eq!(plain, MESSAGE);
        assert_eq!(
            verified,
            VerificationResult {
                public: setup.policies[0].clone(),
                private: Some(setup.policies[1].clone()),
            }
        );
    }

    /// Without the opt-in the sealer still writes format 2, which every published reader opens.
    #[test]
    fn test_default_is_format_2() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let sealed = seal_memory(&setup, &mut rng);

        assert_eq!(&sealed[4..6], &VERSION_2.to_be_bytes());

        let unsealer = Unsealer::<_, UnsealerMemoryConfig>::new(sealed, &setup.ibs_pk).unwrap();
        assert_eq!(unsealer.version, VERSION_2);
        assert!(unsealer.config.aad.is_empty(), "format 2 has no AAD");
    }

    #[test]
    fn test_with_version_rejects_what_it_cannot_write() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        for version in [VERSION_0, VERSION_1, 4, u16::MAX] {
            let res = Sealer::<_, SealerMemoryConfig>::new(
                &setup.ibe_pk,
                &setup.policy,
                &setup.signing_keys[0],
                &mut rng,
            )
            .unwrap()
            .with_version(version);

            match res {
                Err(Error::IncorrectVersion { found, .. }) => assert_eq!(found, version),
                other => panic!("version {version}: expected IncorrectVersion, got {other:?}"),
            }
        }
    }

    /// Format 2 has no room for extensions, and its readers would ignore a critical marker, so
    /// sealing format 2 with one set fails instead of dropping it.
    #[test]
    fn test_format_2_refuses_to_seal_extensions() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let res = Sealer::<_, SealerMemoryConfig>::new(
            &setup.ibe_pk,
            &setup.policy,
            &setup.signing_keys[0],
            &mut rng,
        )
        .unwrap()
        .with_extension(0x0001, b"ext".to_vec())
        .seal(MESSAGE);

        assert!(matches!(res, Err(Error::ConstraintViolation)), "{res:?}");
    }

    /// The version field is the dispatch point. Flipped bits there must never yield an opened
    /// container: not as format 3, and not as format 2 read from a format-3 layout.
    #[test]
    fn test_format_3_rejects_flipped_version_byte() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let sealed = seal_3(&setup, &mut rng, &[]);

        for at in PRELUDE_SIZE..PRELUDE_SIZE + VERSION_SIZE {
            for mask in [0x01, 0x02, 0x03, 0x80, 0xff] {
                let mut flipped = sealed.clone();
                flipped[at] ^= mask;

                let res = open(&setup, flipped);
                assert!(res.is_err(), "byte {at} ^ {mask:#04x} opened: {res:?}");
            }
        }

        // 3 -> 2: read as format 2, the suite and the top of the header length become a garbage
        // header length.
        let mut as_2 = sealed.clone();
        as_2[5] = 2;
        assert!(matches!(open(&setup, as_2), Err(Error::FormatViolation(_))));

        // And the other way: a format-2 container relabelled as format 3 reads the top of its
        // header length as suite 0.
        let mut as_3 = seal_memory(&setup, &mut rng);
        as_3[5] = 3;
        assert!(matches!(
            open(&setup, as_3),
            Err(Error::SuiteNotSupported(0))
        ));
    }

    #[test]
    fn test_format_3_rejects_flipped_suite_byte() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let sealed = seal_3(&setup, &mut rng, &[]);

        for at in PRELUDE_SIZE + VERSION_SIZE..PRELUDE_SIZE + VERSION_SIZE + SUITE_SIZE {
            for mask in [0x01, 0x02, 0x80, 0xff] {
                let mut flipped = sealed.clone();
                flipped[at] ^= mask;

                match open(&setup, flipped) {
                    Err(Error::SuiteNotSupported(_)) => {}
                    other => {
                        panic!("byte {at} ^ {mask:#04x}: expected SuiteNotSupported, got {other:?}")
                    }
                }
            }
        }
    }

    /// `0` is reserved, so a zero-filled suite field fails loudly instead of naming a suite.
    #[test]
    fn test_format_3_rejects_suite_zero() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let mut sealed = seal_3(&setup, &mut rng, &[]);
        sealed[6..8].copy_from_slice(&[0, 0]);

        match Unsealer::<_, UnsealerMemoryConfig>::new(sealed, &setup.ibs_pk) {
            Err(Error::SuiteNotSupported(0)) => {}
            other => panic!("expected SuiteNotSupported(0), got {other:?}"),
        }
    }

    /// The swap #338 measured: keep everything else byte for byte and replace the
    /// header-signature block with one another signing key made over the same preamble ‖ header.
    /// In format 3 the block is AEAD associated data, so the GCM tag check refuses it — before
    /// the AEAD-side policy copy from #347 is ever consulted.
    #[test]
    fn test_format_3_rejects_swapped_header_signature() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let sealed = seal_3(&setup, &mut rng, &[]);
        let (preamble, header, _, ct) = split_3(&sealed);

        let swapped = assemble_3(preamble, header, &setup.signing_keys[4], &mut rng, ct);

        let unsealer = Unsealer::<_, UnsealerMemoryConfig>::new(swapped, &setup.ibs_pk)
            .expect("the swapped header signature still verifies — that is the attack");
        assert_eq!(unsealer.pub_id, setup.policies[4]);

        match unsealer.unseal("Bob", &setup.usks[2]) {
            Err(Error::Symmetric) => {}
            other => panic!("expected the AEAD to refuse, got {other:?}"),
        }
    }

    #[test]
    fn test_format_3_rejects_modified_header() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let sealed = seal_3(&setup, &mut rng, &[]);
        let (_, header, _, _) = split_3(&sealed);

        // A byte flipped anywhere in the header breaks the header signature.
        for at in [0, header.len() / 2, header.len() - 1] {
            let mut modified = sealed.clone();
            modified[PREAMBLE_SIZE_3 + at] ^= 0x01;

            match Unsealer::<_, UnsealerMemoryConfig>::new(modified, &setup.ibs_pk) {
                Err(_) => {}
                Ok(_) => panic!("header byte {at} flipped and the container still parsed"),
            }
        }
    }

    /// A header changed in a way that leaves the key and nonce alone and then re-signed by
    /// another key passes the header signature, so what refuses it is the header's place in the
    /// AEAD associated data.
    #[test]
    fn test_format_3_rejects_re_signed_modified_header() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let sealed = seal_3(&setup, &mut rng, &[]);
        let (preamble, _, _, ct) = split_3(&sealed);

        let mut header = Unsealer::<_, UnsealerMemoryConfig>::new(sealed.clone(), &setup.ibs_pk)
            .unwrap()
            .header;
        header.extensions.insert(0x0001, b"added".to_vec());
        let (_, header) = header.to_bytes_3().unwrap();

        let modified = assemble_3(preamble, &header, &setup.signing_keys[4], &mut rng, ct);

        let unsealer = Unsealer::<_, UnsealerMemoryConfig>::new(modified, &setup.ibs_pk)
            .expect("the re-signed header verifies");
        assert_eq!(unsealer.header.extensions.len(), 1);

        match unsealer.unseal("Bob", &setup.usks[2]) {
            Err(Error::Symmetric) => {}
            other => panic!("expected the AEAD to refuse, got {other:?}"),
        }
    }

    /// The AEAD binds the header-signature block against a party on the wire, not against a
    /// recipient: one holds the DEM key and can re-encrypt under new associated data. What
    /// stops that recipient is the message signature, which in format 3 covers the block too.
    #[test]
    fn test_format_3_message_signature_covers_header_signature_block() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let sealed = seal_3(&setup, &mut rng, &[]);
        let (preamble, header, _, ct) = split_3(&sealed);

        // Bob decrypts the original.
        let original =
            Unsealer::<_, UnsealerMemoryConfig>::new(sealed.clone(), &setup.ibs_pk).unwrap();
        let ss = original.header.recipients["Bob"]
            .decaps(&setup.usks[2])
            .unwrap();
        let Algorithm::Aes128Gcm(iv) = original.header.algo;
        let aead = Aes128Gcm::new_from_slice(&ss.0[..KEY_SIZE]).unwrap();
        let nonce = Nonce::from(iv.0);
        let plain = aead
            .decrypt(
                &nonce,
                Payload {
                    msg: ct,
                    aad: &original.config.aad,
                },
            )
            .unwrap();
        let mut inner: MessageAndSignature = crate::bincode_compat::deserialize(&plain).unwrap();

        // He swaps in his own header-signature block, makes the policy copy inside the AEAD agree
        // with it, and re-encrypts under the new associated data. The message signature he
        // cannot redo without Alice's key.
        let signer = &setup.signing_keys[2];
        let prefix = assemble_3(preamble, header, signer, &mut rng, &[]);
        inner.pub_pol = signer.policy.clone();
        let reencrypted = aead
            .encrypt(
                &nonce,
                Payload {
                    msg: &crate::bincode_compat::serialize(&inner).unwrap(),
                    aad: &prefix,
                },
            )
            .unwrap();

        let mut forged = prefix;
        forged.extend_from_slice(&reencrypted);

        match open(&setup, forged) {
            Err(Error::IncorrectSignature) => {}
            other => panic!("expected the message signature to refuse, got {other:?}"),
        }
    }

    #[test]
    fn test_format_3_rejects_unknown_critical_extension() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        for id in [EXTENSION_CRITICAL, 0x8001, 0xffff] {
            let sealed = seal_3(&setup, &mut rng, &[(0x0001, b"fine"), (id, b"must know")]);

            match Unsealer::<_, UnsealerMemoryConfig>::new(sealed, &setup.ibs_pk) {
                Err(Error::UnknownCriticalExtension(found)) => assert_eq!(found, id),
                other => panic!("{id:#06x}: expected UnknownCriticalExtension, got {other:?}"),
            }
        }
    }

    #[test]
    fn test_format_3_ignores_unknown_non_critical_extension() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let sealed = seal_3(&setup, &mut rng, &[(0x0001, b"one"), (0x7fff, b"")]);

        let unsealer = Unsealer::<_, UnsealerMemoryConfig>::new(sealed, &setup.ibs_pk).unwrap();
        assert_eq!(unsealer.header.extensions[&0x0001], b"one");
        assert_eq!(unsealer.header.extensions[&0x7fff], b"");

        let (plain, _) = unsealer.unseal("Bob", &setup.usks[2]).unwrap();
        assert_eq!(plain, MESSAGE);
    }

    /// The header carries the nonce as a byte string, so its length is checked against the one
    /// the suite requires. Re-signed with the sender's own key, so only that check stands in
    /// the way.
    #[test]
    fn test_format_3_rejects_nonce_of_the_wrong_length() {
        #[derive(Serialize)]
        struct Header3 {
            recipients: alloc::collections::BTreeMap<alloc::string::String, RecipientHeader>,
            nonce: Vec<u8>,
            mode: Mode,
            extensions: alloc::collections::BTreeMap<u16, Vec<u8>>,
        }

        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let sealed = seal_3(&setup, &mut rng, &[]);
        let (preamble, _, _, ct) = split_3(&sealed);
        let header = Unsealer::<_, UnsealerMemoryConfig>::new(sealed.clone(), &setup.ibs_pk)
            .unwrap()
            .header;

        for len in [0, IV_SIZE - 1, IV_SIZE + 1] {
            let wire = crate::bincode_compat::serialize(&Header3 {
                recipients: header.recipients.clone(),
                nonce: vec![0u8; len],
                mode: header.mode,
                extensions: header.extensions.clone(),
            })
            .unwrap();
            let forged = assemble_3(preamble, &wire, &setup.signing_keys[0], &mut rng, ct);

            match Unsealer::<_, UnsealerMemoryConfig>::new(forged, &setup.ibs_pk) {
                Err(Error::FormatViolation(what)) => assert_eq!(what, "nonce"),
                other => panic!("{len}-byte nonce: expected FormatViolation, got {other:?}"),
            }
        }
    }

    /// Pins each element's coverage to the binding rule, byte range for byte range.
    ///
    /// The mutation tests reject what a mismatch between sealer and reader would let through.
    /// This one rejects a binding that sealer and reader narrow together: another
    /// implementation of format 3 has to authenticate exactly these bytes to interoperate.
    #[test]
    fn test_format_3_binding_covers_what_precedes_each_element() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let sealed = seal_3(&setup, &mut rng, &[]);
        let (preamble, header, block, ct) = split_3(&sealed);
        let preamble_header = &sealed[..preamble.len() + header.len()];
        let whole_prefix = &sealed[..sealed.len() - ct.len()];

        let h_sig_ext: SignatureExt =
            crate::bincode_compat::deserialize(&block[SIG_SIZE_SIZE..]).unwrap();
        let sender = h_sig_ext.pol.derive_ibs().unwrap();
        let verifies = |signed: &[u8], sig, id| {
            ibs::gg::Verifier::default()
                .chain(signed)
                .verify(&setup.ibs_pk.0, sig, id)
        };

        // Header signature: preamble ‖ header, and not the header alone.
        assert!(verifies(preamble_header, &h_sig_ext.sig, &sender));
        assert!(!verifies(header, &h_sig_ext.sig, &sender));

        // AEAD associated data: preamble ‖ header ‖ header-signature block, and nothing shorter.
        let unsealer =
            Unsealer::<_, UnsealerMemoryConfig>::new(sealed.clone(), &setup.ibs_pk).unwrap();
        let ss = unsealer.header.recipients["Bob"]
            .decaps(&setup.usks[2])
            .unwrap();
        let Algorithm::Aes128Gcm(iv) = unsealer.header.algo;
        let aead = Aes128Gcm::new_from_slice(&ss.0[..KEY_SIZE]).unwrap();
        let decrypts = |aad: &[u8]| {
            aead.decrypt(&Nonce::from(iv.0), Payload { msg: ct, aad })
                .ok()
        };

        assert_eq!(unsealer.config.aad, whole_prefix);
        assert!(decrypts(b"").is_none());
        assert!(decrypts(preamble_header).is_none());
        let plain = decrypts(whole_prefix).expect("the whole prefix is the AAD");

        // Message signature: preamble ‖ header ‖ header-signature block ‖ message.
        let inner: MessageAndSignature = crate::bincode_compat::deserialize(&plain).unwrap();
        let signer = inner.sig.pol.derive_ibs().unwrap();
        let signed_with = |prefix: &[u8]| {
            let mut v = prefix.to_vec();
            v.extend_from_slice(&inner.message);
            v
        };

        assert!(verifies(
            &signed_with(whole_prefix),
            &inner.sig.sig,
            &signer
        ));
        assert!(!verifies(
            &signed_with(preamble_header),
            &inner.sig.sig,
            &signer
        ));
        assert!(!verifies(&signed_with(header), &inner.sig.sig, &signer));
    }

    #[test]
    fn test_format_3_rejects_truncation() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let sealed = seal_3(&setup, &mut rng, &[]);

        for len in [PREAMBLE_SIZE, PREAMBLE_SIZE_3 - 1, PREAMBLE_SIZE_3 + 1] {
            match Unsealer::<_, UnsealerMemoryConfig>::new(&sealed[..len], &setup.ibs_pk) {
                Err(Error::FormatViolation(_)) => {}
                other => panic!("cut at {len}: expected FormatViolation, got {other:?}"),
            }
        }

        let mut short = sealed;
        short.pop();
        assert!(matches!(open(&setup, short), Err(Error::Symmetric)));
    }
}
