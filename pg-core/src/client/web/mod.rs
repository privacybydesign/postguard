//! Implementation for the web, backed by [Web Crypto](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API).
//!
//! This module utilizes the symmetric primitives provided by [Web
//! Crypto](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API). The streaming
//! interface, enabled using the feature `"stream"` enables an interface to encrypt data from a
//! [`Stream<Item = Result<Uint8Array, JsValue>>`][`futures::stream::Stream`] into a
//! [`Sink<Uint8Array, Error = JsValue>`][`futures::sink::Sink`]. These can easily interact with
//! [Web Streams](https://developer.mozilla.org/en-US/docs/Web/API/Streams_API) using the
//! [wasm-streams](https://docs.rs/wasm-streams/latest/wasm_streams/index.html) crate.
//!
//! This module is only available on the `target = "wasm32-unknown-unknown"` and the output
//! _should_ be used in browser environments. This also greatly reduces the bundle size.
//!
//! This module can largely be simplified when [the AEAD crate](https://docs.rs/aead/latest/aead/index.html) will support async, see
//! [the relevant issue](https://github.com/RustCrypto/traits/issues/304).
//!

#[cfg(not(any(target_arch = "wasm32", docsrs)))]
compile_error!("\"web\" feature should only be enabled on wasm32 targets");

mod aesgcm;

#[cfg(feature = "stream")]
pub mod stream;

use super::web::aesgcm::encrypt;
use super::web::aesgcm::{decrypt, get_key};

use crate::artifacts::{PublicKey, UserSecretKey};
use crate::client::*;
use crate::error::Error;
use crate::identity::{EncryptionPolicy, Policy};

use ibe::kem::cgw_kv::CGWKV;

use js_sys::Error as JsError;
use js_sys::Uint8Array;
use rand::{CryptoRng, RngCore};
use wasm_bindgen::JsValue;

use alloc::string::ToString;
use alloc::vec::Vec;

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
    pub async fn seal(mut self, message: &Uint8Array) -> Result<Uint8Array, Error> {
        self.header = self.header.with_mode(Mode::InMemory {
            size: message.byte_length(),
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
            message.byte_length() as usize + 1024,
        )?;

        let m = message.to_vec();
        let pub_pol = self.pub_sign_key.policy.clone();
        let m_sig_key = self.priv_sign_key.unwrap_or(self.pub_sign_key);
        let m_sig = signer.chain(&m).sign(&m_sig_key.key.0, self.rng);

        let input = crate::bincode_compat::serialize(&MessageAndSignature {
            message: m,
            sig: SignatureExt {
                sig: m_sig,
                pol: m_sig_key.policy.clone(),
            },
            pub_pol,
        })?;

        let key = get_key(&self.config.key).await?;
        let ciphertext = encrypt(
            &key,
            &self.config.nonce,
            &Uint8Array::from(&out[..aad_len]),
            &Uint8Array::from(input.as_slice()),
        )
        .await?;

        out.extend_from_slice(&ciphertext.to_vec());

        Ok(Uint8Array::from(out.as_slice()))
    }
}

impl Unsealer<Uint8Array, UnsealerMemoryConfig> {
    /// Create a new [`Unsealer`].
    ///
    /// Opens format 2 and format 3, dispatching on the version in the preamble.
    pub fn new(input: &Uint8Array, vk: &VerifyingKey) -> Result<Self, Error> {
        let b = input.to_vec();
        let prefix = memory::open_prefix(&b, vk)?;

        Ok(Self {
            version: prefix.version,
            header: prefix.header,
            pub_id: prefix.pub_id,
            r: Uint8Array::from(prefix.ct),
            verifier: prefix.verifier,
            vk: vk.clone(),
            config: UnsealerMemoryConfig {
                message_len: prefix.message_len,
                aad: prefix.aad.to_vec(),
            },
        })
    }

    /// Unseals the payload.
    pub async fn unseal(
        self,
        ident: &str,
        usk: &UserSecretKey<CGWKV>,
    ) -> Result<(Uint8Array, VerificationResult), Error> {
        let rec_info = self
            .header
            .recipients
            .get(ident)
            .ok_or_else(|| Error::UnknownIdentifier(ident.to_string()))?;

        let ss = rec_info.decaps(usk)?;
        let key = get_key(&ss.0[..KEY_SIZE]).await?;

        let Algorithm::Aes128Gcm(iv) = self.header.algo;

        let aad = Uint8Array::from(self.config.aad.as_slice());
        let plain = decrypt(&key, &iv.0, &aad, &self.r).await?.to_vec();

        let (msg, read): (MessageAndSignaturePrefix, usize) =
            crate::bincode_compat::deserialize_with_len(&plain).map_err(Into::<Error>::into)?;

        // A container sealed by this version carries the sender's public
        // signing policy behind the message signature, under the AEAD. The
        // header signature outside the AEAD claims a policy too; if they
        // disagree, that block was swapped. Nothing following means the sealer
        // predates the copy. Both readings are authenticated against the DEM
        // key and reach no further, so the absence branch is not the safe half
        // of the two — see the note on `MessageAndSignature`.
        if let Some(trailing) = plain.get(read..).filter(|t| !t.is_empty()) {
            let sealed_pub_pol: Policy =
                crate::bincode_compat::deserialize(trailing).map_err(Into::<Error>::into)?;

            if sealed_pub_pol != self.pub_id {
                return Err(Error::IncorrectSignature);
            }
        }

        let id = msg.sig.pol.derive_ibs()?;
        let verified = self
            .verifier
            .chain(&msg.message)
            .verify(&self.vk.0, &msg.sig.sig, &id);

        if !verified {
            return Err(Error::IncorrectSignature.into());
        }

        debug_assert_eq!(self.config.message_len, msg.message.len());

        let res = Uint8Array::from(msg.message.as_slice());

        let private = if self.pub_id == msg.sig.pol {
            None
        } else {
            Some(msg.sig.pol)
        };

        Ok((
            res,
            VerificationResult {
                public: self.pub_id,
                private,
            },
        ))
    }
}

impl From<Error> for JsValue {
    fn from(err: Error) -> Self {
        JsError::new(&err.to_string()).into()
    }
}

impl From<JsValue> for Error {
    fn from(e: JsValue) -> Self {
        Error::JavaScript(e)
    }
}
