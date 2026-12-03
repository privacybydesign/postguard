//! Streaming mode.

use alloc::string::ToString;

use crate::artifacts::{PublicKey, SigningKeyExt, UserSecretKey, VerifyingKey};
use crate::client::*;
use crate::error::Error;
use crate::identity::{EncryptionPolicy, Policy};
use ibe::kem::cgw_kv::CGWKV;
use ibs::gg::{Identity, Signature, Verifier, SIG_BYTES};

use aead::KeyInit;
use aead_stream::{DecryptorBE32, EncryptorBE32};
use aes_gcm::Aes128Gcm;
use alloc::vec::Vec;
use futures::io::{AsyncRead, AsyncWrite};
use futures::io::{AsyncReadExt, AsyncWriteExt};
use futures::TryFutureExt;
use rand::{CryptoRng, RngCore};

/// Configures an [`Sealer`] to process a payload stream.
#[derive(Debug)]
pub struct SealerStreamConfig {
    /// Segment size.
    segment_size: u32,
    /// AEAD key.
    key: [u8; KEY_SIZE],
    /// AEAD nonce.
    nonce: [u8; STREAM_NONCE_SIZE],
}

/// Configures an [`Unsealer`] to process a payload stream.
#[derive(Debug)]
pub struct UnsealerStreamConfig {
    segment_size: u32,
    /// The associated data of every segment: empty in format 2, the whole prefix in format 3.
    aad: Vec<u8>,
}

impl SealerConfig for SealerStreamConfig {}
impl UnsealerConfig for UnsealerStreamConfig {}
impl crate::client::sealed::SealerConfig for SealerStreamConfig {}
impl crate::client::sealed::UnsealerConfig for UnsealerStreamConfig {}

impl<'r, Rng: RngCore + CryptoRng> Sealer<'r, Rng, SealerStreamConfig> {
    /// Construct a new [`Sealer`] that can process streaming payloads.
    pub fn new(
        pk: &PublicKey<CGWKV>,
        policies: &EncryptionPolicy,
        pub_sign_key: &SigningKeyExt,
        rng: &'r mut Rng,
    ) -> Result<Self, Error> {
        let (header, ss) = Header::new(pk, policies, rng)?;

        let (segment_size, _) = stream_mode_checked(&header)?;
        let Algorithm::Aes128Gcm(iv) = header.algo;

        let mut key = [0u8; KEY_SIZE];
        let mut nonce = [0u8; STREAM_NONCE_SIZE];

        key.copy_from_slice(&ss.0[..KEY_SIZE]);
        nonce.copy_from_slice(&iv.0[..STREAM_NONCE_SIZE]);

        Ok(Sealer {
            rng,
            header,
            pub_sign_key: crate::client::canonical_signing_key(pub_sign_key),
            priv_sign_key: None,
            version: VERSION_2,
            config: SealerStreamConfig {
                segment_size,
                key,
                nonce,
            },
        })
    }

    /// Optional: Add a size hint.
    ///
    /// This can help the receiver save some reallocations.
    pub fn with_size_hint(mut self, size_hint: (u64, Option<u64>)) -> Self {
        self.header.mode = Mode::Streaming {
            segment_size: self.config.segment_size,
            size_hint,
        };

        self
    }

    /// Seals payload data from an [`AsyncRead`] into an [`AsyncWrite`].
    pub async fn seal<R, W>(self, mut r: R, mut w: W) -> Result<(), Error>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let framing::SealPrefix {
            out: prefix,
            aad_len,
            mut signer,
        } = framing::seal_prefix(self.version, &self.header, &self.pub_sign_key, self.rng, 0)?;

        w.write_all(&prefix).await?;

        // The same associated data for every segment, the first included: empty in format 2, the
        // whole prefix in format 3.
        let aad = &prefix[..aad_len];

        let aead = Aes128Gcm::new_from_slice(&self.config.key)?;
        let mut enc = EncryptorBE32::from_aead(aead, &self.config.nonce.into());

        // Check for a private signing key, otherwise fall back to the public one.
        let pub_pol_bytes = crate::bincode_compat::serialize(&self.pub_sign_key.policy)?;
        let signing_key = self.priv_sign_key.unwrap_or(self.pub_sign_key);

        let pol_bytes = crate::bincode_compat::serialize(&signing_key.policy)?;
        let pol_len = pol_bytes.len() + pub_pol_bytes.len();

        if pol_len + POL_SIZE_SIZE > self.config.segment_size as usize {
            return Err(Error::ConstraintViolation);
        }

        let mut buf = vec![0; self.config.segment_size as usize + TAG_SIZE];

        buf[..POL_SIZE_SIZE].copy_from_slice(&u32::try_from(pol_len)?.to_be_bytes());
        buf[POL_SIZE_SIZE..POL_SIZE_SIZE + pol_bytes.len()].copy_from_slice(&pol_bytes);
        buf[POL_SIZE_SIZE + pol_bytes.len()..POL_SIZE_SIZE + pol_len]
            .copy_from_slice(&pub_pol_bytes);

        let mut buf_tail = POL_SIZE_SIZE + pol_len;
        let mut start = buf_tail;

        // First segment: DEM.K (pol_len || pol || pub_pol || m_0 || sig_0 )
        // Other segments: DEM.K (m_i || sig_0)
        //
        // `pub_pol` is the sender's public signing policy, the same value that
        // goes into the header signature outside the AEAD. It sits inside the
        // length-delimited policy region because that is the one place a reader
        // skips wholesale: `pol_len` covers both policies and the reader drains
        // the region before splitting the segment at `len - SIG_BYTES`. Anything
        // appended after `sig_0` would be read as message or signature bytes.
        // The message signature covers the message only — the region is excluded
        // from it here and stays excluded.
        //
        // That copy is for format 2. In format 3 the header signature block is
        // every segment's associated data and is covered by the message
        // signature, so the copy adds nothing there; it stays so that both
        // formats share one plaintext layout.

        let mut counter: u32 = 0;

        loop {
            let read = r
                .read(&mut buf[buf_tail..self.config.segment_size as usize])
                .await?;
            buf_tail += read;

            if buf_tail == self.config.segment_size as usize {
                buf.truncate(buf_tail);

                signer.update(&buf[start..]);
                let sig = signer
                    .clone()
                    .chain(counter.to_be_bytes())
                    .chain([0x00])
                    .sign(&signing_key.key.0, self.rng);
                crate::bincode_compat::serialize_into_vec(&mut buf, &sig)?;

                enc.encrypt_next_in_place(aad, &mut buf)?;

                w.write_all(&buf).await?;

                buf_tail = 0;
                start = 0;
                counter = counter.checked_add(1).unwrap(); // cannot fail, otherwise
                                                           // encrypt_next_in_place would have
                                                           // failed too.                                                // encrypt_next_in_place not failing
            } else if read == 0 {
                buf.truncate(buf_tail);

                signer.update(&buf[start..]);
                let sig_final = signer
                    .chain(counter.to_be_bytes())
                    .chain([0x01])
                    .sign(&signing_key.key.0, self.rng);
                crate::bincode_compat::serialize_into_vec(&mut buf, &sig_final)?;

                enc.encrypt_last_in_place(aad, &mut buf)?;

                w.write_all(&buf).await?;
                break;
            }
        }

        w.flush().await?;
        w.close().await?;

        Ok(())
    }
}

impl<R> Unsealer<R, UnsealerStreamConfig>
where
    R: AsyncRead + Unpin,
{
    /// Create a new [`Unsealer`] that starts reading from an [`AsyncRead`].
    ///
    /// Opens format 2 and format 3, dispatching on the version in the preamble.
    ///
    /// Errors if the bytestream is not a legitimate PostGuard bytestream.
    pub async fn new(mut r: R, pk: &VerifyingKey) -> Result<Self, Error> {
        // Everything before the payload, read one length-prefixed piece at a time.
        let mut prefix = vec![0u8; PREAMBLE_SIZE];
        r.read_exact(&mut prefix)
            .map_err(|_e| Error::NotPostGuard)
            .await?;

        // The format-2 preamble is the shorter one, and its version says how long this one is.
        let preamble_len = framing::preamble_len(&prefix)?;
        prefix.resize(preamble_len, 0);
        r.read_exact(&mut prefix[PREAMBLE_SIZE..])
            .map_err(|_e| Error::NotPostGuard)
            .await?;

        let header_len = framing::read_preamble(&prefix)?.header_len();
        prefix.reserve(header_len);

        // Limit reader to not read past header
        let mut r = r.take(header_len as u64);

        r.read_to_end(&mut prefix)
            .map_err(|_e| Error::ConstraintViolation)
            .await?;

        let mut r = r.into_inner();

        let mut header_sig_len_bytes = [0u8; SIG_SIZE_SIZE];
        r.read_exact(&mut header_sig_len_bytes)
            .map_err(|_e| Error::FormatViolation("no header signature length".to_string()))
            .await?;
        let header_sig_len = u32::from_be_bytes(header_sig_len_bytes) as usize;

        // Bound the length prefix to a sane maximum before it sizes an
        // allocation, mirroring the MAX_HEADER_SIZE check in preamble_checked.
        if header_sig_len > MAX_SIG_SIZE {
            return Err(Error::ConstraintViolation);
        }

        prefix.extend_from_slice(&header_sig_len_bytes);
        prefix.reserve(header_sig_len);
        let mut r = r.take(header_sig_len as u64);

        r.read_to_end(&mut prefix).await?;

        let opened = framing::open_prefix(&prefix, pk)?;
        let (segment_size, _) = stream_mode_checked(&opened.header)?;

        Ok(Unsealer {
            version: opened.version,
            header: opened.header,
            claimed_sender: opened.claimed_sender,
            config: UnsealerStreamConfig {
                segment_size,
                aad: opened.aad.to_vec(),
            },
            r: r.into_inner(), // This (new) reader is locked to the payload.
            verifier: opened.verifier,
            vk: pk.clone(),
        })
    }

    /// Unseal the remaining data (which is now only payload) into an [`AsyncWrite`].
    pub async fn unseal<W: AsyncWrite + Unpin>(
        mut self,
        ident: &str,
        usk: &UserSecretKey<CGWKV>,
        mut w: W,
    ) -> Result<VerificationResult, Error> {
        let rec_info = self
            .header
            .recipients
            .get(ident)
            .ok_or_else(|| Error::UnknownIdentifier(ident.to_string()))?;

        let ss = rec_info.decaps(usk)?;
        let key = &ss.0[..KEY_SIZE];
        let aead = Aes128Gcm::new_from_slice(key)?;

        let Algorithm::Aes128Gcm(iv) = self.header.algo;
        // aead-stream takes the nonce as a fixed-size array; IV_SIZE (12) covers
        // STREAM_NONCE_SIZE (7), so the prefix is always there.
        let nonce =
            iv.0.first_chunk::<STREAM_NONCE_SIZE>()
                .expect("IV_SIZE >= STREAM_NONCE_SIZE");

        let mut dec = DecryptorBE32::from_aead(aead, nonce.into());

        let bufsize: usize = self.config.segment_size as usize + SIG_BYTES + TAG_SIZE;
        let mut buf = vec![0u8; bufsize];
        let mut buf_tail = 0;
        let mut counter: u32 = 0;
        let mut pol_id: Option<(Policy, Identity)> = None;

        fn extract_policy(
            buf: &mut Vec<u8>,
            claimed_sender: &Policy,
        ) -> Result<Option<(Policy, Identity)>, Error> {
            if buf.len() < POL_SIZE_SIZE {
                return Err(Error::FormatViolation(alloc::string::String::from(
                    "policy length",
                )));
            }
            let pol_len = u32::from_be_bytes(buf[..POL_SIZE_SIZE].try_into()?) as usize;
            let pol_end = POL_SIZE_SIZE.checked_add(pol_len).ok_or_else(|| {
                Error::FormatViolation(alloc::string::String::from("policy length overflow"))
            })?;
            if buf.len() < pol_end {
                return Err(Error::FormatViolation(alloc::string::String::from(
                    "policy truncated",
                )));
            }
            let pol_bytes = &buf[POL_SIZE_SIZE..pol_end];
            let (pol, read): (Policy, usize) =
                crate::bincode_compat::deserialize_with_len(pol_bytes)?;

            // The rest of the region, if the sealer wrote one, is a copy of the
            // sender's public signing policy. The header signature outside the
            // AEAD claims a policy too; if they disagree, that block was
            // swapped. An exhausted region means the sealer predates the copy.
            // Both readings are authenticated against the DEM key and reach no
            // further, so the exhausted case is not the safe half of the two —
            // see the note on `MessageAndSignature` in `client/rust/mod.rs`.
            if read < pol_bytes.len() {
                let sealed_pub_pol: Policy =
                    crate::bincode_compat::deserialize(&pol_bytes[read..])?;

                if &sealed_pub_pol != claimed_sender {
                    return Err(Error::SenderMismatch);
                }
            }

            let id = pol.derive_ibs()?;

            buf.drain(..pol_end);

            Ok(Some((pol, id)))
        }

        fn verify_segment<'a>(
            seg: &'a [u8],
            verifier: &mut Verifier,
            vk: &VerifyingKey,
            id: &Identity,
            counter: u32,
            is_last: bool,
        ) -> Result<&'a [u8], Error> {
            if seg.len() < SIG_BYTES {
                return Err(Error::FormatViolation(alloc::string::String::from(
                    "segment too short for signature",
                )));
            }

            let (m, sig_bytes) = seg.split_at(seg.len() - SIG_BYTES);
            let sig: Signature = crate::bincode_compat::deserialize(sig_bytes)?;
            verifier.update(m);

            if !verifier
                .clone()
                .chain(counter.to_be_bytes())
                .chain([is_last as u8])
                .verify(&vk.0, &sig, id)
            {
                return Err(Error::IncorrectSignature);
            }

            Ok(m)
        }

        loop {
            let read = self.r.read(&mut buf[buf_tail..bufsize]).await?;
            buf_tail += read;

            if buf_tail == bufsize {
                dec.decrypt_next_in_place(&self.config.aad, &mut buf)?;

                if counter == 0 {
                    pol_id = extract_policy(&mut buf, &self.claimed_sender)?;
                }

                let m = verify_segment(
                    &buf,
                    &mut self.verifier,
                    &self.vk,
                    &pol_id.as_ref().unwrap().1,
                    counter,
                    false,
                )?;

                w.write_all(m).await?;

                buf_tail = 0;
                buf.resize(bufsize, 0);
                counter += 1;
            } else if read == 0 {
                buf.truncate(buf_tail);
                dec.decrypt_last_in_place(&self.config.aad, &mut buf)?;

                if counter == 0 {
                    pol_id = extract_policy(&mut buf, &self.claimed_sender)?;
                }

                let m = verify_segment(
                    &buf,
                    &mut self.verifier,
                    &self.vk,
                    &pol_id.as_ref().unwrap().1,
                    counter,
                    true,
                )?;

                w.write_all(m).await?;

                break;
            }
        }

        w.close().await?;

        let private_id = pol_id.unwrap().0;
        let private = if self.claimed_sender == private_id {
            None
        } else {
            Some(private_id)
        };

        Ok(VerificationResult {
            public: self.claimed_sender,
            private,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Sealer, SealerStreamConfig, Unsealer, UnsealerStreamConfig};
    use crate::client::VerificationResult;
    use crate::error::Error;
    use crate::test::TestSetup;
    use crate::{PREAMBLE_SIZE, SYMMETRIC_CRYPTO_DEFAULT_CHUNK, TAG_SIZE};
    use aead::KeyInit;
    use aead_stream::{DecryptorBE32, EncryptorBE32};
    use aes_gcm::Aes128Gcm;
    use alloc::string::String;
    use alloc::vec::Vec;
    use futures::{executor::block_on, io::AllowStdIo};
    use ibe::kem::cgw_kv::CGWKV;
    use rand::{thread_rng, Rng, RngCore};
    use std::io::Cursor;
    use tokio::io::AsyncReadExt;

    const LENGTHS: &[u32] = &[
        1,
        512,
        SYMMETRIC_CRYPTO_DEFAULT_CHUNK - 3,
        SYMMETRIC_CRYPTO_DEFAULT_CHUNK,
        SYMMETRIC_CRYPTO_DEFAULT_CHUNK + 3,
        3 * SYMMETRIC_CRYPTO_DEFAULT_CHUNK,
        3 * SYMMETRIC_CRYPTO_DEFAULT_CHUNK + 16,
        3 * SYMMETRIC_CRYPTO_DEFAULT_CHUNK - 17,
    ];

    fn seal_helper(setup: &TestSetup, plain: &[u8]) -> Vec<u8> {
        let mut rng = rand::thread_rng();

        let mut input = AllowStdIo::new(Cursor::new(plain));
        let mut output = AllowStdIo::new(Vec::new());

        let signing_key = &setup.signing_keys[0];

        block_on(async {
            Sealer::<_, SealerStreamConfig>::new(
                &setup.ibe_pk,
                &setup.policy,
                signing_key,
                &mut rng,
            )
            .unwrap()
            .seal(&mut input, &mut output)
            .await
            .unwrap();
        });

        output.into_inner()
    }

    fn unseal_helper(setup: &TestSetup, ct: &[u8]) -> (Vec<u8>, VerificationResult) {
        let mut input = AllowStdIo::new(Cursor::new(ct));
        let mut output = AllowStdIo::new(Vec::new());

        // sometimes decrypt as Bob, sometimes decrypt as Charlie
        let (id, usk_id) = if thread_rng().gen::<bool>() {
            ("Bob", setup.usks[2].clone())
        } else {
            ("Charlie", setup.usks[3].clone())
        };

        let vr = block_on(async {
            let unsealer = Unsealer::<_, UnsealerStreamConfig>::new(&mut input, &setup.ibs_pk)
                .await
                .unwrap();

            // Normally, a user would need to retrieve a usk here via the PKG,
            // but in this case we own the master key pair.
            unsealer.unseal(id, &usk_id, &mut output).await.unwrap()
        });

        (output.into_inner(), vr)
    }

    fn seal_and_unseal(setup: &TestSetup, plain: Vec<u8>) {
        let ct = seal_helper(setup, &plain);
        let (plain2, vr) = unseal_helper(setup, &ct);

        assert_eq!(&plain, &plain2);
        assert_eq!(&vr.public, &setup.signing_keys[0].policy);
        assert_eq!(vr.private, None);
    }

    fn rand_vec(length: usize) -> Vec<u8> {
        let mut vec = vec![0u8; length];
        rand::thread_rng().fill_bytes(&mut vec);
        vec
    }

    #[test]
    fn test_reflection_seal_unsealer() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        for l in LENGTHS {
            seal_and_unseal(&setup, rand_vec(*l as usize));
        }
    }

    #[test]
    #[should_panic]
    fn test_corrupt_header() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let plain = rand_vec(100);
        let mut ct = seal_helper(&setup, &plain);

        // Flip a byte that is guaranteed to be in the header.
        ct[PREAMBLE_SIZE + 2] = !ct[PREAMBLE_SIZE + 2];

        // This should panic, because of the header signature.
        let _plain2 = unseal_helper(&setup, &ct);
    }

    #[test]
    #[should_panic]
    fn test_corrupt_payload() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let plain = rand_vec(100);
        let mut ct = seal_helper(&setup, &plain);

        // Flip a byte that is guaranteed to be in the encrypted payload.
        let ct_len = ct.len();
        ct[ct_len - TAG_SIZE - 5] = !ct[ct_len - TAG_SIZE - 5];

        // This should panic, because of the AEAD.
        let _plain2 = unseal_helper(&setup, &ct);
    }

    #[test]
    #[should_panic]
    fn test_corrupt_tag() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let plain = rand_vec(100);
        let mut ct = seal_helper(&setup, &plain);

        let len = ct.len();
        ct[len - 5] = !ct[len - 5];

        // This should panic as well.
        let _plain2 = unseal_helper(&setup, &ct);
    }

    #[tokio::test]
    async fn test_tokio_file() -> Result<(), Error> {
        use futures::AsyncWriteExt;
        use tokio::fs::{File, OpenOptions};
        use tokio_util::compat::TokioAsyncReadCompatExt;

        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let signing_key = &setup.signing_keys[0];

        let in_name = std::env::temp_dir().join("foo.txt");
        let out_name = std::env::temp_dir().join("foo.enc");
        let orig_name = std::env::temp_dir().join("foo2.txt");

        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&in_name)
            .await?
            .compat();

        file.write_all(b"SECRET DATA").await?;
        file.close().await?;

        let mut in_file = File::open(&in_name).await?.compat();
        let mut out_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&out_name)
            .await?
            .compat();

        Sealer::<_, SealerStreamConfig>::new(&setup.ibe_pk, &setup.policy, signing_key, &mut rng)?
            .seal(&mut in_file, &mut out_file)
            .await?;

        in_file.close().await?;
        out_file.close().await?;

        let mut out_file = File::open(&out_name).await?.compat();
        let mut orig_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&orig_name)
            .await?
            .compat();

        let id = "Bob";
        let usk = &setup.usks[2];

        Unsealer::<_, UnsealerStreamConfig>::new(&mut out_file, &setup.ibs_pk)
            .await?
            .unseal(id, usk, &mut orig_file)
            .await?;

        out_file.close().await?;
        orig_file.close().await?;

        let mut buf = String::new();
        File::open(&orig_name)
            .await?
            .read_to_string(&mut buf)
            .await?;

        assert_eq!(buf.as_bytes(), b"SECRET DATA");

        Ok(())
    }

    #[tokio::test]
    async fn test_cursor() -> Result<(), Error> {
        use futures::io::Cursor;

        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        let signing_key = &setup.signing_keys[0];

        let mut input = Cursor::new(b"SECRET DATA");
        let mut encrypted = Vec::new();

        Sealer::<_, SealerStreamConfig>::new(&setup.ibe_pk, &setup.policy, signing_key, &mut rng)?
            .seal(&mut input, &mut encrypted)
            .await?;

        let mut original = Vec::new();
        let id = "Bob";
        let usk = &setup.usks[2];
        Unsealer::<_, UnsealerStreamConfig>::new(&mut Cursor::new(encrypted), &setup.ibs_pk)
            .await?
            .unseal(id, usk, &mut original)
            .await?;

        assert_eq!(input.into_inner().to_vec(), original);
        Ok(())
    }

    #[tokio::test]
    async fn test_stream_unseal_rejects_empty_input() {
        use futures::io::Cursor;

        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        // Empty reader must not panic — the preamble read should fail cleanly.
        let mut input = Cursor::new(Vec::<u8>::new());
        let res = Unsealer::<_, UnsealerStreamConfig>::new(&mut input, &setup.ibs_pk).await;
        assert!(matches!(res, Err(Error::NotPostGuard)));
    }

    #[tokio::test]
    async fn test_stream_unseal_rejects_truncated_preamble() {
        use futures::io::Cursor;

        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        // A few bytes — enough to look like the start of a preamble but
        // not enough to finish reading one.
        let mut input = Cursor::new(vec![0u8; PREAMBLE_SIZE - 1]);
        let res = Unsealer::<_, UnsealerStreamConfig>::new(&mut input, &setup.ibs_pk).await;
        assert!(matches!(res, Err(Error::NotPostGuard)));
    }

    #[tokio::test]
    async fn test_stream_unseal_rejects_garbage_input() {
        use futures::io::Cursor;

        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);

        // 4 KiB of zeros — the prelude check rejects this before any unchecked
        // length-prefixed read can panic.
        let mut input = Cursor::new(vec![0u8; 4096]);
        let res = Unsealer::<_, UnsealerStreamConfig>::new(&mut input, &setup.ibs_pk).await;
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn test_stream_unseal_rejects_flipped_prelude() {
        use futures::io::Cursor;

        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let mut ct = seal_helper(&setup, b"SECRET DATA");

        // Flip a byte in the prelude — must be rejected as NotPostGuard,
        // never panic.
        ct[0] = ct[0].wrapping_add(1);

        let mut input = Cursor::new(ct);
        let res = Unsealer::<_, UnsealerStreamConfig>::new(&mut input, &setup.ibs_pk).await;
        assert!(matches!(res, Err(Error::NotPostGuard)));
    }

    /// Splits a sealed streaming container into the header bytes, the header
    /// signature block and the payload.
    fn split_container(ct: &[u8]) -> (&[u8], &[u8], &[u8]) {
        use crate::util::preamble_checked;
        use crate::SIG_SIZE_SIZE;

        let (_, header_len) =
            preamble_checked(&ct[..PREAMBLE_SIZE]).expect("preamble should parse");
        let sig_len_at = PREAMBLE_SIZE + header_len;
        let sig_len = u32::from_be_bytes(
            ct[sig_len_at..sig_len_at + SIG_SIZE_SIZE]
                .try_into()
                .unwrap(),
        ) as usize;
        let sig_at = sig_len_at + SIG_SIZE_SIZE;

        (
            &ct[PREAMBLE_SIZE..sig_len_at],
            &ct[sig_at..sig_at + sig_len],
            &ct[sig_at + sig_len..],
        )
    }

    /// The attack: keep the preamble, header and payload byte for byte, and
    /// replace only the header signature block with one made over the same
    /// header bytes by another signing key, carrying that key's policy.
    fn swap_header_signature(
        ct: &[u8],
        attacker: &crate::artifacts::SigningKeyExt,
        rng: &mut (impl rand::RngCore + rand::CryptoRng),
    ) -> Vec<u8> {
        use crate::client::header::SignatureExt;
        use ibs::gg::Signer;

        let (header_bytes, _, payload) = split_container(ct);

        let h_sig_ext = SignatureExt {
            sig: Signer::default()
                .chain(header_bytes)
                .sign(&attacker.key.0, rng),
            pol: attacker.policy.clone(),
        };
        let h_sig_ext_bytes = crate::bincode_compat::serialize(&h_sig_ext).unwrap();

        let mut out = ct[..PREAMBLE_SIZE + header_bytes.len()].to_vec();
        out.extend_from_slice(&(h_sig_ext_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&h_sig_ext_bytes);
        out.extend_from_slice(payload);

        out
    }

    /// A container sealed before the policy region carried the public signing
    /// policy: same bytes, but with the region narrowed back to the signing
    /// policy alone and the single segment re-encrypted.
    fn strip_pub_pol(
        ct: &[u8],
        ident: &str,
        usk: &crate::artifacts::UserSecretKey<CGWKV>,
    ) -> Vec<u8> {
        use crate::client::{Algorithm, Header};
        use crate::identity::Policy;
        use crate::{KEY_SIZE, POL_SIZE_SIZE, STREAM_NONCE_SIZE};

        let (header_bytes, _, payload) = split_container(ct);
        let header: Header = crate::bincode_compat::deserialize(header_bytes).unwrap();
        let ss = header.recipients.get(ident).unwrap().decaps(usk).unwrap();

        let Algorithm::Aes128Gcm(iv) = header.algo;
        let aead = Aes128Gcm::new_from_slice(&ss.0[..KEY_SIZE]).unwrap();
        let nonce = iv.0.first_chunk::<STREAM_NONCE_SIZE>().unwrap();

        // The helper seals a message that fits in one segment, so the payload
        // is a single final segment.
        let mut plain = payload.to_vec();
        DecryptorBE32::from_aead(aead.clone(), nonce.into())
            .decrypt_last_in_place(b"", &mut plain)
            .unwrap();

        let pol_len = u32::from_be_bytes(plain[..POL_SIZE_SIZE].try_into().unwrap()) as usize;
        let region = &plain[POL_SIZE_SIZE..POL_SIZE_SIZE + pol_len];
        let (_, read): (Policy, usize) =
            crate::bincode_compat::deserialize_with_len(region).unwrap();
        assert!(
            read < pol_len,
            "the sealer wrote no public policy into the region — nothing to strip"
        );

        let mut legacy = (read as u32).to_be_bytes().to_vec();
        legacy.extend_from_slice(&region[..read]);
        legacy.extend_from_slice(&plain[POL_SIZE_SIZE + pol_len..]);

        EncryptorBE32::from_aead(aead, nonce.into())
            .encrypt_last_in_place(b"", &mut legacy)
            .unwrap();

        let mut out = ct[..ct.len() - payload.len()].to_vec();
        out.extend_from_slice(&legacy);

        out
    }

    fn try_unseal(setup: &TestSetup, ct: &[u8]) -> Result<(Vec<u8>, VerificationResult), Error> {
        let mut input = AllowStdIo::new(Cursor::new(ct));
        let mut output = AllowStdIo::new(Vec::new());

        let vr = block_on(async {
            Unsealer::<_, UnsealerStreamConfig>::new(&mut input, &setup.ibs_pk)
                .await?
                .unseal("Bob", &setup.usks[2], &mut output)
                .await
        })?;

        Ok((output.into_inner(), vr))
    }

    /// Replacing the header signature with one made by another signing key over
    /// the same header bytes must be rejected: the copy of the public signing
    /// policy inside the AEAD-protected policy region no longer matches the one
    /// the block claims, which is reported as a sender mismatch rather than as
    /// a bad signature.
    #[test]
    fn test_stream_unseal_rejects_swapped_header_signature() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let ct = seal_helper(&setup, b"SECRET DATA");

        // Charlie's name-only key — a key the PKG hands to whoever authenticates
        // as Charlie, which is exactly what makes the swap cheap.
        let swapped = swap_header_signature(&ct, &setup.signing_keys[4], &mut rng);

        block_on(async {
            let mut input = AllowStdIo::new(Cursor::new(&swapped));
            let unsealer = Unsealer::<_, UnsealerStreamConfig>::new(&mut input, &setup.ibs_pk)
                .await
                .expect("the swapped header signature still verifies — that is the attack");
            assert_eq!(
                unsealer.claimed_sender, setup.policies[4],
                "the container now claims the attacker as public sender"
            );
        });

        match try_unseal(&setup, &swapped) {
            Err(Error::SenderMismatch) => {}
            other => panic!(
                "expected SenderMismatch, got {:?}",
                other.map(|(m, vr)| (m.len(), vr))
            ),
        }
    }

    /// A container sealed by a pg-core that predates the copy has a policy
    /// region holding the signing policy and nothing else. It must still
    /// unseal, and report the same sender it always did.
    #[test]
    fn test_stream_unseal_accepts_container_without_public_policy() {
        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let ct = seal_helper(&setup, b"SECRET DATA");
        let legacy = strip_pub_pol(&ct, "Bob", &setup.usks[2]);

        let (plain, vr) = try_unseal(&setup, &legacy)
            .expect("a container without the public policy must still open");

        assert_eq!(&plain, b"SECRET DATA");
        assert_eq!(&vr.public, &setup.signing_keys[0].policy);
        assert_eq!(vr.private, None);
    }

    #[tokio::test]
    async fn test_stream_unseal_rejects_oversized_sig_len() {
        use crate::util::preamble_checked;
        use crate::{MAX_SIG_SIZE, SIG_SIZE_SIZE};
        use futures::io::Cursor;

        let mut rng = rand::thread_rng();
        let setup = TestSetup::new(&mut rng);
        let mut ct = seal_helper(&setup, b"SECRET DATA");

        // The header-signature length prefix sits right after the header. Overwrite
        // it with a value larger than MAX_SIG_SIZE and assert the unsealer rejects it
        // with a ConstraintViolation before allocating a buffer of that size.
        let (_, header_len) =
            preamble_checked(&ct[..PREAMBLE_SIZE]).expect("preamble should parse");
        let sig_len_off = PREAMBLE_SIZE + header_len;
        assert!(sig_len_off + SIG_SIZE_SIZE <= ct.len());
        assert!((MAX_SIG_SIZE as u64) < u32::MAX as u64);
        ct[sig_len_off..sig_len_off + SIG_SIZE_SIZE].copy_from_slice(&u32::MAX.to_be_bytes());

        let mut input = Cursor::new(ct);
        let res = Unsealer::<_, UnsealerStreamConfig>::new(&mut input, &setup.ibs_pk).await;
        assert!(
            matches!(res, Err(Error::ConstraintViolation)),
            "expected ConstraintViolation, got {res:?}"
        );
    }

    /// Container format 3 in streaming mode.
    ///
    /// As in memory mode (`client::rust::tests`), each mutation test changes one region of a
    /// container the sealer wrote and requires the reader to refuse it. A round trip alone would
    /// pass just as well if the binding covered nothing.
    mod format_3 {
        use super::*;

        use crate::client::header::SignatureExt;
        use crate::client::rust::tests::{assemble_3, split_3};
        use crate::client::Algorithm;
        use crate::consts::*;
        use crate::identity::Policy;

        use aead::{Aead, Payload};
        use aes_gcm::Nonce;
        use ibs::gg::{Signature, Verifier, SIG_BYTES};
        use rand::rngs::StdRng;
        use rand::SeedableRng;

        /// One encrypted segment as it sits on the wire: segment, signature, tag.
        const SEGMENT: usize = SYMMETRIC_CRYPTO_DEFAULT_CHUNK as usize + SIG_BYTES + TAG_SIZE;

        /// A payload of three segments: two full ones and a short last one.
        fn three_segments() -> Vec<u8> {
            rand_vec(2 * SYMMETRIC_CRYPTO_DEFAULT_CHUNK as usize + 1000)
        }

        /// Seals `plain` as format 3 for Bob and Charlie, with Alice's email as public and her
        /// BSN as private signing key.
        fn seal_3<Rng: rand::RngCore + rand::CryptoRng>(
            setup: &TestSetup,
            rng: &mut Rng,
            plain: &[u8],
            extensions: &[(u16, &[u8])],
        ) -> Vec<u8> {
            let mut sealer = Sealer::<_, SealerStreamConfig>::new(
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

            let mut out = Vec::new();
            block_on(sealer.seal(futures::io::Cursor::new(plain), &mut out)).unwrap();

            out
        }

        /// Reads `ct` up to its payload.
        fn parse<'a>(
            setup: &TestSetup,
            ct: &'a [u8],
        ) -> Result<Unsealer<&'a [u8], UnsealerStreamConfig>, Error> {
            block_on(Unsealer::<_, UnsealerStreamConfig>::new(ct, &setup.ibs_pk))
        }

        /// Opens `ct` as Bob, the whole way, and returns what the reader wrote before it stopped
        /// next to how it stopped.
        fn open_partial(
            setup: &TestSetup,
            ct: &[u8],
        ) -> (Result<VerificationResult, Error>, Vec<u8>) {
            let mut plain = Vec::new();
            let res = block_on(async {
                Unsealer::<_, UnsealerStreamConfig>::new(ct, &setup.ibs_pk)
                    .await?
                    .unseal("Bob", &setup.usks[2], &mut plain)
                    .await
            });

            (res, plain)
        }

        #[test]
        fn test_round_trip() {
            let mut rng = thread_rng();
            let setup = TestSetup::new(&mut rng);

            for len in LENGTHS {
                let plain = rand_vec(*len as usize);
                let sealed = seal_3(&setup, &mut rng, &plain, &[]);

                assert_eq!(&sealed[..PRELUDE_SIZE], &PRELUDE);
                assert_eq!(&sealed[4..6], &VERSION_3.to_be_bytes(), "version at 4..6");
                assert_eq!(&sealed[6..8], &[0, 1], "suite 1 at 6..8");
                assert_eq!(parse(&setup, &sealed).unwrap().version, VERSION_3);

                let (plain2, verified) = try_unseal(&setup, &sealed).unwrap();
                assert_eq!(plain2, plain, "{len} bytes");
                assert_eq!(
                    verified,
                    VerificationResult {
                        public: setup.policies[0].clone(),
                        private: Some(setup.policies[1].clone()),
                    }
                );
            }
        }

        /// Without the opt-in the streaming sealer still writes format 2, which every published
        /// reader opens, and the reader authenticates no associated data for it.
        #[test]
        fn test_default_is_format_2() {
            let mut rng = thread_rng();
            let setup = TestSetup::new(&mut rng);
            let plain = three_segments();
            let sealed = seal_helper(&setup, &plain);

            assert_eq!(&sealed[4..6], &VERSION_2.to_be_bytes());

            let unsealer = parse(&setup, &sealed).unwrap();
            assert_eq!(unsealer.version, VERSION_2);
            assert!(unsealer.config.aad.is_empty(), "format 2 has no AAD");

            let (plain2, _) = try_unseal(&setup, &sealed).unwrap();
            assert_eq!(plain2, plain);
        }

        /// Format 2 has no room for extensions, so the streaming sealer refuses to drop one, as
        /// the memory sealer does.
        #[test]
        fn test_format_2_refuses_to_seal_extensions() {
            let mut rng = thread_rng();
            let setup = TestSetup::new(&mut rng);

            let sealer = Sealer::<_, SealerStreamConfig>::new(
                &setup.ibe_pk,
                &setup.policy,
                &setup.signing_keys[0],
                &mut rng,
            )
            .unwrap()
            .with_extension(0x0001, b"ext".to_vec());

            let res = block_on(sealer.seal(futures::io::Cursor::new(b"SECRET"), Vec::new()));
            assert!(matches!(res, Err(Error::ConstraintViolation)), "{res:?}");
        }

        #[test]
        fn test_rejects_flipped_version_byte() {
            let mut rng = thread_rng();
            let setup = TestSetup::new(&mut rng);
            let sealed = seal_3(&setup, &mut rng, b"SECRET DATA", &[]);

            for at in PRELUDE_SIZE..PRELUDE_SIZE + VERSION_SIZE {
                for mask in [0x01, 0x02, 0x03, 0x80, 0xff] {
                    let mut flipped = sealed.clone();
                    flipped[at] ^= mask;

                    let res = try_unseal(&setup, &flipped);
                    assert!(res.is_err(), "byte {at} ^ {mask:#04x} opened: {res:?}");
                }
            }

            // 3 -> 2: read as format 2, the suite and the top of the header length become a
            // header length that runs past the end of this short container.
            let mut as_2 = sealed.clone();
            as_2[5] = 2;
            assert!(matches!(
                try_unseal(&setup, &as_2),
                Err(Error::FormatViolation(_))
            ));

            // 2 -> 3: a format-2 container relabelled as format 3 reads the top of its header
            // length as suite 0.
            let mut as_3 = seal_helper(&setup, b"SECRET DATA");
            as_3[5] = 3;
            assert!(matches!(
                try_unseal(&setup, &as_3),
                Err(Error::SuiteNotSupported(0))
            ));
        }

        #[test]
        fn test_rejects_flipped_suite_byte() {
            let mut rng = thread_rng();
            let setup = TestSetup::new(&mut rng);
            let sealed = seal_3(&setup, &mut rng, b"SECRET DATA", &[]);

            for at in PRELUDE_SIZE + VERSION_SIZE..PRELUDE_SIZE + VERSION_SIZE + SUITE_SIZE {
                for mask in [0x01, 0x02, 0x80, 0xff] {
                    let mut flipped = sealed.clone();
                    flipped[at] ^= mask;

                    match try_unseal(&setup, &flipped) {
                        Err(Error::SuiteNotSupported(_)) => {}
                        other => panic!(
                            "byte {at} ^ {mask:#04x}: expected SuiteNotSupported, got {other:?}"
                        ),
                    }
                }
            }

            // `0` is reserved, so a zero-filled suite field fails loudly instead of naming one.
            let mut zero = sealed;
            zero[6..8].copy_from_slice(&[0, 0]);
            match parse(&setup, &zero) {
                Err(Error::SuiteNotSupported(0)) => {}
                other => panic!("expected SuiteNotSupported(0), got {:?}", other.err()),
            }
        }

        /// The swap #338 measured, on a streaming container. The block is the associated data of
        /// every segment, so the first segment's tag check refuses it before the AEAD-side policy
        /// copy from #347 is consulted, and nothing is written.
        #[test]
        fn test_rejects_swapped_header_signature() {
            let mut rng = thread_rng();
            let setup = TestSetup::new(&mut rng);
            let sealed = seal_3(&setup, &mut rng, &three_segments(), &[]);
            let (preamble, header, _, payload) = split_3(&sealed);

            let swapped = assemble_3(preamble, header, &setup.signing_keys[4], &mut rng, payload);

            let unsealer = parse(&setup, &swapped)
                .expect("the swapped header signature still verifies — that is the attack");
            assert_eq!(unsealer.claimed_sender, setup.policies[4]);

            match open_partial(&setup, &swapped) {
                (Err(Error::Symmetric), written) => assert!(written.is_empty()),
                (other, _) => panic!("expected the AEAD to refuse, got {other:?}"),
            }
        }

        #[test]
        fn test_rejects_modified_header() {
            let mut rng = thread_rng();
            let setup = TestSetup::new(&mut rng);
            let sealed = seal_3(&setup, &mut rng, b"SECRET DATA", &[]);
            let (preamble, header, _, payload) = split_3(&sealed);

            // A byte flipped anywhere in the header breaks the header signature.
            for at in [0, header.len() / 2, header.len() - 1] {
                let mut modified = sealed.clone();
                modified[PREAMBLE_SIZE_3 + at] ^= 0x01;

                assert!(
                    parse(&setup, &modified).is_err(),
                    "header byte {at} flipped and the container still parsed"
                );
            }

            // Changed without touching key or nonce, then re-signed by another key, the header
            // passes its signature; its place in the associated data is what refuses it.
            let mut changed = parse(&setup, &sealed).unwrap().header;
            changed.extensions.insert(0x0001, b"added".to_vec());
            let (_, changed) = changed.to_bytes_3().unwrap();
            let re_signed = assemble_3(
                preamble,
                &changed,
                &setup.signing_keys[4],
                &mut rng,
                payload,
            );

            assert_eq!(
                parse(&setup, &re_signed)
                    .expect("the re-signed header verifies")
                    .header
                    .extensions
                    .len(),
                1
            );
            assert!(matches!(
                try_unseal(&setup, &re_signed),
                Err(Error::Symmetric)
            ));
        }

        /// The rule is uniform: every segment's associated data is the whole prefix, not only the
        /// first segment's.
        ///
        /// Two containers sealed from the same seed share their KEM encapsulation, so their key
        /// and nonce, and differ in their prefix by one non-critical extension. Segment 2 of one,
        /// moved into the other, lands under the right key, nonce and counter. If only the first
        /// segment carried the prefix, it would decrypt and only its message signature would
        /// fail. It has to fail the tag check instead.
        #[test]
        fn test_binds_every_segment_to_the_prefix() {
            let setup = TestSetup::new(&mut thread_rng());
            let plain = three_segments();

            let a = seal_3(&setup, &mut StdRng::seed_from_u64(524), &plain, &[]);
            let b = seal_3(
                &setup,
                &mut StdRng::seed_from_u64(524),
                &plain,
                &[(0x0001, b"another prefix")],
            );

            let (read_a, read_b) = (parse(&setup, &a).unwrap(), parse(&setup, &b).unwrap());
            assert_eq!(read_a.header.algo, read_b.header.algo, "same nonce");
            assert_eq!(
                crate::bincode_compat::serialize(&read_a.header.recipients).unwrap(),
                crate::bincode_compat::serialize(&read_b.header.recipients).unwrap(),
                "same encapsulation, so the same key"
            );
            assert_ne!(read_a.config.aad, read_b.config.aad, "different prefixes");

            let (.., payload_a) = split_3(&a);
            let (.., payload_b) = split_3(&b);
            assert_eq!(payload_a.len(), payload_b.len());
            assert_eq!(payload_b.len().div_ceil(SEGMENT), 3);
            try_unseal(&setup, &b).expect("b opens as sealed");

            let at = b.len() - payload_b.len() + SEGMENT;
            let mut moved = b.clone();
            moved[at..at + SEGMENT].copy_from_slice(&payload_a[SEGMENT..2 * SEGMENT]);

            match open_partial(&setup, &moved) {
                (Err(Error::Symmetric), written) => {
                    // Segment 1 is b's own and opened; segment 2 is where it stopped.
                    assert!(!written.is_empty() && plain.starts_with(&written));
                }
                (other, _) => panic!("expected segment 2's tag check to refuse, got {other:?}"),
            }
        }

        /// Pins each element's coverage to the binding rule, byte range for byte range, segment
        /// by segment, with the STREAM nonce built by hand: the first [`STREAM_NONCE_SIZE`] bytes
        /// of the header's nonce, the big-endian segment counter, the last-segment flag.
        ///
        /// The mutation tests reject what a mismatch between sealer and reader would let
        /// through. This one rejects a binding that sealer and reader narrow together.
        #[test]
        fn test_binding_covers_what_precedes_each_element() {
            let mut rng = thread_rng();
            let setup = TestSetup::new(&mut rng);
            let sealed = seal_3(&setup, &mut rng, &three_segments(), &[]);
            let (preamble, header, block, payload) = split_3(&sealed);
            let preamble_header = &sealed[..preamble.len() + header.len()];
            let prefix = &sealed[..sealed.len() - payload.len()];

            let verifies = |verifier: Verifier, sig: &Signature, pol: &Policy| {
                verifier.verify(&setup.ibs_pk.0, sig, &pol.derive_ibs().unwrap())
            };

            // Header signature: preamble ‖ header, and not the header alone.
            let h_sig_ext: SignatureExt =
                crate::bincode_compat::deserialize(&block[SIG_SIZE_SIZE..]).unwrap();
            let header_signed_over =
                |b: &[u8]| verifies(Verifier::default().chain(b), &h_sig_ext.sig, &h_sig_ext.pol);
            assert!(header_signed_over(preamble_header));
            assert!(!header_signed_over(header));

            // Associated data: the whole prefix, for every segment, and nothing shorter.
            let unsealer = parse(&setup, &sealed).unwrap();
            assert_eq!(unsealer.config.aad, prefix);
            let ss = unsealer.header.recipients["Bob"]
                .decaps(&setup.usks[2])
                .unwrap();
            let Algorithm::Aes128Gcm(iv) = unsealer.header.algo;
            let aead = Aes128Gcm::new_from_slice(&ss.0[..KEY_SIZE]).unwrap();

            let segments: Vec<&[u8]> = payload.chunks(SEGMENT).collect();
            let last = segments.len() - 1;
            assert_eq!(segments.len(), 3);

            let mut plains: Vec<Vec<u8>> = Vec::new();
            for (i, ct) in segments.iter().enumerate() {
                let mut nonce = [0u8; IV_SIZE];
                nonce[..STREAM_NONCE_SIZE].copy_from_slice(&iv.0[..STREAM_NONCE_SIZE]);
                nonce[STREAM_NONCE_SIZE..IV_SIZE - 1].copy_from_slice(&(i as u32).to_be_bytes());
                nonce[IV_SIZE - 1] = (i == last) as u8;

                let decrypt = |aad: &[u8]| {
                    aead.decrypt(&Nonce::from(nonce), Payload { msg: ct, aad })
                        .ok()
                };
                assert!(
                    decrypt(b"").is_none(),
                    "segment {i} opened without associated data"
                );
                assert!(
                    decrypt(preamble_header).is_none(),
                    "segment {i} opened under a shorter prefix"
                );
                plains.push(decrypt(prefix).unwrap_or_else(|| {
                    panic!("segment {i}: the whole prefix is its associated data")
                }));
            }

            // Message signature: the whole prefix, then each segment's message, counter and flag.
            // The first segment opens with the policy region, which the signature leaves out.
            let pol_len =
                u32::from_be_bytes(plains[0][..POL_SIZE_SIZE].try_into().unwrap()) as usize;
            let (signer, _): (Policy, usize) = crate::bincode_compat::deserialize_with_len(
                &plains[0][POL_SIZE_SIZE..POL_SIZE_SIZE + pol_len],
            )
            .unwrap();
            assert_eq!(signer, setup.policies[1]);
            plains[0].drain(..POL_SIZE_SIZE + pol_len);

            let message_signed_over = |start: &[u8]| {
                let mut verifier = Verifier::default().chain(start);
                plains.iter().enumerate().all(|(i, seg)| {
                    let (m, sig) = seg.split_at(seg.len() - SIG_BYTES);
                    let sig: Signature = crate::bincode_compat::deserialize(sig).unwrap();
                    verifier.update(m);

                    let tail = verifier
                        .clone()
                        .chain((i as u32).to_be_bytes())
                        .chain([(i == last) as u8]);
                    verifies(tail, &sig, &signer)
                })
            };
            assert!(message_signed_over(prefix));
            assert!(!message_signed_over(preamble_header));
            assert!(!message_signed_over(header));
        }

        #[test]
        fn test_rejects_unknown_critical_extension() {
            let mut rng = thread_rng();
            let setup = TestSetup::new(&mut rng);

            for id in [EXTENSION_CRITICAL, 0x8001, 0xffff] {
                let sealed = seal_3(
                    &setup,
                    &mut rng,
                    b"SECRET DATA",
                    &[(0x0001, b"fine"), (id, b"must know")],
                );

                match parse(&setup, &sealed) {
                    Err(Error::UnknownCriticalExtension(found)) => assert_eq!(found, id),
                    other => panic!(
                        "{id:#06x}: expected UnknownCriticalExtension, got {:?}",
                        other.err()
                    ),
                }
            }
        }

        #[test]
        fn test_ignores_unknown_non_critical_extension() {
            let mut rng = thread_rng();
            let setup = TestSetup::new(&mut rng);
            let plain = three_segments();
            let sealed = seal_3(&setup, &mut rng, &plain, &[(0x0001, b"one"), (0x7fff, b"")]);

            let unsealer = parse(&setup, &sealed).unwrap();
            assert_eq!(unsealer.header.extensions[&0x0001], b"one");
            assert_eq!(unsealer.header.extensions[&0x7fff], b"");

            let (plain2, _) = try_unseal(&setup, &sealed).unwrap();
            assert_eq!(plain2, plain);
        }
    }
}
