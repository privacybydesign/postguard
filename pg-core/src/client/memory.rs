//! An in-memory container up to its ciphertext, for both backends.
//!
//! The two backends frame a container identically and differ only in the AEAD they call, so the
//! preamble, the header and the header signature are written and checked here, once, together
//! with what the binding rule makes each of them cover. A backend gets back the bytes it passes
//! to its AEAD as associated data and the signer or verifier the message signature continues
//! from.
//!
//! In format 2 the header signature covers the header, the associated data is empty and the
//! message signature covers header ‖ message. In format 3 each element covers every byte before
//! it on the wire, length prefixes included:
//!
//! | element              | covers                                                  |
//! |----------------------|---------------------------------------------------------|
//! | header signature     | preamble ‖ header                                       |
//! | AEAD associated data | preamble ‖ header ‖ header-signature block              |
//! | message signature    | preamble ‖ header ‖ header-signature block ‖ message    |
//!
//! The header-signature block is its `u32` length prefix and the bincode-encoded
//! [`SignatureExt`] after it. A swapped block therefore changes the associated data, and the AEAD
//! refuses to decrypt instead of reporting the wrong sender.

use super::header::{SignatureExt, Suite};
use super::{Header, Mode};

use crate::artifacts::{SigningKeyExt, VerifyingKey};
use crate::consts::*;
use crate::error::Error;
use crate::identity::Policy;
use crate::util::{preamble_checked, try_split_at};

use alloc::string::String;
use alloc::vec::Vec;

use ibs::gg::{Signer, Verifier};
use rand::{CryptoRng, RngCore};

/// What a sealer writes before the ciphertext.
pub(crate) struct SealPrefix {
    /// The container up to the ciphertext.
    pub out: Vec<u8>,

    /// How many leading bytes of `out` the AEAD authenticates: none in format 2, all of them in
    /// format 3.
    pub aad_len: usize,

    /// The signer the message signature continues from.
    pub signer: Signer,
}

/// Checks that a sealer can write `version`.
pub(crate) fn writable_version(version: u16) -> Result<u16, Error> {
    match version {
        VERSION_2 | VERSION_3 => Ok(version),
        found => Err(not_writable(found)),
    }
}

fn not_writable(found: u16) -> Error {
    Error::IncorrectVersion {
        expected: VERSION_3,
        found,
    }
}

/// Writes the preamble, the header and the header-signature block of a `version` container.
///
/// The header must already carry the in-memory mode, since its bytes are what gets signed.
pub(crate) fn seal_prefix<R: RngCore + CryptoRng>(
    version: u16,
    header: &Header,
    pub_sign_key: &SigningKeyExt,
    rng: &mut R,
    capacity: usize,
) -> Result<SealPrefix, Error> {
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(&PRELUDE);

    match version {
        VERSION_2 => {
            // See `Header::extensions`: a format-2 reader would ignore a critical marker.
            if !header.extensions.is_empty() {
                return Err(Error::ConstraintViolation);
            }

            out.extend_from_slice(&VERSION_2.to_be_bytes());

            let header_buf = crate::bincode_compat::serialize(header)?;
            out.extend_from_slice(&u32::try_from(header_buf.len())?.to_be_bytes());
            out.extend_from_slice(&header_buf);

            let signer = Signer::new().chain(header_buf);
            let h_sig = signer.clone().sign(&pub_sign_key.key.0, rng);
            push_signature_block(&mut out, h_sig, &pub_sign_key.policy)?;

            Ok(SealPrefix {
                out,
                aad_len: 0,
                signer,
            })
        }
        VERSION_3 => {
            let (suite, header_buf) = header.to_bytes_3()?;

            out.extend_from_slice(&VERSION_3.to_be_bytes());
            out.extend_from_slice(&suite.id().to_be_bytes());
            out.extend_from_slice(&u32::try_from(header_buf.len())?.to_be_bytes());
            out.extend_from_slice(&header_buf);

            // Header signature: preamble ‖ header.
            let h_sig = Signer::new().chain(&out).sign(&pub_sign_key.key.0, rng);
            push_signature_block(&mut out, h_sig, &pub_sign_key.policy)?;

            // Associated data and message signature: everything written so far.
            let signer = Signer::new().chain(&out);

            Ok(SealPrefix {
                aad_len: out.len(),
                out,
                signer,
            })
        }
        found => Err(not_writable(found)),
    }
}

fn push_signature_block(
    out: &mut Vec<u8>,
    sig: ibs::gg::Signature,
    pol: &Policy,
) -> Result<(), Error> {
    let h_sig_ext_bytes = crate::bincode_compat::serialize(&SignatureExt {
        sig,
        pol: pol.clone(),
    })?;
    out.extend_from_slice(&u32::try_from(h_sig_ext_bytes.len())?.to_be_bytes());
    out.extend_from_slice(&h_sig_ext_bytes);

    Ok(())
}

/// What a reader learns from the bytes before the ciphertext.
pub(crate) struct OpenPrefix<'a> {
    /// The version in the preamble.
    pub version: u16,

    /// The header, its signature verified.
    pub header: Header,

    /// The sender claimed by the header-signature block.
    pub pub_id: Policy,

    /// The message length the header announces.
    pub message_len: usize,

    /// The bytes the AEAD authenticates: empty in format 2, everything before the ciphertext in
    /// format 3.
    pub aad: &'a [u8],

    /// The verifier the message signature continues from.
    pub verifier: Verifier,

    /// The ciphertext.
    pub ct: &'a [u8],
}

/// Reads an in-memory container of any format this version opens, up to its ciphertext, and
/// verifies its header signature.
pub(crate) fn open_prefix<'a>(b: &'a [u8], vk: &VerifyingKey) -> Result<OpenPrefix<'a>, Error> {
    // The format-2 preamble is the shorter one, so less than that is not a preamble at all.
    let (shortest, _) = try_split_at(b, PREAMBLE_SIZE, "preamble")?;
    if shortest[..PRELUDE_SIZE] != PRELUDE {
        return Err(Error::NotPostGuard);
    }

    // Bytes 4..6 in every format: the one field a reader can read before it knows the format.
    let version = u16::from_be_bytes(
        shortest[PRELUDE_SIZE..PRELUDE_SIZE + VERSION_SIZE]
            .try_into()
            .map_err(|_e| Error::FormatViolation(String::from("version")))?,
    );

    match version {
        VERSION_2 => {
            let (preamble, rest) = try_split_at(b, PREAMBLE_SIZE, "preamble")?;
            let (_, header_len) = preamble_checked(preamble)?;
            let (header_bytes, rest) = try_split_at(rest, header_len, "header")?;
            let (h_sig_ext, ct) = split_signature_block(rest)?;

            let verifier = Verifier::default().chain(header_bytes);
            verify_header_signature(&verifier, &h_sig_ext, vk)?;

            let header: Header = crate::bincode_compat::deserialize(header_bytes)?;

            finish(version, header, h_sig_ext, &[], verifier, ct)
        }
        VERSION_3 => {
            let (preamble, rest) = try_split_at(b, PREAMBLE_SIZE_3, "preamble")?;
            let (suite, header_len) = preamble_3_checked(preamble)?;
            let (header_bytes, rest) = try_split_at(rest, header_len, "header")?;
            let (h_sig_ext, ct) = split_signature_block(rest)?;

            // Header signature: preamble ‖ header.
            let signed = &b[..PREAMBLE_SIZE_3 + header_len];
            verify_header_signature(&Verifier::default().chain(signed), &h_sig_ext, vk)?;

            let header = Header::from_bytes_3(header_bytes, suite)?;

            // Associated data and message signature: everything before the ciphertext.
            let aad = &b[..b.len() - ct.len()];
            let verifier = Verifier::default().chain(aad);

            finish(version, header, h_sig_ext, aad, verifier, ct)
        }
        found => Err(Error::IncorrectVersion {
            expected: VERSION_3,
            found,
        }),
    }
}

/// Reads a format-3 preamble: the suite and the header length.
fn preamble_3_checked(preamble: &[u8]) -> Result<(Suite, usize), Error> {
    let at = PRELUDE_SIZE + VERSION_SIZE;
    let suite = u16::from_be_bytes(
        preamble[at..at + SUITE_SIZE]
            .try_into()
            .map_err(|_e| Error::FormatViolation(String::from("suite")))?,
    );
    let suite = Suite::from_id(suite)?;

    let header_len = u32::from_be_bytes(
        preamble[at + SUITE_SIZE..PREAMBLE_SIZE_3]
            .try_into()
            .map_err(|_e| Error::FormatViolation(String::from("header length")))?,
    ) as usize;

    if header_len > MAX_HEADER_SIZE {
        return Err(Error::ConstraintViolation);
    }

    Ok((suite, header_len))
}

fn split_signature_block(b: &[u8]) -> Result<(SignatureExt, &[u8]), Error> {
    let (h_sig_len_bytes, b) = try_split_at(b, SIG_SIZE_SIZE, "header signature length")?;
    let h_sig_len = u32::from_be_bytes(h_sig_len_bytes.try_into()?);
    let (h_sig_bytes, ct) = try_split_at(b, h_sig_len as usize, "header signature")?;
    let h_sig_ext: SignatureExt = crate::bincode_compat::deserialize(h_sig_bytes)?;

    Ok((h_sig_ext, ct))
}

fn verify_header_signature(
    verifier: &Verifier,
    h_sig_ext: &SignatureExt,
    vk: &VerifyingKey,
) -> Result<(), Error> {
    let id = h_sig_ext.pol.derive_ibs()?;

    if !verifier.clone().verify(&vk.0, &h_sig_ext.sig, &id) {
        return Err(Error::IncorrectSignature);
    }

    Ok(())
}

fn finish<'a>(
    version: u16,
    header: Header,
    h_sig_ext: SignatureExt,
    aad: &'a [u8],
    verifier: Verifier,
    ct: &'a [u8],
) -> Result<OpenPrefix<'a>, Error> {
    let message_len = match header.mode {
        Mode::InMemory { size } => size as usize,
        _ => return Err(Error::ModeNotSupported(header.mode)),
    };

    Ok(OpenPrefix {
        version,
        header,
        pub_id: h_sig_ext.pol,
        message_len,
        aad,
        verifier,
        ct,
    })
}
