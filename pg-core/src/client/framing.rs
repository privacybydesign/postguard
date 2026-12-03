//! A container up to its payload, for both backends and both modes.
//!
//! Every container starts the same way: preamble, header, header-signature block. The backends
//! differ only in the AEAD they call and the modes only in how they cut up the payload after that
//! prefix, so the prefix is written and checked here, once, together with what the binding rule
//! makes each element cover. A sealer or reader gets back the bytes it passes to its AEAD as
//! associated data and the signer or verifier the message signature continues from.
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
//!
//! In streaming mode every segment takes the same associated data: the whole prefix in format 3,
//! nothing in format 2. No segment is special, so a segment moved in from a container with
//! another prefix fails its tag check wherever it lands.

use super::header::{SignatureExt, Suite};
use super::Header;

use crate::artifacts::{SigningKeyExt, VerifyingKey};
use crate::consts::*;
use crate::error::Error;
use crate::identity::Policy;
use crate::util::{preamble_checked, try_split_at};

use alloc::string::String;
use alloc::vec::Vec;

use ibs::gg::{Signer, Verifier};
use rand::{CryptoRng, RngCore};

/// What a sealer writes before the payload.
pub(crate) struct SealPrefix {
    /// The container up to the payload.
    pub out: Vec<u8>,

    /// How many leading bytes of `out` the AEAD authenticates: none in format 2, all of them in
    /// format 3. In streaming mode, every segment authenticates these.
    pub aad_len: usize,

    /// The signer the message signature continues from.
    pub signer: Signer,
}

/// Checks that a sealer can write `version`.
pub(crate) fn writable_version(version: u16) -> Result<u16, Error> {
    match version {
        VERSION_2 | VERSION_3 => Ok(version),
        found => Err(unsupported_version(found)),
    }
}

fn unsupported_version(found: u16) -> Error {
    Error::IncorrectVersion {
        expected: VERSION_3,
        found,
    }
}

/// Writes the preamble, the header and the header-signature block of a `version` container.
///
/// The header must already carry its final mode, since its bytes are what gets signed.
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
        found => Err(unsupported_version(found)),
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

/// A preamble, in the layout its version names.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Preamble {
    /// Format 2: prelude, version, header length.
    V2 { header_len: usize },

    /// Format 3: prelude, version, suite, header length.
    V3 { suite: Suite, header_len: usize },
}

impl Preamble {
    /// The version it carries.
    pub(crate) fn version(&self) -> u16 {
        match self {
            Self::V2 { .. } => VERSION_2,
            Self::V3 { .. } => VERSION_3,
        }
    }

    /// Its length on the wire.
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::V2 { .. } => PREAMBLE_SIZE,
            Self::V3 { .. } => PREAMBLE_SIZE_3,
        }
    }

    /// The length of the header that follows it.
    pub(crate) fn header_len(&self) -> usize {
        match self {
            Self::V2 { header_len } | Self::V3 { header_len, .. } => *header_len,
        }
    }
}

/// Reads the prelude and the version off the start of `b`, which holds at least the shorter,
/// format-2 preamble.
fn version(b: &[u8]) -> Result<u16, Error> {
    let (shortest, _) = try_split_at(b, PREAMBLE_SIZE, "preamble")?;
    if shortest[..PRELUDE_SIZE] != PRELUDE {
        return Err(Error::NotPostGuard);
    }

    // Bytes 4..6 in every format: the one field a reader can read before it knows the format.
    Ok(u16::from_be_bytes(
        shortest[PRELUDE_SIZE..PRELUDE_SIZE + VERSION_SIZE]
            .try_into()
            .map_err(|_e| Error::FormatViolation(String::from("version")))?,
    ))
}

/// The length of the preamble `b` starts with, as its version says.
///
/// `b` holds at least [`PREAMBLE_SIZE`] bytes, the shorter preamble. A streaming reader reads that
/// much, asks this how long the preamble is, and then reads the rest. Only the streaming readers
/// call it, so it is compiled with them.
#[cfg(feature = "stream")]
pub(crate) fn preamble_len(b: &[u8]) -> Result<usize, Error> {
    match version(b)? {
        VERSION_2 => Ok(PREAMBLE_SIZE),
        VERSION_3 => Ok(PREAMBLE_SIZE_3),
        found => Err(unsupported_version(found)),
    }
}

/// Reads the preamble `b` starts with, in any format this version opens.
pub(crate) fn read_preamble(b: &[u8]) -> Result<Preamble, Error> {
    match version(b)? {
        VERSION_2 => {
            let (preamble, _) = try_split_at(b, PREAMBLE_SIZE, "preamble")?;
            let (_, header_len) = preamble_checked(preamble)?;

            Ok(Preamble::V2 { header_len })
        }
        VERSION_3 => {
            let (preamble, _) = try_split_at(b, PREAMBLE_SIZE_3, "preamble")?;
            let (suite, header_len) = preamble_3_checked(preamble)?;

            Ok(Preamble::V3 { suite, header_len })
        }
        found => Err(unsupported_version(found)),
    }
}

/// What a reader learns from the bytes before the payload.
pub(crate) struct OpenPrefix<'a> {
    /// The version in the preamble.
    pub version: u16,

    /// The header, its signature verified. Its mode is the caller's to check.
    pub header: Header,

    /// The sender claimed by the header-signature block.
    pub claimed_sender: Policy,

    /// The bytes the AEAD authenticates: empty in format 2, everything before the payload in
    /// format 3. In streaming mode, every segment authenticates these.
    pub aad: &'a [u8],

    /// The verifier the message signature continues from.
    pub verifier: Verifier,

    /// Whatever follows the prefix in the input.
    pub payload: &'a [u8],
}

/// Reads a container of any format this version opens, up to its payload, and verifies its
/// header signature.
///
/// `b` starts at the preamble. An in-memory reader passes the whole container and gets the
/// ciphertext back as `payload`. A streaming reader passes the prefix alone, which it reads with
/// the help of `preamble_len` and [`read_preamble`], and gets an empty `payload`.
pub(crate) fn open_prefix<'a>(b: &'a [u8], vk: &VerifyingKey) -> Result<OpenPrefix<'a>, Error> {
    let preamble = read_preamble(b)?;
    let rest = &b[preamble.len()..];
    let (header_bytes, rest) = try_split_at(rest, preamble.header_len(), "header")?;
    let (h_sig_ext, payload) = split_signature_block(rest)?;

    let (header, aad, verifier) = match preamble {
        Preamble::V2 { .. } => {
            let verifier = Verifier::default().chain(header_bytes);
            verify_header_signature(&verifier, &h_sig_ext, vk)?;

            let header: Header = crate::bincode_compat::deserialize(header_bytes)?;

            (header, &b[..0], verifier)
        }
        Preamble::V3 { suite, .. } => {
            // Header signature: preamble ‖ header.
            let signed = &b[..preamble.len() + header_bytes.len()];
            verify_header_signature(&Verifier::default().chain(signed), &h_sig_ext, vk)?;

            let header = Header::from_bytes_3(header_bytes, suite)?;

            // Associated data and message signature: everything before the payload.
            let aad = &b[..b.len() - payload.len()];

            (header, aad, Verifier::default().chain(aad))
        }
    };

    Ok(OpenPrefix {
        version: preamble.version(),
        header,
        claimed_sender: h_sig_ext.pol,
        aad,
        verifier,
        payload,
    })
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
    let (h_sig_bytes, payload) = try_split_at(b, h_sig_len as usize, "header signature")?;
    let h_sig_ext: SignatureExt = crate::bincode_compat::deserialize(h_sig_bytes)?;

    Ok((h_sig_ext, payload))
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
