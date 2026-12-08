//! Constants used in the PostGuard protocol.

// Container format versions. The name of each constant is the wire value it
// holds, so `VERSION_2` is the version identifier `2` that appears in the
// preamble. The older `VERSION_V1`/`VERSION_V2`/`VERSION_V3` spelling counted
// from one and is kept below as deprecated aliases.

/// Version 0 (legacy).
///
/// This version used the Kiltz-Vahlis-1 scheme.
/// The header format was defined by Postcard, but is no longer supported.
pub const VERSION_0: u16 = 0;

/// Version 1 (legacy).
///
/// This version uses the CGW anonymous IBE scheme to construct a KEM variant. This scheme can
/// encapsulate the same shared secret for multiple recipients. This version also supports
/// conjunctions. For this version we required the header to be dynamic.
/// The header format is defined by MessagePack.
pub const VERSION_1: u16 = 1;

/// Version 2.
///
/// This version uses the CGW anonymous IBE scheme to construct a KEM variant.
/// The scheme supports a Sign-then-Encrypt composition using the GG-IBS scheme.
/// The binary header format is defined by Bincode.
pub const VERSION_2: u16 = 2;

/// Version 3.
///
/// The same cryptography as [`VERSION_2`], applied to more of the container. The preamble carries
/// a ciphersuite identifier after the version (see [`PREAMBLE_SIZE_3`]), the header carries the
/// nonce as a length-prefixed byte string and an extension map, and each element is authenticated
/// over everything before it on the wire:
///
/// | element              | covers                                                  |
/// |----------------------|---------------------------------------------------------|
/// | header signature     | preamble ‖ header                                       |
/// | AEAD associated data | preamble ‖ header ‖ header-signature block              |
/// | message signature    | preamble ‖ header ‖ header-signature block ‖ message    |
///
/// In streaming mode every segment's associated data is that same preamble ‖ header ‖
/// header-signature block, the first segment's and every later one's alike. The STREAM nonce is
/// the first [`STREAM_NONCE_SIZE`] bytes of the header's nonce, as in format 2.
///
/// Readers open it in memory and in streaming mode. A sealer writes it only when asked to, and
/// the default is still [`VERSION_2`].
pub const VERSION_3: u16 = 3;

/// Deprecated alias for [`VERSION_0`].
#[deprecated(note = "the name is one higher than the wire value it holds; use VERSION_0")]
pub const VERSION_V1: u16 = VERSION_0;

/// Deprecated alias for [`VERSION_1`].
#[deprecated(note = "the name is one higher than the wire value it holds; use VERSION_1")]
pub const VERSION_V2: u16 = VERSION_1;

/// Deprecated alias for [`VERSION_2`].
#[deprecated(note = "the name is one higher than the wire value it holds; use VERSION_2")]
pub const VERSION_V3: u16 = VERSION_2;

/// The size of the tag with which all PostGuard bytestreams begin.
pub const PRELUDE_SIZE: usize = 4;

/// The tag bytes with which all PostGuard bytestreams begin.
pub const PRELUDE: [u8; PRELUDE_SIZE] = [0x14, 0x8A, 0x8E, 0xA7];

/// The size of the version identifier.
pub const VERSION_SIZE: usize = core::mem::size_of::<u16>();

/// The size of the header size.
pub const HEADER_SIZE_SIZE: usize = core::mem::size_of::<u32>();

/// The size of the signature size.
pub const SIG_SIZE_SIZE: usize = core::mem::size_of::<u32>();

/// The size of the policy size.
pub const POL_SIZE_SIZE: usize = core::mem::size_of::<u32>();

/// The maximum size of the header (1 MiB).
pub const MAX_HEADER_SIZE: usize = 1024 * 1024;

/// The maximum size of the serialized header signature (8 KiB).
///
/// A serialized header signature holds a single signature plus its policy,
/// which comfortably fits in a few KiB. Bounding the serialized
/// header-signature length to a sane maximum before allocation mirrors the
/// `MAX_HEADER_SIZE` check applied to the preamble.
pub const MAX_SIG_SIZE: usize = 8 * 1024;

/// The maximum size of symmetric segments (4 MiB).
pub const MAX_SYMMETRIC_CHUNK_SIZE: u32 = 1024 * 1024 * 4;

/// The size of the ciphersuite identifier in a [`VERSION_3`] preamble.
pub const SUITE_SIZE: usize = core::mem::size_of::<u16>();

/// The [`VERSION_2`] preamble contains the following bytes:
/// * Prelude: 4 bytes,
/// * Version identifier: 2 bytes,
/// * Size of header: 4 bytes,
/// * Totalling: 4 + 2 + 4 = 10 bytes.
pub const PREAMBLE_SIZE: usize = PRELUDE_SIZE + VERSION_SIZE + HEADER_SIZE_SIZE;

/// The [`VERSION_3`] preamble contains the following bytes:
/// * Prelude: 4 bytes,
/// * Version identifier: 2 bytes,
/// * Ciphersuite identifier: 2 bytes,
/// * Size of header: 4 bytes,
/// * Totalling: 4 + 2 + 2 + 4 = 12 bytes.
///
/// The version identifier sits at bytes 4..6 in every format, so a reader can tell which preamble
/// it is reading before it knows anything else.
pub const PREAMBLE_SIZE_3: usize = PRELUDE_SIZE + VERSION_SIZE + SUITE_SIZE + HEADER_SIZE_SIZE;

/// The bit that marks a [`VERSION_3`] header extension as critical.
///
/// A reader that meets a critical extension it does not know refuses the container. One that
/// meets an unknown extension without this bit ignores it.
pub const EXTENSION_CRITICAL: u16 = 0x8000;

/// Default size of symmetric encryption segments, if in streaming mode.
///
/// A reasonable default is 256 KiB.
pub const SYMMETRIC_CRYPTO_DEFAULT_CHUNK: u32 = 256 * 1024;

// Symmetric crypto constants.
// This library uses AES128 because BLS12-381 is only secure up to around 120 bits.

/// Size of the symmetric key.
pub const KEY_SIZE: usize = 16;

/// Size of the initialization vector.
pub const IV_SIZE: usize = 12;

// The STREAM construction needs only 12 bytes:
// A 7-byte nonce, a 4-byte counter (u32) and an all-zero or all-one byte,
// depending on if the segment is the final segment.

/// Size of the nonce in the "STREAM" encryption construction.
pub const STREAM_NONCE_SIZE: usize = 7;

/// Size of the authentication tag.
/// The authentication tag is appended to each segment.
pub const TAG_SIZE: usize = 16;
