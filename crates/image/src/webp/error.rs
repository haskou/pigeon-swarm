// SPDX-License-Identifier: AGPL-3.0-only
//! Typed errors of the received WebP path. They carry sizes and four-byte chunk
//! tags only, never picture content (handbook, security rules).

/// Why received bytes are not an accepted simple lossy WebP.
///
/// The variants follow the order of the checks: length, container (IC4), VP8
/// frame header, then the size of the role (IC2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReceivedWebpError {
    /// The input is longer than the byte cap of the role (ADR 0017 section 2.4,
    /// step 1).
    #[error("picture is {length} bytes, the role allows {maximum}")]
    TooManyBytes {
        /// Length of the input.
        length: usize,
        /// Byte cap of the role.
        maximum: usize,
    },
    /// Fewer bytes than a RIFF header plus one chunk header (20).
    #[error("picture is shorter than a RIFF header and one chunk header")]
    TooShort,
    /// The first four bytes are not `RIFF`.
    #[error("not a RIFF container")]
    NotRiff,
    /// Bytes 8 to 12 are not `WEBP`.
    #[error("RIFF form type is not WEBP")]
    NotWebp,
    /// The RIFF size field is not the length of the input minus 8, so there are
    /// trailing bytes, missing bytes or a lying header.
    #[error("RIFF size field {declared} does not match the input length {length}")]
    RiffSizeMismatch {
        /// Value of the RIFF size field.
        declared: u32,
        /// Length of the input.
        length: usize,
    },
    /// The first chunk is not `VP8 `: `VP8L` (lossless), `VP8X` (extended
    /// header, animation, metadata) or `ALPH` and every other tag land here.
    #[error("first chunk is {0:?}, not a lossy VP8 chunk")]
    WrongFirstChunk([u8; 4]),
    /// The `VP8 ` chunk size is larger than the bytes after its header.
    #[error("VP8 chunk size overruns the input")]
    ChunkOverrunsInput,
    /// A chunk of odd size is not followed by its pad byte.
    #[error("odd-sized VP8 chunk has no pad byte")]
    MissingPadByte,
    /// The pad byte after an odd-sized chunk is not zero, so one picture would
    /// have several encodings (IC4 canonical form).
    #[error("pad byte after the VP8 chunk is not zero")]
    NonZeroPadByte,
    /// Bytes remain after the `VP8 ` chunk and its pad byte: a second chunk
    /// (`ALPH`, `EXIF`, `ICCP`, `XMP `, `ANIM`) or garbage.
    #[error("{0} bytes follow the VP8 chunk")]
    TrailingBytes(usize),
    /// The `VP8 ` payload is shorter than the 10-byte key frame header.
    #[error("VP8 payload is shorter than a key frame header")]
    FrameHeaderTooShort,
    /// The frame tag says inter frame; a still picture is one key frame.
    #[error("VP8 frame is not a key frame")]
    NotKeyFrame,
    /// The bitstream version of the frame tag is above 3 (RFC 6386 section 9.1;
    /// `libwebp` refuses it too).
    #[error("VP8 bitstream version above 3")]
    UnsupportedVersion,
    /// The frame tag clears `show_frame`: a picture that is not displayable.
    #[error("VP8 frame is marked as not shown")]
    FrameNotShown,
    /// The three start code bytes after the frame tag are not `9d 01 2a`.
    #[error("VP8 start code is wrong")]
    BadStartCode,
    /// The first partition size of the frame tag does not fit in the payload.
    #[error("VP8 first partition overruns the payload")]
    FirstPartitionOverrunsPayload,
    /// One of the two scale bits is set in the width or the height. Upscaling
    /// is a hint the product never writes and never honours (ADR 0017
    /// section 2.4, step 2).
    #[error("VP8 scale bits are not zero")]
    ScaleBitsSet,
    /// The width or the height of the key frame is zero.
    #[error("VP8 picture has a zero side")]
    ZeroDimension,
    /// The sides of the key frame header are outside the role's rule (IC2).
    #[error("picture is {width} x {height}, outside the size the role allows")]
    DimensionsOutsideRole {
        /// Width in the VP8 key frame header.
        width: u32,
        /// Height in the VP8 key frame header.
        height: u32,
    },
    /// `width x height x 3` is above the decoded-byte cap of the role, or the
    /// product overflows (IC2).
    #[error("decoded size of {width} x {height} exceeds the cap of the role")]
    DecodedSizeTooLarge {
        /// Width in the VP8 key frame header.
        width: u32,
        /// Height in the VP8 key frame header.
        height: u32,
    },
}

/// Why a validated picture could not be decoded into RGB8.
///
/// Reaching any of these after [`validate_received`](super::validate_received)
/// means the decoder disagrees with the validator, so the picture is dropped
/// like a refused one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// The decoder's own header read disagrees with the validated size, reports
    /// alpha or animation, or is not lossy (belt and braces after IC4, ADR 0017
    /// section 2.4, step 4).
    #[error("decoder header disagrees with the validated picture")]
    HeaderMismatch,
    /// The buffer for the pixels could not be allocated.
    #[error("pixel buffer could not be allocated")]
    OutOfMemory,
    /// The decoder refused the bitstream (corrupt entropy-coded data).
    #[error("decoder refused the bitstream")]
    Corrupt,
}
