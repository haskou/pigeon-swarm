// SPDX-License-Identifier: AGPL-3.0-only
//! D-Bus frames on the wire: the one decode of untrusted bytes, the frame reader of the fake bus and the
//! reply-serial rewrite of injected bytes.
//!
//! [`decode`] is the parse the adapter's socket reader makes on every frame it receives
//! (`zbus` 6.9.0 `runtime/io/reader.rs`, `Received::check`; `Message::from_bytes` makes the same
//! checks here). That reader first cuts exactly the length the primary header declares
//! (`message/header.rs`, `PrimaryHeader::parse_with_len`), the cut [`frame_length`] and [`split_frames`]
//! make here; `from_bytes` itself does not compare the bytes with that length, and accepts a frame whose
//! body is cut short (its body then fails to deserialize). Bytes of exactly their [`frame_length`] are
//! what a bus peer can make the product parse; bytes of any other length are inputs the product's
//! reader never hands to the parser.

use std::io::{self, Read};

use zbus::Message;
use zbus::wire::Endian;
use zbus::wire::serialized::{Context, Data};

use crate::signals::read_past_signals;

/// The four bytes a seed or the fuzzer puts where a reply serial goes; the fake bus replaces each with
/// the serial of the call it answers, in the same byte order. The client numbers its calls from a
/// counter of the whole process, so no fixed serial would ever match.
pub const SERIAL_MARKER: u32 = 0x5EA1_5EA1;

/// The largest frame of the D-Bus specification (2^27 bytes, "Message Format"); the reader of `zbus`
/// refuses a header that claims more before it allocates (ADR 0008 section 2.7).
pub const MAX_FRAME_LENGTH: usize = 1 << 27;

/// The fixed part of every header: endianness, type, flags, version, body length, serial, and the
/// length of the header field array.
pub const PRIMARY_HEADER_LENGTH: usize = 16;

/// Parses `bytes` as one message in `endian`, by the parser of the adapter's socket reader.
///
/// # Errors
///
/// The error of `zbus` for bytes that are not one well-formed message.
pub fn decode(bytes: &[u8], endian: Endian) -> zbus::Result<Message> {
    let data = Data::new(bytes.to_vec(), Context::new(endian, 0));
    #[expect(
        unsafe_code,
        deprecated,
        reason = "the parser under test: `from_bytes` makes the checks of the adapter's socket reader on \
                  bytes of any length, and its safe successor `from_parts` parses only a frame of \
                  exactly the declared length"
    )]
    // SAFETY: the caller of `from_bytes` has nothing to uphold (its `# Safety` section). It parses and
    // checks the header (`parser::parse`, `Received::checked`) before it builds the message, as the
    // socket reader of the product does with the bytes of a bus peer; unlike that reader it is not
    // handed exactly the declared length, which it does not check (module doc). Finding where those
    // checks are not enough is what this harness is for, and the debug assertions of std catch a
    // broken precondition.
    let message = unsafe { Message::from_bytes(data) };
    message
}

/// The endianness the first byte of a frame names: `l` little, `B` big, anything else none.
#[must_use]
pub const fn endian_of(first_byte: u8) -> Option<Endian> {
    match first_byte {
        b'l' => Some(Endian::Little),
        b'B' => Some(Endian::Big),
        _ => None,
    }
}

fn read_u32(bytes: &[u8], at: usize, endian: Endian) -> Option<u32> {
    let word: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u32::from_le_bytes(word),
        Endian::Big => u32::from_be_bytes(word),
    })
}

/// The whole length of the frame whose primary header is `header` (header, its field array padded to
/// eight bytes, body), or `None` for a header that names no endianness or claims more than
/// [`MAX_FRAME_LENGTH`]. `zbus` 6.9.0 also refuses a field array over 64 MiB, which this accepts.
#[must_use]
pub fn frame_length(header: &[u8; PRIMARY_HEADER_LENGTH]) -> Option<usize> {
    let endian = endian_of(header[0])?;
    let body = usize::try_from(read_u32(header, 4, endian)?).ok()?;
    let fields = usize::try_from(read_u32(header, 12, endian)?).ok()?;
    let fields_end = PRIMARY_HEADER_LENGTH.checked_add(fields)?;
    let padded = fields_end.checked_next_multiple_of(8)?;
    let total = padded.checked_add(body)?;
    (total <= MAX_FRAME_LENGTH).then_some(total)
}

/// The serial of the frame `bytes` (offset 8 of the primary header), in its own byte order.
#[must_use]
pub fn serial_of(bytes: &[u8]) -> Option<u32> {
    read_u32(bytes, 8, endian_of(*bytes.first()?)?)
}

/// Replaces every [`SERIAL_MARKER`] in `bytes`, in either byte order, by `serial` in that byte order;
/// returns how many it replaced. Scans left to right without overlap.
pub fn rewrite_serial_marker(bytes: &mut [u8], serial: u32) -> usize {
    let little = SERIAL_MARKER.to_le_bytes();
    let big = SERIAL_MARKER.to_be_bytes();
    let mut replaced = 0;
    let mut at = 0;
    while at + 4 <= bytes.len() {
        let window = &bytes[at..at + 4];
        let with = if window == little {
            Some(serial.to_le_bytes())
        } else if window == big {
            Some(serial.to_be_bytes())
        } else {
            None
        };
        if let Some(with) = with {
            bytes[at..at + 4].copy_from_slice(&with);
            replaced += 1;
            at += 4;
        } else {
            at += 1;
        }
    }
    replaced
}

/// The frames that `bytes` hold one after the other, cut by their primary headers, each decoded; the
/// rest after the last whole frame is dropped. This is what a client reading `bytes` from a socket
/// sees, frame by frame.
#[must_use]
pub fn split_frames(bytes: &[u8]) -> Vec<zbus::Result<Message>> {
    let mut frames = Vec::new();
    let mut rest = bytes;
    while let Some(header) = rest.first_chunk::<PRIMARY_HEADER_LENGTH>() {
        let Some(length) = frame_length(header) else {
            break;
        };
        let Some(frame) = rest.get(..length) else {
            break;
        };
        let Some(endian) = endian_of(frame[0]) else {
            break;
        };
        frames.push(decode(frame, endian));
        rest = &rest[length..];
    }
    frames
}

/// Reads frames off a stream the fake bus serves, after the bytes `pending` already read past the
/// handshake.
pub struct FrameReader<Stream> {
    stream: Stream,
    pending: Vec<u8>,
}

impl<Stream: Read> FrameReader<Stream> {
    /// A reader of `stream` that first takes `pending`.
    pub const fn new(stream: Stream, pending: Vec<u8>) -> Self {
        Self { stream, pending }
    }

    /// The next whole frame, `None` at a clean end of stream.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] for a header that claims too much or names no endianness,
    /// [`io::ErrorKind::UnexpectedEof`] for a stream that ends inside a frame, any read error.
    pub fn next_frame(&mut self) -> io::Result<Option<Vec<u8>>> {
        if !self.fill_to(PRIMARY_HEADER_LENGTH)? {
            return Ok(None);
        }
        let header: [u8; PRIMARY_HEADER_LENGTH] = self.pending[..PRIMARY_HEADER_LENGTH]
            .try_into()
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        let length = frame_length(&header).ok_or(io::ErrorKind::InvalidData)?;
        if !self.fill_to(length)? {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let rest = self.pending.split_off(length);
        Ok(Some(std::mem::replace(&mut self.pending, rest)))
    }

    /// Reads until `pending` holds `length` bytes; `false` when the stream ended first with nothing
    /// pending at all.
    fn fill_to(&mut self, length: usize) -> io::Result<bool> {
        let mut chunk = [0_u8; 4096];
        while self.pending.len() < length {
            let read = read_past_signals(&mut self.stream, &mut chunk)?;
            if read == 0 {
                return if self.pending.is_empty() {
                    Ok(false)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                };
            }
            self.pending.extend_from_slice(&chunk[..read]);
        }
        Ok(true)
    }
}
