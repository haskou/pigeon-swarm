// SPDX-License-Identifier: AGPL-3.0-only
//! The reader and the writer of a fixed-layout record: a format byte, then
//! big-endian numbers and length-prefixed byte strings, read with an exact
//! length and written back to check that one value has one encoding.
//!
//! Pure bytes: no store, no clock, no key. A record kind keeps its own layout,
//! its own format byte and the rules its values must meet (a number of at least
//! 1, ids in increasing order); this module only reads and writes the
//! structure and refuses with one of three [`LayoutError`] values. A caller
//! that decodes a variable layout runs `reader.finish()` last and then
//! [`require_canonical`] on what it re-encoded, so a record that parses but
//! would not be written that way is refused too (spec section 3.10.1, "one
//! value, one encoding").

/// Why a record is not what its layout allows. No variant carries record bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LayoutError {
    /// The first byte is not the format byte of the record kind.
    #[error("the record starts with another format byte")]
    WrongFormat,
    /// The record is shorter than its layout needs, has bytes after its
    /// layout, or a field does not fit the width of its length prefix.
    #[error("the record has the wrong length")]
    WrongLength,
    /// The record parses but is not the bytes its value is written as.
    #[error("the record is not in canonical form")]
    NonCanonical,
}

/// A cursor over a record that never reads past its end. Every read takes the
/// bytes it returns out of the cursor; [`RecordReader::finish`] refuses what
/// is left. It has no `Debug`: a record kind may hold bytes that must not be
/// printed.
#[derive(Clone, Copy)]
pub struct RecordReader<'a> {
    rest: &'a [u8],
}

impl<'a> RecordReader<'a> {
    /// Starts reading `record`, whose first byte must be `format`.
    ///
    /// # Errors
    /// [`LayoutError::WrongLength`] for an empty record;
    /// [`LayoutError::WrongFormat`] for another first byte.
    pub fn open(record: &'a [u8], format: u8) -> Result<Self, LayoutError> {
        let (&first, rest) = record.split_first().ok_or(LayoutError::WrongLength)?;
        if first == format {
            Ok(Self { rest })
        } else {
            Err(LayoutError::WrongFormat)
        }
    }

    /// As [`RecordReader::open`], for a layout of exactly `length` bytes,
    /// format byte included: the length is checked first.
    ///
    /// # Errors
    /// [`LayoutError::WrongLength`] when `record` is not `length` bytes;
    /// otherwise as [`RecordReader::open`].
    pub fn open_exact(record: &'a [u8], format: u8, length: usize) -> Result<Self, LayoutError> {
        if record.len() == length {
            Self::open(record, format)
        } else {
            Err(LayoutError::WrongLength)
        }
    }

    /// The next `count` bytes.
    ///
    /// # Errors
    /// [`LayoutError::WrongLength`] when fewer than `count` bytes are left.
    pub fn take(&mut self, count: usize) -> Result<&'a [u8], LayoutError> {
        let (head, rest) = self
            .rest
            .split_at_checked(count)
            .ok_or(LayoutError::WrongLength)?;
        self.rest = rest;
        Ok(head)
    }

    /// The next `N` bytes as an array.
    ///
    /// # Errors
    /// [`LayoutError::WrongLength`] when fewer than `N` bytes are left.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], LayoutError> {
        self.take(N)?
            .try_into()
            .map_err(|_| LayoutError::WrongLength)
    }

    /// The next byte.
    ///
    /// # Errors
    /// [`LayoutError::WrongLength`] at the end of the record.
    pub fn u8(&mut self) -> Result<u8, LayoutError> {
        Ok(self.array::<1>()?[0])
    }

    /// The next two bytes as a big-endian number.
    ///
    /// # Errors
    /// [`LayoutError::WrongLength`] when fewer than 2 bytes are left.
    pub fn u16(&mut self) -> Result<u16, LayoutError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// The next four bytes as a big-endian number.
    ///
    /// # Errors
    /// [`LayoutError::WrongLength`] when fewer than 4 bytes are left.
    pub fn u32(&mut self) -> Result<u32, LayoutError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// The next eight bytes as a big-endian number.
    ///
    /// # Errors
    /// [`LayoutError::WrongLength`] when fewer than 8 bytes are left.
    pub fn u64(&mut self) -> Result<u64, LayoutError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// A byte string behind a one-byte length.
    ///
    /// # Errors
    /// [`LayoutError::WrongLength`] when the prefix or the string runs past the
    /// end of the record.
    pub fn prefixed_u8(&mut self) -> Result<&'a [u8], LayoutError> {
        let length = usize::from(self.u8()?);
        self.take(length)
    }

    /// A byte string behind a big-endian two-byte length.
    ///
    /// # Errors
    /// [`LayoutError::WrongLength`] when the prefix or the string runs past the
    /// end of the record.
    pub fn prefixed_u16(&mut self) -> Result<&'a [u8], LayoutError> {
        let length = usize::from(self.u16()?);
        self.take(length)
    }

    /// A byte string behind a big-endian four-byte length.
    ///
    /// # Errors
    /// [`LayoutError::WrongLength`] when the prefix or the string runs past the
    /// end of the record, or the length does not fit this target's `usize`.
    pub fn prefixed_u32(&mut self) -> Result<&'a [u8], LayoutError> {
        let length = usize::try_from(self.u32()?).map_err(|_| LayoutError::WrongLength)?;
        self.take(length)
    }

    /// All the bytes that are left, for a layout whose last field runs to the
    /// end of the record.
    #[must_use]
    pub const fn rest(self) -> &'a [u8] {
        self.rest
    }

    /// Ends the read: the layout has no more bytes.
    ///
    /// # Errors
    /// [`LayoutError::WrongLength`] when bytes are left.
    pub const fn finish(self) -> Result<(), LayoutError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(LayoutError::WrongLength)
        }
    }
}

/// The bytes of a record under construction, starting with its format byte.
pub struct RecordWriter {
    bytes: Vec<u8>,
}

impl RecordWriter {
    /// A record that starts with `format`.
    #[must_use]
    pub fn new(format: u8) -> Self {
        Self {
            bytes: vec![format],
        }
    }

    /// Appends one byte.
    pub fn put_u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    /// Appends `value` as two big-endian bytes.
    pub fn put_u16(&mut self, value: u16) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    /// Appends `value` as four big-endian bytes.
    pub fn put_u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    /// Appends `value` as eight big-endian bytes.
    pub fn put_u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    /// Appends `bytes` as they are.
    pub fn put(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    /// Appends `bytes` behind a one-byte length.
    ///
    /// # Errors
    /// [`LayoutError::WrongLength`] for more than 255 bytes; nothing is written.
    pub fn put_prefixed_u8(&mut self, bytes: &[u8]) -> Result<(), LayoutError> {
        let length = u8::try_from(bytes.len()).map_err(|_| LayoutError::WrongLength)?;
        self.put_u8(length);
        self.put(bytes);
        Ok(())
    }

    /// Appends `bytes` behind a big-endian two-byte length.
    ///
    /// # Errors
    /// [`LayoutError::WrongLength`] for more than 65535 bytes; nothing is
    /// written.
    pub fn put_prefixed_u16(&mut self, bytes: &[u8]) -> Result<(), LayoutError> {
        let length = u16::try_from(bytes.len()).map_err(|_| LayoutError::WrongLength)?;
        self.put_u16(length);
        self.put(bytes);
        Ok(())
    }

    /// Appends `bytes` behind a big-endian four-byte length.
    ///
    /// # Errors
    /// [`LayoutError::WrongLength`] for more than `u32::MAX` bytes; nothing is
    /// written.
    pub fn put_prefixed_u32(&mut self, bytes: &[u8]) -> Result<(), LayoutError> {
        let length = u32::try_from(bytes.len()).map_err(|_| LayoutError::WrongLength)?;
        self.put_u32(length);
        self.put(bytes);
        Ok(())
    }

    /// The record.
    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

/// The canonical gate: `record` is exactly `reencoded`, the bytes its decoded
/// value is written as, so one value has one stored encoding.
///
/// # Errors
/// [`LayoutError::NonCanonical`] when the two differ.
pub fn require_canonical(record: &[u8], reencoded: &[u8]) -> Result<(), LayoutError> {
    if record == reencoded {
        Ok(())
    } else {
        Err(LayoutError::NonCanonical)
    }
}

#[cfg(test)]
mod tests;
