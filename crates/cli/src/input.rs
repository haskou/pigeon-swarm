// SPDX-License-Identifier: AGPL-3.0-only
//! Secrets come in through standard input only.
//!
//! Standard input is read once, into a buffer that is wiped when dropped. The
//! first line is the recovery seed; everything after it is the message.

use std::io::Read;

use zeroize::Zeroizing;

/// Most bytes read from standard input: the seed line plus the largest
/// plaintext (`MAX_PLAINTEXT_BYTES`, 252 KiB) with room to spare.
pub const MAX_INPUT_BYTES: usize = 300 * 1024;

/// Capacity reserved up front: the limit plus the one byte that shows the input
/// is too large. A buffer that never grows is never reallocated, and a
/// reallocation would free an unwiped copy of the seed and the message.
const INPUT_CAPACITY: usize = MAX_INPUT_BYTES + 1;

/// Reads at most [`INPUT_CAPACITY`] bytes of `reader` into `buffer` without
/// growing it.
fn fill(reader: impl Read, buffer: &mut Zeroizing<Vec<u8>>) -> std::io::Result<()> {
    reader
        .take(u64::try_from(INPUT_CAPACITY).unwrap_or(u64::MAX))
        .read_to_end(buffer)?;
    Ok(())
}

/// Why standard input could not be used.
#[derive(Debug, thiserror::Error)]
pub enum InputError {
    /// Reading failed.
    #[error("cannot read standard input: {0}")]
    Read(#[from] std::io::Error),
    /// More than [`MAX_INPUT_BYTES`] arrived.
    #[error("standard input is larger than {MAX_INPUT_BYTES} bytes")]
    TooLarge,
    /// There is no newline after the seed.
    #[error("standard input must start with the seed line")]
    NoSeedLine,
}

/// Standard input, split into the seed line and the rest.
pub struct SeedAndMessage {
    all: Zeroizing<Vec<u8>>,
    seed_len: usize,
}

impl SeedAndMessage {
    /// The first line, without its newline.
    #[must_use]
    pub fn seed(&self) -> &[u8] {
        &self.all[..self.seed_len]
    }

    /// Everything after the first newline.
    #[must_use]
    pub fn message(&self) -> &[u8] {
        &self.all[self.seed_len + 1..]
    }
}

/// Reads and splits `reader` (standard input in production).
///
/// # Errors
/// [`InputError`] when the read fails, the input is too large or has no
/// newline after the first line.
pub fn read_seed_and_message(reader: impl Read) -> Result<SeedAndMessage, InputError> {
    let mut all = Zeroizing::new(Vec::with_capacity(INPUT_CAPACITY));
    fill(reader, &mut all)?;
    if all.len() > MAX_INPUT_BYTES {
        return Err(InputError::TooLarge);
    }
    let seed_len = all
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or(InputError::NoSeedLine)?;
    Ok(SeedAndMessage { all, seed_len })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_buffer_is_never_reallocated_while_reading() {
        let mut buffer = Zeroizing::new(Vec::with_capacity(INPUT_CAPACITY));
        let address = buffer.as_ptr();
        let input = vec![b'x'; INPUT_CAPACITY + 1000];

        fill(&input[..], &mut buffer).unwrap();

        assert_eq!(
            buffer.len(),
            INPUT_CAPACITY,
            "reading stops at the capacity"
        );
        assert_eq!(buffer.capacity(), INPUT_CAPACITY);
        assert_eq!(
            buffer.as_ptr(),
            address,
            "no reallocation, so no unwiped copy"
        );
    }

    #[test]
    fn the_first_line_is_the_seed_and_the_rest_is_the_message() {
        let input = read_seed_and_message(&b"seedline\nline one\nline two"[..]).unwrap();
        assert_eq!(input.seed(), b"seedline");
        assert_eq!(input.message(), b"line one\nline two");
    }

    #[test]
    fn a_message_may_be_empty() {
        let input = read_seed_and_message(&b"seedline\n"[..]).unwrap();
        assert_eq!(input.message(), b"");
    }

    #[test]
    fn input_without_a_newline_is_refused() {
        let result = read_seed_and_message(&b"seedline"[..]);
        assert!(matches!(result, Err(InputError::NoSeedLine)));
    }

    #[test]
    fn input_past_the_limit_is_refused() {
        let mut bytes = b"seed\n".to_vec();
        bytes.resize(MAX_INPUT_BYTES + 1, b'x');
        assert!(matches!(
            read_seed_and_message(&bytes[..]),
            Err(InputError::TooLarge)
        ));
    }

    #[test]
    fn input_exactly_at_the_limit_is_accepted() {
        let mut bytes = b"seed\n".to_vec();
        bytes.resize(MAX_INPUT_BYTES, b'x');
        assert!(read_seed_and_message(&bytes[..]).is_ok());
    }
}
