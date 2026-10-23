// SPDX-License-Identifier: AGPL-3.0-only
//! Generation of a new seed through libsignal (ADR 0001 section 2.6).
//!
//! `AccountEntropyPool` is neither `Zeroize` nor wiped on drop, and
//! `generate` returns it by value, so it may leave un-wiped stack copies of the
//! 64 characters that cannot be removed from outside (amendment A1). The mitigation of
//! section 2.6: the generation, the `Display` sink and the drop of the pool
//! live in one small `#[inline(never)]` function with nothing else in it (no
//! logging, no other secret, no `.await`), so the frame holding the copies is
//! short-lived and overwritten by the next calls. The characters go straight
//! into the caller's zeroizing block through a `core::fmt::Write` sink: no heap
//! `String` (test `generate_into_zeroizing_buffer_without_heap_string`).

use core::fmt::{self, Write as _};

use libsignal_account_keys::AccountEntropyPool;
use rand09::CryptoRng;

use super::SEED_LEN;
use crate::error::CryptoError;

/// Generates a pool with `rng` and writes its 64 characters into `buffer`.
///
/// # Errors
///
/// [`CryptoError::Internal`] if the pool's text is not exactly 64 bytes long.
#[inline(never)]
pub(super) fn write_new_pool<R: CryptoRng + ?Sized>(
    rng: &mut R,
    buffer: &mut [u8; SEED_LEN],
) -> Result<(), CryptoError> {
    // The pool ends with this block. It has no `Drop` to call (and wipes
    // nothing), so the scope is the whole mitigation: nothing else lives here.
    let (result, written) = {
        let pool = AccountEntropyPool::generate(rng);
        let mut sink = BufferSink { buffer, written: 0 };
        (write!(sink, "{pool}"), sink.written)
    };
    let complete = written == SEED_LEN;
    match (result, complete) {
        (Ok(()), true) => Ok(()),
        _ => Err(CryptoError::Internal),
    }
}

/// A `fmt::Write` that copies text into a fixed buffer and refuses to overflow.
struct BufferSink<'buffer> {
    buffer: &'buffer mut [u8; SEED_LEN],
    written: usize,
}

impl fmt::Write for BufferSink<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let end = self.written.checked_add(text.len()).ok_or(fmt::Error)?;
        let target = self.buffer.get_mut(self.written..end).ok_or(fmt::Error)?;
        target.copy_from_slice(text.as_bytes());
        self.written = end;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::Secret;
    use rand09::TryRngCore as _;
    use rand09::rngs::OsRng;

    #[test]
    fn the_sink_writes_in_place_and_refuses_to_overflow() {
        let mut buffer = [0_u8; SEED_LEN];
        let mut sink = BufferSink {
            buffer: &mut buffer,
            written: 0,
        };
        assert!(sink.write_str(&"a".repeat(60)).is_ok());
        assert!(sink.write_str("bcd").is_ok());
        assert!(sink.write_str("ef").is_err(), "65 bytes do not fit");
        assert!(
            sink.write_str("e").is_ok(),
            "the refused write wrote nothing"
        );
        assert_eq!(sink.written, SEED_LEN);
        assert_eq!(&buffer[60..], b"bcde");
    }

    /// ADR 0001 section 2.6: the pool's text goes through the `fmt::Write`
    /// sink straight into the caller's zeroizing heap block (the block's
    /// address does not change and nothing else holds the text). A counting
    /// global allocator would also prove "no `String`", but it needs `unsafe`,
    /// which the workspace forbids; `write_new_pool` names no heap type.
    #[test]
    fn generate_into_zeroizing_buffer_without_heap_string() {
        let mut block = Secret::<[u8; SEED_LEN]>::zeroed();
        let address = core::ptr::from_ref(block.expose());
        write_new_pool(&mut OsRng.unwrap_err(), block.fill_in_place()).expect("generation");
        assert_eq!(core::ptr::from_ref(block.expose()), address);
        assert!(
            block
                .expose()
                .iter()
                .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase()),
            "64 characters of the seed alphabet, no zero byte left"
        );
    }
}
