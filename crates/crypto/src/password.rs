// SPDX-License-Identifier: AGPL-3.0-only
//! The local password (spec §3.4.1, ADR 0002 section 2.2).

use crate::secret::Secret;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Maximum size of a normalized password in bytes (ADR 0002 section 2.2).
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "used by the password-KDF card; the tests use it now"
    )
)]
pub(crate) const PASSWORD_MAX_BYTES: usize = 1024;

/// The write would go past `PASSWORD_MAX_BYTES`; nothing was written.
///
/// Carries no character, position or length of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "returned to the password-KDF card")
)]
pub(crate) struct CapacityExceeded;

/// The local password. It is never stored, logged or sent anywhere.
///
/// Shell (PS-017): storage, bounded writer and trait policy only. `for_set`,
/// `for_unlock`, the NFKC normalization and the KDF belong to the
/// password-KDF card (ADR 0002 section 2.2, amended 2026-10-22).
///
/// Storage is a `Secret` of exactly `PASSWORD_MAX_BYTES` bytes (1024,
/// heap, zeroed first) plus the number of bytes in use, held in a
/// `Zeroizing<usize>` so the length is wiped on drop as well. There is no `String`
/// and no `Vec`: the block is allocated once at its final size and the
/// writers (`Password::push_char`, `Password::push_str`) refuse a write
/// that would not fit instead of growing, so nothing is ever reallocated
/// (a reallocation would leave an unwiped copy). The bytes in use are always
/// valid UTF-8 because only `char` and `&str` are written. Moving a
/// `Password` moves a pointer and a length, not the bytes. No `Debug`,
/// `Display`, `Clone`, `PartialEq` or `Serialize`.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "the storage is read by the password-KDF card")
)]
pub struct Password {
    /// The whole block; `buf[len..]` is always zero.
    buf: Secret<[u8; PASSWORD_MAX_BYTES]>,
    /// Bytes of `buf` in use. Wiped on drop too: the length of a password is
    /// itself a fact about the secret (review SL-PS017-r2).
    len: Zeroizing<usize>,
}

impl ZeroizeOnDrop for Password {}

#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "used by the password-KDF card; the tests use it now"
    )
)]
impl Password {
    /// An empty password with the full 1024-byte block already allocated.
    pub(crate) fn empty() -> Self {
        Self {
            buf: Secret::zeroed(),
            len: Zeroizing::new(0),
        }
    }

    /// Bytes in use.
    pub(crate) fn len(&self) -> usize {
        *self.len
    }

    /// The bytes in use (valid UTF-8). Crate-private: only the Argon2 wrapper
    /// reads them (ADR 0002 section 2.2).
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buf.expose()[..*self.len]
    }

    /// Appends one character, encoded in place (no temporary copy).
    ///
    /// # Errors
    ///
    /// [`CapacityExceeded`] when the encoded character does not fit; nothing
    /// is written then.
    pub(crate) fn push_char(&mut self, c: char) -> Result<(), CapacityExceeded> {
        let end = self.end_after(c.len_utf8())?;
        c.encode_utf8(&mut self.buf.fill_in_place()[*self.len..end]);
        *self.len = end;
        Ok(())
    }

    /// Appends a string, copied in place.
    ///
    /// # Errors
    ///
    /// [`CapacityExceeded`] when the whole string does not fit; nothing is
    /// written then (never a partial write).
    pub(crate) fn push_str(&mut self, s: &str) -> Result<(), CapacityExceeded> {
        let end = self.end_after(s.len())?;
        self.buf.fill_in_place()[*self.len..end].copy_from_slice(s.as_bytes());
        *self.len = end;
        Ok(())
    }

    /// The new length after appending `extra` bytes, or an error if it would
    /// pass the capacity (also on `usize` overflow).
    fn end_after(&self, extra: usize) -> Result<usize, CapacityExceeded> {
        self.len()
            .checked_add(extra)
            .filter(|end| *end <= PASSWORD_MAX_BYTES)
            .ok_or(CapacityExceeded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    /// The `ZeroizeOnDrop` marker is hand-written, so this binds the storage:
    /// the destructuring pattern lists every field (a new field does not
    /// compile until it is looked at) and the types are written out. The
    /// literal 1024 pins the capacity independently of the constant.
    #[test]
    fn password_storage_is_exactly_1024_bytes_in_a_secret_block() {
        type Fields = (Secret<[u8; 1024]>, Zeroizing<usize>);
        const _: fn(Password) -> Fields = |password| {
            let Password { buf, len } = password;
            (buf, len)
        };
        assert_zeroize_on_drop::<Secret<[u8; 1024]>>();
        assert_zeroize_on_drop::<Zeroizing<usize>>();
        assert_zeroize_on_drop::<Password>();
        assert_eq!(PASSWORD_MAX_BYTES, 1024);
        let password = Password::empty();
        assert_eq!(password.buf.expose().len(), 1024);
        assert_eq!(password.len(), 0);
        // A pointer to the block plus the length: the bytes are not inline.
        assert_eq!(size_of::<Password>(), 2 * size_of::<usize>());
    }

    /// SL-PS017-r2 INFO: `len` was a plain `usize`, left on the stack after
    /// drop. It is `Zeroizing<usize>` now; the field binding above fails to
    /// compile if it goes back, and `zeroize` on it really clears the count.
    #[test]
    fn password_length_is_a_zeroizing_value_that_clears_to_zero() {
        use zeroize::Zeroize;
        let mut password = Password::empty();
        password.push_str("secret").expect("fits");
        assert_eq!(password.len(), 6);
        password.len.zeroize();
        assert_eq!(password.len(), 0);
    }

    #[test]
    fn writers_fill_exactly_the_capacity_and_refuse_one_byte_more() {
        let mut password = Password::empty();
        password
            .push_str(&"a".repeat(1023))
            .expect("1023 bytes fit");
        password.push_char('b').expect("the 1024th byte fits");
        assert_eq!(password.len(), 1024);

        // Full: one more byte is refused, by both writers, and changes nothing.
        assert_eq!(password.push_char('c'), Err(CapacityExceeded));
        assert_eq!(password.push_str("c"), Err(CapacityExceeded));
        assert_eq!(password.len(), 1024);
        assert_eq!(password.as_bytes()[1022], b'a');
        assert_eq!(password.as_bytes()[1023], b'b');
        // An empty write is still fine when full.
        assert_eq!(password.push_str(""), Ok(()));
    }

    #[test]
    fn a_refused_write_is_atomic() {
        let mut password = Password::empty();
        password.push_str(&"a".repeat(1023)).expect("fits");

        // 'é' needs 2 bytes and only 1 is left: refused, not half written.
        assert_eq!(password.push_char('é'), Err(CapacityExceeded));
        assert_eq!(password.len(), 1023);
        assert_eq!(password.buf.expose()[1023], 0, "no partial write");

        // A string that is longer than what is left is refused whole.
        assert_eq!(password.push_str("xy"), Err(CapacityExceeded));
        assert_eq!(password.len(), 1023);
        assert_eq!(password.buf.expose()[1023], 0);

        // A string far past the capacity, and `usize::MAX`-like sizes, too.
        let mut fresh = Password::empty();
        assert_eq!(
            fresh.push_str(&"z".repeat(1025)),
            Err(CapacityExceeded),
            "1025 bytes into an empty password"
        );
        assert_eq!(fresh.len(), 0);
        assert!(fresh.buf.expose().iter().all(|byte| *byte == 0));
        assert_eq!(password.end_after(usize::MAX), Err(CapacityExceeded));
    }

    #[test]
    fn writers_keep_valid_utf8_and_zero_tail_and_never_reallocate() {
        let mut password = Password::empty();
        let block = password.as_bytes().as_ptr();

        password.push_str("pässwörd").expect("fits");
        password.push_char('€').expect("fits");
        password.push_char('😀').expect("fits");
        assert_eq!(
            core::str::from_utf8(password.as_bytes()).expect("valid UTF-8"),
            "pässwörd€😀"
        );
        assert_eq!(password.len(), "pässwörd€😀".len());
        assert!(
            password.buf.expose()[password.len()..]
                .iter()
                .all(|byte| *byte == 0),
            "bytes past `len` stay zero"
        );

        // The heap block is the same one before and after the writes and after
        // moving the value: nothing was reallocated or copied.
        assert_eq!(password.as_bytes().as_ptr(), block);
        let moved = password;
        assert_eq!(moved.as_bytes().as_ptr(), block);
    }
}
