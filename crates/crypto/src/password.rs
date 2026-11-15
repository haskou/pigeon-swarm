// SPDX-License-Identifier: AGPL-3.0-only
//! The local password (spec §3.4.1, ADR 0002 section 2.2).
//!
//! # Normalization
//!
//! Unicode NFKC (UAX #15) of the typed text, computed by
//! `unicode-normalization` 0.1.25 (Unicode 17.0.0) as a streaming iterator
//! straight into the fixed 1024-byte block. Never trimmed, never case-folded,
//! never truncated: the input is at most 1024 bytes and the normalized result
//! 1 to 1024 bytes, otherwise [`PasswordError::TooLong`] or
//! [`PasswordError::Empty`]. [`Password::for_set`] (creating or changing a
//! password) also refuses any input code point that is unassigned, a
//! noncharacter or private-use in the pinned Unicode version
//! ([`PasswordError::UnassignedCodePoint`]); [`Password::for_unlock`] never
//! does, so a mismatch at unlock is just a wrong password. No error carries a
//! character, a position or a length of the input.
//!
//! # Residues we cannot wipe (ADR 0002 section 2.10, R1 items 3 and 4)
//!
//! The normalizer's iterators keep up to 4 decomposed characters inline on the
//! stack (`TinyVec`), and a segment longer than that (a base letter with 4 or
//! more combining marks, or a compatibility expansion such as U+FDFA, 18
//! characters) spills to a heap `Vec` that is freed without wiping. Ordinary
//! text never spills. These are accepted risks of the ADR; the mitigation is
//! process hardening. `tests::the_normalizer_is_the_reviewed_version` fails when
//! the locked `unicode-normalization` version changes, so a bump re-opens the
//! residue review (and the vectors of section 2.9) before it lands.

use crate::kdf::derivation::PasswordRead;
use unicode_normalization::UnicodeNormalization as _;
use unicode_normalization::char::is_public_assigned;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::PasswordError;
use crate::secret::Secret;

/// Maximum size of the input and of the normalized password in bytes (ADR
/// 0002 section 2.2).
pub(crate) const PASSWORD_MAX_BYTES: usize = 1024;

/// The write would go past `PASSWORD_MAX_BYTES`; nothing was written.
///
/// Carries no character, position or length of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CapacityExceeded;

/// The local password. It is never stored, logged or sent anywhere.
///
/// Built only by [`Password::for_set`] or [`Password::for_unlock`] (ADR 0002
/// section 2.2). Storage is a `Secret` of exactly `PASSWORD_MAX_BYTES` bytes
/// (1024, heap, zeroed first) plus the number of bytes in use, held in a
/// `Zeroizing<usize>` so the length is wiped on drop as well. There is no
/// `String` and no `Vec`: the block is allocated once at its final size and the
/// writers (`Password::push_char`, `Password::push_str`) refuse a write
/// that would not fit instead of growing, so nothing is ever reallocated
/// (a reallocation would leave an unwiped copy). The bytes in use are always
/// valid UTF-8 because only `char` and `&str` are written. Moving a
/// `Password` moves a pointer and a length, not the bytes. No `Debug`,
/// `Display`, `Clone`, `PartialEq` or `Serialize`.
pub struct Password {
    /// The whole block; `buf[len..]` is always zero.
    buf: Secret<[u8; PASSWORD_MAX_BYTES]>,
    /// Bytes of `buf` in use. Wiped on drop too: the length of a password is
    /// itself a fact about the secret (review SL-PS017-r2).
    len: Zeroizing<usize>,
    /// Which constructor built it. Not secret. Writers of a new wrap accept
    /// only [`Purpose::Set`]: a password that skipped the set-time checks of
    /// ADR 0002 section 2.2 (unassigned code points) must never protect a new
    /// wrap (review SL-R-PS021 finding 3).
    purpose: Purpose,
}

impl ZeroizeOnDrop for Password {}

/// Where the text comes from: the unassigned-code-point check exists for
/// [`Purpose::Set`] only (ADR 0002 section 2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    Set,
    Unlock,
}

impl Password {
    /// A password being created or changed.
    ///
    /// # Errors
    ///
    /// [`PasswordError::TooLong`] (input or normalized result over 1024
    /// bytes), [`PasswordError::UnassignedCodePoint`] (an input code point
    /// unassigned, noncharacter or private-use in Unicode 17.0.0), or
    /// [`PasswordError::Empty`].
    pub fn for_set(typed: &str) -> Result<Self, PasswordError> {
        Self::normalized(typed, Purpose::Set)
    }

    /// A password typed to unlock. Never refuses a code point for being
    /// unassigned: NFKC leaves it unchanged and a mismatch is a wrong password.
    ///
    /// # Errors
    ///
    /// [`PasswordError::TooLong`] or [`PasswordError::Empty`].
    pub fn for_unlock(typed: &str) -> Result<Self, PasswordError> {
        Self::normalized(typed, Purpose::Unlock)
    }

    /// The shared normalizer: length, assignment (set only), NFKC in place.
    fn normalized(typed: &str, purpose: Purpose) -> Result<Self, PasswordError> {
        if typed.len() > PASSWORD_MAX_BYTES {
            return Err(PasswordError::TooLong);
        }
        if purpose == Purpose::Set && !typed.chars().all(is_public_assigned) {
            return Err(PasswordError::UnassignedCodePoint);
        }
        let mut password = Self::empty_for(purpose);
        for normalized in typed.nfkc() {
            password
                .push_char(normalized)
                .map_err(|CapacityExceeded| PasswordError::TooLong)?;
        }
        if password.len() == 0 {
            return Err(PasswordError::Empty);
        }
        Ok(password)
    }

    /// An empty password with the full 1024-byte block already allocated.
    fn empty_for(purpose: Purpose) -> Self {
        Self {
            buf: Secret::zeroed(),
            len: Zeroizing::new(0),
            purpose,
        }
    }

    /// An empty unlock-purpose password, for the writer tests.
    #[cfg(test)]
    pub(crate) fn empty() -> Self {
        Self::empty_for(Purpose::Unlock)
    }

    /// Whether this password came from [`Password::for_set`] and so passed the
    /// set-time checks; the only kind a new wrap may be written under.
    pub(crate) fn is_for_set(&self) -> bool {
        self.purpose == Purpose::Set
    }

    /// Bytes in use.
    pub(crate) fn len(&self) -> usize {
        *self.len
    }

    /// The bytes in use (valid UTF-8), for the Argon2 wrapper alone (ADR 0002
    /// section 2.2): only `kdf/derivation.rs` can make the permission (card
    /// PS-863).
    pub(crate) fn read(&self, _permission: PasswordRead) -> &[u8] {
        self.as_bytes()
    }

    /// The bytes, for the vectors of the tests of other modules.
    #[cfg(test)]
    pub(crate) fn test_bytes(&self) -> &[u8] {
        self.as_bytes()
    }

    fn as_bytes(&self) -> &[u8] {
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
    #[cfg(test)]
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
        type Fields = (Secret<[u8; 1024]>, Zeroizing<usize>, Purpose);
        const _: fn(Password) -> Fields = |password| {
            let Password { buf, len, purpose } = password;
            (buf, len, purpose)
        };
        assert_zeroize_on_drop::<Secret<[u8; 1024]>>();
        assert_zeroize_on_drop::<Zeroizing<usize>>();
        assert_zeroize_on_drop::<Password>();
        assert_eq!(PASSWORD_MAX_BYTES, 1024);
        let password = Password::empty();
        assert_eq!(password.buf.expose().len(), 1024);
        assert_eq!(password.len(), 0);
        // A pointer to the block, the length and the purpose tag (padded):
        // the bytes are not inline.
        assert_eq!(size_of::<Password>(), 3 * size_of::<usize>());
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

    fn unlock_bytes(typed: &str) -> Vec<u8> {
        Password::for_unlock(typed)
            .expect("valid")
            .as_bytes()
            .to_vec()
    }

    /// ADR 0002 section 2.9 vector B and test
    /// `normalization_matches_python_nfkc_and_never_trims`.
    #[test]
    fn normalization_matches_python_nfkc_and_never_trims() {
        let typed = "P\u{FF41}ss\u{2460} \u{FB01} e\u{301} \u{212B} \u{1112}\u{1161}\u{11AB}";
        assert_eq!(
            hex(typed.as_bytes()),
            "50efbd817373e291a020efac812065cc8120e284ab20e18492e185a1e186ab"
        );
        assert_eq!(
            hex(&unlock_bytes(typed)),
            "506173733120666920c3a920c38520ed959c"
        );
        assert_eq!(unlock_bytes("  lead and trail  "), b"  lead and trail  ");
        // Precomposed and decomposed é are the same password; case is significant.
        assert_eq!(unlock_bytes("caf\u{e9}"), unlock_bytes("cafe\u{301}"));
        assert_ne!(unlock_bytes("Password"), unlock_bytes("password"));
        // NFKC folds the no-break space and the fullwidth forms.
        assert_eq!(unlock_bytes("a\u{a0}b"), b"a b");
    }

    /// Section 2.9, test `normalization_limits`.
    #[test]
    fn normalization_limits() {
        assert_eq!(Password::for_set("").err(), Some(PasswordError::Empty));
        assert_eq!(Password::for_unlock("").err(), Some(PasswordError::Empty));
        let max = "a".repeat(1024);
        assert_eq!(Password::for_set(&max).map(|p| p.len()).ok(), Some(1024));
        let over = "a".repeat(1025);
        assert_eq!(Password::for_set(&over).err(), Some(PasswordError::TooLong));
        assert_eq!(
            Password::for_unlock(&over).err(),
            Some(PasswordError::TooLong)
        );
        // 40 x U+FDFA is 120 input bytes but 40 x 18 characters after NFKC.
        let expanding = "\u{FDFA}".repeat(40);
        assert!(expanding.len() <= 1024);
        assert_eq!(
            Password::for_unlock(&expanding).err(),
            Some(PasswordError::TooLong)
        );
        // The block stays the fixed 1024-byte array.
        let password = Password::for_unlock("x").expect("valid");
        assert_eq!(password.buf.expose().len(), 1024);
    }

    /// Section 2.2, test `set_rejects_unassigned_code_points_but_unlock_never_does`.
    #[test]
    fn set_rejects_unassigned_code_points_but_unlock_never_does() {
        for code_point in [
            '\u{0378}',
            '\u{E000}',
            '\u{FFFF}',
            '\u{10FFFF}',
            '\u{E0080}',
        ] {
            let typed = format!("pass{code_point}word");
            assert_eq!(
                Password::for_set(&typed).err(),
                Some(PasswordError::UnassignedCodePoint),
                "U+{:04X}",
                u32::from(code_point)
            );
            assert_eq!(
                unlock_bytes(&typed),
                typed.as_bytes(),
                "unchanged at unlock"
            );
        }
    }

    #[test]
    fn password_errors_carry_no_character_or_length_of_the_input() {
        let typed = format!("Zq{}", "\u{FDFA}".repeat(60));
        let error = Password::for_unlock(&typed)
            .err()
            .expect("too long after NFKC");
        assert_eq!(error, PasswordError::TooLong);
        let text = error.to_string();
        assert!(!text.contains("Zq") && !text.contains('\u{FDFA}'), "{text}");
        assert!(
            !text.chars().any(|c| c.is_ascii_digit()),
            "no length: {text}"
        );
        for error in [PasswordError::Empty, PasswordError::UnassignedCodePoint] {
            assert!(!error.to_string().chars().any(|c| c.is_ascii_digit()));
        }
    }

    /// ADR 0002 section 2.10 R1 items 1 to 4 were read in these exact versions;
    /// a bump must re-read the residues (and pass the vectors) before this pin
    /// moves. Read from the lockfile, the version actually built. `argon2` is
    /// not listed: the reviewed pins of the lockfile guard
    /// (`tools/guards/src/lockfile/pins.rs`) already hold it at 0.5.3.
    #[test]
    fn the_normalizer_is_the_reviewed_version() {
        let lock =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"))
                .expect("the workspace lockfile");
        for (name, version) in [("unicode-normalization", "0.1.25"), ("blake2", "0.10.6")] {
            let entry = format!("name = \"{name}\"\nversion = \"{version}\"\n");
            assert!(lock.contains(&entry), "{name} is not locked at {version}");
            let versions = lock.matches(&format!("name = \"{name}\"\n")).count();
            assert_eq!(versions, 1, "{name} has a second version in the lockfile");
        }
    }

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
    }

    #[test]
    fn only_for_set_marks_a_password_as_checked_for_a_new_wrap() {
        assert!(Password::for_set("typed").expect("valid").is_for_set());
        assert!(!Password::for_unlock("typed").expect("valid").is_for_set());
    }
}
