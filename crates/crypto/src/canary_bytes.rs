// SPDX-License-Identifier: AGPL-3.0-only
//! The private bytes of the three mailbox key types, for the canary scan of
//! the end-to-end tests (spec 7.3, flow F07; security-lead ruling SL-RULE-809,
//! part B).
//!
//! Why: the F07 scene proves that no private mailbox or write key reaches a
//! node disk, a node log or the traffic in clear, by searching those places for
//! the key bytes. The keys of a mailbox are drawn at random, so no independent
//! oracle can recompute them, unlike the seed-derived keys that the scan
//! derives on its own. This module is the one reader: it copies the scalar of a
//! [`MailboxKey`], a [`MailboxWriteKey`] or a [`ReceivedWriteKey`] the test
//! already holds into a zeroizing array, and nothing else.
//!
//! Compiled only for the unit tests of this crate and with the `test-support`
//! feature, which a product build never enables: the `tools/guards` rule
//! `crypto-test-support` refuses a product edge that switches it on, and
//! `tools/dev/product-artifact-check.sh` lists this module in `PAC_MARKERS`
//! and fails a product build whose artifacts carry its symbols. Every public
//! item is a non-generic `#[inline(never)]` function, so its mangled path
//! (`12canary_bytes`) survives in every artifact that contains it.
//!
//! # Invariants
//!
//! - No new exit on the key types: no method, trait, borrow or conversion is
//!   added to them, so the compile-fail tests `tests/ui/fail/*_no_exit.rs`
//!   still hold for every caller of the product API.
//! - Each copy is a `Zeroizing<[u8; 32]>`, filled in place and wiped when the
//!   caller drops it. A caller keeps every form it derives from the bytes (hex,
//!   base64, a list for a search) in `Zeroizing` storage too, and never puts
//!   them in assert text, `Debug`, a panic, a log, the environment or a file
//!   name.
//! - A random key has no oracle, so a copy only counts when it is bound to the
//!   public half that the node serves: the caller checks `key.public_key()`
//!   against that half before it scans, or the scan is vacuous.
//! - The callers are the unit tests below and the F07 scene of `pigeon-sdk`
//!   (`crates/sdk/tests/f07_revoke_device/`), nothing else.

use zeroize::Zeroizing;

use crate::mailbox_key::MailboxKey;
use crate::mailbox_scalar::CurveScalar;
use crate::mailbox_write_key::MailboxWriteKey;
use crate::received_write_key::ReceivedWriteKey;

/// The 32 private bytes of a mailbox key `MK`, for the canary scan only.
#[must_use]
#[inline(never)]
pub fn mailbox_key(key: &MailboxKey) -> Zeroizing<[u8; 32]> {
    copy_of(key.scalar())
}

/// The 32 private bytes of a write key `WK` this device made, for the canary
/// scan only.
#[must_use]
#[inline(never)]
pub fn mailbox_write_key(key: &MailboxWriteKey) -> Zeroizing<[u8; 32]> {
    copy_of(key.scalar())
}

/// The 32 private bytes of a write key read from a grant, for the canary scan
/// only.
#[must_use]
#[inline(never)]
pub fn received_write_key(key: &ReceivedWriteKey) -> Zeroizing<[u8; 32]> {
    copy_of(key.scalar())
}

/// Copies the scalar into a zeroizing array that starts zeroed, so no plain
/// stack copy of the bytes is made on the way.
fn copy_of(scalar: &CurveScalar) -> Zeroizing<[u8; 32]> {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    bytes.copy_from_slice(scalar.expose());
    bytes
}

#[cfg(test)]
mod tests {
    //! Each copy is bound to the public half of its key (SL-RULE-809 B-5). No
    //! assert prints the bytes: every check is a boolean with a message.

    use zeroize::Zeroizing;

    use super::{mailbox_key, mailbox_write_key, received_write_key};
    use crate::mailbox_key::MailboxKey;
    use crate::mailbox_write_key::MailboxWriteKey;
    use crate::received_write_key::ReceivedWriteKey;

    fn is_zero(bytes: &Zeroizing<[u8; 32]>) -> bool {
        bytes.iter().all(|byte| *byte == 0)
    }

    /// A received key as the grant reader builds one: from the 32 bytes of a
    /// write key another device made.
    fn received_key() -> ReceivedWriteKey {
        let granter = MailboxWriteKey::generate_for_tests().expect("a test write key");
        ReceivedWriteKey::from_grant_bytes(granter.scalar().expose())
    }

    #[test]
    fn the_mailbox_key_copy_is_the_key_of_its_public_half() {
        let key = MailboxKey::generate_for_tests().expect("a test mailbox key");
        let bytes = mailbox_key(&key);
        let rebuilt = MailboxKey::from_test_bytes(&bytes);
        assert!(
            rebuilt.public_key().expect("public half") == key.public_key().expect("public half"),
            "the copied bytes must be the private half of the same mailbox key"
        );
    }

    #[test]
    fn the_mailbox_write_key_copy_is_the_key_of_its_public_half() {
        let key = MailboxWriteKey::generate_for_tests().expect("a test write key");
        let bytes = mailbox_write_key(&key);
        let rebuilt = MailboxWriteKey::from_test_bytes(&bytes);
        assert!(
            rebuilt.public_key().expect("public half") == key.public_key().expect("public half"),
            "the copied bytes must be the private half of the same write key"
        );
    }

    #[test]
    fn the_received_write_key_copy_is_the_key_of_its_public_half() {
        let key = received_key();
        let bytes = received_write_key(&key);
        let rebuilt = ReceivedWriteKey::from_grant_bytes(&bytes);
        assert!(
            rebuilt.public_key().expect("public half") == key.public_key().expect("public half"),
            "the copied bytes must be the private half of the same received key"
        );
    }

    #[test]
    fn two_mailbox_keys_give_two_different_copies_none_of_them_zero() {
        let first = mailbox_key(&MailboxKey::generate_for_tests().expect("a test mailbox key"));
        let second = mailbox_key(&MailboxKey::generate_for_tests().expect("a test mailbox key"));
        assert!(!is_zero(&first), "a mailbox key copy must not be all zero");
        assert!(!is_zero(&second), "a mailbox key copy must not be all zero");
        assert!(
            *first != *second,
            "two mailbox keys must give two different copies"
        );
    }

    #[test]
    fn two_mailbox_write_keys_give_two_different_copies_none_of_them_zero() {
        let first = mailbox_write_key(&MailboxWriteKey::generate_for_tests().expect("a write key"));
        let second =
            mailbox_write_key(&MailboxWriteKey::generate_for_tests().expect("a write key"));
        assert!(!is_zero(&first), "a write key copy must not be all zero");
        assert!(!is_zero(&second), "a write key copy must not be all zero");
        assert!(
            *first != *second,
            "two write keys must give two different copies"
        );
    }

    #[test]
    fn two_received_write_keys_give_two_different_copies_none_of_them_zero() {
        let first = received_write_key(&received_key());
        let second = received_write_key(&received_key());
        assert!(!is_zero(&first), "a received key copy must not be all zero");
        assert!(
            !is_zero(&second),
            "a received key copy must not be all zero"
        );
        assert!(
            *first != *second,
            "two received keys must give two different copies"
        );
    }

    #[test]
    fn every_reader_has_the_documented_signature() {
        let _: fn(&MailboxKey) -> Zeroizing<[u8; 32]> = mailbox_key;
        let _: fn(&MailboxWriteKey) -> Zeroizing<[u8; 32]> = mailbox_write_key;
        let _: fn(&ReceivedWriteKey) -> Zeroizing<[u8; 32]> = received_write_key;
    }
}
