// SPDX-License-Identifier: AGPL-3.0-only
//! The private bytes of the three mailbox key types, of a node secret and of a
//! node hedge key, for the canary scan of the end-to-end tests (spec 7.3, flow
//! F07, and the key canary of the node): random keys have no independent
//! oracle, so this module is the one reader that copies the scalar of a
//! [`MailboxKey`], a [`MailboxWriteKey`] or a [`ReceivedWriteKey`], or the 32
//! bytes of a [`NodeSecret`] or a [`NodeHedgeKey`], a test holds.
//!
//! Compiled only for this crate's unit tests and with the `test-support`
//! feature (the `crypto-test-support` rule of `tools/guards`; `PAC_MARKERS`;
//! `#[inline(never)]`, path `12canary_bytes`). Invariants: no new exit on the
//! key types (`tests/ui/fail/*_no_exit.rs`); each copy and every form derived
//! from it stays `Zeroizing`, never in assert text, `Debug`, a panic, a log,
//! the environment or a file name; a copy counts only when checked against the
//! public half the node serves; the callers are the unit tests and the F07
//! scene of `pigeon-sdk`. Notes: ADR 0001 section 2.7.4, `canary_bytes.rs`.

use zeroize::Zeroizing;

use crate::mailbox_key::MailboxKey;
use crate::mailbox_scalar::CurveScalar;
use crate::mailbox_write_key::MailboxWriteKey;
use crate::node_keys::{NodeHedgeKey, NodeSecret};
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

/// The 32 bytes of a node secret, for the canary scan only.
#[must_use]
#[inline(never)]
pub fn node_secret(secret: &NodeSecret) -> Zeroizing<[u8; 32]> {
    copy_bytes(secret.test_bytes())
}

/// The 32 bytes of a node hedge key `NHK`, for the canary scan only.
#[must_use]
#[inline(never)]
pub fn node_hedge_key(hedge_key: &NodeHedgeKey) -> Zeroizing<[u8; 32]> {
    copy_bytes(hedge_key.test_bytes())
}

/// Copies the scalar into a zeroizing array that starts zeroed, so no plain
/// stack copy of the bytes is made on the way.
fn copy_of(scalar: &CurveScalar) -> Zeroizing<[u8; 32]> {
    copy_bytes(scalar.expose())
}

/// Copies 32 bytes into a zeroizing array that starts zeroed.
fn copy_bytes(source: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    bytes.copy_from_slice(source);
    bytes
}

#[cfg(test)]
mod tests {
    //! Each copy is bound to the public half of its key. No
    //! assert prints the bytes: every check is a boolean with a message.

    use zeroize::Zeroizing;

    use pigeon_node_charter::NodeCharter;

    use super::{mailbox_key, mailbox_write_key, node_hedge_key, node_secret, received_write_key};
    use crate::mailbox_key::MailboxKey;
    use crate::mailbox_write_key::MailboxWriteKey;
    use crate::node_keys::{NodeHedgeKey, NodeSecret};
    use crate::random::tests::node_secret_of;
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

    /// The hedge key is derived from the secret and is not the secret: one
    /// secret gives one hedge key copy every time, another secret another.
    #[test]
    fn the_node_hedge_key_copy_follows_its_node_secret_and_is_not_the_secret() {
        let charter = NodeCharter::mint();
        let secret = node_secret_of(0x40);
        let secret_bytes = node_secret(&secret);
        let hedge_bytes = node_hedge_key(&NodeHedgeKey::derive(&charter, &secret));
        assert!(
            !is_zero(&secret_bytes),
            "a node secret copy is not all zero"
        );
        assert!(
            !is_zero(&hedge_bytes),
            "a node hedge key copy is not all zero"
        );
        assert!(
            *secret_bytes != *hedge_bytes,
            "the hedge key is not the node secret"
        );
        let again = node_hedge_key(&NodeHedgeKey::derive(&charter, &secret));
        assert!(*again == *hedge_bytes, "one secret, one hedge key");
        let other = node_hedge_key(&NodeHedgeKey::derive(&charter, &node_secret_of(0x41)));
        assert!(*other != *hedge_bytes, "another secret, another hedge key");
    }

    #[test]
    fn two_node_secrets_give_two_different_copies() {
        let first = node_secret(&node_secret_of(0x40));
        let second = node_secret(&node_secret_of(0x41));
        assert!(*first != *second, "two node secrets must give two copies");
    }

    #[test]
    fn every_reader_has_the_documented_signature() {
        let _: fn(&MailboxKey) -> Zeroizing<[u8; 32]> = mailbox_key;
        let _: fn(&MailboxWriteKey) -> Zeroizing<[u8; 32]> = mailbox_write_key;
        let _: fn(&ReceivedWriteKey) -> Zeroizing<[u8; 32]> = received_write_key;
        let _: fn(&NodeSecret) -> Zeroizing<[u8; 32]> = node_secret;
        let _: fn(&NodeHedgeKey) -> Zeroizing<[u8; 32]> = node_hedge_key;
    }
}
