// SPDX-License-Identifier: AGPL-3.0-only
//! The received write key with real keys (card PS-864, SL-HOLD863 option A):
//! any 32 bytes of a parsed record, kept apart from the keys this device makes.

use std::marker::PhantomData;
use std::ops::Deref;

use zeroize::ZeroizeOnDrop;

use super::*;
use crate::mailbox_write_key::MailboxWriteKey;
use crate::mailbox_write_proof::{BlobDigest, MailboxWriteProof};
use crate::secret::Secret;
use crate::write_grant::{ReceivedWriteGrant, WriteGrant};

/// Whether `$type` implements the bound, decided at compile time (the
/// inherent-beats-trait rule of `key_probes.rs`).
macro_rules! implements {
    ($type:ty: $($bound:tt)+) => {{
        struct Probe<T>(PhantomData<T>);
        #[allow(dead_code, reason = "unused when the bound holds")]
        trait Fallback {
            fn holds(&self) -> bool {
                false
            }
        }
        impl<T> Fallback for Probe<T> {}
        impl<T: $($bound)+> Probe<T> {
            #[allow(dead_code, reason = "unused when the bound does not hold")]
            fn holds(&self) -> bool {
                true
            }
        }
        Probe::<$type>(PhantomData).holds()
    }};
}

fn received(byte: u8) -> ReceivedWriteKey {
    ReceivedWriteKey::from_grant_bytes(&[byte; SCALAR_LEN])
}

/// SL-ACCEPT864 A4: the bound is on the field types, not on the hand-written
/// marker of the wrapper, which would pass over a plain array.
#[test]
fn a_received_key_is_zeroize_on_drop_through_the_type_of_its_field() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    const _: fn(ReceivedWriteKey) -> CurveScalar = |key| key.0;
    assert_zeroize_on_drop::<Secret<[u8; 32]>>();
    assert_zeroize_on_drop::<CurveScalar>();
    assert_zeroize_on_drop::<ReceivedWriteKey>();
    assert_eq!(size_of::<ReceivedWriteKey>(), size_of::<usize>());
}

/// SL-ACCEPT864 A4: what the opener of a stored record returns is the same
/// zeroizing type, and the grant holds that type too.
#[test]
fn the_opener_and_the_grant_hold_the_zeroizing_type() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    const _: fn(
        &RootKey,
        &WrappedReceivedWriteKey,
        &MailboxId,
        &MailboxWritePublicKey,
    ) -> Result<ReceivedWriteKey, LocalProtectionError> = ReceivedWriteKey::open_sealed;
    assert_zeroize_on_drop::<ReceivedWriteGrant>();
}

#[test]
fn the_probe_sees_a_trait_that_is_implemented() {
    assert!(implements!([u8; 4]: Clone));
    assert!(implements!(MailboxWriteKey: PutSigner));
    assert!(implements!(ReceivedWriteKey: PutSigner));
    assert!(implements!(ReceivedWriteKey: ZeroizeOnDrop));
    assert!(implements!(ReceivedWriteGrant: ZeroizeOnDrop));
    assert!(implements!(ReceivedWriteKey: Sync));
}

#[test]
fn a_received_key_implements_no_trait_that_prints_copies_compares_or_serializes_it() {
    assert!(!implements!(ReceivedWriteKey: std::fmt::Debug));
    assert!(!implements!(ReceivedWriteKey: std::fmt::Display));
    assert!(!implements!(ReceivedWriteKey: serde::Serialize));
    assert!(!implements!(ReceivedWriteKey: for<'de> serde::Deserialize<'de>));
    assert!(!implements!(ReceivedWriteKey: Clone));
    assert!(!implements!(ReceivedWriteKey: Copy));
    assert!(!implements!(ReceivedWriteKey: PartialEq));
    assert!(!implements!(ReceivedWriteKey: Eq));
    assert!(!implements!(ReceivedWriteKey: std::hash::Hash));
    assert!(!implements!(ReceivedWriteKey: Default));
    assert!(!implements!(ReceivedWriteKey: AsRef<[u8]>));
    assert!(!implements!(ReceivedWriteKey: Deref));
}

#[test]
fn a_received_grant_implements_no_trait_that_prints_copies_compares_or_serializes_it() {
    assert!(!implements!(ReceivedWriteGrant: std::fmt::Debug));
    assert!(!implements!(ReceivedWriteGrant: std::fmt::Display));
    assert!(!implements!(ReceivedWriteGrant: serde::Serialize));
    assert!(!implements!(ReceivedWriteGrant: for<'de> serde::Deserialize<'de>));
    assert!(!implements!(ReceivedWriteGrant: Clone));
    assert!(!implements!(ReceivedWriteGrant: Copy));
    assert!(!implements!(ReceivedWriteGrant: PartialEq));
    assert!(!implements!(ReceivedWriteGrant: Eq));
    assert!(!implements!(ReceivedWriteGrant: std::hash::Hash));
    assert!(!implements!(ReceivedWriteGrant: Default));
    assert!(!implements!(ReceivedWriteGrant: AsRef<[u8]>));
    assert!(!implements!(ReceivedWriteGrant: Deref));
}

#[test]
fn no_conversion_joins_the_received_and_the_own_types() {
    assert!(!implements!(MailboxWriteKey: From<ReceivedWriteKey>));
    assert!(!implements!(ReceivedWriteKey: From<MailboxWriteKey>));
    assert!(!implements!(ReceivedWriteKey: Into<MailboxWriteKey>));
    assert!(!implements!(MailboxWriteKey: Into<ReceivedWriteKey>));
    assert!(!implements!(MailboxWriteKey: for<'a> From<&'a ReceivedWriteKey>));
    assert!(!implements!(ReceivedWriteKey: for<'a> From<&'a MailboxWriteKey>));
    assert!(!implements!(ReceivedWriteKey: From<[u8; 32]>));
    assert!(!implements!(ReceivedWriteKey: for<'a> From<&'a [u8; 32]>));
    assert!(!implements!(WriteGrant: From<ReceivedWriteGrant>));
    assert!(!implements!(ReceivedWriteGrant: From<WriteGrant>));
    assert!(!implements!(ReceivedWriteGrant: Into<WriteGrant>));
    assert!(!implements!(WriteGrant: Into<ReceivedWriteGrant>));
}

#[test]
fn the_public_half_is_the_one_of_the_bytes_of_the_grant() {
    let expected = CurveScalar::from_private_bytes(&[0x42; SCALAR_LEN])
        .public_key()
        .expect("public");
    assert_eq!(
        received(0x42).public_key().expect("public").serialize(),
        expected.serialize()
    );
    assert_ne!(
        received(0x42).public_key().expect("public"),
        received(0x43).public_key().expect("public")
    );
}

#[test]
fn a_received_key_signs_a_put_its_public_half_verifies() {
    let key = received(0x42);
    let mailbox_id = MailboxId::new([9; 32]);
    let proof = MailboxWriteProof::sign(&key, &mailbox_id, 5, b"blob").expect("sign");
    assert_eq!(
        proof.verify(
            &key.public_key().expect("public"),
            &mailbox_id,
            &BlobDigest::of(b"blob")
        ),
        Ok(())
    );
}

#[test]
fn a_second_holder_has_the_same_private_bytes_in_another_block() {
    let key = received(0x42);
    let second = key.duplicate();
    assert_eq!(key.scalar().expose(), second.scalar().expose());
    assert_ne!(
        key.scalar().expose().as_ptr(),
        second.scalar().expose().as_ptr()
    );
}

#[test]
fn the_private_bytes_go_into_a_payload_or_nothing_is_written() {
    let key = received(0x42);
    let mut payload = SecretPayload::with_capacity(SCALAR_LEN).expect("payload");
    assert_eq!(key.append_private_bytes_to(&mut payload), Ok(()));
    assert_eq!(payload.plaintext_for_tests(), [0x42; SCALAR_LEN]);
    let mut short = SecretPayload::with_capacity(SCALAR_LEN - 1).expect("payload");
    assert_eq!(
        key.append_private_bytes_to(&mut short),
        Err(SecretPayloadError::Full)
    );
    assert!(short.is_empty());
}
