// SPDX-License-Identifier: AGPL-3.0-only
//! The held own grant has no way to be copied, shown or written, and wipes its
//! key (the type half of the claim; the log half is in
//! `first_message/tests/sessions/own_grant_keep.rs`), the one way to keep a
//! held correspondent grant takes the value the gate made, and the address a
//! carried sender is stored under is the canonical text the reader accepts.

use pigeon_crypto::{identity_records::device_list::RemoteDevice, write_grant::ReceivedWriteGrant};
use zeroize::ZeroizeOnDrop;

use super::{HeldGrant, HeldOwnGrant, carried_sender_address};
use crate::{linking::GrantSender, profile::Profile};

/// `true` when `$ty` implements `$bound` (the probe of `messenger/tests.rs`).
macro_rules! implements {
    ($ty:ty: $bound:path) => {{
        #[allow(dead_code)]
        trait Otherwise {
            const IMPLEMENTED: bool = false;
        }
        impl<T: ?Sized> Otherwise for T {}
        struct Probe<T: ?Sized>(std::marker::PhantomData<T>);
        #[allow(dead_code)]
        impl<T: ?Sized + $bound> Probe<T> {
            const IMPLEMENTED: bool = true;
        }
        <Probe<$ty>>::IMPLEMENTED
    }};
}

#[test]
fn the_held_own_grant_is_zeroized_through_its_field_and_cannot_be_copied_shown_or_written() {
    fn zeroizes_on_drop<T: ZeroizeOnDrop>() {}
    // The grant in the field wipes itself on drop, so the held grant does; the
    // function binds the claim to the types of the two fields.
    fn field_types(held: HeldOwnGrant) -> (ReceivedWriteGrant, RemoteDevice) {
        (held.grant, held.sender)
    }
    zeroizes_on_drop::<ReceivedWriteGrant>();
    let _ = field_types;
    assert!(!implements!(HeldOwnGrant: std::fmt::Debug));
    assert!(!implements!(HeldOwnGrant: std::fmt::Display));
    assert!(!implements!(HeldOwnGrant: Clone));
    // `serde` is no dependency of this crate (`messenger.rs`), so no `Serialize`
    // can exist for it.
}

#[test]
fn the_held_grant_is_zeroized_through_its_field_types() {
    fn zeroizes_on_drop<T: ZeroizeOnDrop>() {}
    // The grant in the field wipes itself on drop, so the held grant does; the
    // function binds the claim to the types of the two fields.
    fn field_types(held: HeldGrant) -> (ReceivedWriteGrant, RemoteDevice) {
        (held.grant, held.sender)
    }
    zeroizes_on_drop::<ReceivedWriteGrant>();
    let _ = field_types;
}

#[test]
fn a_grant_is_kept_from_outside_the_gate_only_as_the_held_grant_the_gate_made() {
    // The one keep that is visible outside the gate takes a `HeldGrant`, whose
    // fields only the gate sees; the store step under it is private to the
    // gate, so no caller can store a device and a grant the gate did not hold.
    let keep: fn(&Profile, HeldGrant) = Profile::keep_grant;
    let _ = keep;
}

#[test]
fn a_carried_sender_is_stored_under_the_canonical_text_the_reader_accepts() {
    let text = format!("{}.{}", "0a".repeat(32), "f1".repeat(32));
    let sender = GrantSender::parse_address(&text).expect("canonical");
    assert_eq!(carried_sender_address(&sender).as_str(), text);
    let other = GrantSender::from_parts([0x00; 32], [0xFF; 32]);
    assert_eq!(
        carried_sender_address(&other).as_str(),
        format!("{}.{}", "00".repeat(32), "ff".repeat(32))
    );
}
