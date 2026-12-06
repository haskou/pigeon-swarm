// SPDX-License-Identifier: AGPL-3.0-only
//! The held own grant has no way to be copied, shown or written, and wipes its
//! key (the type half of the claim; the log half is in
//! `first_message/tests/sessions/own_grant_keep.rs`), the one way to keep a
//! held correspondent grant takes the value the gate made.

use pigeon_crypto::{identity_records::device_list::RemoteDevice, write_grant::ReceivedWriteGrant};

use super::{HeldGrant, HeldOwnGrant};
use crate::{
    profile::Profile,
    test_type_probes::{assert_zeroize_on_drop, implements},
};

#[test]
fn the_held_own_grant_is_zeroized_through_its_field_and_cannot_be_copied_shown_or_written() {
    // The grant in the field wipes itself on drop, so the held grant does; the
    // function binds the claim to the types of the two fields.
    fn field_types(held: HeldOwnGrant) -> (ReceivedWriteGrant, RemoteDevice) {
        (held.grant, held.sender)
    }
    assert_zeroize_on_drop::<ReceivedWriteGrant>();
    let _ = field_types;
    assert!(!implements!(HeldOwnGrant: std::fmt::Debug));
    assert!(!implements!(HeldOwnGrant: std::fmt::Display));
    assert!(!implements!(HeldOwnGrant: Clone));
    // `serde` is no normal dependency of this crate (`messenger.rs`), so no
    // product code can implement `Serialize` for it.
}

#[test]
fn the_held_grant_is_zeroized_through_its_field_types() {
    // The grant in the field wipes itself on drop, so the held grant does; the
    // function binds the claim to the types of the two fields.
    fn field_types(held: HeldGrant) -> (ReceivedWriteGrant, RemoteDevice) {
        (held.grant, held.sender)
    }
    assert_zeroize_on_drop::<ReceivedWriteGrant>();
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
