// SPDX-License-Identifier: AGPL-3.0-only
//! The held own grant has no way to be copied, shown or written, and wipes its
//! key (card PS-1310, test R9, the type half; the log half is in
//! `first_message/tests/sessions/own_grant_keep.rs`).

use pigeon_crypto::{identity_records::device_list::RemoteDevice, write_grant::ReceivedWriteGrant};
use zeroize::ZeroizeOnDrop;

use super::HeldOwnGrant;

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
