// SPDX-License-Identifier: AGPL-3.0-only
//! The held own grant has no way to be copied, shown or written, and wipes its
//! key (the type half of the claim; the log half is in
//! `first_message/tests/sessions/own_grant_keep.rs`), the one way to keep a
//! held correspondent grant takes the value the gate made.

use pigeon_crypto::{identity_records::device_list::RemoteDevice, write_grant::ReceivedWriteGrant};
use zeroize::ZeroizeOnDrop;

use super::{HeldGrant, HeldOwnGrant};
use crate::profile::Profile;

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

mod listed_network {
    use pigeon_proto::identity_records::NetworkId;

    use super::super::{network_listed, network_refusal};
    use crate::error::GrantRefusal;

    fn network(name: &[u8]) -> NetworkId {
        NetworkId::new(name.to_vec()).expect("network id")
    }

    #[test]
    fn a_listed_network_is_listed_and_another_is_not() {
        let listed = [network(b"public"), network(b"private")];
        assert!(network_listed(&listed, &network(b"private")));
        assert!(!network_listed(&listed, &network(b"other")));
    }

    #[test]
    fn an_empty_list_lists_no_network() {
        assert!(!network_listed(&[], &network(b"public")));
    }

    #[test]
    fn an_unlisted_network_is_refused_as_not_listed_though_the_device_has_a_mailbox_in_it() {
        let own = [network(b"public")];
        assert_eq!(
            network_refusal(&own, Some(&[network(b"private")]), &network(b"public")),
            Some(GrantRefusal::NetworkNotListed)
        );
    }

    #[test]
    fn a_listed_network_without_an_own_mailbox_is_refused_as_no_own_mailbox() {
        let listed = [network(b"public")];
        assert_eq!(
            network_refusal(&[], Some(&listed), &network(b"public")),
            Some(GrantRefusal::NoOwnMailbox)
        );
    }

    #[test]
    fn unknown_networks_ask_only_for_the_own_mailbox() {
        let own = [network(b"public")];
        assert_eq!(network_refusal(&own, None, &network(b"public")), None);
        assert_eq!(
            network_refusal(&own, None, &network(b"other")),
            Some(GrantRefusal::NoOwnMailbox)
        );
    }
}
