// SPDX-License-Identifier: AGPL-3.0-only
//! SL-T3, crate half (holder PS-779, properties I5 and I6; DESIGN VERDICT
//! PS-1465): the generic holders of this crate carry a secret only as their
//! type parameter, by value, and copy or print nothing.
//!
//! The crate names no seed, no write grant, no write key and no session: the
//! SDK instantiates these holders with its own secret holders (the accepted
//! provisioning, the registered grants). The first test binds the shape: an
//! exhaustive match by value on a stand-in parameter, so a new variant or a
//! field beside the parameter (a concrete grant, key or seed type) fails to
//! build here. The second binds the traits: the stand-in implements none of
//! `Clone`, `Debug` and `Display`, so a derive (which bounds the parameter)
//! cannot hold, and an implementation with no bound on the parameter shows
//! here. `unsafe_code` is forbidden in the workspace, so no implementation can
//! copy or print the parameter without such a bound.
//!
//! The holders of the state machine (`Held`, `Waiting`) get the same
//! exhaustive destructure in card PS-779, when the machine moves here.

use std::fmt;

use super::Round;
use crate::reply::Registered;

/// The stand-in for the secret a holder carries: it implements no trait.
struct Secret;

/// Fails to build when `$type` implements `$trait`: the blanket implementation
/// and the one for `$trait` both apply to such a type, so the path is
/// ambiguous (the technique of `static_assertions::assert_not_impl_any`, as in
/// `pigeon_crypto::creation`).
macro_rules! assert_not_impl {
    ($type:ty, $trait:path) => {
        const _: fn() = || {
            trait AmbiguousIfImplemented<Marker> {
                fn probe() {}
            }
            impl<T: ?Sized> AmbiguousIfImplemented<()> for T {}
            impl<T: ?Sized + $trait> AmbiguousIfImplemented<u8> for T {}
            let _ = <$type as AmbiguousIfImplemented<_>>::probe;
        };
    };
}

/// `assert_not_impl!` of `Clone`, `Debug` and `Display` for each type.
macro_rules! assert_no_copy_or_print {
    ($($type:ty),+ $(,)?) => {$(
        assert_not_impl!($type, Clone);
        assert_not_impl!($type, fmt::Debug);
        assert_not_impl!($type, fmt::Display);
    )+};
}

/// What a round holds: nothing, or the parameter itself, by value.
fn held_by(round: Round<Secret>) -> Option<Secret> {
    match round {
        Round::Waiting | Round::AnotherDeviceAnswered => None,
        Round::Accepted(provisioning) => Some(*provisioning),
    }
}

/// What a registration holds: one of its two parameters, by value.
fn held_by_registered(registered: Registered<Secret, Secret>) -> Secret {
    match registered {
        Registered::Grants(grants) => grants,
        Registered::Stopped(stop) => stop,
    }
}

#[test]
fn the_holders_of_the_crate_carry_a_secret_only_as_their_parameter() {
    assert!(held_by(Round::Accepted(Box::new(Secret))).is_some());
    assert!(held_by(Round::Waiting).is_none());
    assert!(held_by(Round::AnotherDeviceAnswered).is_none());
    let Secret = held_by_registered(Registered::Grants(Secret));
    let Secret = held_by_registered(Registered::Stopped(Secret));
}

#[test]
fn the_holders_of_the_crate_implement_no_copy_or_print() {
    assert_no_copy_or_print!(Round<Secret>, Registered<Secret, Secret>);
}
