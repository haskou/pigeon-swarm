// SPDX-License-Identifier: AGPL-3.0-only
//! SL-T2 (holder PS-779, property I5): the holders of the new device's secrets
//! copy and print nothing. The seed, the grants, the temporary session and the
//! keys of the draft are reached only through these types, so none of them
//! implements `Clone`, `Debug` or `Display`, in whatever file, module or crate
//! the implementation would be written. `serde` is a dependency of neither
//! `pigeon-sdk` nor `pigeon-new-device`, so `Serialize` cannot be implemented.
//!
//! The compiler answers, not a reading of the source text: the scan this
//! replaces (`source_tests.rs`, audit AUD-SDK finding M1) could not see an
//! implementation behind a macro, in another module or in another crate.
//!
//! The state machine of `pigeon-new-device` holds the secrets only inside the
//! sdk types it is instantiated with, and those are the types below: a `Clone`
//! or `Debug` of a type of that crate could reach them only with a bound on
//! them, which they do not meet. The generic holders are probed at the
//! connector of the unit tests, which implements none of the three traits, so
//! a derive (which bounds the connector) cannot hold, and an implementation
//! with no bound on the connector shows here.

use std::fmt;

use super::super::draft::{HeldSeed, SdkDraft};
use crate::linking::{
    AcceptedProvisioning, CarriedGrant, Invitation, Linked, NewDeviceLinking, ProvisioningRounds,
    ReceivedCarriedGrant, WaitEnd, WaitStep, test_support::ScriptedConnector,
};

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

#[test]
fn the_new_device_secret_holders_implement_no_copy_or_print() {
    assert_no_copy_or_print!(
        NewDeviceLinking<ScriptedConnector>,
        Invitation<ScriptedConnector>,
        Linked,
        WaitEnd,
        WaitStep,
        AcceptedProvisioning,
        ProvisioningRounds,
        CarriedGrant,
        ReceivedCarriedGrant,
        HeldSeed<'static>,
        SdkDraft,
    );
}
