// SPDX-License-Identifier: AGPL-3.0-only
//! The two secret holders of the provisioning port (DESIGN VERDICT PS-1465):
//! the registered write grants and the rounds that keep the first accepted
//! provisioning copy and print nothing. The compiler answers, not a reading of
//! the source: an implementation in any module or crate shows here.

use std::fmt;

use super::{RegisteredGrants, SdkRounds};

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
fn the_secret_holders_of_the_provisioning_port_implement_no_copy_or_print() {
    assert_no_copy_or_print!(RegisteredGrants, SdkRounds);
}
