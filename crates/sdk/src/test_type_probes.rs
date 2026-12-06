// SPDX-License-Identifier: AGPL-3.0-only
//! Test support: what a type implements, decided when the tests compile. The one
//! copy of the `implements!` probe, of `assert_not_impl!`,
//! `assert_no_copy_or_print!` and `assert_no_from!`, which fail the build
//! instead of answering, and of the two wiped-on-drop checks for the unit tests
//! of the crate.

use zeroize::ZeroizeOnDrop;

/// `true` when `$ty` implements `$bound`. An inherent associated constant that
/// exists only when the bound holds is chosen over the trait constant that is
/// `false` for every type, so the answer is known without a value of the type.
macro_rules! implements {
    ($ty:ty: $bound:path) => {{
        #[allow(
            dead_code,
            reason = "a probe that holds the bound never reads this constant"
        )]
        trait Otherwise {
            const IMPLEMENTED: bool = false;
        }
        impl<T: ?Sized> Otherwise for T {}
        struct Probe<T: ?Sized>(std::marker::PhantomData<T>);
        #[allow(
            dead_code,
            reason = "a probe that lacks the bound never reads this constant"
        )]
        impl<T: ?Sized + $bound> Probe<T> {
            const IMPLEMENTED: bool = true;
        }
        <Probe<$ty>>::IMPLEMENTED
    }};
}

/// Fails to build when `$type` implements `$trait`: the blanket implementation
/// and the one for `$trait` both apply to such a type, so the path is
/// ambiguous (the technique of `static_assertions::assert_not_impl_any`, as in
/// `pigeon_crypto::creation`). The compiler answers, not a reading of the
/// source: an implementation in any module or crate shows here.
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
        $crate::test_type_probes::assert_not_impl!($type, Clone);
        $crate::test_type_probes::assert_not_impl!($type, std::fmt::Debug);
        $crate::test_type_probes::assert_not_impl!($type, std::fmt::Display);
    )+};
}

/// `assert_not_impl!` of `From` in both directions between an SDK type and the
/// lower type it stands for: a `From` either way would let a value of a front
/// end's making cross without the one parser of the SDK type.
macro_rules! assert_no_from {
    ($sdk:ty, $lower:ty) => {
        $crate::test_type_probes::assert_not_impl!($sdk, From<$lower>);
        $crate::test_type_probes::assert_not_impl!($lower, From<$sdk>);
    };
}

pub(crate) use {assert_no_copy_or_print, assert_no_from, assert_not_impl, implements};

/// Compiles only for a type whose values wipe themselves on drop.
pub(crate) fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

/// Compiles only for a value whose type wipes itself on drop; the type is
/// inferred from the field passed in, never named apart from it.
pub(crate) fn assert_wiped_on_drop<T: ZeroizeOnDrop>(_secret_field: &T) {}

#[test]
fn the_probe_sees_an_implementation_that_exists() {
    assert!(implements!(String: Clone));
    assert!(implements!(String: std::fmt::Debug));
    assert!(implements!(String: std::fmt::Display));
}

#[test]
fn the_probe_sees_a_missing_implementation() {
    struct Plain;
    assert!(!implements!(Plain: Clone));
    assert!(!implements!(Plain: std::fmt::Debug));
}
