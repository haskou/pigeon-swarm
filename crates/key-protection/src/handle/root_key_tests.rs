// SPDX-License-Identifier: AGPL-3.0-only
//! The handle keeps the root key in one zeroizing field and offers no way out
//! of it: the zeroize bound is on the field type, so a handle of another shape
//! does not build here.

use std::fmt;

use pigeon_crypto::local_protection::RootKey;
use zeroize::ZeroizeOnDrop;

use super::RootKeyHandle;

/// Fails to build when `$type` implements `$trait`: the blanket implementation
/// and the one for `$trait` both apply to such a type, so the path is
/// ambiguous. The compiler answers, not a reading of the source: an
/// implementation in any module or crate of the build shows here.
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

assert_not_impl!(RootKeyHandle, fmt::Debug);
assert_not_impl!(RootKeyHandle, fmt::Display);
assert_not_impl!(RootKeyHandle, serde::Serialize);
assert_not_impl!(RootKeyHandle, serde::Deserialize<'static>);
assert_not_impl!(RootKeyHandle, Clone);
assert_not_impl!(RootKeyHandle, Copy);
assert_not_impl!(RootKeyHandle, Default);
assert_not_impl!(RootKeyHandle, std::ops::Deref);
assert_not_impl!(RootKeyHandle, AsRef<RootKey>);
assert_not_impl!(RootKeyHandle, std::borrow::Borrow<RootKey>);
assert_not_impl!(RootKeyHandle, Into<RootKey>);
assert_not_impl!(RootKey, fmt::Debug);
assert_not_impl!(RootKey, fmt::Display);
assert_not_impl!(RootKey, serde::Serialize);
assert_not_impl!(RootKey, serde::Deserialize<'static>);
assert_not_impl!(RootKey, Clone);
assert_not_impl!(RootKey, Copy);
assert_not_impl!(RootKey, Default);

/// Asserts at compile time that `T` zeroizes on drop.
const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

/// The one field of the handle is the root key: destructuring without a rest
/// pattern fails to build when a field is added, removed or changed.
const _: fn(RootKeyHandle) -> RootKey = |RootKeyHandle { root_key }| root_key;

#[test]
fn the_handle_zeroizes_on_drop_because_its_one_field_does() {
    assert_zeroize_on_drop::<RootKey>();
    assert_zeroize_on_drop::<RootKeyHandle>();
}

#[test]
fn the_handle_is_as_large_as_the_root_key() {
    assert_eq!(
        std::mem::size_of::<RootKeyHandle>(),
        std::mem::size_of::<RootKey>()
    );
}
