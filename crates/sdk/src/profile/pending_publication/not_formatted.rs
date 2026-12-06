// SPDX-License-Identifier: AGPL-3.0-only
//! Compile-time proofs, shared by the tests of this module, that a type that
//! holds a secret has no `Debug` and no `Display`.

/// A type has no `Debug`: with it, the call has two implementations to choose
/// from and does not compile.
pub(super) trait NotDebug<Marker> {
    fn proven() {}
}
impl<T: ?Sized> NotDebug<()> for T {}
impl<T: ?Sized + core::fmt::Debug> NotDebug<u8> for T {}

/// The same for `Display`.
pub(super) trait NotDisplay<Marker> {
    fn proven() {}
}
impl<T: ?Sized> NotDisplay<()> for T {}
impl<T: ?Sized + core::fmt::Display> NotDisplay<u8> for T {}
