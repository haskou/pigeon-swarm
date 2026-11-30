// SPDX-License-Identifier: AGPL-3.0-only
//! [`MaybeSend`]: `Send` on native targets, no bound on `wasm32` (ADR 0004
//! section 4 item 5).
//!
//! A browser executor runs futures on one thread and cannot meet `Send`, so a
//! port future written `impl Future + MaybeSend` compiles on both. The target
//! `cfg` lives here and nowhere else (spec section 2.2), so a crate that names
//! the bound carries no `cfg`. Natively `MaybeSend` implies `Send`, so every
//! spawn site that needs `Send` still compiles.

/// A type that is `Send` on native targets; every type on `wasm32`.
///
/// It is implemented for every type that qualifies, so a bound `T: MaybeSend`
/// is the whole contract and nothing implements it by hand.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}

#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + ?Sized> MaybeSend for T {}

/// A type that is `Send` on native targets; every type on `wasm32`.
///
/// It is implemented for every type, so a bound `T: MaybeSend` is the whole
/// contract and nothing implements it by hand.
#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}

#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSend for T {}

/// Fails the `wasm32` build when `MaybeSend` still requires `Send` there: an
/// `Rc` is not `Send`.
#[cfg(target_arch = "wasm32")]
const _: fn() = || {
    fn requires_maybe_send<T: MaybeSend>() {}
    requires_maybe_send::<std::rc::Rc<()>>();
};

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use std::rc::Rc;

    use super::MaybeSend;

    fn requires_send<T: Send + ?Sized>() {}

    /// Calls a `Send`-bounded function from a `MaybeSend`-bounded one: it
    /// compiles only while `MaybeSend` implies `Send`.
    fn maybe_send_implies_send<T: MaybeSend + ?Sized>() {
        requires_send::<T>();
    }

    /// `T` implements `MaybeSend` exactly when it is `Send`; the ambiguity of
    /// the second impl makes `some_item` a compile error for a type that has
    /// `MaybeSend`.
    trait AmbiguousIfMaybeSend<Marker> {
        fn some_item() {}
    }
    impl<T: ?Sized> AmbiguousIfMaybeSend<()> for T {}
    impl<T: ?Sized + MaybeSend> AmbiguousIfMaybeSend<u8> for T {}

    #[test]
    fn maybe_send_implies_send_on_native_targets() {
        maybe_send_implies_send::<u8>();
        maybe_send_implies_send::<str>();
        maybe_send_implies_send::<dyn Fn() + Send>();
    }

    #[test]
    fn a_type_that_is_not_send_is_not_maybe_send_on_native_targets() {
        let _ = <Rc<()> as AmbiguousIfMaybeSend<_>>::some_item;
        let _ = <*const u8 as AmbiguousIfMaybeSend<_>>::some_item;
    }
}
