// SPDX-License-Identifier: AGPL-3.0-only
//! Heap storage shared by the secret types.
//!
//! `Secret<Z>` is `Box<Zeroizing<Z>>` (ADR 0001 section 2.6, "Storage / type" row,
//! and section 2.5): the secret is
//! written in place into a zeroed heap block, so moving a secret type moves
//! one pointer and leaves no copy of the bytes on the stack, and the block is
//! wiped before it is freed. The only way to fill it is `zeroed()` followed by
//! `fill_in_place()`; the by-value constructor is private. There is deliberately
//! no `Debug`, `Display`, `Clone`, `PartialEq`, `Serialize`, `Deref` or `AsRef`.
//! `Zeroizing<Box<[u8; N]>>` does not compile (`Box<[u8; N]>` is not `Zeroize`,
//! ADR 0001 section 2.6), which is why the box is the outer type.
//!
//! Locked allocation (`mlock`, ADR 0001 section 2.7 rule 11) arrives with
//! PS-080, which replaces the `Box` by the platform port's own handle.
// `Password` is still unused outside its tests until the KDF card (it carries
// its own `allow`); `Seed`, `IdentityPrivateKey` and `DeviceAuthKey` use every
// function here.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A heap block that is zeroized on drop.
pub(crate) struct Secret<Z: Zeroize>(Box<Zeroizing<Z>>);

impl<Z: Zeroize> Secret<Z> {
    /// Wraps an already-built value into the zeroizing heap block.
    ///
    /// **Private on purpose** (review SL-PS017 finding 3): taking the secret by
    /// value means the caller already built it on its stack, and that copy is
    /// never wiped. Production code allocates with [`Secret::zeroed`] and fills
    /// the block in place with [`Secret::fill_in_place`]. Only this module (its
    /// `zeroed` constructor and its tests, with a non-secret probe) uses `new`.
    fn new(value: Z) -> Self {
        Self(Box::new(Zeroizing::new(value)))
    }

    /// Crate-private read access.
    pub(crate) fn expose(&self) -> &Z {
        &self.0
    }
}

impl<const N: usize> Secret<[u8; N]> {
    /// Allocates `N` zero bytes on the heap; the caller fills them in place.
    pub(crate) fn zeroed() -> Self {
        Self::new([0_u8; N])
    }

    /// Crate-private write access, for filling the block in place (named so
    /// that it is not an `expose_` function: ADR 0001 section 2.5 allows
    /// exactly one, `PendingSeed::expose_for_display`; renamed from
    /// `expose_mut` by PS-114).
    pub(crate) fn fill_in_place(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

impl<Z: Zeroize> ZeroizeOnDrop for Secret<Z> {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A value whose `zeroize` is observable. A real wipe cannot be observed
    /// from safe code (the memory is freed), so the test observes the call.
    struct Probe(Arc<AtomicUsize>);

    impl Zeroize for Probe {
        fn zeroize(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn drop_zeroizes_the_stored_value_exactly_once() {
        let wiped = Arc::new(AtomicUsize::new(0));
        let secret = Secret::new(Probe(Arc::clone(&wiped)));
        assert_eq!(wiped.load(Ordering::SeqCst), 0, "not wiped while alive");
        drop(secret);
        assert_eq!(wiped.load(Ordering::SeqCst), 1, "wiped when dropped");
    }

    /// Negative control for the test above: a plain `Box<Probe>` (no
    /// `Zeroizing`) is never wiped, so the counter would stay at zero. It
    /// proves the probe measures the wrapper and not something else.
    #[test]
    fn negative_control_a_plain_box_is_not_wiped() {
        let wiped = Arc::new(AtomicUsize::new(0));
        drop(Box::new(Probe(Arc::clone(&wiped))));
        assert_eq!(wiped.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn zeroed_block_is_all_zero_and_writable_in_place() {
        let mut secret = Secret::<[u8; 8]>::zeroed();
        assert_eq!(secret.expose(), &[0_u8; 8]);
        secret.fill_in_place()[3] = 7;
        assert_eq!(secret.expose()[3], 7);
    }

    /// Review SL-PS017 finding 4: `impl ZeroizeOnDrop for Secret<Z>` is a
    /// hand-written marker and proves nothing by itself. These bindings fail to
    /// compile if the field stops being a heap box of a `Zeroizing` block, and
    /// the trait is asserted on the real `Zeroizing` type from the `zeroize`
    /// crate (whose `Drop` does the wipe).
    #[test]
    fn the_marker_is_backed_by_the_real_field_type() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

        type Field = Box<Zeroizing<[u8; 8]>>;
        const _: fn(Secret<[u8; 8]>) -> Field = |secret| secret.0;
        assert_zeroize_on_drop::<Zeroizing<[u8; 8]>>();
        assert_zeroize_on_drop::<Secret<[u8; 8]>>();
    }

    #[test]
    fn a_secret_is_one_pointer_wide() {
        // Moving a secret moves a pointer, never the bytes (no stack copy).
        assert_eq!(size_of::<Secret<[u8; 64]>>(), size_of::<usize>());
    }
}
