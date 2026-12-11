// SPDX-License-Identifier: AGPL-3.0-only
//! Heap storage shared by the secret types of `pigeon-crypto`.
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
//! No public item of `pigeon-crypto` names this type, so only that crate holds
//! one (`public_items.txt`). Locked allocation (`mlock`, ADR 0001 section 2.7
//! rule 11) is not built yet: the locked-allocation port replaces the `Box` by
//! its own handle.

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A heap block that is zeroized on drop.
pub struct Secret<Z: Zeroize>(Box<Zeroizing<Z>>);

impl<Z: Zeroize> Secret<Z> {
    /// Wraps an already-built value into the zeroizing heap block.
    ///
    /// **Private on purpose**: taking the secret by value means the caller
    /// already built it on its stack, and that copy is never wiped. Production
    /// code allocates with [`Secret::zeroed`] and fills the block in place with
    /// [`Secret::fill_in_place`]. Only this module (its `zeroed` constructor and
    /// its tests, with a non-secret probe) uses `new`.
    fn new(value: Z) -> Self {
        Self(Box::new(Zeroizing::new(value)))
    }

    /// Read access to the block, for the secret types that wrap it.
    #[must_use]
    pub fn expose(&self) -> &Z {
        &self.0
    }
}

impl<const N: usize> Secret<[u8; N]> {
    /// Allocates `N` zero bytes on the heap; the caller fills them in place.
    #[must_use]
    pub fn zeroed() -> Self {
        Self::new([0_u8; N])
    }

    /// Write access, for filling the block in place (named so that it is not
    /// an `expose_` function: ADR 0001 section 2.5 allows exactly one,
    /// `PendingSeed::expose_for_display`).
    pub fn fill_in_place(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

impl<Z: Zeroize> ZeroizeOnDrop for Secret<Z> {}

#[cfg(test)]
mod tests;
