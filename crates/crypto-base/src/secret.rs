// SPDX-License-Identifier: AGPL-3.0-only
//! Locked storage shared by the secret types of `pigeon-crypto`.
//!
//! `Secret<[u8; N]>` holds its bytes in the locked-allocation port of
//! `pigeon-platform` ([`LockedBytes`], ADR 0001 section 2.6.1 "Storage" and
//! section 2.7.1 rule 11): a mapping of its own, `mlock`ed and on Linux left
//! out of core dumps, zeroed, unlocked and unmapped on drop, or a zeroizing
//! heap block on a host that refuses the lock. It is the one swap point: every
//! fixed-length secret type is built on it, and moving one moves the handle,
//! never the bytes. The only way to fill it is `zeroed()` then
//! `fill_in_place()`; there is no by-value constructor and no function that
//! returns or lends the handle. There is deliberately no `Debug`, `Display`,
//! `Clone`, `PartialEq`, `Serialize`, `Deref` or `AsRef`. No public item of
//! `pigeon-crypto` names this type (`public_items.txt`).

use pigeon_platform::locked_memory::LockedBytes;
use zeroize::ZeroizeOnDrop;

/// The block types a [`Secret`] can hold; sealed, so only byte arrays do.
pub trait Block: sealed::Sealed {
    /// The handle that holds the bytes.
    type Storage;
}

impl<const N: usize> Block for [u8; N] {
    type Storage = LockedBytes<N>;
}

/// The seal of [`Block`]: no other crate can name it, so none adds a block
/// type.
mod sealed {
    /// Implemented for byte arrays only.
    pub trait Sealed {}

    impl<const N: usize> Sealed for [u8; N] {}
}

/// A block of secret bytes in locked memory, zeroized on drop.
pub struct Secret<Z: Block>(Z::Storage);

impl<const N: usize> Secret<[u8; N]> {
    /// `N` zero bytes in locked memory; the caller fills them in place.
    #[must_use]
    pub fn zeroed() -> Self {
        Self(LockedBytes::zeroed())
    }

    /// Read access to the block, for the secret types that wrap it.
    #[must_use]
    pub fn expose(&self) -> &[u8; N] {
        self.0.bytes()
    }

    /// Write access, for filling the block in place (named so that it is not
    /// an `expose_` function: ADR 0001 section 2.5 allows exactly one,
    /// `PendingSeed::expose_for_display`).
    pub fn fill_in_place(&mut self) -> &mut [u8; N] {
        self.0.bytes_mut()
    }
}

/// The handle wipes on drop (the `Drop` of [`LockedBytes`], which the
/// platform tests observe), so the secret does too.
impl<const N: usize> ZeroizeOnDrop for Secret<[u8; N]> {}

#[cfg(test)]
mod tests;
