// SPDX-License-Identifier: AGPL-3.0-only
//! The holders of the draft copy and print nothing (spec section 3.4,
//! invariant 3): none of them implements `Clone`, `Debug` or `Display`, in
//! whatever file the implementation is written. `serde` is no normal dependency
//! of this crate, so no product code can implement `Serialize` for them.
//!
//! The check asks the compiler instead of reading source text, so an
//! `impl core::fmt::Debug for super::MemoryDraft` in another module, behind a
//! macro or in a path the text did not name, is found too.

use std::{fmt, marker::PhantomData};

use crate::new_device_draft::{
    MemoryDraft, MemoryDrafter,
    drafter::Slots,
    secrets::{SealedMailbox, Secrets},
    vault::MemoryVault,
};

/// Whether `$type` implements `$trait`, decided by the compiler: an inherent
/// associated constant (present only when the bound holds) wins over the
/// trait constant of the blanket implementation.
macro_rules! implements {
    ($type:ty, $trait:path) => {{
        #[allow(
            dead_code,
            reason = "one of the two constants is the one that is read, by design"
        )]
        trait Otherwise {
            const IMPLEMENTED: bool = false;
        }
        struct Probe<T>(PhantomData<T>);
        #[allow(
            dead_code,
            reason = "one of the two constants is the one that is read, by design"
        )]
        impl<T: $trait> Probe<T> {
            const IMPLEMENTED: bool = true;
        }
        impl<T> Otherwise for Probe<T> {}
        <Probe<$type>>::IMPLEMENTED
    }};
}

#[test]
fn the_probe_sees_an_implementation_that_exists() {
    assert!(implements!(String, Clone));
    assert!(implements!(String, fmt::Debug));
    assert!(implements!(String, fmt::Display));
}

#[test]
fn the_probe_sees_a_missing_implementation() {
    struct Plain;
    assert!(!implements!(Plain, Clone));
    assert!(!implements!(Plain, fmt::Debug));
}

#[test]
fn no_holder_of_the_draft_copies_or_prints() {
    macro_rules! assert_no_copy_or_print {
        ($($type:ty),+ $(,)?) => {$(
            assert!(!implements!($type, Clone), "Clone for {}", stringify!($type));
            assert!(!implements!($type, fmt::Debug), "Debug for {}", stringify!($type));
            assert!(!implements!($type, fmt::Display), "Display for {}", stringify!($type));
        )+};
    }
    assert_no_copy_or_print!(
        MemoryDrafter,
        MemoryDraft,
        Slots,
        Secrets,
        SealedMailbox,
        MemoryVault,
    );
}
