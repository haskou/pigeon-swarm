// SPDX-License-Identifier: AGPL-3.0-only
//! The holders of the draft copy and print nothing (spec section 3.4,
//! invariant 3): none of them implements `Clone`, `Debug` or `Display`, in
//! whatever file the implementation is written. `serde` is no normal dependency
//! of this crate, so no product code can implement `Serialize` for them.
//!
//! The check asks the compiler instead of reading source text, so an
//! `impl core::fmt::Debug for super::MemoryDraft` in another module, behind a
//! macro or in a path the text did not name, is found too.

use crate::{
    new_device_draft::{
        MemoryDraft, MemoryDrafter, drafter::Slots, secrets::Secrets, vault::MemoryVault,
    },
    test_type_probes::assert_no_copy_or_print,
};
use pigeon_key_protection::handle::mailbox::SealedMailbox;

#[test]
fn no_holder_of_the_draft_copies_or_prints() {
    assert_no_copy_or_print!(
        MemoryDrafter,
        MemoryDraft,
        Slots,
        Secrets,
        SealedMailbox,
        MemoryVault,
    );
}
