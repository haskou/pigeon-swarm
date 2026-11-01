// SPDX-License-Identifier: AGPL-3.0-only
// PS-741: the stand-in mailbox keys are secret types like `MailboxKey`: no
// `Debug`, `Display`, `Clone`, `PartialEq`, `Default` or `Serialize`.
use pigeon_crypto::mailbox_stand_in::{StandInMailboxKey, StandInMailboxWriteKey};

fn needs_debug<T: std::fmt::Debug>() {}
fn needs_display<T: std::fmt::Display>() {}
fn needs_clone<T: Clone>() {}
fn needs_eq<T: PartialEq>() {}
fn needs_default<T: Default>() {}
fn needs_serialize<T: serde::Serialize>() {}

fn main() {
    needs_debug::<StandInMailboxKey>();
    needs_display::<StandInMailboxKey>();
    needs_clone::<StandInMailboxKey>();
    needs_eq::<StandInMailboxKey>();
    needs_default::<StandInMailboxKey>();
    needs_serialize::<StandInMailboxKey>();
    needs_debug::<StandInMailboxWriteKey>();
    needs_display::<StandInMailboxWriteKey>();
    needs_clone::<StandInMailboxWriteKey>();
    needs_eq::<StandInMailboxWriteKey>();
    needs_default::<StandInMailboxWriteKey>();
    needs_serialize::<StandInMailboxWriteKey>();
}
