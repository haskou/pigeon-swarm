// SPDX-License-Identifier: AGPL-3.0-only
//! A `RemoveAnywayConfirmation` comes only from its one constructor, called where
//! the user confirmed a remove-anyway: its field is private, so no other crate
//! builds one by a struct literal (E0451; spec section 3.15.7, Remove anyway).
use pigeon_store::key_files::RemoveAnywayConfirmation;

fn probe() -> RemoveAnywayConfirmation {
    RemoveAnywayConfirmation {
        _confirmed_by_the_user: (),
    }
}

fn main() {}
