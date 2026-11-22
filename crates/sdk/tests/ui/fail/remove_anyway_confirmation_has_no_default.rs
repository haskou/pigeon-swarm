// SPDX-License-Identifier: AGPL-3.0-only
//! A `RemoveAnywayConfirmation` has no default value: no confirmation is made from
//! nothing (E0599; spec section 3.15.7, Remove anyway).
use pigeon_store::key_files::RemoveAnywayConfirmation;

fn probe() -> RemoveAnywayConfirmation {
    RemoveAnywayConfirmation::default()
}

fn main() {}
