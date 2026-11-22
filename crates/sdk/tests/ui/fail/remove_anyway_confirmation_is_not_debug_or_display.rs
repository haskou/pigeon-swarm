// SPDX-License-Identifier: AGPL-3.0-only
//! A `RemoveAnywayConfirmation` has no `Debug` and no `Display`, so it is never
//! formatted into a log line or a text (E0277; spec section 3.15.7, Remove anyway).
use pigeon_store::key_files::RemoveAnywayConfirmation;

fn debug(confirmation: &RemoveAnywayConfirmation) -> String {
    format!("{confirmation:?}")
}

fn display(confirmation: &RemoveAnywayConfirmation) -> String {
    format!("{confirmation}")
}

fn main() {}
