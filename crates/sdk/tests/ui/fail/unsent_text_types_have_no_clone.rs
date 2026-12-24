// SPDX-License-Identifier: AGPL-3.0-only
//! No type that holds an unsent text is `Clone`: the one buffer of a text is the one that is wiped.
use pigeon_sdk::{StoredUnsentText, UnsentTextList};

fn needs_clone<T: Clone>() {}

fn probe() {
    needs_clone::<StoredUnsentText>();
    needs_clone::<UnsentTextList>();
}

fn main() {}
