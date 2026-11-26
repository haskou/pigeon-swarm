// SPDX-License-Identifier: AGPL-3.0-only
//! A `SupersededName` cannot be copied:
//! the name it holds goes to one record.
use pigeon_store::key_files::SupersededName;

fn probe(name: SupersededName) -> (SupersededName, SupersededName) {
    (name.clone(), name)
}

fn main() {}
