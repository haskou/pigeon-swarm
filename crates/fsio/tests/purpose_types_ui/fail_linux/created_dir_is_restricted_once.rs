// SPDX-License-Identifier: AGPL-3.0-only
//! One created directory reaches one mode change: the token is moved by the
//! first one.
use pigeon_fsio::data_dir::{CreatedDir, restrict_created_dir};

fn probe(created: CreatedDir) {
    let _ = restrict_created_dir(created);
    let _ = restrict_created_dir(created);
}

fn main() {}
