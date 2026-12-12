// SPDX-License-Identifier: AGPL-3.0-only
//! A node key target cannot be duplicated, so one target reaches one write.
use pigeon_platform::key_files::NodeKeyTarget;

fn needs_clone<T: Clone>() {}

fn main() {
    needs_clone::<NodeKeyTarget<'static>>();
}
