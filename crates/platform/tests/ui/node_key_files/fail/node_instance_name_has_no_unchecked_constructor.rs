// SPDX-License-Identifier: AGPL-3.0-only
//! A node instance name is built only by its checked constructors: no struct
//! literal skips the check of the grammar.
use pigeon_platform::key_files::NodeInstanceName;

fn main() {
    let _forged = NodeInstanceName {
        text: "../x".to_owned(),
    };
}
