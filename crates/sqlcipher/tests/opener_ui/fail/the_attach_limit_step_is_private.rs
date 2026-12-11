// SPDX-License-Identifier: AGPL-3.0-only
//! The step that sets the attached-database limit is private to the module
//! of the openers: no caller runs it on a connection of its own and then
//! claims the connection is limited.
use pigeon_sqlcipher::limited::refuse_attached_databases;

fn main() {
    let _ = refuse_attached_databases;
}
