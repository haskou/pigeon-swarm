// SPDX-License-Identifier: AGPL-3.0-only
//! The planted uses of the file-ban block of `pigeon-platform`: one function each, in the order of
//! `platform-file-bans-planted.txt`, each a call.

use std::path::Path;

pub fn fs_rename(p: &Path) { let _ = std::fs::rename(p, p); }
pub fn fs_hard_link(p: &Path) { let _ = std::fs::hard_link(p, p); }
