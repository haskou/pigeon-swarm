// SPDX-License-Identifier: AGPL-3.0-only
//! Case 2 of SL-HOLD-PS868: a type alias of `Database`.

use pigeon_store::database::DatabaseKey;
use std::path::Path;
type Db = pigeon_store::database::Database;

pub fn plant(p: &Path, key: &DatabaseKey) { let _ = Db::create(p, key); }
