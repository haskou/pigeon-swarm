// SPDX-License-Identifier: AGPL-3.0-only
//! Case 2 of SL-HOLD-PS868: `use pigeon_platform::key_files as kf`.

use pigeon_platform::key_files as kf;
use pigeon_platform::key_files::KeyFileTarget;

pub fn plant(target: KeyFileTarget<'_>) { let _ = kf::remove(target); }
