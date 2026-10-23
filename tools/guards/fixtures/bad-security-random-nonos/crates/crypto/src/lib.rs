// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture crate: pigeon-crypto is scanned like every other crate
//! (PS-236; its forbidden forms live in `bad-security-random-crypto`), so
//! this clean item must not be reported.

pub fn clean() {}
