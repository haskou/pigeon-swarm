// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture crate (PS-243): three approved generator sites (`random.rs`,
//! `identity_pq.rs` and the example), each limited to the traits its row
//! lists, next to a file that is not a site.

mod identity_pq;
mod other;
mod random;
