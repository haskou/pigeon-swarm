// SPDX-License-Identifier: AGPL-3.0-only
//! One-time prekeys are not drawn from a bare count (E0308): the draw takes the
//! `PublicationRoom` that the cap check made.
use pigeon_core::registration::draw_one_time_prekeys;

fn probe() {
    let _ = draw_one_time_prekeys(7, &[], &|_| false);
}

fn main() {}
