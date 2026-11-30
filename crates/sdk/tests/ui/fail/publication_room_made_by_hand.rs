// SPDX-License-Identifier: AGPL-3.0-only
//! A `PublicationRoom` is not made by hand (E0451): only `PublicationRoom::check` and
//! `PublicationRoom::up_to` make one, so a batch is never drawn without the cap arithmetic.
use pigeon_core::registration::PublicationRoom;

fn probe() -> PublicationRoom {
    PublicationRoom {
        one_time_prekeys: 100,
    }
}

fn main() {}
