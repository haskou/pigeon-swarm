// SPDX-License-Identifier: AGPL-3.0-only
//! One cap check serves one batch: a `PublicationRoom` has no `Clone`.
use pigeon_core::registration::PublicationRoom;

fn probe(room: &PublicationRoom) -> PublicationRoom {
    room.clone()
}

fn main() {}
