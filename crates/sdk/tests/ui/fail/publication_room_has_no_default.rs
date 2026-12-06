// SPDX-License-Identifier: AGPL-3.0-only
//! There is no empty `PublicationRoom`: it has no `Default`.
use pigeon_core::registration::PublicationRoom;

fn probe() -> PublicationRoom {
    PublicationRoom::default()
}

fn main() {}
