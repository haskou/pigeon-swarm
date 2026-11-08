// SPDX-License-Identifier: AGPL-3.0-only
//! `resolve_peer` takes no held records: a public caller cannot hand it the
//! `IdentityDoc` or the `DeviceList` of a stored contact, so no caller can make
//! a send resolve under a version floor that skips the stale step of
//! `contacts::accept_from` (ADR 0011 section 2.6, merge list, points 6.1 and
//! 6.2, card PS-921). `PeerPins` keeps the pinned post-quantum key only, and the
//! held-record types are private to the crate.
use pigeon_sdk::{HeldDeviceList, PeerPins};

fn probe(held: Option<HeldDeviceList<'_>>) {
    let _ = PeerPins {
        device_list: held,
        ..PeerPins::default()
    };
}

fn main() {}
