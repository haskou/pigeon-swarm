// SPDX-License-Identifier: AGPL-3.0-only
//! A `SendReadyConfirmation` has a private record and version (E0451): only the R3
//! decision of `pigeon-crypto` makes one, so a session peer cannot be
//! promoted by building the proof by hand.
use pigeon_crypto::session::peer::SessionPeer;
use pigeon_crypto::session::send_ready::SendReadyConfirmation;

fn forge(record: SessionPeer) {
    let _ = SendReadyConfirmation { record, version: 0 };
}

fn main() {
    let _ = forge;
}
