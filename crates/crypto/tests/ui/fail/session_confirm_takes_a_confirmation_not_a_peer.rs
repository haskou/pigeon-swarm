// SPDX-License-Identifier: AGPL-3.0-only
//! The promotion of a bound session takes the `SendReadyConfirmation` that the
//! R3 decision makes, not a `SessionPeer` read from any list (ADR 0011 section
//! 2.6.5): a peer where the proof belongs does not compile (E0308).
use pigeon_crypto::session::Session;
use pigeon_crypto::session::peer::SessionPeer;

fn promote(session: &mut Session, peer: SessionPeer) {
    let _ = session.confirm_send_ready(peer);
}

fn main() {
    let _ = promote;
}
