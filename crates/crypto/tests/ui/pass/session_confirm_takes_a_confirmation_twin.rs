// SPDX-License-Identifier: AGPL-3.0-only
//! The twin of `fail/session_confirm_takes_a_confirmation_not_a_peer.rs`: the
//! same promotion with the proof of the R3 decision, spent by value, compiles.
use pigeon_crypto::session::Session;
use pigeon_crypto::session::send_ready::SendReadyConfirmation;

fn promote(session: &mut Session, confirmation: SendReadyConfirmation) {
    let _ = session.confirm_send_ready(confirmation);
}

fn main() {
    let _ = promote;
}
