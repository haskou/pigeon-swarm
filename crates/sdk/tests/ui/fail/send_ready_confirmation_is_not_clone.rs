// SPDX-License-Identifier: AGPL-3.0-only
//! A `SendReadyConfirmation` has no `Clone` (E0599): one decision confirms
//! one promotion, so the proof cannot be copied for a second session.
use pigeon_crypto::session::send_ready::SendReadyConfirmation;

fn copies(confirmation: SendReadyConfirmation) -> (SendReadyConfirmation, SendReadyConfirmation) {
    (confirmation.clone(), confirmation)
}

fn main() {
    let _ = copies;
}
