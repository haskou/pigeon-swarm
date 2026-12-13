// SPDX-License-Identifier: AGPL-3.0-only
//! A `SendReadyConfirmation` has no `Default` (E0599): a proof of the R3
//! decision cannot be conjured without a peer.
use pigeon_crypto::session::send_ready::SendReadyConfirmation;

fn main() {
    let _ = SendReadyConfirmation::default();
}
