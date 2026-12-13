// SPDX-License-Identifier: AGPL-3.0-only
//! A `SendReadyConfirmation` is taken by value (E0382): one decision
//! promotes one session, the proof is gone after the call.
use pigeon_core::outbound::OutboundConversation;
use pigeon_crypto::session::send_ready::SendReadyConfirmation;

fn promote_twice(
    first: &mut OutboundConversation,
    second: &mut OutboundConversation,
    confirmation: SendReadyConfirmation,
) {
    let _ = first.confirm_send_ready(confirmation);
    let _ = second.confirm_send_ready(confirmation);
}

fn main() {
    let _ = promote_twice;
}
