// SPDX-License-Identifier: AGPL-3.0-only
//! The promotion of a bound conversation takes the proof of the R3 decision,
//! not a session peer read from any list (E0308).
use pigeon_core::outbound::OutboundConversation;
use pigeon_crypto::session::peer::SessionPeer;

fn promote(conversation: &mut OutboundConversation, peer: &SessionPeer) {
    let _ = conversation.confirm_send_ready(peer);
}

fn main() {
    let _ = promote;
}
