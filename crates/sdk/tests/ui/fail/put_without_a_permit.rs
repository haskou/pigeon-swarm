// SPDX-License-Identifier: AGPL-3.0-only
//! A `Put` into a mailbox without a `PutPermit` does not compile: it is the
//! `SendPermit` of the refusal, or the pre-activation permit of the reply of
//! a new device (ADR 0027 section 2.4; holder SL-HOLD-PS1114, B5, T6).
use pigeon_crypto::mailbox_write_proof::PutSigner;
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_sdk::port::OutboundNode;

async fn probe<N: OutboundNode>(node: &mut N, mailbox: &MailboxId, signer: &dyn PutSigner) {
    let _ = node.put(mailbox, Vec::new(), signer, 0).await;
}

fn main() {}
