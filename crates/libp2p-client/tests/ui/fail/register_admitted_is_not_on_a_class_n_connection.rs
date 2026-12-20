// SPDX-License-Identifier: AGPL-3.0-only
//! A `Register` that carries an admission token is class U only (ADR 0021
//! section 2.13.1): `OwnMailboxNode` is implemented for `Libp2pNode<ClassU>`
//! only, so a class N connection, which names an account, has no
//! `register_admitted` and cannot send the token.
use pigeon_crypto::admission_token::AdmissionToken;
use pigeon_crypto::mailbox_registration::MailboxRegistration;
use pigeon_libp2p_client::libp2p_node::{ClassN, Libp2pNode};
use pigeon_sdk::port::{OwnMailboxNode as _, SendPermit};

async fn sends(
    node: &mut Libp2pNode<ClassN>,
    record: &MailboxRegistration,
    token: &AdmissionToken,
    permit: SendPermit<'_>,
) {
    let _ = node.register_admitted(record, token, permit).await;
}

fn main() {}
