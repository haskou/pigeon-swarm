// SPDX-License-Identifier: AGPL-3.0-only
//! The own mailbox every integration test makes the same way: its registration at a real node, in
//! the networks of `networks`. One copy for every test binary that includes `support`.

use pigeon_crypto::mailbox_registration::MailboxRegistration;
use pigeon_libp2p_client::libp2p_node::{ClassU, Libp2pNode};
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{MailboxVault, Profile, port::OwnMailboxNode as _};
use pigeon_store::own_mailboxes::OwnMailbox;

use super::networks::network;

/// Registers `mailbox` at the node `address` with a record signed by its own
/// keys, the permit coming from `vault` (the removed-state refusal of ADR 0027
/// section 2.4: a vault that is no profile never refuses). The mailbox is not
/// marked as registered in the vault: a test that needs the mark makes it.
pub async fn register_at(vault: &impl MailboxVault, mailbox: &OwnMailbox, address: &str) {
    let record = MailboxRegistration::sign(
        mailbox.mailbox_key(),
        mailbox.registration_version(),
        &mailbox.write_key().public_key().unwrap(),
    )
    .unwrap();
    Libp2pNode::<ClassU>::connect(address)
        .await
        .unwrap()
        .register(&record, vault.refuse_when_removed().unwrap())
        .await
        .unwrap();
}

/// A mailbox of `profile` in the network `public`, made now, registered at the
/// node `address` and recorded as registered there.
pub async fn registered_mailbox(profile: &Profile, address: &str) -> OwnMailbox {
    let mailbox = profile.create(&network(), &SystemClock).unwrap();
    register_at(profile, &mailbox, address).await;
    profile.mark_registered(&mailbox, address).unwrap();
    mailbox
}
