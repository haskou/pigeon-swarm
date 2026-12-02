// SPDX-License-Identifier: AGPL-3.0-only
//! The network and the own mailbox every integration test makes the same way:
//! the id of a network from its name, and the registration of an own mailbox at
//! a real node. One copy for every test binary that includes `support`.

use pigeon_crypto::mailbox_registration::MailboxRegistration;
use pigeon_platform::clock::SystemClock;
use pigeon_proto::identity_records::NetworkId;
use pigeon_sdk::{
    MailboxVault, Profile,
    libp2p_node::{ClassU, Libp2pNode},
    port::OwnMailboxNode as _,
};
use pigeon_store::own_mailboxes::OwnMailbox;

/// The name of the one network the integration tests serve and join.
pub const PUBLIC_NETWORK: &[u8] = b"public";

/// The id of the network `public` ([`PUBLIC_NETWORK`]), as the SDK names it.
pub fn network() -> pigeon_sdk::NetworkId {
    named_network(PUBLIC_NETWORK)
}

/// The id of the network `public` as the lower crates name it, for a record built below the SDK.
pub fn lower_network() -> NetworkId {
    lower_named_network(PUBLIC_NETWORK)
}

/// The id of the network called `name`, for a test with several networks, as the SDK names it.
pub fn named_network(name: &[u8]) -> pigeon_sdk::NetworkId {
    pigeon_sdk::NetworkId::new(name.to_vec()).unwrap()
}

/// The id of the network called `name` as the lower crates name it.
pub fn lower_named_network(name: &[u8]) -> NetworkId {
    NetworkId::new(name.to_vec()).unwrap()
}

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
