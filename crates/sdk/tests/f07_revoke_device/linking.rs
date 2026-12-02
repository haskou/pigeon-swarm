// SPDX-License-Identifier: AGPL-3.0-only
//! The linking of a new device to the existing device of A, the F06 path
//! (`f06_link_device.rs`) with the real `NewDeviceLinking`, the real
//! `MemoryDrafter` and the real nodes: the invitation, the code as scanned, the
//! account number shown on both screens and confirmed, the provisioning (the
//! seed, the records, the grants and the correspondents), the reply, `DeviceList`
//! v+1, the activation of the profile and the publication of its bundle and
//! one-time prekeys.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]
#![allow(
    clippy::large_futures,
    reason = "the linking futures hold a libp2p connection and the sessions; the test awaits them once, on its own stack"
)]

use std::{path::Path, sync::Arc, time::Duration};

use pigeon_crypto::clock::timeout;
use pigeon_crypto::write_grant::WriteGrant;
use pigeon_platform::timer::TokioTimer;
use pigeon_platform::{
    clock::{ManualClock, SystemClock},
    monotonic::ManualMonotonicClock,
};
use pigeon_sdk::{
    InboxOutcome, Libp2pConnector, MailboxVault as _,
    libp2p_node::{ClassU, Libp2pNode},
    linking::{
        CarriedGrant, GrantSender, NewDeviceLinking, NodeAddresses, OwnDevice, ReplyEvent,
        ReplyOutcome, StepFour, WaitEnd, Watch,
    },
    new_device_draft::{MemoryDrafter, ProfileEnvironment, publish_new_device_keys},
    port::OwnMailboxNode as _,
};
use pigeon_store::own_mailboxes::OwnMailbox;

use super::world::{
    ACCOUNT_NODE, BUNDLE_NODE, Member, PREKEYS, directory_of, lower_network, network,
    replicate_records,
};

/// How long the new device waits for the listing.
const WAIT: Duration = Duration::from_secs(120);

/// Links a new device with the password `password` to `existing`, through the
/// nodes `addresses`, and leaves its profile at `path`; nothing of the device is
/// kept open.
pub async fn link_device(
    existing: &Member,
    addresses: &[String],
    path: &Path,
    password: &'static str,
    clock: &ManualClock,
) {
    let drafter = MemoryDrafter::new(
        password,
        ProfileEnvironment::system()
            .with_kdf_cost(pigeon_crypto::kdf::cost::test_cost::policy())
            .with_wall_clock(clock.wall_clock()),
    )
    .unwrap();
    let mut linking = NewDeviceLinking::publish(
        Libp2pConnector,
        &addresses[BUNDLE_NODE..=BUNDLE_NODE],
        Arc::new(SystemClock),
        Arc::new(ManualMonotonicClock::stopped()),
    )
    .await
    .expect("the invitation is published");
    let code_text = linking.code().unwrap().to_text();
    let mailbox = scan_and_provision(existing, &mut linking, &code_text).await;
    linking.confirm_account_number().unwrap();
    let nodes = NodeAddresses {
        own_node: addresses[ACCOUNT_NODE].clone(),
        reply_node: addresses[ACCOUNT_NODE].clone(),
        directory_nodes: addresses.to_vec(),
    };
    assert_eq!(
        linking
            .send_reply(&Libp2pConnector, &drafter, &nodes)
            .await
            .unwrap(),
        ReplyOutcome::Sent
    );
    existing_lists_the_new_device(existing, &mailbox, addresses).await;
    activate_and_publish(&mut linking, &drafter, addresses, path).await;
}

/// Steps 2 and 3: the existing device reads the code as scanned, confirms the
/// number it shows and provisions the seed, the records and the grant of its own
/// mailbox through the node's intro queue. Returns that mailbox, where the
/// reply of the new device goes.
async fn scan_and_provision(
    existing: &Member,
    linking: &mut NewDeviceLinking<Libp2pConnector>,
    code_text: &str,
) -> OwnMailbox {
    let mailbox = existing
        .profile
        .load(&network())
        .unwrap()
        .expect("a mailbox");
    let existing_key = existing.profile.device_public_key().unwrap();
    let carried = CarriedGrant::new(
        GrantSender::of_device(&existing.account_id, &existing_key),
        WriteGrant::new(
            lower_network(),
            mailbox.mailbox_id(),
            mailbox.write_key(),
            mailbox.registration_version(),
        ),
    );
    // The grant of the own mailbox, and the grants the existing device holds of
    // its siblings (the earlier linked devices of the account).
    let mut carried_grants = vec![carried];
    carried_grants.extend(existing.profile.received_grants().unwrap());
    let existing_linking = existing.profile.linking().clone();
    let offer = existing_linking
        .lock()
        .await
        .offer(&Libp2pConnector, code_text)
        .await
        .expect("E1 to E7");
    let confirmed = offer.confirm_displayed_match();
    let records = existing
        .profile
        .published_records(&existing.account_id)
        .unwrap()
        .unwrap();
    let (identity_doc, device_list) = records.records_to_hand_out().unwrap();
    existing_linking
        .lock()
        .await
        .send(
            confirmed,
            existing
                .profile
                .authorize(existing.password.as_bytes())
                .unwrap(),
            &existing.profile,
            &OwnDevice {
                account: &existing.handle,
                device_key: existing.profile.device_for_test().auth_key(),
                identity_doc,
                device_list,
                verified_device_list: records.device_list(),
            },
            carried_grants,
        )
        .await
        .expect("E9");
    assert_eq!(linking.poll().await, Ok(Watch::Accepted));
    mailbox
}

/// Step 4: the existing device reads the reply through its profile inbox (the
/// linking handler first), confirms the account number and lists the new device:
/// `DeviceList` v+1 is signed and published, and the grants of the new device are
/// stored. The records are copied to the other nodes.
async fn existing_lists_the_new_device(
    existing: &Member,
    mailbox: &OwnMailbox,
    addresses: &[String],
) {
    let blobs = Libp2pNode::<ClassU>::connect(&addresses[ACCOUNT_NODE])
        .await
        .unwrap()
        .fetch(mailbox.mailbox_key())
        .await
        .unwrap();
    // The replies of earlier linkings stay in the mailbox: the one of this
    // linking is the newest.
    let reply = blobs.last().expect("the reply of the new device");
    let mut inbox = existing.profile.inbox(Arc::new(SystemClock));
    let outcome = inbox.open_or_link(&existing.handle, reply).await.unwrap();
    assert!(matches!(outcome, InboxOutcome::Linking(ReplyEvent::Held)));
    let existing_linking = existing.profile.linking().clone();
    existing_linking
        .lock()
        .await
        .pending()
        .expect("a linking is pending")
        .confirm_account_number();
    let records = existing
        .profile
        .published_records(&existing.account_id)
        .unwrap()
        .unwrap();
    let (identity_doc, _) = records.records_to_hand_out().unwrap();
    let mut directory = directory_of(&addresses[BUNDLE_NODE]).await;
    existing_linking
        .lock()
        .await
        .apply_reply(StepFour {
            directory: &mut directory,
            profile: &existing.profile,
            account: &existing.handle,
            identity_doc: records.identity_doc(),
            identity_doc_bytes: identity_doc,
            held_device_list: records.kept_list(),
        })
        .await
        .expect("A6 to A9")
        .expect("a held, confirmed reply");
    replicate_records(existing, &addresses[BUNDLE_NODE], &addresses[1..]).await;
}

/// Step 5: the new device sees the listing, activates its profile at `path` and
/// publishes its bundle and one-time prekeys on the bundle node.
async fn activate_and_publish(
    linking: &mut NewDeviceLinking<Libp2pConnector>,
    drafter: &MemoryDrafter,
    addresses: &[String],
    path: &Path,
) {
    let WaitEnd::Linked(linked) = timeout(&TokioTimer, WAIT, linking.wait(&Libp2pConnector))
        .await
        .expect("the wait ends")
        .unwrap()
    else {
        panic!("the verified listing lists the device");
    };
    let profile =
        tokio::task::block_in_place(|| drafter.activate(&linked, path)).expect("activation");
    publish_new_device_keys(
        &linked,
        &profile,
        &Libp2pConnector,
        &addresses[BUNDLE_NODE],
        PREKEYS,
        &SystemClock,
    )
    .await
    .expect("the bundle and the one-time prekeys are published");
}
