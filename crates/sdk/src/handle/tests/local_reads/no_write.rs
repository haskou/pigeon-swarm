// SPDX-License-Identifier: AGPL-3.0-only
//! No read changes the files of the profile, neither on a clean profile nor on one whose rows do
//! not read back: a call that repairs what it finds is a command. Every variant of the set is
//! called through the handle.

use std::{collections::BTreeSet, mem::discriminant, path::Path, pin::Pin};

use pigeon_core::outbox::MessageId as CoreMessageId;
use pigeon_crypto::mothers;

use super::{
    super::{
        contact_list::{added, added_as, home_with},
        fixture::{Home, network, roles, start, within},
        message_requests::{FIRST_SEEN, requested},
        net::Script,
    },
    bob_id,
};
use crate::{
    Profile,
    handle::{
        ContactListPageSize, ConversationListPageSize, Handle, HandleError, HistoryPageSize,
        MessageRequestPageSize, PreviewLength, TypedSeed,
        command::Reply,
        local_read::LocalRead,
        trust_calls::ClaimedAccount,
        wire::{Slot, Wire},
    },
    messenger::{HistoryRowId, MessageId},
    text_display::lowercase_hex,
};

/// How many variants the set has: a new one is added to [`every_read`] too.
const VARIANTS: usize = 28;

/// The copy that waits for its node in every home of this module.
const COPY: [u8; 16] = [3; 16];

/// A reply whose caller is gone: these values only name the call to make.
fn nobody<T: Wire>() -> Reply<T> {
    Reply::channel().0
}

fn every_read() -> Vec<LocalRead> {
    let account = || Slot::new(bob_id());
    vec![
        LocalRead::TargetOfContact {
            account: account(),
            roles: Slot::new(roles()),
            reply: nobody(),
        },
        LocalRead::OwnProfile { reply: nobody() },
        LocalRead::StoredNode { reply: nobody() },
        LocalRead::OwnDevices { reply: nobody() },
        LocalRead::OwnDeviceNotices { reply: nobody() },
        LocalRead::ContactDeviceChanges {
            account: account(),
            reply: nobody(),
        },
        LocalRead::ContactProfile {
            account: account(),
            reply: nobody(),
        },
        LocalRead::ContactLocalName {
            account: account(),
            reply: nobody(),
        },
        LocalRead::ContactRow {
            account: account(),
            reply: nobody(),
        },
        LocalRead::ContactList {
            cursor: Slot::new(None),
            size: Slot::new(ContactListPageSize::default()),
            reply: nobody(),
        },
        LocalRead::ContactNames { reply: nobody() },
        LocalRead::Conversations {
            cursor: Slot::new(None),
            size: Slot::new(ConversationListPageSize::default()),
            preview: Slot::new(PreviewLength::default()),
            reply: nobody(),
        },
        LocalRead::MessageRequests {
            cursor: Slot::new(None),
            size: Slot::new(MessageRequestPageSize::new(10).unwrap()),
            reply: nobody(),
        },
        LocalRead::MessageRequestTexts {
            account: account(),
            reply: nobody(),
        },
        LocalRead::RefusesStrangers { reply: nobody() },
        LocalRead::HeldAccountOfClaim {
            claim: Slot::new(ClaimedAccount::new(bob_id().as_bytes())),
            reply: nobody(),
        },
        LocalRead::ContactTrust {
            peer: account(),
            reply: nobody(),
        },
        LocalRead::ContactSafetyNumber {
            peer: account(),
            reply: nobody(),
        },
        LocalRead::CheckPaperSeed {
            typed: Slot::new(TypedSeed::new("not the seed").unwrap()),
            reply: nobody(),
        },
        LocalRead::HistoryPage {
            account: account(),
            cursor: Slot::new(None),
            size: Slot::new(HistoryPageSize::default()),
            reply: nobody(),
        },
        LocalRead::HistoryUsage {
            account: account(),
            reply: nobody(),
        },
        LocalRead::HistoryRetention { reply: nobody() },
        LocalRead::OutboxState {
            id: Slot::new(MessageId::from_bytes(COPY)),
            reply: nobody(),
        },
        LocalRead::OutboxStates {
            ids: Slot::new(vec![MessageId::from_bytes(COPY)]),
            reply: nobody(),
        },
        LocalRead::DeliveryOfRows {
            ids: Slot::new(vec![HistoryRowId::from_core(
                pigeon_core::history::row_id::RowId::from_bytes(COPY),
            )]),
            reply: nobody(),
        },
        LocalRead::UnsentTexts {
            account: account(),
            reply: nobody(),
        },
        LocalRead::AccountsWithUnsent { reply: nobody() },
        LocalRead::UsernameStatus {
            network: Slot::new(network(b"public")),
            reply: nobody(),
        },
    ]
}

/// The name of a call of the handle, and its run with the value of the answer left out.
macro_rules! call_of {
    ($handle:ident.$call:ident($($argument:expr),*)) => {
        (
            stringify!($call),
            Box::pin(async move { $handle.$call($($argument),*).await.map(drop) }),
        )
    };
}

type Run<'handle> = Pin<Box<dyn Future<Output = Result<(), HandleError>> + 'handle>>;

/// The public call that asks for `read`.
fn call(handle: &Handle, read: LocalRead) -> (&'static str, Run<'_>) {
    match read {
        LocalRead::TargetOfContact { account, roles, .. } => {
            call_of!(handle.target_of_contact(&account.into_inner(), &roles.into_inner()))
        }
        LocalRead::OwnProfile { .. } => call_of!(handle.own_profile()),
        LocalRead::StoredNode { .. } => call_of!(handle.stored_node()),
        LocalRead::OwnDevices { .. } => call_of!(handle.own_devices()),
        LocalRead::OwnDeviceNotices { .. } => call_of!(handle.own_device_notices()),
        LocalRead::ContactNames { .. } => call_of!(handle.contact_names()),
        LocalRead::RefusesStrangers { .. } => call_of!(handle.refuses_strangers()),
        LocalRead::HistoryRetention { .. } => call_of!(handle.history_retention()),
        LocalRead::AccountsWithUnsent { .. } => call_of!(handle.accounts_with_unsent()),
        LocalRead::ContactDeviceChanges { account, .. } => {
            call_of!(handle.contact_device_changes(account.into_inner()))
        }
        LocalRead::ContactProfile { account, .. } => {
            call_of!(handle.contact_profile(&account.into_inner()))
        }
        LocalRead::ContactLocalName { account, .. } => {
            call_of!(handle.contact_local_name(&account.into_inner()))
        }
        LocalRead::ContactRow { account, .. } => {
            call_of!(handle.contact_row(&account.into_inner()))
        }
        LocalRead::MessageRequestTexts { account, .. } => {
            call_of!(handle.message_request_texts(&account.into_inner()))
        }
        LocalRead::HistoryUsage { account, .. } => {
            call_of!(handle.history_usage(&account.into_inner()))
        }
        LocalRead::UnsentTexts { account, .. } => {
            call_of!(handle.unsent_texts(&account.into_inner()))
        }
        LocalRead::ContactList { cursor, size, .. } => {
            call_of!(handle.contact_list(cursor.into_inner(), size.into_inner()))
        }
        LocalRead::Conversations {
            cursor,
            size,
            preview,
            ..
        } => call_of!(handle.conversations(
            cursor.into_inner(),
            size.into_inner(),
            preview.into_inner()
        )),
        LocalRead::MessageRequests { cursor, size, .. } => {
            call_of!(handle.message_requests(cursor.into_inner(), size.into_inner()))
        }
        LocalRead::HeldAccountOfClaim { .. } => {
            call_of!(handle.held_account_of_claim(bob_id().as_bytes()))
        }
        LocalRead::ContactTrust { peer, .. } => call_of!(handle.contact_trust(&peer.into_inner())),
        LocalRead::ContactSafetyNumber { peer, .. } => {
            call_of!(handle.contact_safety_number(&peer.into_inner()))
        }
        LocalRead::CheckPaperSeed { typed, .. } => {
            call_of!(handle.check_paper_seed(typed.into_inner()))
        }
        LocalRead::HistoryPage {
            account,
            cursor,
            size,
            ..
        } => call_of!(handle.history_page(
            &account.into_inner(),
            cursor.into_inner(),
            size.into_inner()
        )),
        LocalRead::OutboxState { id, .. } => call_of!(handle.outbox_state(id.into_inner())),
        LocalRead::OutboxStates { ids, .. } => call_of!(handle.outbox_states(ids.into_inner())),
        LocalRead::DeliveryOfRows { ids, .. } => {
            call_of!(handle.delivery_of_rows(ids.into_inner()))
        }
        LocalRead::UsernameStatus { network, .. } => {
            call_of!(handle.username_status(&network.into_inner()))
        }
    }
}

/// Bob and Carol as contacts, a message request, and a copy for Bob that waits for its node.
fn plant_what_the_reads_show(profile: &Profile) {
    let bob = added_as(profile, mothers::provisioning_b(), "Bob");
    added(profile, mothers::provisioning_c());
    requested(profile, mothers::provisioning_d(), FIRST_SEEN);
    let contact = profile.contact_crypto(&bob.account_id()).unwrap().unwrap();
    let now = profile.outbox_now().unwrap();
    let copy = CoreMessageId::from_bytes(COPY);
    profile.plant_queued_copy_for_tests(&contact.active_holders()[0], copy, now);
}

/// As [`plant_what_the_reads_show`], with one row of each kind that does not read back.
fn plant_damaged_rows(profile: &Profile) {
    plant_what_the_reads_show(profile);
    let [carol, asking] = [mothers::provisioning_c(), mothers::provisioning_d()]
        .map(|seed| crate::test_profile_net::Peer::new(seed).account_id());
    profile.damage_contact_record_for_tests(&carol);
    profile.damage_request_head_for_a_test(&asking);
    profile.damage_stranger_setting_for_a_test();
    let bob = lowercase_hex(bob_id().as_bytes());
    for name in [
        "outbox.q.v1.no-address".to_owned(),
        "outbox.u.v1.no-account".to_owned(),
        format!("history.v1.n.{bob}"),
    ] {
        profile.plant_table_row(&name, b"\xFF damaged");
    }
}

/// The name and the bytes of every file beside the profile, the key file with them.
fn files_of(home: &Home) -> BTreeSet<(String, Vec<u8>)> {
    let folder = home.path();
    let folder: &Path = folder.parent().unwrap();
    std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            (name, std::fs::read(entry.path()).unwrap())
        })
        .collect()
}

/// The names of the files that `before` and `after` do not hold with the same bytes.
fn changed(
    before: &BTreeSet<(String, Vec<u8>)>,
    after: &BTreeSet<(String, Vec<u8>)>,
) -> BTreeSet<String> {
    let differ = before.symmetric_difference(after);
    differ.map(|(name, _)| name.clone()).collect()
}

/// A handle over `home` whose owner thread did what it does once after an open.
async fn settled(home: &Home) -> Handle {
    let handle = start(home, &Script::new()).await;
    handle.rotation_status().await.unwrap();
    handle
}

#[test]
fn the_table_of_the_reads_holds_every_variant_once() {
    let reads = every_read();
    let kinds: std::collections::HashSet<_> = reads.iter().map(discriminant).collect();

    assert_eq!((reads.len(), kinds.len()), (VARIANTS, VARIANTS));
}

#[tokio::test]
async fn no_read_changes_a_byte_of_the_files_of_a_clean_or_a_damaged_profile() {
    for plant in [plant_what_the_reads_show, plant_damaged_rows] {
        Box::pin(within(async {
            let home = home_with(plant);
            let handle = settled(&home).await;
            let before = files_of(&home);

            for read in every_read().into_iter().chain(every_read()) {
                let (name, run) = call(&handle, read);
                let answer = run.await;

                assert!(
                    !matches!(answer, Err(HandleError::Busy | HandleError::Closed)),
                    "{name} ran"
                );
                let changed = changed(&before, &files_of(&home));
                assert!(changed.is_empty(), "{name} changed {changed:?}");
            }
        }))
        .await;
    }
}

/// The control: the call that repairs the queue is a command, and it does change the file.
#[tokio::test]
async fn the_call_that_repairs_the_damaged_queue_changes_the_files() {
    within(async {
        let home = home_with(plant_damaged_rows);
        let handle = settled(&home).await;
        let before = files_of(&home);

        let _ = handle
            .contacts_to_send(None, ContactListPageSize::default())
            .await;

        assert!(!changed(&before, &files_of(&home)).is_empty());
    })
    .await;
}
