// SPDX-License-Identifier: AGPL-3.0-only
//! The schedule and the decision of the retention at the profile. The rows it prunes, with real
//! contacts and copies, are in `sessions/first_message/tests/sessions/retention.rs`.

use std::time::Duration;

use pigeon_core::{
    account::Account,
    history::retention::RetentionSetting,
    outbox::{MessageId, attempt::Attempt, state::Trigger},
    registration::network_ids,
};
use pigeon_crypto::{
    account::AccountId, device::DeviceId, device_auth::DeviceAuthKey,
    identity_records::device_list::RemoteDevice, mothers, registration_id::RegistrationId,
    session::record::SessionRecordAddress,
};
use pigeon_platform::clock::{ManualClock, SystemClock};
use pigeon_store::{
    error::StoreError,
    outbox::{QueuedCopy, Route, SealedBlob, reseal_in},
};

use super::{HistoryPrune, MOST_QUIET_CONVERSATIONS, needs_run_now};
use crate::{
    closing::{Closing, tests::already_requested},
    profile::{Profile, environment::ProfileEnvironment},
    test_profile_net::Peer,
    test_support::{seed, signing},
};

fn setting(rows: u32) -> RetentionSetting {
    RetentionSetting::new(rows).unwrap()
}

fn profile_in(folder: &tempfile::TempDir) -> Profile {
    Profile::open_or_create_in(
        &folder.path().join("profile.db"),
        b"retention test password",
        mothers::provisioning_a(),
        &ProfileEnvironment::for_open(),
    )
    .unwrap()
}

#[test]
fn turning_retention_on_or_lowering_the_count_runs_the_prune_and_nothing_else_does() {
    let (low, high) = (setting(100), setting(500));
    assert!(needs_run_now(None, Some(high)), "turned on");
    assert!(needs_run_now(Some(high), Some(low)), "lowered");
    assert!(!needs_run_now(Some(low), Some(high)), "raised");
    assert!(!needs_run_now(Some(low), Some(low)), "the same");
    assert!(!needs_run_now(Some(high), None), "turned off");
    assert!(!needs_run_now(None, None), "off stays off");
}

#[test]
fn a_run_with_no_contact_and_a_run_with_retention_off_change_nothing_and_do_not_fail() {
    let folder = tempfile::tempdir().unwrap();
    let profile = profile_in(&folder);
    let account = *mothers::account_keys_b().unwrap().account_id();
    for number in 0..150 {
        assert_eq!(
            profile.record_sent_text(&account, format!("m{number}").as_bytes()),
            None
        );
    }

    profile.prune_history_when_due();
    profile.set_history_retention(Some(setting(100))).unwrap();
    profile.prune_history_when_due();

    // A sent row is its 26 header bytes and its text, with the pointer of its row (1 024 of
    // overhead, 43 fixed bytes and one entry of 17) in the value bytes.
    let value_bytes: u64 = (0..150)
        .map(|n| 26 + format!("m{n}").len() as u64 + 1_024 + 43 + 17)
        .sum();
    assert_eq!(
        profile
            .history_usage(&account)
            .unwrap()
            .conversation_charged(),
        150 * 1_024 + value_bytes,
        "a conversation of no stored contact is not walked: every row is still there"
    );
}

#[test]
fn the_retention_setting_is_off_by_default_and_is_read_back_as_set_and_as_cleared() {
    let folder = tempfile::tempdir().unwrap();
    let profile = profile_in(&folder);
    assert_eq!(profile.history_retention(), Ok(None), "off by default");

    assert_eq!(profile.set_history_retention(Some(setting(250))), Ok(()));
    assert_eq!(profile.history_retention(), Ok(Some(setting(250))));
    assert_eq!(profile.set_history_retention(Some(setting(100))), Ok(()));
    assert_eq!(
        profile.history_retention(),
        Ok(Some(setting(100))),
        "replaced"
    );
    assert_eq!(profile.set_history_retention(None), Ok(()));
    assert_eq!(profile.history_retention(), Ok(None), "cleared");
}

/// Stores the contact B in `profile` with `count` texts sent to it.
fn contact_with_texts(profile: &Profile, count: usize) -> AccountId {
    let contact = Account::for_device(
        seed::from_provisioning(mothers::provisioning_b()).unwrap(),
        DeviceId::new(1).unwrap(),
        RegistrationId::generate(),
    );
    let records = signing::first_records(
        &contact,
        &DeviceAuthKey::generate_for_tests().unwrap(),
        network_ids(&[b"public".to_vec()]).unwrap(),
        &SystemClock,
    )
    .unwrap();
    let account = contact.account_id().unwrap();
    profile
        .accept_contact_crypto(&account, &records.identity_doc, &records.device_list)
        .unwrap();
    for number in 0..count {
        let refused = profile.record_sent_text(&account, format!("m{number}").as_bytes());
        assert_eq!(refused, None);
    }
    account
}

#[test]
fn a_close_ends_the_prune_the_setting_stays_and_the_next_open_does_the_rest() {
    let folder = tempfile::tempdir().unwrap();
    let profile = profile_in(&folder);
    let account = contact_with_texts(&profile, 150);
    let rows = |profile: &Profile| {
        let usage = pigeon_store::history::usage(&profile.database, &account).unwrap();
        usage.conversation.rows()
    };

    assert_eq!(
        profile.write_history_retention(Some(setting(100))),
        Ok(true)
    );
    profile.run_history_prune(&already_requested());

    assert_eq!(rows(&profile), 150, "no chunk after the request to close");
    drop(profile);
    let reopened = profile_in(&folder);
    assert_eq!(reopened.history_retention(), Ok(Some(setting(100))));
    reopened.prune_history_until(&already_requested());
    assert_eq!(rows(&reopened), 150);
    drop(reopened);
    let reopened = profile_in(&folder);
    reopened.prune_history_until(&Closing::never());
    assert_eq!(rows(&reopened), 100);
}

/// Every part that the rows of a test can need, and more.
const MOST_PARTS: usize = 20;

/// How many parts `prune` needs to its end.
fn parts_to_the_end(prune: &mut HistoryPrune<&'static str>, profile: &Profile) -> usize {
    (1..=MOST_PARTS)
        .find(|_| {
            prune.next_part(profile);
            !prune.is_open()
        })
        .expect("the run has an end")
}

#[test]
fn a_part_is_one_chunk_and_the_last_one_gives_the_callers_that_waited() {
    let folder = tempfile::tempdir().unwrap();
    let profile = profile_in(&folder);
    let account = contact_with_texts(&profile, 350);
    let rows = || {
        let usage = pigeon_store::history::usage(&profile.database, &account).unwrap();
        usage.conversation.rows()
    };
    let mut prune = HistoryPrune::none();
    assert_eq!(prune.wait("no run"), Some("no run"));
    profile.write_history_retention(Some(setting(100))).unwrap();
    prune.begin(&profile);
    assert_eq!(rows(), 350, "the run is open and did no part");
    assert_eq!(prune.wait("first"), None);
    assert_eq!(prune.wait("second"), None);

    let mut left = Vec::new();
    for _ in 0..3 {
        assert_eq!(prune.next_part(&profile), Vec::<&str>::new());
        left.push(rows());
    }

    assert_eq!(left, [250, 150, 100]);
    assert!(prune.is_open(), "the chunk that deletes nothing is left");
    assert_eq!(prune.next_part(&profile), ["first", "second"]);
    assert!(!prune.is_open());
    assert_eq!(rows(), 100);
}

#[test]
fn a_run_with_retention_off_ends_at_its_next_part_whatever_contacts_are_left() {
    let folder = tempfile::tempdir().unwrap();
    let profile = profile_in(&folder);
    contact_with_texts(&profile, 250);
    let mut prune = HistoryPrune::<&'static str>::none();
    profile.write_history_retention(Some(setting(100))).unwrap();
    prune.begin(&profile);
    profile.write_history_retention(None).unwrap();

    assert_eq!(parts_to_the_end(&mut prune, &profile), 1);
    prune.begin(&profile);
    assert!(!prune.is_open(), "retention is off: no run opens");
}

/// The clock of the test moves a day on while a run is open, so another one is due and noted.
#[test]
fn a_run_that_is_due_is_noted_for_the_handle_once_and_never_starts_an_open_run_again() {
    let folder = tempfile::tempdir().unwrap();
    let clock = ManualClock::at_unix_secs(1_800_000_000);
    let profile = Profile::open_or_create_in(
        &folder.path().join("profile.db"),
        b"retention test password",
        mothers::provisioning_a(),
        &ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock()),
    )
    .unwrap();
    contact_with_texts(&profile, 250);
    profile.write_history_retention(Some(setting(100))).unwrap();
    profile.notes_due_prunes();
    let mut prune = HistoryPrune::<&'static str>::none();
    prune.begin_noted(&profile);
    assert!(!prune.is_open(), "nothing was noted");

    profile.prune_history_when_due();
    assert_eq!(profile.history_prune_time_for_a_test(), None, "only noted");
    prune.begin_noted(&profile);

    assert!(prune.is_open());
    let began = profile.history_prune_time_for_a_test();
    assert_eq!(began, Some(1_800_000_000));
    prune.next_part(&profile);
    clock.advance(Duration::from_hours(24));
    profile.prune_history_when_due();
    prune.begin_noted(&profile);
    assert_eq!(profile.history_prune_time_for_a_test(), began);
    assert_eq!(parts_to_the_end(&mut prune, &profile), 2);
    prune.begin_noted(&profile);
    assert!(!prune.is_open(), "the note is taken once");
    profile.prune_history_when_due();
    prune.begin_noted(&profile);
    assert!(prune.is_open(), "the day is over");
}

/// `count` contacts with no text, in the order in which a run walks them.
fn quiet_contacts(profile: &Profile, count: usize) -> Vec<AccountId> {
    let mut contacts: Vec<_> = (0..count)
        .map(|number| {
            let mut seed = [b'z'; 64];
            seed[0] = b'a' + u8::try_from(number / 26).unwrap();
            seed[1] = b'a' + u8::try_from(number % 26).unwrap();
            let peer = Peer::new(&seed);
            let account = peer.account_id();
            let (doc, list) = (
                peer.identity_doc(),
                peer.device_list(1, &peer.first_devices()),
            );
            profile
                .add_contact_from_answers(&account, &[(doc.as_slice(), list.as_slice())])
                .unwrap();
            account
        })
        .collect();
    contacts.sort_unstable_by_key(|account| *account.as_bytes());
    contacts
}

#[test]
fn a_part_passes_the_conversations_with_nothing_to_delete_and_deletes_in_the_next_one() {
    let folder = tempfile::tempdir().unwrap();
    let profile = profile_in(&folder);
    let last = quiet_contacts(&profile, 4)[3];
    for number in 0..250 {
        let refused = profile.record_sent_text(&last, format!("m{number}").as_bytes());
        assert_eq!(refused, None);
    }
    profile.write_history_retention(Some(setting(100))).unwrap();
    let mut prune = HistoryPrune::<&'static str>::none();
    prune.begin(&profile);

    let after_each_part = [(); 3].map(|()| {
        prune.next_part(&profile);
        let usage = pigeon_store::history::usage(&profile.database, &last).unwrap();
        (usage.conversation.rows(), prune.is_open())
    });

    assert_eq!(after_each_part, [(150, true), (100, true), (100, false)]);
}

#[test]
fn a_part_passes_a_bounded_number_of_conversations_with_nothing_to_delete() {
    for (contacts, parts) in [
        (MOST_QUIET_CONVERSATIONS, 1),
        (MOST_QUIET_CONVERSATIONS + 1, 2),
    ] {
        let folder = tempfile::tempdir().unwrap();
        let profile = profile_in(&folder);
        quiet_contacts(&profile, contacts);
        profile.write_history_retention(Some(setting(100))).unwrap();
        let mut prune = HistoryPrune::<&'static str>::none();
        prune.begin(&profile);

        assert_eq!(parts_to_the_end(&mut prune, &profile), parts, "{contacts}");
    }
}

impl Profile {
    /// Queues `count` copies for `device` that were sealed again and are past their age limit, each
    /// of `bytes`: a run of the prune reads the value of each and none holds a text.
    pub(crate) fn plant_copies_past_sending_for_tests(
        &self,
        device: &RemoteDevice,
        count: u8,
        bytes: usize,
    ) {
        let address = SessionRecordAddress::of(device).unwrap();
        let settings = self.outbox_settings();
        let queued_at = self.stamp_seconds() - 8 * 24 * 60 * 60;
        let blob = vec![7; bytes];
        for number in 0..count {
            let mut id = [0xA5; 16];
            id[0] = number;
            id[1..9].copy_from_slice(&device.account_id().as_bytes()[..8]);
            let id = MessageId::from_bytes(id);
            self.plant_queued_copy_for_tests(device, id, queued_at);
            self.end_queued_copy(device, &id, Trigger::NodeAccepted)
                .unwrap();
            let copy = QueuedCopy::new(
                id,
                queued_at,
                Route::Mailbox { network: vec![1] },
                Attempt::Reseal { history_index: 1 },
                SealedBlob::for_tests(&blob),
            )
            .unwrap();
            self.transact_with::<_, StoreError>(|transaction| {
                reseal_in(transaction, &settings, &address, &copy)
            })
            .unwrap();
        }
    }
}
