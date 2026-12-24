// SPDX-License-Identifier: AGPL-3.0-only
//! The schedule and the decision of the retention at the profile. The rows it prunes, with real
//! contacts and copies, are in `sessions/first_message/tests/sessions/retention.rs`.

use pigeon_core::{
    account::Account, history::retention::RetentionSetting, registration::network_ids,
};
use pigeon_crypto::{
    account::AccountId, device::DeviceId, device_auth::DeviceAuthKey, mothers,
    registration_id::RegistrationId,
};
use pigeon_platform::clock::SystemClock;

use super::needs_run_now;
use crate::{
    closing::{Closing, tests::already_requested},
    profile::{Profile, environment::ProfileEnvironment},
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

    profile
        .write_history_retention(Some(setting(100)), &already_requested())
        .unwrap();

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
