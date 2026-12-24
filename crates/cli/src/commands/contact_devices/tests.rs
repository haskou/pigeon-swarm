// SPDX-License-Identifier: AGPL-3.0-only
//! `contact-devices` over a profile that holds no contact and over one that holds a contact whose
//! signed lists added and removed devices, and the words of a line. A removal that a node served
//! is tested through the real binary (`tests/notices/device_commands/other_node.rs`).

use pigeon_crypto::{device::DeviceId, identity_records::device_list::DeviceSet, mothers};
use pigeon_sdk::{ContactDeviceChangeKind, Profile, error::SdkError};

use super::{
    CommandError, GOT_IT_ADDED, GOT_IT_REMOVED, UNREADABLE_WARNING, contact_devices, line,
    lines_or_warning, unseen_lines,
};
use crate::{
    args::{AccountIdBytes, ContactDevicesArgs, ProfileArgs, SeenChange},
    notice_support,
};

#[test]
fn an_account_the_profile_holds_no_contact_of_is_refused_and_nothing_is_printed() {
    let (directory, profile) = notice_support::unpublished_profile();
    let seen = SeenChange {
        kind: ContactDeviceChangeKind::Removed,
        count: 1,
    };
    for got_it in [None, Some(seen)] {
        let args = ContactDevicesArgs {
            profile: ProfileArgs {
                profile: directory.path().join("offline.db"),
                password_file: None,
            },
            account: AccountIdBytes([0xa1; 32]),
            got_it,
        };
        let mut output = Vec::new();

        let result = contact_devices(&args, &profile, &mut output);

        assert!(
            matches!(result, Err(CommandError::NoContactOfAccount)),
            "{result:?}"
        );
        assert_eq!(output, b"");
    }
}

#[test]
fn changes_that_cannot_be_read_give_a_warning_and_never_silence() {
    let account = notice_support::sdk_account_of(&mothers::account_keys_b().unwrap());

    let failed = lines_or_warning(&account, Err(SdkError::NodeAddressMalformed));
    let none = lines_or_warning(&account, Ok(Vec::new()));

    assert_eq!(failed, [UNREADABLE_WARNING]);
    assert_eq!(none, [""; 0]);
}

#[test]
fn a_line_names_the_account_the_number_and_the_command_that_ends_it() {
    assert_eq!(
        line("a1a1", GOT_IT_REMOVED, 1),
        "contact-device notice: account a1a1: 1 device removed. To mark it as seen: pigeon-cli \
         contact-devices --profile <PROFILE> --account a1a1 --got-it removed --count 1"
    );
    assert!(line("a1a1", GOT_IT_REMOVED, 3).contains(": 3 devices removed. "));
    let added = line("a1a1", GOT_IT_ADDED, 2);
    assert!(added.contains(": 2 devices added. "), "{added}");
    assert!(added.ends_with("--got-it added --count 2"), "{added}");
}

/// Runs `contact-devices` for the account `account` of `profile`: its result and what it printed.
fn run(
    profile: &Profile,
    account: [u8; 32],
    got_it: Option<SeenChange>,
) -> (Result<(), CommandError>, String) {
    let args = ContactDevicesArgs {
        profile: ProfileArgs {
            profile: "offline.db".into(),
            password_file: None,
        },
        account: AccountIdBytes(account),
        got_it,
    };
    let mut output = Vec::new();
    let result = contact_devices(&args, profile, &mut output);
    (result, String::from_utf8(output).unwrap())
}

/// Teaches `profile` two signed lists of the account of `contact`: the first with two devices,
/// the second with the second of them removed and two more added.
fn learn_two_added_and_one_removed(profile: &Profile, contact: &mothers::Account) {
    let id = |value| DeviceId::new(value).unwrap();
    let removed = mothers::device_auth_public_key();
    let mut devices = DeviceSet::new();
    devices
        .add(id(1), mothers::device_auth_public_key())
        .unwrap();
    devices.add(id(2), removed).unwrap();
    let account = notice_support::sdk_account_of(contact.keys());
    let doc = contact.doc(1, &["public"]);
    profile
        .accept_contact(&account, &doc, &contact.device_list(1, &devices))
        .unwrap();
    devices.revoke(&removed).unwrap();
    for value in [3, 4] {
        devices
            .add(id(value), mothers::device_auth_public_key())
            .unwrap();
    }
    profile
        .accept_contact(&account, &doc, &contact.device_list(2, &devices))
        .unwrap();
}

#[test]
fn the_added_devices_are_printed_as_a_line_and_only_their_own_number_ends_it() {
    let (_directory, profile) = notice_support::unpublished_profile();
    let contact = mothers::Account::of(mothers::provisioning_b());
    learn_two_added_and_one_removed(&profile, &contact);
    let account = contact.account_id_bytes();
    let hex = pigeon_sdk::lowercase_hex(&account);
    let removed_line = line(&hex, GOT_IT_REMOVED, 1);
    let added_line = line(&hex, GOT_IT_ADDED, 2);
    let added = |count| {
        Some(SeenChange {
            kind: ContactDeviceChangeKind::Added,
            count,
        })
    };

    let (shown, printed) = run(&profile, account, None);
    assert!(shown.is_ok(), "{shown:?}");
    assert_eq!(printed, format!("{removed_line}\n{added_line}\n"));
    assert_eq!(
        unseen_lines(&profile, &notice_support::sdk_account_of(contact.keys())),
        [removed_line.clone(), added_line],
        "the lines of a received message"
    );

    let (other, printed) = run(&profile, account, added(1));
    assert!(
        matches!(
            other,
            Err(CommandError::OtherContactDeviceCount { stored: 2 })
        ),
        "{other:?}"
    );
    assert_eq!(printed, "");

    let (seen, printed) = run(&profile, account, added(2));
    assert!(seen.is_ok(), "{seen:?}");
    assert_eq!(printed, "seen: 2 devices added\n");

    let (again, _) = run(&profile, account, added(2));
    assert!(
        matches!(again, Err(CommandError::NoContactDeviceChange)),
        "{again:?}"
    );
    let (_, left) = run(&profile, account, None);
    assert_eq!(left, format!("{removed_line}\n"), "the other line stays");
}
