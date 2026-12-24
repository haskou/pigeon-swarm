// SPDX-License-Identifier: AGPL-3.0-only
//! `contact-devices` over a profile that holds no contact, and the words of a line. A line of a
//! real removal, shown, refused for another number and ended, is tested through the real binary
//! over two nodes (`tests/notices/device_commands/other_node.rs`).

use pigeon_crypto::mothers;
use pigeon_sdk::{ContactDeviceChangeKind, error::SdkError};

use super::{CommandError, UNREADABLE_WARNING, contact_devices, lines_or_warning, removed_line};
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
        removed_line("a1a1", 1),
        "contact-device notice: account a1a1: 1 device removed. To mark it as seen: pigeon-cli \
         contact-devices --profile <PROFILE> --account a1a1 --got-it removed --count 1"
    );
    assert!(removed_line("a1a1", 3).contains(": 3 devices removed. "));
}
