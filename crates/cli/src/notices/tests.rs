// SPDX-License-Identifier: AGPL-3.0-only
//! The text of a notice, and the reporter against notices the core really
//! raised. The text tests build the lines by hand; the reporter tests use the
//! fixture of `tests/notice_support`: a real node, real profiles and
//! signatures.

use pigeon_sdk::OwnDeviceNoticeKind;

use super::{NoticeLine, NoticeReporter, write_change};
use crate::notice_support::{
    PASSWORD, account_with_a_second_device, check_own_list, observe_own_list, open_first_device,
    second_device_fingerprint, second_device_id,
};

const ALL_KINDS: [OwnDeviceNoticeKind; 6] = [
    OwnDeviceNoticeKind::DeviceAdded,
    OwnDeviceNoticeKind::DeviceAddedAndRemoved,
    OwnDeviceNoticeKind::SiblingRemoved,
    OwnDeviceNoticeKind::ThisDeviceRemoved,
    OwnDeviceNoticeKind::ThisDeviceDisplaced,
    OwnDeviceNoticeKind::ObservationFull,
];

const FINGERPRINT: &str = "0123-4567-89AB-CDEF";

fn line(kind: OwnDeviceNoticeKind) -> NoticeLine {
    NoticeLine {
        kind,
        // Every kind but `ObservationFull` names a key.
        device: (kind != OwnDeviceNoticeKind::ObservationFull).then(|| (7, FINGERPRINT.to_owned())),
        removed_count: None,
        list_version: 12,
    }
}

/// The aggregate `DeviceAddedAndRemoved` notice of `count` devices.
fn aggregate(count: u32) -> NoticeLine {
    NoticeLine {
        kind: OwnDeviceNoticeKind::DeviceAddedAndRemoved,
        device: None,
        removed_count: Some(count),
        list_version: 20,
    }
}

fn text_of(change: u64, lines: &[NoticeLine]) -> String {
    let mut out = Vec::new();
    write_change(&mut out, change, lines).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn each_kind_says_what_happened_in_words() {
    let expected = [
        (
            OwnDeviceNoticeKind::DeviceAdded,
            "a device was added to the account",
        ),
        (
            OwnDeviceNoticeKind::DeviceAddedAndRemoved,
            "a device was added and removed while this device did not see it",
        ),
        (
            OwnDeviceNoticeKind::SiblingRemoved,
            "another device of the account was removed",
        ),
        (
            OwnDeviceNoticeKind::ThisDeviceRemoved,
            "this device was removed from the account",
        ),
        (
            OwnDeviceNoticeKind::ThisDeviceDisplaced,
            "another device took this device's place",
        ),
        (
            OwnDeviceNoticeKind::ObservationFull,
            "more changes than can be listed",
        ),
    ];
    for (kind, words) in expected {
        let text = text_of(3, &[line(kind)]);

        assert!(text.contains(words), "{kind:?}: {text}");
    }
}

/// A removal says that a device was removed and what this device does; it does
/// not say that what the removed device sends is refused. A contact that has
/// not learned the list still accepts messages labelled with its key, and
/// messages accepted before the commit stay (ADR 0021 section 2.6 residuals 2
/// and 3; ADR 0011 section 2.6, "What a device id proves", reason 2).
#[test]
fn no_notice_promises_that_every_message_of_a_removed_device_is_refused() {
    let promises = [
        "refus",
        "reject",
        "no longer accepted",
        "every message",
        "all messages",
    ];
    for kind in ALL_KINDS {
        let text = text_of(3, &[line(kind)]).to_lowercase();

        for promise in promises {
            assert!(
                !text.contains(promise),
                "{kind:?} promises {promise:?}: {text}"
            );
        }
    }
}

#[test]
fn every_kind_carries_the_seed_sentence_the_pointer_to_se_01_and_the_answer_command() {
    for kind in ALL_KINDS {
        let text = text_of(3, &[line(kind)]);

        assert!(
            text.contains("If you did not make this change, someone else holds the recovery seed"),
            "{kind:?}: {text}"
        );
        assert!(text.contains("SE-01"), "{kind:?}: {text}");
        assert!(
            text.contains("answer-change --profile <PROFILE> --change 3 --answer <mine|not-mine>"),
            "{kind:?}: {text}"
        );
    }
}

#[test]
fn a_keyed_notice_shows_the_device_id_and_the_whole_fingerprint_and_nothing_else_of_the_key() {
    let text = text_of(3, &[line(OwnDeviceNoticeKind::DeviceAdded)]);

    assert!(
        text.contains("device 7, fingerprint 0123-4567-89AB-CDEF"),
        "{text}"
    );
    assert!(text.contains("list version 12"), "{text}");
}

#[test]
fn the_notice_that_names_no_key_shows_no_device() {
    let text = text_of(3, &[line(OwnDeviceNoticeKind::ObservationFull)]);

    assert!(!text.contains("fingerprint"), "{text}");
}

#[test]
fn the_aggregate_notice_shows_how_many_devices_and_no_device() {
    let text = text_of(5, &[aggregate(2)]);

    assert!(
        text.contains("a device was added and removed while this device did not see it"),
        "{text}"
    );
    assert!(text.contains("    2 devices, list version 20\n"), "{text}");
    assert!(!text.contains("fingerprint"), "{text}");
    assert!(
        text.contains("--change 5 --answer <mine|not-mine>"),
        "{text}"
    );
}

#[test]
fn the_notices_of_one_change_share_one_header_and_one_answer_line() {
    let text = text_of(
        4,
        &[
            line(OwnDeviceNoticeKind::DeviceAdded),
            line(OwnDeviceNoticeKind::ThisDeviceDisplaced),
        ],
    );

    assert_eq!(
        text.matches("own-device notice (change 4)").count(),
        1,
        "{text}"
    );
    assert_eq!(text.matches("answer-change").count(), 1, "{text}");
    assert!(text.contains("a device was added to the account"), "{text}");
    assert!(
        text.contains("another device took this device's place"),
        "{text}"
    );
}

#[test]
fn a_removed_device_is_told_it_sends_nothing_and_what_it_can_do() {
    let text = text_of(3, &[line(OwnDeviceNoticeKind::ThisDeviceRemoved)]);

    assert!(text.contains("sends nothing for the account"), "{text}");
    assert!(text.contains("delete this profile"), "{text}");
    assert!(text.contains("link again"), "{text}");
}

#[test]
fn a_notice_raised_while_the_stream_is_held_is_printed_when_reported() {
    let fixture = account_with_a_second_device();
    let (profile, events) = observe_own_list(&fixture);
    let mut reporter = NoticeReporter::new(events);
    let mut out = Vec::new();

    reporter.report_to(&mut out).unwrap();

    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("a device was added to the account"), "{text}");
    assert!(
        text.contains(&format!(
            "device {}, fingerprint {}",
            second_device_id(&fixture),
            second_device_fingerprint(&fixture)
        )),
        "{text}"
    );
    let mut again = Vec::new();
    reporter.report_to(&mut again).unwrap();
    assert_eq!(again, b"", "a reported event is not printed twice");
    drop(profile);
}

#[test]
fn the_pending_notices_of_a_reopened_profile_are_reported_at_unlock() {
    let fixture = account_with_a_second_device();
    let (profile, events) = observe_own_list(&fixture);
    drop(events);
    drop(profile);
    let reopened = crate::notice_support::reopen(&fixture.first_profile, PASSWORD.as_bytes());
    let mut reporter = NoticeReporter::new(reopened.own_device_events().unwrap().unwrap());
    let mut out = Vec::new();

    reporter.report_to(&mut out).unwrap();

    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("own-device notice (change "), "{text}");
    assert!(text.contains("a device was added to the account"), "{text}");
}

#[test]
fn a_profile_with_nothing_to_report_prints_nothing() {
    let fixture = account_with_a_second_device();
    let profile = crate::notice_support::reopen(&fixture.first_profile, PASSWORD.as_bytes());
    let mut reporter = NoticeReporter::new(profile.own_device_events().unwrap().unwrap());
    let mut out = Vec::new();

    reporter.report_to(&mut out).unwrap();

    assert_eq!(out, b"");
}

#[test]
fn a_notice_raised_while_a_command_runs_is_printed_when_it_ends_even_if_it_failed() {
    let fixture = account_with_a_second_device();
    let (profile, events) = open_first_device(&fixture);
    let mut reporter = NoticeReporter::new(events);
    let mut out = Vec::new();

    let outcome = reporter.around_to(&mut out, |_| {
        check_own_list(&profile, &fixture);
        Err::<(), &str>("the command failed")
    });

    assert_eq!(outcome, Err("the command failed"));
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("a device was added to the account"), "{text}");
}

#[test]
fn nothing_is_printed_by_the_command_around_when_nothing_was_raised() {
    let fixture = account_with_a_second_device();
    let (_profile, events) = open_first_device(&fixture);
    let mut reporter = NoticeReporter::new(events);
    let mut out = Vec::new();

    reporter.around_to(&mut out, |_| ());

    assert_eq!(out, b"");
}

#[test]
fn the_reporter_of_a_profile_is_made_once_and_a_second_ask_says_so() {
    let fixture = account_with_a_second_device();
    let profile = crate::notice_support::reopen(&fixture.first_profile, PASSWORD.as_bytes());

    assert!(crate::profile::notice_reporter(&profile).is_ok());

    assert!(matches!(
        crate::profile::notice_reporter(&profile).err(),
        Some(crate::commands::CommandError::NoticeStreamTaken)
    ));
}
