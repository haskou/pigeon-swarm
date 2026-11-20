// SPDX-License-Identifier: AGPL-3.0-only
//! HO2 of holder SL-HOLD-1266: `answer-change --answer not-mine` over a real
//! profile, a real node and a real notice names the command that revokes the
//! device the notice names, and changes nothing at the node: the answer revokes
//! nothing and reads no password beyond the one that opened the profile.

use pigeon_sdk::{DeviceFingerprint, NoticeAnswer};

use super::*;
use crate::{
    args::AnswerChangeArgs,
    commands::identity::answer_change_to,
    notice_support::{account_with_a_second_device, observe_own_list, second_device_id},
};

fn answer_args(
    fixture: &crate::notice_support::Fixture,
    change: u64,
    answer: NoticeAnswer,
) -> AnswerChangeArgs {
    AnswerChangeArgs {
        profile: ProfileArgs {
            profile: fixture.first_profile.clone(),
            password_file: None,
        },
        change,
        answer,
    }
}

/// A `DeviceAdded` notice answered `not-mine` prints the `revoke-device` line for
/// the added device, with its id and full fingerprint, after the answer lines;
/// `mine` prints none of it. Kills: a hand-off that revokes, one decided by the
/// id text, a line printed for `mine`, a fingerprint that is not the key's.
#[test]
fn a_not_mine_answer_to_a_device_added_names_the_command_that_revokes_it() {
    let fixture = account_with_a_second_device();
    let (profile, _events) = observe_own_list(&fixture);
    let pending = profile.pending_own_device_notices().unwrap();
    let change = pending.first().expect("a pending notice").change_id().get();
    let second = second_device_id(&fixture);
    let second_key = {
        let reopened = crate::notice_support::reopen(
            &fixture.second_profile,
            crate::notice_support::PASSWORD.as_bytes(),
        );
        reopened.device().auth_key().public_key().unwrap()
    };
    let fingerprint = DeviceFingerprint::of(&second_key).to_string();

    let mut out = Vec::new();
    answer_change_to(
        &answer_args(&fixture, change, NoticeAnswer::NotMine),
        &profile,
        &mut out,
    )
    .unwrap();

    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains(&format!("change {change} answered: not-mine")),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "To revoke device {second} (fingerprint {fingerprint}): pigeon-cli revoke-device \
             --profile <PROFILE> --node <NODE> --device {second}; check that fingerprint on its \
             question."
        )),
        "{text}"
    );
    // Nothing was revoked: the same device is still active in the rows.
    let rows = profile.own_device_rows().unwrap();
    assert!(
        rows.iter()
            .all(|row| row.state() == pigeon_sdk::OwnDeviceState::Active),
        "the answer revokes nothing"
    );
}

/// `mine` prints no hand-off line.
#[test]
fn a_mine_answer_prints_no_hand_off() {
    let fixture = account_with_a_second_device();
    let (profile, _events) = observe_own_list(&fixture);
    let change = profile
        .pending_own_device_notices()
        .unwrap()
        .first()
        .expect("a pending notice")
        .change_id()
        .get();

    let mut out = Vec::new();
    answer_change_to(
        &answer_args(&fixture, change, NoticeAnswer::Mine),
        &profile,
        &mut out,
    )
    .unwrap();

    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains("revoke-device"), "{text}");
}
