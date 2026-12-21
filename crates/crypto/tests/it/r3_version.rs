// SPDX-License-Identifier: AGPL-3.0-only
//! The newest version the decision of rule R3 reached (ADR 0011 section 2.6.5):
//! `SendReadyConfirmation::version` is that version and nothing else of the
//! lists leaves the confirmation. The linking wait takes it as its floor
//! (ADR 0025 section 9.10).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;
use pigeon_crypto::identity_records::fetched::{AskedNodes, FetchedAnswers, FetchedDeviceList};
use pigeon_crypto::mothers::Account;
use pigeon_crypto::session::send_ready::{R3Outcome, SendReadyConfirmation};
use pigeon_directory_charter::DirectoryCharter;

use crate::support::{self, Peer, SEED_V1};

fn confirmed_version(signer: &Account, alice: &Peer, held: &[u8], answers: &[&[u8]]) -> u64 {
    let account = signer.keys().account_id();
    let held_list = VerifiedDeviceList::verify(held, signer.keys(), None).unwrap();
    let state = held_list.reload_state(&held_list).unwrap();
    let fetched = answers
        .iter()
        .map(|bytes| {
            FetchedDeviceList::from_node(account, bytes.to_vec(), &DirectoryCharter::mint())
        })
        .collect();
    let answers = FetchedAnswers::from_node(
        account,
        fetched,
        AskedNodes::Every,
        &DirectoryCharter::mint(),
    )
    .unwrap();
    match SendReadyConfirmation::decide_answers(
        &answers,
        &held_list,
        held,
        &state,
        signer.keys(),
        &alice.peer(),
    )
    .unwrap()
    {
        R3Outcome::Confirmed(confirmation) => confirmation.version(),
        other @ (R3Outcome::AnotherHolder | R3Outcome::NotConfirmed) => {
            panic!("expected a confirmation, got {other:?}")
        }
    }
}

#[test]
fn the_confirmation_names_the_newest_version_the_answers_reached() {
    let signer = Account::of(SEED_V1);
    let alice = Peer::of(SEED_V1, 1);
    let second_device = DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
    let list = |version: u64, with_second: bool| {
        let mut entries = vec![(1, alice.device_key.public_key().unwrap(), false)];
        if with_second {
            entries.push((2, second_device, false));
        }
        signer
            .signer()
            .device_list_for_tests(version, &support::set_of(&entries))
            .unwrap()
    };
    let held = list(1, false);
    let third = list(3, true);
    let second = list(2, true);

    // The held list served again: its own version.
    assert_eq!(confirmed_version(&signer, &alice, &held, &[&held]), 1);
    // The newest of several verified answers, whatever the order asked.
    assert_eq!(
        confirmed_version(&signer, &alice, &held, &[&second, &third]),
        3
    );
    assert_eq!(
        confirmed_version(&signer, &alice, &held, &[&third, &second]),
        3
    );
}
