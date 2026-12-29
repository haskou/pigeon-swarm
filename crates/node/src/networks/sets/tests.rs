// SPDX-License-Identifier: AGPL-3.0-only
//! What an account proof opens (ADR 0039 section 2.2): the set of a network, for one
//! request of a member, and the list of his networks. Every step is counted: a refused
//! request is looked up in memory and reads no file.
//! And what a sweep of the intro queues closes when it finds a damaged file (ADR 0038
//! section 2.5).

use pigeon_proto::{
    directory::{ErrorCode, RecordKind},
    mailbox_v1::{ChallengeRequest, FetchLinkingBundle, ReserveIntro},
};

use super::*;
use crate::{
    directory::test_support::{Account, Device, Fixture, answer, fetch},
    intro::wiring::INTRO_DB_FILE,
    networks::{
        Settled,
        test_support::{ABSENT, ONE, Scene, TWO, id, proof, unreadable},
    },
    records::{
        identity_doc::{IdentityDocStore as _, SqliteIdentityDocStore},
        members::test_support::counted,
        verification_gate::roomy_gate_for_tests,
    },
};

/// The private networks of the node: each is looked up for each proof.
const PRIVATE: usize = 2;

fn list(networks: &[&str]) -> DirectoryResponse {
    DirectoryResponse::ProveAccess {
        networks: networks.iter().map(|name| id(name)).collect(),
        incomplete: false,
    }
}

/// Stores a blob, expired long ago, in the queue `queue_key` of `network`. Returns the connection.
fn expired_blob(scene: &Scene, network: &str, queue_key: &[u8]) -> rusqlite::Connection {
    let file = scene.set_folder(network).join(INTRO_DB_FILE);
    let intro = rusqlite::Connection::open(file).unwrap();
    intro
        .execute(
            "INSERT INTO intro_blobs (queue_key, linking, stored_at, blob) VALUES (?1, 0, 1, x'00')",
            [queue_key],
        )
        .unwrap();
    intro
}

/// What a routed request came to, and the floor of its answer.
fn settled(routed: Routed<DirectoryService>, request: DirectoryRequest) -> Answered {
    match routed.settle() {
        Settled::Answers(service, floor) => {
            let said = answer(&service, &Fixture::requester(1), request);
            Answered::Said(said.unwrap(), floor)
        }
        Settled::Unread(floor) => Answered::Unread(floor),
    }
}

#[derive(Debug, PartialEq)]
enum Answered {
    Said(DirectoryResponse, Option<Floor>),
    Unread(Floor),
}

fn refused() -> Answered {
    let unknown = DirectoryResponse::error(ErrorCode::NotFound);
    Answered::Said(unknown, Some(Floor::Always))
}

#[test]
fn a_proof_is_answered_with_the_networks_that_it_opens() {
    let scene = Scene::new();
    let (alice, bob) = (Account::alice(), Account::bob());
    let (hers, his) = (Device::new(1), Device::new(1));
    scene.bring_in(ONE, &alice, &hers);
    scene.bring_in(TWO, &alice, &hers);
    scene.bring_in(ONE, &bob, &his);
    let networks = scene.open();
    let (one, absent) = (id(ONE), id(ABSENT));
    for (account, device, opened, expected) in [
        (&alice, &hers, None, list(&[ONE, "public", TWO])),
        (&bob, &his, None, list(&[ONE, "public"])),
        (&alice, &hers, Some(&one), list(&[ONE])),
        (&alice, &hers, Some(&absent), list(&[])),
        (&bob, &hers, None, list(&["public"])),
    ] {
        let (proof, device) = proof(account, device);
        let answer = networks.proof_answer(opened, &proof, Some(&device));
        assert_eq!(answer, expected, "{opened:?}");
    }
}

#[test]
fn every_refused_proof_does_the_same_look_ups_and_reads_no_file() {
    let scene = Scene::new();
    let (alice, bob) = (Account::alice(), Account::bob());
    let (hers, his) = (Device::new(1), Device::new(1));
    scene.bring_in(ONE, &alice, &hers);
    let networks = scene.open();
    let (member, member_device) = proof(&alice, &hers);
    let (stranger, stranger_device) = proof(&bob, &his);
    // His own key under the account id of the member: only the signature is good.
    let (claims_her, claims_her_device) = proof(&alice, &his);
    let one = id(ONE);
    for opened in [None, Some(&one)] {
        let nothing = opened.map_or_else(|| list(&["public"]), |_| list(&[]));
        for (name, proof, device) in [
            ("a failed proof of a member", &member, None),
            ("a failed proof of nobody", &stranger, None),
            ("an unknown account", &stranger, Some(&stranger_device)),
            ("a key of nobody", &claims_her, Some(&claims_her_device)),
        ] {
            let work = counted(|| networks.proof_answer(opened, proof, device));
            assert_eq!(work, (nothing.clone(), PRIVATE, 0), "{name}, {opened:?}");
        }
    }
    let (_, look_ups, reads) =
        counted(|| networks.proof_answer(None, &member, Some(&member_device)));
    assert_eq!((look_ups, reads), (PRIVATE, 1), "a member");
    let (_, look_ups, reads) =
        counted(|| networks.proof_answer(Some(&id(TWO)), &member, Some(&member_device)));
    assert_eq!((look_ups, reads), (PRIVATE, 0), "a network not asked for");
}

#[test]
fn a_network_that_cannot_be_read_is_left_out_and_only_a_member_hears_of_it() {
    let scene = Scene::new();
    let (alice, bob) = (Account::alice(), Account::bob());
    let (hers, his) = (Device::new(1), Device::new(1));
    scene.bring_in(ONE, &alice, &hers);
    scene.bring_in(TWO, &alice, &hers);
    let networks = scene.open();
    unreadable(&scene.raw(ONE));
    let incomplete = |names: &[&str]| DirectoryResponse::ProveAccess {
        networks: names.iter().map(|name| id(name)).collect(),
        incomplete: true,
    };
    let (member, device) = proof(&alice, &hers);
    for (opened, expected) in [
        (None, incomplete(&["public", TWO])),
        (Some(id(ONE)), incomplete(&[])),
        (Some(id(TWO)), list(&[TWO])),
        (Some(id(ABSENT)), list(&[])),
    ] {
        let answer = networks.proof_answer(opened.as_ref(), &member, Some(&device));
        assert_eq!(answer, expected, "{opened:?}");
    }
    let (claims_her, claims_her_device) = proof(&alice, &his);
    let (stranger, stranger_device) = proof(&bob, &his);
    for (proof, device) in [
        (&member, None),
        (&claims_her, Some(&claims_her_device)),
        (&stranger, Some(&stranger_device)),
    ] {
        assert_eq!(
            networks.proof_answer(None, proof, device),
            list(&["public"])
        );
        for opened in [id(ONE), id(ABSENT)] {
            assert_eq!(
                networks.proof_answer(Some(&opened), proof, device),
                list(&[])
            );
        }
    }
}

#[test]
fn a_network_that_a_damage_closed_is_answered_as_one_that_is_not_there() {
    let scene = Scene::new();
    let (alice, hers) = (Account::alice(), Device::new(1));
    scene.bring_in(ONE, &alice, &hers);
    let networks = scene.open();
    scene
        .raw(ONE)
        .execute("UPDATE identity_docs SET record = x'00'", [])
        .unwrap();
    let (proof, device) = proof(&alice, &hers);
    let first = networks.proof_answer(None, &proof, Some(&device));
    assert!(matches!(
        first,
        DirectoryResponse::ProveAccess {
            incomplete: true,
            ..
        }
    ));
    let second = counted(|| networks.proof_answer(None, &proof, Some(&device)));
    assert_eq!(second, (list(&["public"]), PRIVATE, 0));
    let request = fetch(RecordKind::IdentityDoc, &alice);
    let routed = networks.directory(&id(ONE), Some(&device), &request);
    assert!(routed.candidate().is_none());
}

#[test]
fn a_request_of_a_member_is_answered_by_his_network_and_every_other_by_the_empty_set() {
    let scene = Scene::new();
    let (alice, bob) = (Account::alice(), Account::bob());
    let (hers, his) = (Device::new(1), Device::new(1));
    scene.bring_in(ONE, &alice, &hers);
    let networks = scene.open();
    let member = proof(&alice, &hers).1;
    let ask = |network: &str, device: Option<&ProvenDevice>| {
        counted(|| {
            let request = fetch(RecordKind::IdentityDoc, &alice);
            let routed = networks.directory(&id(network), device, &request);
            settled(routed, request)
        })
    };
    let stored = "SELECT record FROM identity_docs";
    let record = scene.raw(ONE).query_row(stored, [], |row| row.get(0));
    let record = record.unwrap();
    let served = Answered::Said(DirectoryResponse::FetchRecord { record }, None);
    assert_eq!(ask(ONE, Some(&member)), (served, 1, 1));
    assert_eq!(ask(TWO, Some(&member)), (refused(), 1, 0), "not his");
    assert_eq!(ask(ABSENT, Some(&member)), (refused(), 0, 0));
    assert_eq!(ask(ONE, None), (refused(), 0, 0), "no proof");
    for stranger in [proof(&bob, &his).1, proof(&alice, &his).1] {
        assert_eq!(ask(ONE, Some(&stranger)), (refused(), 1, 0), "a stranger");
    }

    unreadable(&scene.raw(ONE));
    let unread = Answered::Unread(Floor::Always);
    assert_eq!(ask(ONE, Some(&member)), (unread, 1, 1));
    let stranger = proof(&alice, &his).1;
    assert_eq!(ask(ONE, Some(&stranger)), (refused(), 1, 0));
}

#[test]
fn a_member_that_the_memory_still_has_and_the_file_does_not_is_refused() {
    let scene = Scene::new();
    let (alice, hers) = (Account::alice(), Device::new(1));
    scene.bring_in(ONE, &alice, &hers);
    let networks = scene.open();
    let member = proof(&alice, &hers).1;
    // Another program takes his document away; the node hears nothing of it.
    let other = SqliteIdentityDocStore::open(&scene.file(ONE), roomy_gate_for_tests()).unwrap();
    assert!(other.remove_account(&alice.account_id_bytes()).unwrap());
    let request = fetch(RecordKind::IdentityDoc, &alice);
    let routed = networks.directory(&id(ONE), Some(&member), &request);
    assert!(routed.candidate().is_some());
    assert_eq!(settled(routed, request), refused());
    let (proof, device) = proof(&alice, &hers);
    let answer = networks.proof_answer(None, &proof, Some(&device));
    assert_eq!(answer, list(&["public"]));
}

#[test]
fn the_proof_opens_only_the_requests_that_need_a_member() {
    let scene = Scene::new();
    let (alice, hers) = (Account::alice(), Device::new(1));
    scene.bring_in(ONE, &alice, &hers);
    let networks = scene.open();
    let member = proof(&alice, &hers).1;
    let one = id(ONE);
    for (request, opened) in [
        (
            Request::ReserveIntro(ReserveIntro {
                account_id: alice.account_id_bytes(),
                device_id: 1,
            }),
            true,
        ),
        (
            Request::FetchLinkingBundle(FetchLinkingBundle {
                account_id: alice.account_id_bytes(),
            }),
            false,
        ),
        (
            Request::Challenge(ChallengeRequest::NetworkAccess(alice.account_id_bytes())),
            false,
        ),
    ] {
        let routed = networks.mailbox(&one, Some(&member), &request);
        assert_eq!(routed.candidate().is_some(), opened, "{request:?}");
    }
    for (kind, opened) in [(NotifyKind::Intro, true), (NotifyKind::Mailbox, false)] {
        let routed = networks.notify(&one, Some(&member), kind).unwrap();
        assert_eq!(routed.candidate().is_some(), opened, "{kind:?}");
    }
}

#[tokio::test]
async fn a_sweep_that_finds_a_damaged_intro_file_closes_its_network_and_no_other() {
    const EVERY: Duration = Duration::from_millis(10);
    let scene = Scene::new();
    let networks = scene.open();
    expired_blob(&scene, ONE, &[7; 2]);
    let sound = expired_blob(&scene, TWO, &[7; 32]);
    let is_swept = || {
        let count = "SELECT count(*) FROM intro_blobs";
        let left: i64 = sound.query_row(count, [], |row| row.get(0)).unwrap();
        left == 0
    };

    let sweeps = tokio::spawn(networks.expiry_sweeps(EVERY));
    let both_swept = async {
        while networks.served(&id(ONE)).is_some() || !is_swept() {
            tokio::time::sleep(EVERY).await;
        }
    };
    let waited = tokio::time::timeout(Duration::from_secs(20), both_swept).await;
    sweeps.abort();

    assert!(
        waited.is_ok(),
        "the damaged one is open, or the sound one not swept"
    );
    assert!(networks.served(&id(TWO)).is_some(), "the sound one closed");
}
