// SPDX-License-Identifier: AGPL-3.0-only
//! Opening the stores at node start-up (ADR 0014 sections 2.7 and 2.10): the
//! policy comes from the validated flags, and a node whose flags make no
//! policy, or whose file cannot be used, does not start.

use clap::Parser as _;
use libp2p::PeerId;
use pigeon_proto::directory::{DirectoryResponse, ErrorCode, RecordKind};

use super::stores::{DIRECTORY_DB_FILE, DirectoryOpenError, DirectoryStores};
use super::test_support::{Account, Device, Fixture, answer, open_admission, publish};
use crate::config::{Config, IdentityAdmissionError};
use crate::directory::Requester;
use crate::records::gate_tests::support::{Saturated, gate_of};

fn config(data_dir: &std::path::Path, flags: &[&str]) -> Config {
    let mut args = vec!["pigeon-node", "--data-dir", data_dir.to_str().unwrap()];
    args.extend_from_slice(flags);
    Config::try_parse_from(args).unwrap()
}

fn requester() -> Requester {
    Requester {
        source: None,
        at: std::time::Instant::now(),
    }
}

/// The hexadecimal of the bytes of "public": the network the tests serve.
const SERVED_HEX: &str = "7075626c6963";

#[test]
fn the_stores_open_in_the_data_directory_under_a_fixed_name() {
    let data = tempfile::tempdir().unwrap();
    let _stores = DirectoryStores::open_for(&config(data.path(), &[]), &PeerId::random()).unwrap();
    assert!(data.path().join(DIRECTORY_DB_FILE).is_file());
}

#[test]
fn a_node_with_no_admission_flags_takes_no_first_identity() {
    let data = tempfile::tempdir().unwrap();
    let stores = DirectoryStores::open_for(&config(data.path(), &[]), &PeerId::random()).unwrap();
    let doc = Account::alice().doc(1, &["public"]);
    assert_eq!(
        answer(
            &stores.service(),
            &requester(),
            publish(RecordKind::IdentityDoc, doc)
        ),
        Some(DirectoryResponse::error(ErrorCode::RegistrationClosed))
    );
}

#[test]
fn the_admission_flags_are_the_policy_of_the_stores() {
    let data = tempfile::tempdir().unwrap();
    let flags = [
        "--allow-new-identities",
        "--max-identities",
        "1",
        "--served-network",
        SERVED_HEX,
    ];
    let stores =
        DirectoryStores::open_for(&config(data.path(), &flags), &PeerId::random()).unwrap();
    let service = stores.service();
    let first = answer(
        &service,
        &requester(),
        publish(
            RecordKind::IdentityDoc,
            Account::alice().doc(1, &["public"]),
        ),
    );
    assert_eq!(first, Some(DirectoryResponse::PublishRecord { version: 1 }));
    let second = answer(
        &service,
        &requester(),
        publish(RecordKind::IdentityDoc, Account::bob().doc(1, &["public"])),
    );
    assert_eq!(
        second,
        Some(DirectoryResponse::error(ErrorCode::QuotaExceeded))
    );
}

#[test]
fn the_records_survive_a_restart_of_the_stores() {
    let data = tempfile::tempdir().unwrap();
    let flags = [
        "--allow-new-identities",
        "--max-identities",
        "5",
        "--served-network",
        SERVED_HEX,
    ];
    let alice = Account::alice();
    {
        let stores =
            DirectoryStores::open_for(&config(data.path(), &flags), &PeerId::random()).unwrap();
        let _ = answer(
            &stores.service(),
            &requester(),
            publish(RecordKind::IdentityDoc, alice.doc(1, &["public"])),
        );
    }
    let again = DirectoryStores::open_for(&config(data.path(), &flags), &PeerId::random()).unwrap();
    let fetched = answer(
        &again.service(),
        &requester(),
        super::test_support::fetch(RecordKind::IdentityDoc, &alice),
    );
    assert!(matches!(
        fetched,
        Some(DirectoryResponse::FetchRecord { .. })
    ));
}

#[test]
fn a_switch_without_a_quota_stops_the_start_and_creates_no_file() {
    let data = tempfile::tempdir().unwrap();
    let flags = ["--allow-new-identities", "--served-network", SERVED_HEX];
    let error =
        DirectoryStores::open_for(&config(data.path(), &flags), &PeerId::random()).unwrap_err();
    assert!(matches!(
        error,
        DirectoryOpenError::Admission(IdentityAdmissionError::MissingQuota)
    ));
    assert!(!data.path().join(DIRECTORY_DB_FILE).exists());
}

#[test]
fn a_quota_without_the_switch_stops_the_start() {
    let data = tempfile::tempdir().unwrap();
    let error = DirectoryStores::open_for(
        &config(data.path(), &["--max-identities", "5"]),
        &PeerId::random(),
    )
    .unwrap_err();
    assert!(matches!(
        error,
        DirectoryOpenError::Admission(IdentityAdmissionError::QuotaWithoutSwitch)
    ));
}

#[test]
fn prekey_limits_out_of_range_stop_the_start() {
    let data = tempfile::tempdir().unwrap();
    let error = DirectoryStores::open_for(
        &config(data.path(), &["--prekey-requester-burst", "0"]),
        &PeerId::random(),
    )
    .unwrap_err();
    assert!(matches!(error, DirectoryOpenError::Limits(_)));
}

#[test]
fn a_database_file_that_cannot_be_used_stops_the_start() {
    let data = tempfile::tempdir().unwrap();
    // A directory where the file belongs.
    std::fs::create_dir(data.path().join(DIRECTORY_DB_FILE)).unwrap();
    let error =
        DirectoryStores::open_for(&config(data.path(), &[]), &PeerId::random()).unwrap_err();
    assert!(matches!(error, DirectoryOpenError::Store(_)));
}

#[test]
fn the_existence_query_tells_a_stored_identity_from_an_unknown_one() {
    let data = tempfile::tempdir().unwrap();
    let flags = [
        "--allow-new-identities",
        "--max-identities",
        "5",
        "--served-network",
        SERVED_HEX,
    ];
    let stores =
        DirectoryStores::open_for(&config(data.path(), &flags), &PeerId::random()).unwrap();
    let alice = Account::alice();
    let _ = answer(
        &stores.service(),
        &requester(),
        publish(RecordKind::IdentityDoc, alice.doc(1, &["public"])),
    );

    assert!(stores.has_identity_doc(&alice.account_id_bytes()).unwrap());
    assert!(
        !stores
            .has_identity_doc(&Account::bob().account_id_bytes())
            .unwrap()
    );
    assert!(
        stores
            .service()
            .has_identity_doc(&alice.account_id_bytes())
            .unwrap()
    );
}

/// The stores a node opens take one gate between them (spec 4.5): the permits
/// that one verification holds are not there for a publish through any other store.
#[test]
fn every_store_of_a_node_draws_on_the_one_gate() {
    let gate = gate_of(1, 1);
    let node = Fixture::with_gate(open_admission(10), gate.clone());
    let alice = Account::alice();
    node.admit(&alice);
    let saturated = Saturated::of(&gate, 1, 1, alice.keys(), &alice.profile(1, "holder"));

    let dropped = [
        (RecordKind::IdentityDoc, alice.doc(2, &["public"])),
        (RecordKind::DeviceList, alice.list(1, &[&Device::new(1)])),
        (RecordKind::Profile, alice.profile(1, "Alice")),
    ]
    .map(|(kind, record)| node.try_send(publish(kind, record)));

    assert_eq!(dropped, [None, None, None]);
    drop(saturated);
}
