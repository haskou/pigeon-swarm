// SPDX-License-Identifier: AGPL-3.0-only
//! Intro and mailbox requests fail closed when a store or a lookup fails (ADR
//! 0021 sections 2.7 and 2.12; ADR 0014 section 2.4). The node is wired by the
//! function `main` calls, on real `SQLite` files, with real signed records, real
//! device and mailbox keys and real `XEdDSA` proofs; the failure is made in the
//! file through a second connection (a table dropped, a row planted, a file kept
//! in WAL mode), so the store's own code runs unchanged.
//!
//! What a failure must do:
//! - a failed custodian lookup answers `DENIED` and deletes nothing, and its log
//!   line names no account id;
//! - a failed purge returns an error, so the key change that asked for it is not
//!   accepted and the old holder keeps its queue;
//! - a failed store read or scan returns an error and no blob, and a corrupt
//!   queue key stops the scan before any delete;
//! - a failing store answers exactly `Error(Internal)`, and the encoded answer
//!   equals that of a bare `Internal`: no store text reaches the wire.
//!
//! Each failure has a control of the same construction on a healthy file, so a
//! test cannot pass because the setup was broken.

use crate::{
    common::{
        intro_node::{
            INTRO_BLOB_BYTES, IntroNode, denied, put_request, queue_key_of, read_challenge_request,
            read_request, reserve_request,
        },
        log_watch,
        records::{Account, Device},
    },
    mailbox_confirm::{Mailbox, NOW_MS, node_with},
};

use std::{fmt::Write as _, path::Path};

use libp2p::PeerId;
use pigeon_net::directory::{
    DirectoryRequest, DirectoryResponse, ErrorCode as DirectoryErrorCode, RecordKind,
};
use pigeon_node::{
    directory::DIRECTORY_DB_FILE,
    intro::{
        IntroStore, QueueKind,
        adapters::StoredIntroDevices,
        blob_name::intro_blob_name,
        ports::{IntroDevices as _, IntroPortError},
        wiring::INTRO_DB_FILE,
    },
    store::MailboxStore as _,
};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        ConfirmIntro, ErrorCode, IntroBlobNames, IntroQueueKey, Request, Response,
        intro_confirm_signed_bytes,
    },
};
use rusqlite::{Connection, params};

/// The mailbox database of the node of `IntroNode`.
const MAILBOX_DB_FILE: &str = "mailboxes.db";

/// Drops `table` of the database file `file` of `node`, through a second
/// connection: the node's own connections stay open and meet the damage on
/// their next statement.
fn drop_table(node: &IntroNode, file: &str, table: &str) {
    Connection::open(node.data_dir().join(file))
        .unwrap()
        .execute_batch(&format!("DROP TABLE {table}"))
        .unwrap();
}

/// The honest write of a stranger `client`: ticket, then a blob of `fill`.
/// Returns the blob.
fn stored_blob(node: &IntroNode, client: &PeerId, account: &Account, fill: u8) -> Vec<u8> {
    let Response::ReserveIntro { ticket } = node.handle(client, &reserve_request(account, 1))
    else {
        panic!("no ticket");
    };
    assert_eq!(
        node.handle(client, &put_request(account, 1, ticket, fill)),
        Response::PutIntro
    );
    vec![fill; INTRO_BLOB_BYTES]
}

/// An intro read challenge of the queue of `device`, issued to `reader`.
fn read_challenge(
    node: &IntroNode,
    reader: &PeerId,
    account: &Account,
    device: &Device,
) -> ChallengeNonce {
    match node.handle(reader, &read_challenge_request(account, device)) {
        Response::Challenge { nonce } => nonce,
        other => panic!("no challenge: {other:?}"),
    }
}

/// The `ConfirmIntro` of `blob` that `device` signs for its own queue at
/// `node`, on a fresh challenge issued to `reader`: the real signature over the
/// bytes of `pigeon-proto`.
fn confirm_of(
    node: &IntroNode,
    reader: &PeerId,
    account: &Account,
    device: &Device,
    blob: &[u8],
) -> Request {
    let nonce = read_challenge(node, reader, account, device);
    let names = IntroBlobNames::new(vec![intro_blob_name(blob)]).unwrap();
    let signed = intro_confirm_signed_bytes(
        &node.peer.to_bytes(),
        &queue_key_of(account, device),
        &nonce,
        &names,
    )
    .unwrap();
    Request::ConfirmIntro(ConfirmIntro {
        account_id: account.id(),
        device_id: device.id,
        names,
        auth_proof: device.sign(&signed),
        challenge_nonce: nonce,
    })
}

/// The honest `ReadIntro` of `device` for its own queue, on a fresh challenge.
fn read_of(node: &IntroNode, reader: &PeerId, account: &Account, device: &Device) -> Request {
    let nonce = read_challenge(node, reader, account, device);
    let proof = account.intro_read_proof(device, device.id, &node.peer, &nonce);
    read_request(account, device.id, proof, nonce)
}

/// Whether `haystack` holds `needle` as a run of bytes.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// `response` is exactly `Error(Internal)`, and its encoded bytes are those of a
/// bare `Internal`: they hold no text of the failure.
fn assert_bare_internal(response: &Response) {
    let bare = Response::Error(ErrorCode::Internal);
    assert_eq!(response, &bare);
    let wire = response.encode().unwrap();
    assert_eq!(wire, bare.encode().unwrap());
    for text in [
        &b"no such table"[..],
        b"mailbox store failure",
        b"intro store",
    ] {
        assert!(!contains(&wire, text), "the wire holds {text:?}");
    }
}

/// A node that is the custodian of device 1 of Alice, with `blob` stored in its
/// queue by a stranger.
fn node_with_a_queued_blob(fill: u8) -> (IntroNode, Account, Device, Vec<u8>) {
    let node = IntroNode::new(&[]);
    let (account, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&account, &device);
    let blob = stored_blob(&node, &PeerId::random(), &account, fill);
    (node, account, device, blob)
}

// A failed custodian lookup.

#[test]
fn a_failed_custodian_lookup_answers_denied_deletes_nothing_and_logs_no_account_id() {
    let (node, account, device, first) = node_with_a_queued_blob(0xA1);
    log_watch::plant_bytes("account id", &account.id());
    // Control: on the healthy files the same confirm is accepted and deletes.
    let reader = PeerId::random();
    assert_eq!(
        node.handle(
            &reader,
            &confirm_of(&node, &reader, &account, &device, &first)
        ),
        Response::ConfirmIntro
    );
    assert_eq!(node.intro.slice_bytes(QueueKind::Stranger), 0);

    stored_blob(&node, &PeerId::random(), &account, 0xA2);
    let held = node.intro.slice_bytes(QueueKind::Stranger);
    assert_eq!(held, INTRO_BLOB_BYTES as u64);
    let second = vec![0xA2; INTRO_BLOB_BYTES];
    drop_table(&node, DIRECTORY_DB_FILE, "device_lists");

    let request = confirm_of(&node, &reader, &account, &device, &second);
    let (answer, log) = log_watch::capture_everything(|| node.handle(&reader, &request));

    assert_eq!(answer, denied());
    assert_eq!(node.intro.slice_bytes(QueueKind::Stranger), held);
    assert!(
        log.contains("the intro custodian lookup failed"),
        "the failure was not logged: {log:?}"
    );
    let leaks = log_watch::leaks_in(&log);
    assert!(leaks.is_empty(), "{leaks:?}");
}

#[test]
fn control_the_log_watch_finds_an_account_id_in_a_log_line() {
    let account = Account::alice();
    log_watch::plant_bytes("account id", &account.id());
    let mut line = String::from("the intro custodian lookup failed for ");
    for byte in account.id() {
        write!(line, "{byte:02x}").unwrap();
    }
    let found = log_watch::leaks_in(&line);
    found.first().expect("the watch missed the account id");
}

#[test]
fn a_failed_custodian_lookup_is_the_port_error_with_no_key() {
    let node = IntroNode::new(&[]);
    let (account, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&account, &device);
    let devices = StoredIntroDevices::new(node.directory.bundles());
    assert_eq!(
        devices.custodian_key(&account.id(), 1),
        Ok(Some(device.public_key()))
    );

    drop_table(&node, DIRECTORY_DB_FILE, "device_lists");

    let error = devices.custodian_key(&account.id(), 1).unwrap_err();
    assert_eq!(error, IntroPortError);
    assert_eq!(error.to_string(), "an intro collaborator failed");
}

// A failed purge.

/// The state a key change leaves: the node is the custodian of the first key of
/// device 1, which a second key is about to replace.
fn key_change_request(account: &Account, old: &Device, new: &Device) -> DirectoryRequest {
    DirectoryRequest::PublishRecord {
        kind: RecordKind::DeviceList,
        record: account.list_revoking(2, &[new], &[old]),
    }
}

fn stored_device_list(node: &IntroNode, account: &Account) -> DirectoryResponse {
    node.directory_request(DirectoryRequest::FetchRecord {
        kind: RecordKind::DeviceList,
        account_id: account.id(),
    })
}

#[test]
fn control_a_key_change_is_accepted_when_the_intro_queue_can_be_purged() {
    let (node, account, old, _) = node_with_a_queued_blob(0xB1);
    let new = Device::new(1);
    assert_eq!(
        node.directory_request(key_change_request(&account, &old, &new)),
        DirectoryResponse::PublishRecord { version: 2 }
    );
    assert_eq!(node.intro.slice_bytes(QueueKind::Stranger), 0);
}

#[test]
fn a_purge_that_cannot_delete_the_queue_fails_the_key_change_and_the_old_key_stays() {
    let (node, account, old, _) = node_with_a_queued_blob(0xB2);
    let new = Device::new(1);
    let before = stored_device_list(&node, &account);
    assert!(matches!(before, DirectoryResponse::FetchRecord { .. }));
    drop_table(&node, INTRO_DB_FILE, "intro_blobs");

    let answer = node.directory_request(key_change_request(&account, &old, &new));

    assert_eq!(
        answer,
        DirectoryResponse::error(DirectoryErrorCode::Internal)
    );
    assert_eq!(stored_device_list(&node, &account), before, "list kept");
    // The old key is still the custodian of its device: the node still hands out
    // a ticket for the queue.
    assert!(matches!(
        node.handle(&PeerId::random(), &reserve_request(&account, 1)),
        Response::ReserveIntro { .. }
    ));
}

// The intro store on its own file.

fn blob_rows(path: &Path) -> i64 {
    Connection::open(path)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM intro_blobs", [], |row| row.get(0))
        .unwrap()
}

#[test]
fn a_queue_key_of_31_bytes_fails_the_scan_and_the_expiry_and_deletes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join(INTRO_DB_FILE);
    let store = IntroStore::open(&path).unwrap();
    let queue = IntroQueueKey::new([0x27; 32]);
    store
        .insert(&queue, QueueKind::Stranger, 1, b"a blob")
        .unwrap();
    let plant = Connection::open(&path).unwrap();
    plant
        .execute(
            "INSERT INTO intro_blobs (queue_key, linking, stored_at, blob) VALUES (?1, 0, 1, ?2)",
            params![[0x31_u8; 31].as_slice(), b"another".as_slice()],
        )
        .unwrap();

    let scan = store.usage().unwrap_err();
    let expiry = store.delete_older_than(2).unwrap_err();

    for error in [scan, expiry] {
        assert!(
            error
                .to_string()
                .contains("a stored queue key has the wrong length"),
            "{error}"
        );
    }
    assert_eq!(blob_rows(&path), 2, "the failed expiry deleted nothing");

    // Control: without the planted row both succeed and the expiry deletes.
    plant
        .execute("DELETE FROM intro_blobs WHERE length(queue_key) = 31", [])
        .unwrap();
    assert_eq!(store.usage().unwrap().len(), 1);
    assert_eq!(store.delete_older_than(2).unwrap().len(), 1);
    assert_eq!(blob_rows(&path), 0);
}

#[test]
fn a_dropped_intro_table_fails_the_read_the_scan_and_the_queue_delete_with_no_blob() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join(INTRO_DB_FILE);
    let store = IntroStore::open(&path).unwrap();
    let queue = IntroQueueKey::new([0x28; 32]);
    store
        .insert(&queue, QueueKind::Stranger, 1, b"a blob")
        .unwrap();
    assert_eq!(store.read(&queue, 0, 10, 1 << 20).unwrap().len(), 1);

    Connection::open(&path)
        .unwrap()
        .execute_batch("DROP TABLE intro_blobs")
        .unwrap();

    assert!(store.read(&queue, 0, 10, 1 << 20).is_err());
    assert!(store.usage().is_err());
    assert!(store.delete_queue(&queue).is_err());
}

#[test]
fn an_intro_database_another_handle_keeps_in_wal_mode_fails_the_open_with_the_policy_error() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join(INTRO_DB_FILE);
    drop(IntroStore::open(&path).unwrap());
    // A WAL cannot be left while a second connection has the file open, so the
    // storage policy cannot be applied (after the five second busy timeout).
    let wal_handle = Connection::open(&path).unwrap();
    wal_handle
        .query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))
        .unwrap();
    wal_handle
        .query_row("SELECT COUNT(*) FROM sqlite_master", [], |_| Ok(()))
        .unwrap();

    let error = IntroStore::open(&path).err().expect("the open must fail");

    assert!(error.to_string().contains("storage policy"), "{error}");
    drop(wal_handle);
    // Control: once the WAL handle is closed the file opens.
    assert!(IntroStore::open(&path).is_ok());
}

// A failing store answers exactly `Error(Internal)`.

#[test]
fn a_failing_intro_store_answers_put_intro_with_a_bare_internal() {
    let (node, account, _, _) = node_with_a_queued_blob(0xC1);
    let client = PeerId::random();
    let Response::ReserveIntro { ticket } = node.handle(&client, &reserve_request(&account, 1))
    else {
        panic!("no ticket");
    };
    drop_table(&node, INTRO_DB_FILE, "intro_blobs");

    let answer = node.handle(&client, &put_request(&account, 1, ticket, 0xC2));

    assert_bare_internal(&answer);
}

#[test]
fn a_failing_intro_store_answers_read_intro_with_a_bare_internal_and_no_blob() {
    let (node, account, device, _) = node_with_a_queued_blob(0xC3);
    let reader = PeerId::random();
    // Control: the healthy store answers the same request with the blob.
    let healthy = node.handle(&reader, &read_of(&node, &reader, &account, &device));
    assert!(matches!(&healthy, Response::ReadIntro { blobs, .. } if blobs.len() == 1));
    drop_table(&node, INTRO_DB_FILE, "intro_blobs");

    let answer = node.handle(&reader, &read_of(&node, &reader, &account, &device));

    assert_bare_internal(&answer);
}

#[test]
fn a_failing_intro_store_answers_confirm_intro_with_a_bare_internal() {
    let (node, account, device, blob) = node_with_a_queued_blob(0xC4);
    let reader = PeerId::random();
    let request = confirm_of(&node, &reader, &account, &device, &blob);
    drop_table(&node, INTRO_DB_FILE, "intro_blobs");

    let answer = node.handle(&reader, &request);

    assert_bare_internal(&answer);
}

#[test]
fn a_failing_blob_table_answers_put_with_a_bare_internal() {
    let mailbox = Mailbox::new();
    let (node, client) = node_with(&mailbox);
    assert_eq!(
        node.handle(&client, &mailbox.put(b"one", NOW_MS)),
        Response::Put
    );
    drop_table(&node, MAILBOX_DB_FILE, "blobs");

    let answer = node.handle(&client, &mailbox.put(b"two", NOW_MS));

    assert_bare_internal(&answer);
}

#[test]
fn a_failing_registry_answers_put_with_a_bare_internal() {
    let mailbox = Mailbox::new();
    let (node, client) = node_with(&mailbox);
    drop_table(&node, MAILBOX_DB_FILE, "mailbox_registrations");

    let answer = node.handle(&client, &mailbox.put(b"one", NOW_MS));

    assert_bare_internal(&answer);
}

#[test]
fn a_failing_confirm_state_answers_confirm_mailbox_with_a_bare_internal_and_keeps_the_blob() {
    let mailbox = Mailbox::new();
    let (node, client) = node_with(&mailbox);
    for blob in [&b"one"[..], b"two"] {
        assert_eq!(
            node.handle(&client, &mailbox.put(blob, NOW_MS)),
            Response::Put
        );
    }
    // Control: on the healthy file a confirm of the first blob deletes it.
    assert_eq!(
        node.handle(&client, &mailbox.confirm(NOW_MS, &[b"one"])),
        Response::ConfirmMailbox
    );
    drop_table(&node, MAILBOX_DB_FILE, "mailbox_confirmed");

    let answer = node.handle(&client, &mailbox.confirm(NOW_MS, &[b"two"]));

    assert_bare_internal(&answer);
    assert_eq!(node.store.blob_count(&mailbox.id()).unwrap(), 1);
}

#[test]
fn a_failing_registry_answers_confirm_mailbox_with_a_bare_internal() {
    let mailbox = Mailbox::new();
    let (node, client) = node_with(&mailbox);
    drop_table(&node, MAILBOX_DB_FILE, "mailbox_registrations");

    let answer = node.handle(&client, &mailbox.confirm(NOW_MS, &[b"one"]));

    assert_bare_internal(&answer);
}
