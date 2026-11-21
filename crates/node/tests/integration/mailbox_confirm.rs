// SPDX-License-Identifier: AGPL-3.0-only
//! `ConfirmMailbox` through the service `main` builds
//! (`pigeon_node::mailbox_v1::wiring::build`), on real `SQLite` files (ADR 0021
//! section 2.8, audit A02): the reader's confirm deletes the blob, a `Put` of
//! it is then answered as applied and stores nothing, and the floor and the
//! confirmed set survive a restart. A replayed confirm commits nothing, which a
//! second connection to the database sees (`PRAGMA data_version`).
//!
//! Real keys and signatures only: the mailbox key `MK` signs the registration
//! and the confirm, the write key signs the `Put`s.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use common::{intro_node::IntroNode, mailbox_owner::fresh_write_key};
use std::time::Duration;

use libp2p::PeerId;
use pigeon_crypto::{
    mailbox_confirm_proof::{MailboxConfirmProof, confirm_digest},
    mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration,
    mailbox_write_key::MailboxWriteKey,
    mailbox_write_proof::{BlobDigest, MailboxWriteProof},
};
use pigeon_node::store::MailboxStore as _;
use pigeon_proto::{
    mailbox_id::MailboxId,
    mailbox_v1::{
        ConfirmMailbox, ErrorCode, MailboxBlobDigests, Put, RegistrationRecord, Request, Response,
        WriteProof,
    },
};
use rusqlite::Connection;

/// The node's clock in the fixture of `IntroNode`, in milliseconds.
pub const NOW_MS: u64 = 1_800_000_000_000;
/// Twice the default replay window of 300 s: how far the floor trails a
/// confirm's time.
const TWO_WINDOWS_MS: u64 = 600_000;
/// One hour, in milliseconds.
const HOUR_MS: u64 = 3_600_000;

/// The reader and owner of one mailbox: its mailbox key and its write key.
pub struct Mailbox {
    key: MailboxKey,
    write_key: MailboxWriteKey,
}

impl Mailbox {
    pub fn new() -> Self {
        Self {
            key: MailboxKey::generate_for_tests().unwrap(),
            write_key: fresh_write_key(),
        }
    }

    pub fn id(&self) -> MailboxId {
        self.key.public_key().unwrap().mailbox_id()
    }

    pub fn register(&self) -> Request {
        let record =
            MailboxRegistration::sign(&self.key, 1, &self.write_key.public_key().unwrap()).unwrap();
        Request::Register(RegistrationRecord {
            mailbox_public_key: record.mailbox_public_key().serialize(),
            version: record.version(),
            write_public_key: record.write_public_key().serialize(),
            signature: *record.signature().as_bytes(),
        })
    }

    pub fn put(&self, blob: &[u8], timestamp_ms: u64) -> Request {
        let proof =
            MailboxWriteProof::sign(&self.write_key, &self.id(), timestamp_ms, blob).unwrap();
        Request::Put(Put {
            mailbox_id: self.id(),
            blob: blob.to_vec(),
            replica: false,
            proof: WriteProof {
                timestamp_ms,
                signature: *proof.signature().as_bytes(),
            },
        })
    }

    pub fn confirm(&self, confirm_ts_ms: u64, blobs: &[&[u8]]) -> Request {
        let mut digests: Vec<_> = blobs
            .iter()
            .map(|blob| confirm_digest(&BlobDigest::of(blob)))
            .collect();
        digests.sort_unstable();
        let digests = MailboxBlobDigests::new(digests).unwrap();
        let signature = *MailboxConfirmProof::sign(&self.key, confirm_ts_ms, &digests)
            .unwrap()
            .as_bytes();
        Request::ConfirmMailbox(ConfirmMailbox {
            mailbox_id: self.id(),
            confirm_ts_ms,
            digests,
            signature,
        })
    }
}

/// A node that admits new mailboxes, with `mailbox` registered on it.
pub fn node_with(mailbox: &Mailbox) -> (IntroNode, PeerId) {
    let node = IntroNode::new(&["--allow-new-mailboxes", "--max-mailboxes", "2"]);
    let client = PeerId::random();
    assert_eq!(
        node.handle(&client, &mailbox.register()),
        Response::Register
    );
    (node, client)
}

/// The `PRAGMA data_version` of the mailbox database of `node`, read on
/// `witness`, a second connection: it moves when another connection commits.
fn data_version(witness: &Connection) -> i64 {
    witness
        .query_row("PRAGMA data_version", [], |row| row.get(0))
        .unwrap()
}

#[test]
fn production_wiring_deletes_a_confirmed_blob() {
    let mailbox = Mailbox::new();
    let (node, client) = node_with(&mailbox);
    assert_eq!(
        node.handle(&client, &mailbox.put(b"one", NOW_MS)),
        Response::Put
    );
    assert_eq!(
        node.handle(&client, &mailbox.put(b"two", NOW_MS)),
        Response::Put
    );

    assert_eq!(
        node.handle(&client, &mailbox.confirm(NOW_MS, &[b"one"])),
        Response::ConfirmMailbox
    );

    assert_eq!(node.store.blob_count(&mailbox.id()).unwrap(), 1);
    // The confirmed blob is answered as applied and not stored again.
    assert_eq!(
        node.handle(&client, &mailbox.put(b"one", NOW_MS)),
        Response::Put
    );
    assert_eq!(node.store.blob_count(&mailbox.id()).unwrap(), 1);
    // Another key's confirm is refused and deletes nothing.
    let stranger = Mailbox {
        key: MailboxKey::generate_for_tests().unwrap(),
        write_key: fresh_write_key(),
    };
    let forged = retargeted(stranger.confirm(NOW_MS, &[b"two"]), mailbox.id());
    assert_eq!(
        node.handle(&client, &forged),
        Response::Error(ErrorCode::Denied)
    );
    assert_eq!(node.store.blob_count(&mailbox.id()).unwrap(), 1);
}

#[test]
fn the_floor_and_the_set_survive_a_restart_of_the_production_node() {
    let mailbox = Mailbox::new();
    let (node, client) = node_with(&mailbox);
    assert_eq!(
        node.handle(&client, &mailbox.put(b"one", NOW_MS)),
        Response::Put
    );
    // The confirm is made an hour later, so its floor is ahead of the clock the
    // restarted node starts with: only a floor read from the file refuses the
    // fresh write below.
    node.clock.advance(Duration::from_hours(1));
    let confirm_ts = NOW_MS + HOUR_MS;
    assert_eq!(
        node.handle(&client, &mailbox.confirm(confirm_ts, &[b"one"])),
        Response::ConfirmMailbox
    );

    let node = IntroNode::in_dir(
        node.into_data_dir(),
        &["--allow-new-mailboxes", "--max-mailboxes", "2"],
    );

    // The set: answered as applied, nothing stored.
    assert_eq!(
        node.handle(&client, &mailbox.put(b"one", NOW_MS)),
        Response::Put
    );
    assert_eq!(node.store.blob_count(&mailbox.id()).unwrap(), 0);
    // The floor, `confirm_ts - 2 W`, is past the restarted node's clock.
    assert!(NOW_MS < confirm_ts - TWO_WINDOWS_MS);
    assert_eq!(
        node.handle(&client, &mailbox.put(b"fresh", NOW_MS)),
        Response::Error(ErrorCode::Denied)
    );
    assert_eq!(node.store.blob_count(&mailbox.id()).unwrap(), 0);
}

#[test]
fn a_replayed_confirm_commits_nothing_on_the_production_node() {
    let mailbox = Mailbox::new();
    let (node, client) = node_with(&mailbox);
    assert_eq!(
        node.handle(&client, &mailbox.put(b"one", NOW_MS)),
        Response::Put
    );
    let confirm = mailbox.confirm(NOW_MS, &[b"one"]);
    assert_eq!(node.handle(&client, &confirm), Response::ConfirmMailbox);
    let witness = Connection::open(node.data_dir().join("mailboxes.db")).unwrap();
    let before = data_version(&witness);

    for _ in 0..10 {
        assert_eq!(node.handle(&client, &confirm), Response::ConfirmMailbox);
    }

    assert_eq!(data_version(&witness), before);
    // Control: the witness sees a commit of the node.
    assert_eq!(
        node.handle(&client, &mailbox.put(b"two", NOW_MS)),
        Response::Put
    );
    assert_ne!(data_version(&witness), before);
}

/// `request`, a `ConfirmMailbox`, aimed at `mailbox_id` with its signature
/// unchanged: signed by another mailbox's key for another mailbox.
fn retargeted(request: Request, mailbox_id: MailboxId) -> Request {
    let Request::ConfirmMailbox(confirm) = request else {
        panic!("not a confirm");
    };
    Request::ConfirmMailbox(ConfirmMailbox {
        mailbox_id,
        ..confirm
    })
}
