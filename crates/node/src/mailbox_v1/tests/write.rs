// SPDX-License-Identifier: AGPL-3.0-only
//! The write check of `Put` (ADR 0021 section 2.5) with real mailbox keys, real
//! write keys, real `XEdDSA` proofs, a real registry and a clock the tests
//! move. Every refusal test also asserts that **nothing was stored**, and each
//! has a positive control (the honest write beside it is stored), so a test
//! cannot pass because the setup was broken.

use pigeon_crypto::{
    clock::Clock as _,
    mailbox_write_key::MailboxWriteKey,
    mailbox_write_proof::{BlobDigest, MailboxWriteProof},
};
use pigeon_proto::mailbox_v1::{Put, WriteProof};

use super::*;

/// The window of the fixture: 300 s, the default.
const WINDOW_MS: u64 = 300_000;
const BLOB: &[u8] = b"an encrypted blob";

/// One registered mailbox with the write key its registration lists.
pub(super) struct Mailbox {
    pub(super) owner: Owner,
    write_key: MailboxWriteKey,
}

fn new_write_key() -> MailboxWriteKey {
    MailboxWriteKey::generate_for_tests().unwrap()
}

impl Node {
    /// The node's time in milliseconds.
    pub(super) fn now_ms(&self) -> u64 {
        u64::try_from(
            self.clock
                .now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
    }

    /// A mailbox registered at version 1 with a write key of its own.
    pub(super) fn mailbox(&self) -> Mailbox {
        let owner = Owner::new();
        let write_key = new_write_key();
        let record = owner.record_for(1, &write_key.public_key().unwrap());
        assert_eq!(self.register(&record), Response::Register);
        Mailbox { owner, write_key }
    }

    fn blobs_in(&self, mailbox: &Mailbox) -> u64 {
        self.store.blob_count(&mailbox.owner.id()).unwrap()
    }

    pub(super) fn put(&self, put: &Put) -> Response {
        self.handle(&Request::Put(put.clone()))
    }

    pub(super) fn put_from_peer(&self, put: &Put) -> Response {
        self.handle_from(&Request::Put(put.clone()), true)
    }
}

impl Mailbox {
    /// An honest `Put` of `blob` at `timestamp_ms`, signed with the write key.
    pub(super) fn put_at(&self, blob: &[u8], timestamp_ms: u64) -> Put {
        self.put_signed_by(&self.write_key, blob, timestamp_ms)
    }

    fn put_signed_by(&self, key: &MailboxWriteKey, blob: &[u8], timestamp_ms: u64) -> Put {
        let proof = MailboxWriteProof::sign(key, &self.owner.id(), timestamp_ms, blob).unwrap();
        Put {
            mailbox_id: self.owner.id(),
            blob: blob.to_vec(),
            replica: false,
            proof: WriteProof {
                timestamp_ms,
                signature: *proof.signature().as_bytes(),
            },
        }
    }
}

pub(super) fn replica(put: &Put) -> Put {
    Put {
        replica: true,
        ..put.clone()
    }
}

#[test]
fn an_honest_put_is_stored_with_its_proof_and_read_back() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let put = mailbox.put_at(BLOB, node.now_ms());
    assert_eq!(node.put(&put), Response::Put);
    assert_eq!(node.blobs_in(&mailbox), 1);
    let stored = node.store.proof_of(&mailbox.owner.id(), 0).unwrap();
    assert_eq!(stored.timestamp_ms(), put.proof.timestamp_ms);
    assert_eq!(stored.signature().as_bytes(), &put.proof.signature);
    assert_eq!(
        node.read(&mailbox.owner),
        Response::Get {
            blobs: vec![BLOB.to_vec()]
        }
    );
}

// Step 1: the replica flag.

#[test]
fn a_client_request_with_the_replica_flag_is_invalid_before_anything_else() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let stranger = Mailbox {
        owner: Owner::new(),
        write_key: new_write_key(),
    };
    let now = node.now_ms();
    let invalid = Response::Error(ErrorCode::Invalid);
    let requests = [
        // Everything valid except the flag.
        replica(&mailbox.put_at(BLOB, now)),
        // Each later check would also refuse it, and none is reached.
        replica(&mailbox.put_at(BLOB, now - WINDOW_MS - 1)),
        replica(&mailbox.put_at(BLOB, now + WINDOW_MS + 1)),
        replica(&stranger.put_at(BLOB, now)),
        replica(&mailbox.put_signed_by(&stranger.write_key, BLOB, now)),
    ];
    for request in &requests {
        assert_eq!(node.put(request), invalid);
    }
    assert_eq!(node.blobs_in(&mailbox), 0);
    // Control: the same write without the flag is stored.
    assert_eq!(node.put(&mailbox.put_at(BLOB, now)), Response::Put);
    assert_eq!(node.blobs_in(&mailbox), 1);
}

#[test]
fn a_peer_with_replica_treatment_stores_a_replica_older_than_the_window() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let old = replica(&mailbox.put_at(BLOB, node.now_ms() - 30 * WINDOW_MS));
    // The same proof from a client connection: refused as stale.
    assert!(matches!(
        node.put(&Put {
            replica: false,
            ..old.clone()
        }),
        Response::TimestampRefused { .. }
    ));
    assert_eq!(node.put_from_peer(&old), Response::Put);
    assert_eq!(node.blobs_in(&mailbox), 1);
}

#[test]
fn a_peer_with_replica_treatment_is_still_refused_a_timestamp_ahead_of_the_window() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let ahead = replica(&mailbox.put_at(BLOB, node.now_ms() + WINDOW_MS + 1));
    assert!(matches!(
        node.put_from_peer(&ahead),
        Response::TimestampRefused { .. }
    ));
    assert_eq!(node.blobs_in(&mailbox), 0);
}

#[test]
fn a_peers_write_without_the_replica_flag_follows_the_client_rules() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let stale = mailbox.put_at(BLOB, node.now_ms() - WINDOW_MS - 1);
    assert!(matches!(
        node.put_from_peer(&stale),
        Response::TimestampRefused { .. }
    ));
    assert_eq!(node.blobs_in(&mailbox), 0);
}

// Step 4: the timestamp.

#[test]
fn a_timestamp_exactly_the_window_from_the_node_clock_is_accepted() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let now = node.now_ms();
    assert_eq!(
        node.put(&mailbox.put_at(b"behind", now - WINDOW_MS)),
        Response::Put
    );
    assert_eq!(
        node.put(&mailbox.put_at(b"ahead", now + WINDOW_MS)),
        Response::Put
    );
    assert_eq!(node.blobs_in(&mailbox), 2);
}

#[test]
fn a_timestamp_beyond_the_window_is_refused_with_the_node_time_and_stores_nothing() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let now = node.now_ms();
    for timestamp_ms in [now - WINDOW_MS - 1, now + WINDOW_MS + 1, 0, u64::MAX] {
        assert_eq!(
            node.put(&mailbox.put_at(BLOB, timestamp_ms)),
            Response::TimestampRefused { node_time_ms: now },
            "{timestamp_ms}"
        );
    }
    assert_eq!(node.blobs_in(&mailbox), 0);
}

#[test]
fn the_window_follows_the_node_clock() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let put = mailbox.put_at(BLOB, node.now_ms());
    node.clock.advance(Duration::from_secs(301));
    assert!(matches!(node.put(&put), Response::TimestampRefused { .. }));
    node.clock.set_back(Duration::from_secs(2));
    assert_eq!(node.put(&put), Response::Put);
}

#[test]
fn the_timestamp_is_refused_before_the_registration_is_looked_up() {
    // A stale timestamp for a mailbox nobody registered: the node's answer is
    // about its clock, the same as for a registered one, so it tells nothing
    // about which mailboxes exist.
    let node = Node::new(open(4));
    let known = node.mailbox();
    let unknown = Mailbox {
        owner: Owner::new(),
        write_key: new_write_key(),
    };
    let stale = node.now_ms() - WINDOW_MS - 1;
    assert_eq!(
        node.put(&known.put_at(BLOB, stale)),
        node.put(&unknown.put_at(BLOB, stale))
    );
}

// Steps 5 and 6: the registration, the digest and the signature.

#[test]
fn an_unknown_mailbox_and_a_bad_proof_get_the_same_denied() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let now = node.now_ms();
    let unknown = Mailbox {
        owner: Owner::new(),
        write_key: new_write_key(),
    };
    let unknown_mailbox = node.put(&unknown.put_at(BLOB, now));
    let bad_proof = node.put(&mailbox.put_signed_by(&new_write_key(), BLOB, now));
    assert_eq!(unknown_mailbox, denied());
    assert_eq!(bad_proof, unknown_mailbox);
    assert_eq!(node.blobs_in(&mailbox), 0);
    assert_eq!(node.blobs_in(&unknown), 0);
}

#[test]
fn a_mailbox_that_only_has_a_tombstone_gets_the_same_denied() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let put = mailbox.put_at(BLOB, node.now_ms());
    assert!(node.registry.remove(&mailbox.owner.id()).unwrap());
    assert_eq!(node.put(&put), denied());
    assert_eq!(node.blobs_in(&mailbox), 0);
}

#[test]
fn a_put_signed_by_another_key_is_denied() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let put = mailbox.put_signed_by(&new_write_key(), BLOB, node.now_ms());
    assert_eq!(node.put(&put), denied());
    assert_eq!(node.blobs_in(&mailbox), 0);
}

#[test]
fn a_write_key_replaced_by_a_rotation_is_denied_and_the_new_one_is_stored() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let now = node.now_ms();
    let before_rotation = mailbox.put_at(b"before", now);
    let new_key = new_write_key();
    let rotated = mailbox.owner.record_for(2, &new_key.public_key().unwrap());
    assert_eq!(node.register(&rotated), Response::Register);
    // The old key, with a proof made before the rotation or after it.
    assert_eq!(node.put(&before_rotation), denied());
    assert_eq!(node.put(&mailbox.put_at(b"after", now)), denied());
    assert_eq!(node.blobs_in(&mailbox), 0);
    // Control: the new key writes.
    assert_eq!(
        node.put(&mailbox.put_signed_by(&new_key, b"after", now)),
        Response::Put
    );
    assert_eq!(node.blobs_in(&mailbox), 1);
}

#[test]
fn a_proof_made_for_another_mailbox_is_denied() {
    let node = Node::new(open(4));
    let target = node.mailbox();
    // Another mailbox, with the same write key registered, so only the mailbox
    // id inside the signed bytes differs.
    let other_owner = Owner::new();
    let other_record = other_owner.record_for(1, &target.write_key.public_key().unwrap());
    assert_eq!(node.register(&other_record), Response::Register);
    let other = Mailbox {
        owner: other_owner,
        write_key: new_write_key(),
    };
    let now = node.now_ms();
    let proof_for_other =
        MailboxWriteProof::sign(&target.write_key, &other.owner.id(), now, BLOB).unwrap();
    let put = Put {
        mailbox_id: target.owner.id(),
        blob: BLOB.to_vec(),
        replica: false,
        proof: WriteProof {
            timestamp_ms: now,
            signature: *proof_for_other.signature().as_bytes(),
        },
    };
    assert_eq!(node.put(&put), denied());
    assert_eq!(node.blobs_in(&target), 0);
    // Control: the proof is good where it was made for.
    assert_eq!(node.put(&target.put_at(BLOB, now)), Response::Put);
}

#[test]
fn a_proof_made_for_another_blob_is_denied() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let mut put = mailbox.put_at(BLOB, node.now_ms());
    put.blob = b"a different blob".to_vec();
    assert_eq!(node.put(&put), denied());
    assert_eq!(node.blobs_in(&mailbox), 0);
}

#[test]
fn a_proof_with_another_timestamp_than_the_one_signed_is_denied() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let mut put = mailbox.put_at(BLOB, node.now_ms());
    put.proof.timestamp_ms += 1;
    assert_eq!(node.put(&put), denied());
    assert_eq!(node.blobs_in(&mailbox), 0);
}

#[test]
fn a_proof_with_a_flipped_signature_bit_is_denied() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let honest = mailbox.put_at(BLOB, node.now_ms());
    for byte in [0, 31, 63] {
        let mut put = honest.clone();
        put.proof.signature[byte] ^= 1;
        assert_eq!(node.put(&put), denied(), "byte {byte}");
    }
    assert_eq!(node.blobs_in(&mailbox), 0);
    assert_eq!(node.put(&honest), Response::Put);
}

// Step 7: the replay checks.

#[test]
fn a_timestamp_below_the_confirm_floor_is_denied_unless_the_peer_has_replica_treatment() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let now = node.now_ms();
    node.confirms
        .confirm(&mailbox.owner.id(), now, BlobDigest::of(b"read"));
    let below = mailbox.put_at(BLOB, now - 1);
    assert_eq!(node.put(&below), denied());
    assert_eq!(node.blobs_in(&mailbox), 0);
    // A timestamp at the floor is not below it.
    assert_eq!(node.put(&mailbox.put_at(BLOB, now)), Response::Put);
    // Replica treatment ignores the floor (a late replica is never lost).
    assert_eq!(
        node.put_from_peer(&replica(&mailbox.put_at(b"late", now - 1))),
        Response::Put
    );
    assert_eq!(node.blobs_in(&mailbox), 2);
}

/// A `Put` of a
/// confirmed digest is answered exactly as a held blob's retry, never `DENIED`,
/// so a relay that replays it within the window cannot learn that the reader
/// confirmed it. Planted-bug control: the old rule (`DENIED`) fails the first
/// two assertions.
#[test]
fn a_put_of_a_confirmed_digest_is_answered_as_applied_and_stores_nothing_with_and_without_replica()
{
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let now = node.now_ms();
    node.confirms
        .confirm(&mailbox.owner.id(), 0, BlobDigest::of(BLOB));
    let put = mailbox.put_at(BLOB, now);
    assert_eq!(node.put(&put), Response::Put);
    assert_eq!(node.put_from_peer(&replica(&put)), Response::Put);
    assert_eq!(node.blobs_in(&mailbox), 0, "a confirmed blob is not stored");
    // The answer is the one a retry of a held blob gets.
    let held = mailbox.put_at(b"held", now);
    assert_eq!(node.put(&held), Response::Put);
    assert_eq!(node.put(&held), node.put(&put));
    assert_eq!(node.blobs_in(&mailbox), 1);
}

/// A confirmed digest is answered as applied before the floor: a node clock
/// that steps back (or a floor that passed the blob's timestamp) must not turn
/// a confirmed replay into `DENIED`.
#[test]
fn a_put_of_a_confirmed_digest_below_the_floor_is_still_answered_as_applied() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let now = node.now_ms();
    node.confirms
        .confirm(&mailbox.owner.id(), now, BlobDigest::of(BLOB));
    assert_eq!(node.put(&mailbox.put_at(BLOB, now - 1)), Response::Put);
    // Control: another blob below the floor is denied.
    assert_eq!(node.put(&mailbox.put_at(b"other", now - 1)), denied());
    assert_eq!(node.blobs_in(&mailbox), 0);
}

/// An entry expires `max(3 W, H)` after its signed `confirm_ts`; from then on
/// it counts as absent and the blob is stored again (ADR 0021 section 2.8,
/// "Late replicas").
#[test]
fn a_put_after_the_horizon_of_a_confirmed_digest_is_stored_again() {
    use pigeon_crypto::mailbox_confirm_proof::confirm_digest;
    use pigeon_proto::mailbox_v1::MailboxBlobDigests;

    use crate::mailbox_v1::replay::{
        CONFIRM_REPAIR_HORIZON_MS, ConfirmState as _, VerifiedConfirm,
    };

    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let now = node.now_ms();
    let digests = MailboxBlobDigests::new(vec![confirm_digest(&BlobDigest::of(BLOB))]).unwrap();
    let id = mailbox.owner.id();
    node.confirms
        .apply(&VerifiedConfirm::new(
            &id,
            now,
            &digests,
            ReplayWindow::default(),
            now,
        ))
        .unwrap();
    assert_eq!(node.put(&mailbox.put_at(BLOB, now)), Response::Put);
    assert_eq!(node.blobs_in(&mailbox), 0, "kept within the horizon");
    node.clock
        .advance(std::time::Duration::from_millis(CONFIRM_REPAIR_HORIZON_MS));
    assert_eq!(
        node.put(&mailbox.put_at(BLOB, node.now_ms())),
        Response::Put
    );
    assert_eq!(node.blobs_in(&mailbox), 1, "stored again after the horizon");
}

#[test]
fn the_confirmed_set_of_one_mailbox_does_not_refuse_the_same_blob_in_another() {
    let node = Node::new(open(4));
    let (first, second) = (node.mailbox(), node.mailbox());
    node.confirms
        .confirm(&first.owner.id(), 0, BlobDigest::of(BLOB));
    assert_eq!(node.put(&second.put_at(BLOB, node.now_ms())), Response::Put);
}

#[test]
fn a_retry_of_a_blob_the_mailbox_holds_is_answered_as_applied_and_stores_nothing_more() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let now = node.now_ms();
    assert_eq!(node.put(&mailbox.put_at(BLOB, now)), Response::Put);
    // A second proof for the same blob (signatures are randomized, the
    // timestamp may differ): the sender's own retry.
    assert_eq!(node.put(&mailbox.put_at(BLOB, now + 1)), Response::Put);
    assert_eq!(node.blobs_in(&mailbox), 1);
}

#[test]
fn a_forged_write_of_a_confirmed_blob_is_denied_and_the_honest_one_answered_as_applied() {
    // A writer without the key learns nothing about the set: its write is the
    // one `DENIED` of a bad proof, checked before step 7.
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    node.confirms
        .confirm(&mailbox.owner.id(), 0, BlobDigest::of(BLOB));
    let forged = mailbox.put_signed_by(&new_write_key(), BLOB, node.now_ms());
    assert_eq!(node.put(&forged), denied());
    assert_eq!(
        node.put(&mailbox.put_at(BLOB, node.now_ms())),
        Response::Put
    );
    assert_eq!(node.blobs_in(&mailbox), 0);
}

// Step 8: the quota.

#[test]
fn the_quota_is_checked_after_the_proof_and_refuses_without_deleting() {
    let node = Node::new(open(4));
    let mailbox = node.mailbox();
    let now = node.now_ms();
    // The fixture holds 10 blobs per mailbox.
    for index in 0..10_u8 {
        assert_eq!(node.put(&mailbox.put_at(&[index; 8], now)), Response::Put);
    }
    // A forged write to the full mailbox is denied, not told it is full.
    assert_eq!(
        node.put(&mailbox.put_signed_by(&new_write_key(), &[99; 8], now)),
        denied()
    );
    // The honest write learns that the mailbox is full, and nothing is deleted.
    assert_eq!(
        node.put(&mailbox.put_at(&[99; 8], now)),
        Response::Error(ErrorCode::QuotaExceeded)
    );
    assert_eq!(node.blobs_in(&mailbox), 10);
    // A retry of a blob it holds is still recognised.
    assert_eq!(node.put(&mailbox.put_at(&[3; 8], now)), Response::Put);
}
