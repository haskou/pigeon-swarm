// SPDX-License-Identifier: AGPL-3.0-only
//! The owner device of one mailbox in the tests of `/pigeon/mailbox/1`: it holds
//! `MK` and the current write key `WK`, signs registration records, read proofs
//! and write proofs with the real `pigeon-crypto` builders. No doubles, no fixed
//! signatures.
#![allow(dead_code, reason = "each test binary uses a subset")]

use libp2p::PeerId;
use pigeon_crypto::{
    admission_token::AdmissionToken,
    mailbox_confirm_proof::{MailboxConfirmProof, confirm_digest},
    mailbox_key::MailboxKey,
    mailbox_notify_proof::MailboxNotifySubscribe,
    mailbox_read_proof::MailboxReadProof,
    mailbox_registration::MailboxRegistration,
    mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey},
    mailbox_write_proof::{BlobDigest, MailboxWriteProof},
};
use pigeon_node::store::{MailboxStore, ProvenBlob, PutOutcome};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_id::MailboxId,
    mailbox_v1::{
        ConfirmMailbox, Get, MailboxBlobDigests, Put, Register, RegistrationRecord, Request,
        WriteProof, notify::NotifySubscribe,
    },
};

fn clock() -> ManualClock {
    ManualClock::at_unix_secs(1_800_000_000)
}

/// A fresh write public key, as a rotation makes.
pub fn fresh_write_public_key() -> MailboxWritePublicKey {
    MailboxWriteKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// A fresh write key, as a device makes one for a mailbox.
pub fn fresh_write_key() -> MailboxWriteKey {
    MailboxWriteKey::generate_for_tests().unwrap()
}

/// Stores `blob` in `mailbox_id` with a real proof from a throwaway write key.
/// The store keeps the proof without checking it, so this puts a blob on a disk
/// the way a node that took a verified write would have.
pub fn seed_blob(store: &dyn MailboxStore, mailbox_id: &MailboxId, blob: &[u8]) -> PutOutcome {
    let proof =
        MailboxWriteProof::sign(&fresh_write_key(), mailbox_id, 1_800_000_000_000, blob).unwrap();
    store
        .put(mailbox_id, &ProvenBlob::new(blob, proof))
        .unwrap()
}

/// The device that owns one mailbox.
pub struct Owner {
    key: MailboxKey,
    write_key: MailboxWriteKey,
}

impl Owner {
    /// A new mailbox key with a write key of its own.
    pub fn new() -> Self {
        Self {
            key: MailboxKey::generate_for_tests().unwrap(),
            write_key: fresh_write_key(),
        }
    }

    /// Replaces the write key, as a rotation does. The next `record` lists it.
    pub fn rotate_write_key(&mut self) {
        self.write_key = fresh_write_key();
    }

    /// A `Put` of `blob` at `timestamp_ms` signed with the current write key.
    pub fn put(&self, blob: &[u8], timestamp_ms: u64) -> Put {
        self.put_signed_by(&self.write_key, blob, timestamp_ms)
    }

    /// A `Put` of `blob` into this mailbox signed with `key`.
    pub fn put_signed_by(&self, key: &MailboxWriteKey, blob: &[u8], timestamp_ms: u64) -> Put {
        let proof = MailboxWriteProof::sign(key, &self.id(), timestamp_ms, blob).unwrap();
        Put {
            mailbox_id: self.id(),
            blob: blob.to_vec(),
            replica: false,
            proof: WriteProof {
                timestamp_ms,
                signature: *proof.signature().as_bytes(),
            },
        }
    }

    /// Stores `blob` in this mailbox with a proof of the current write key.
    pub fn seed(&self, store: &dyn MailboxStore, blob: &[u8]) -> PutOutcome {
        let proof =
            MailboxWriteProof::sign(&self.write_key, &self.id(), 1_800_000_000_000, blob).unwrap();
        store
            .put(&self.id(), &ProvenBlob::new(blob, proof))
            .unwrap()
    }

    /// The mailbox id derived from the key.
    pub fn id(&self) -> MailboxId {
        self.key.public_key().unwrap().mailbox_id()
    }

    /// The confirm of `blobs` at `confirm_ts_ms`, signed with the mailbox key.
    pub fn confirm(&self, confirm_ts_ms: u64, blobs: &[&[u8]]) -> ConfirmMailbox {
        let mut digests: Vec<_> = blobs
            .iter()
            .map(|blob| confirm_digest(&BlobDigest::of(blob)))
            .collect();
        digests.sort_unstable();
        let digests = MailboxBlobDigests::new(digests).unwrap();
        let signature = *MailboxConfirmProof::sign(&self.key, confirm_ts_ms, &digests)
            .unwrap()
            .as_bytes();
        ConfirmMailbox {
            mailbox_id: self.id(),
            confirm_ts_ms,
            digests,
            signature,
        }
    }

    /// A signed record at `version` listing the current write key.
    pub fn record(&self, version: u64) -> MailboxRegistration {
        MailboxRegistration::sign(&self.key, version, &self.write_key.public_key().unwrap())
            .unwrap()
    }

    /// The read proof for the node `node_peer` and the challenge `nonce`.
    pub fn read_proof(&self, node_peer: &PeerId, nonce: &ChallengeNonce) -> [u8; 64] {
        *MailboxReadProof::sign(&self.key, &node_peer.to_bytes(), nonce)
            .unwrap()
            .as_bytes()
    }

    /// The subscribe bytes of `/pigeon/mailbox-notify/1` for the node `node_peer`
    /// and the nonce its stream wrote.
    pub fn notify_subscribe(&self, node_peer: &PeerId, nonce: &ChallengeNonce) -> Vec<u8> {
        NotifySubscribe::Mailbox(
            MailboxNotifySubscribe::sign(&self.key, &node_peer.to_bytes(), nonce)
                .unwrap()
                .to_wire(),
        )
        .encode()
    }

    /// The `Get` an honest reader sends for `nonce` at `node_peer`.
    pub fn get(&self, node_peer: &PeerId, nonce: ChallengeNonce) -> Request {
        Request::Get(Get {
            mailbox_id: self.id(),
            auth_proof: self.read_proof(node_peer, &nonce),
            challenge_nonce: nonce,
        })
    }
}

/// The record as a client puts it on the wire.
pub fn wire_record(record: &MailboxRegistration) -> RegistrationRecord {
    RegistrationRecord {
        mailbox_public_key: record.mailbox_public_key().serialize(),
        version: record.version(),
        write_public_key: record.write_public_key().serialize(),
        signature: *record.signature().as_bytes(),
    }
}

/// A `Register` of `record` that carries no admission token.
pub fn register_request(record: &MailboxRegistration) -> Request {
    Request::Register(Register::without_token(wire_record(record)))
}

/// A `Register` of `record` that carries `token`.
pub fn register_request_with_token(
    record: &MailboxRegistration,
    token: &AdmissionToken,
) -> Request {
    Request::Register(Register {
        record: wire_record(record),
        admission_token: Some(token.to_wire()),
    })
}

/// A copy of `request` made through its wire form: a request that holds an
/// admission token is not `Clone`.
pub fn copy_request(request: &Request) -> Request {
    Request::decode(&request.encode().unwrap()).unwrap()
}
