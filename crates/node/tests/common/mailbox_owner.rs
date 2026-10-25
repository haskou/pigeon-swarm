// SPDX-License-Identifier: AGPL-3.0-only
//! The owner device of one mailbox in the tests of `/pigeon/mailbox/1`: it holds
//! `MK` and the current write key `WK`, signs registration records, read proofs
//! and write proofs with the real `pigeon-crypto` builders. No doubles, no fixed
//! signatures.
#![allow(dead_code, reason = "each test binary uses a subset")]

use libp2p::PeerId;
use pigeon_crypto::{
    mailbox_key::MailboxKey,
    mailbox_read_proof::MailboxReadProof,
    mailbox_registration::MailboxRegistration,
    mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey},
    mailbox_write_proof::MailboxWriteProof,
};
use pigeon_node::store::{MailboxStore, ProvenBlob, PutOutcome};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox::MailboxId,
    mailbox_v1::{Get, Put, RegistrationRecord, Request, WriteProof},
};

fn clock() -> ManualClock {
    ManualClock::at_unix_secs(1_800_000_000)
}

/// A fresh write public key, as a rotation makes.
pub fn fresh_write_public_key() -> MailboxWritePublicKey {
    MailboxWriteKey::generate(None, &clock())
        .unwrap()
        .public_key()
        .unwrap()
}

/// A fresh write key, as a device makes one for a mailbox.
pub fn fresh_write_key() -> MailboxWriteKey {
    MailboxWriteKey::generate(None, &clock()).unwrap()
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
            key: MailboxKey::generate(None, &clock()).unwrap(),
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
pub fn register_request(record: &MailboxRegistration) -> Request {
    Request::Register(RegistrationRecord {
        mailbox_public_key: record.mailbox_public_key().serialize(),
        version: record.version(),
        write_public_key: record.write_public_key().serialize(),
        signature: *record.signature().as_bytes(),
    })
}
