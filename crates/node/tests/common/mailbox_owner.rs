// SPDX-License-Identifier: AGPL-3.0-only
//! The owner device of one mailbox in the tests of `/pigeon/mailbox/1`: it holds
//! `MK`, signs registration records and read proofs with the real
//! `pigeon-crypto` builders. No doubles, no fixed signatures.
#![allow(dead_code, reason = "each test binary uses a subset")]

use libp2p::PeerId;
use pigeon_crypto::{
    mailbox_key::MailboxKey,
    mailbox_read_proof::MailboxReadProof,
    mailbox_registration::MailboxRegistration,
    mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey},
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox::MailboxId,
    mailbox_v1::{Get, RegistrationRecord, Request},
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

/// The device that owns one mailbox.
pub struct Owner {
    key: MailboxKey,
}

impl Owner {
    /// A new mailbox key.
    pub fn new() -> Self {
        Self {
            key: MailboxKey::generate(None, &clock()).unwrap(),
        }
    }

    /// The mailbox id derived from the key.
    pub fn id(&self) -> MailboxId {
        self.key.public_key().unwrap().mailbox_id()
    }

    /// A signed record at `version` for a fresh write key.
    pub fn record(&self, version: u64) -> MailboxRegistration {
        MailboxRegistration::sign(&self.key, version, &fresh_write_public_key()).unwrap()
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
