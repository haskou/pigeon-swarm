// SPDX-License-Identifier: AGPL-3.0-only
//! The facts of the flow that criterion 5 of PS-809 names: the identities of A
//! and B, and the canary scan of spec section 7.3.
//!
//! **The reads of the private bytes of the mailbox keys and of the write keys are
//! observation, not a shortcut of the flow** (security-lead ruling SL-RULE-809,
//! part B): `pigeon_crypto::canary_bytes` (test-support only, never in a product
//! build) copies the private scalar of a key the scene already holds into a
//! zeroizing array, and the scan searches the places for it. A random key has no
//! independent oracle, so each copy counts only when the key it was read from is
//! bound to the public half that the node serves: the old write key to the
//! public key the node held before the rotation, the new one to the key it holds
//! after it, a mailbox key to the public key the node registered with it. The
//! seed and the keys derived from it come from the independent oracle
//! (`oracle.rs`), never from a product accessor.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::path::Path;

use pigeon_crypto::canary_bytes;
use zeroize::Zeroizing;

use super::{
    CanaryScan, IdentityFacts, Party, Place, Plant, Secret,
    canary::{self, Places, SecretValues},
    logs, oracle,
    world::{Member, World},
};

/// Reads every file under `dir` into the copy of `place`.
fn read_tree(dir: &Path, place: Place, places: &mut Places) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            read_tree(&path, place, places);
        } else if let Ok(bytes) = std::fs::read(&path) {
            places.append(place, &bytes);
        }
    }
}

/// Refuses a source that captured nothing: an empty capture proves no absence.
fn require_captured(source: &str, bytes: &[u8]) {
    assert!(
        !bytes.is_empty(),
        "{source} captured no byte: the scan would search nothing there"
    );
}

/// A copy of the 32 bytes in the storage the scan keeps.
fn owned(bytes: &Zeroizing<[u8; 32]>) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(bytes.to_vec())
}

impl World {
    /// The identity keys of A and of B as their profiles hold them, and the
    /// envelope versions their devices sent in the flow.
    pub fn identities(&self) -> Vec<IdentityFacts> {
        [(Party::A, &self.first), (Party::B, &self.contact)]
            .into_iter()
            .map(|(party, member)| {
                let records = member
                    .profile
                    .published_records(&member.account_id)
                    .unwrap()
                    .unwrap();
                IdentityFacts {
                    party,
                    keys: records.identity_doc().keys().clone(),
                    envelope_versions_seen: self.wire.versions_sent(party),
                }
            })
            .collect()
    }

    /// Every device of the flow and the contact.
    fn everyone(&self) -> Vec<&Member> {
        let mut everyone = vec![&self.first, &self.second];
        everyone.extend(self.third.as_ref());
        everyone.push(&self.contact);
        everyone
    }

    /// The values of every secret of the flow, each bound to the public half the
    /// nodes serve.
    pub fn secret_values(&self) -> SecretValues {
        let mut values = SecretValues::default();
        for seed in &self.seeds {
            values.add(Secret::Seed, Zeroizing::new(seed.as_bytes().to_vec()));
            let derived = oracle::derive(seed);
            values.add(Secret::MlDsa87Seed, derived.ml_dsa_87_seed);
            values.add(Secret::IdentityKeyOkm, derived.identity_okm);
            values.add(Secret::IdentityKeyClamped, derived.identity_clamped);
            values.add(Secret::HistoryKey, derived.history_key);
        }
        for member in self.everyone() {
            let mailbox = World::mailbox_of(member);
            let registered = self
                .registration_of(&mailbox.mailbox_id())
                .expect("a node holds the mailbox");
            assert!(
                mailbox
                    .mailbox_key()
                    .public_key()
                    .unwrap()
                    .serialize()
                    .as_slice()
                    == registered.mailbox_public_key.as_slice(),
                "{:?}: the mailbox key is not the one the node registered",
                member.actor
            );
            values.add(
                Secret::MailboxKey,
                owned(&canary_bytes::mailbox_key(mailbox.mailbox_key())),
            );
        }
        for device in self.remaining() {
            self.add_write_keys(&mut values, device);
        }
        values
    }

    /// The old and the new private write key of the mailbox of `device`.
    fn add_write_keys(&self, values: &mut SecretValues, device: super::Device) {
        let member = self.member(device);
        let mailbox = World::mailbox_of(member);
        let before = &self.before[&member.actor];
        let now = self
            .registration_of(&mailbox.mailbox_id())
            .expect("a node holds the mailbox");
        assert!(
            now.version > before.version,
            "{device:?}: the rotation has not run, there is no new write key yet"
        );
        assert!(
            mailbox
                .write_key()
                .public_key()
                .unwrap()
                .serialize()
                .as_slice()
                == now.write_public_key.as_slice(),
            "{device:?}: the write key of the profile is not the one the node holds"
        );
        values.add(
            Secret::NewWriteKey,
            owned(&canary_bytes::mailbox_write_key(mailbox.write_key())),
        );
        let granted = self.second.profile.received_grants().unwrap();
        let held = granted
            .iter()
            .filter_map(|entry| entry.received_grant())
            .find(|grant| *grant.mailbox_id() == mailbox.mailbox_id())
            .expect("the second device holds the grant it got at linking");
        assert!(
            held.write_key()
                .public_key()
                .unwrap()
                .serialize()
                .as_slice()
                == before.write_public_key.as_slice(),
            "{device:?}: the write key the second device holds is not the one the node held before"
        );
        values.add(
            Secret::OldWriteKey,
            owned(&canary_bytes::received_write_key(held.write_key())),
        );
    }

    /// The bytes of the four places: the profile directories of every device and
    /// of the contact, the disks of the nodes, the logs of the nodes and of the
    /// devices, and the traffic the relays carried.
    ///
    /// Every source must have given bytes: a log, a relay or a node disk that is
    /// empty means the capture failed, not that the place is clean.
    fn places(&self) -> Places {
        let mut places = Places::new();
        read_tree(self.folder.path(), Place::ProfileDirectories, &mut places);
        for (index, node) in self.nodes.iter().enumerate() {
            read_tree(node.data_dir(), Place::NodeDisks, &mut places);
            require_captured(&format!("the log of node {index}"), &node.log_bytes());
            places.append(Place::Logs, &node.log_bytes());
        }
        require_captured("the log of the devices", &logs::bytes());
        places.append(Place::Logs, &logs::bytes());
        for (index, relay) in self.relays.iter().enumerate() {
            require_captured(&format!("the traffic of relay {index}"), &relay.captured());
            places.append(Place::Traffic, &relay.captured());
        }
        places
    }

    /// Searches the places for every secret in every spelling, after `plants` were
    /// put into the copies of their places.
    pub fn scan(&self, plants: &[Plant]) -> CanaryScan {
        canary::scan(&self.secret_values(), self.places(), plants)
    }
}

#[cfg(test)]
mod tests {
    use super::require_captured;

    #[test]
    #[should_panic(expected = "captured no byte")]
    fn an_empty_capture_is_refused() {
        require_captured("a relay", b"");
    }

    #[test]
    fn a_capture_with_bytes_is_taken() {
        require_captured("a relay", b"x");
    }
}
