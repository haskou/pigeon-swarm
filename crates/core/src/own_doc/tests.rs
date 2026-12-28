// SPDX-License-Identifier: AGPL-3.0-only
//! The next own `IdentityDoc`, with real signatures: which copy is used as it is, when a version
//! is signed, and that no network of either copy is lost.

use pigeon_crypto::{
    error::RecordError,
    identity_records::{AccountKeys, RecordSigner},
    registration_id::RegistrationId,
};
use pigeon_proto::identity_records::NetworkId;

use super::{NextDoc, VerifiedOwnDoc, next_doc};
use crate::{account::Account, error::CoreError, registration::network_ids};

/// The most networks one document lists (ADR 0011 section 2.6.4).
const MAX_NETWORKS: usize = 64;

struct Alice {
    account: Account,
    keys: AccountKeys,
}

impl Alice {
    fn new() -> Self {
        Self::of(pigeon_crypto::mothers::provisioning_a())
    }

    fn of(seed: &[u8; 64]) -> Self {
        let account = Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap();
        let keys = account.keys().unwrap().clone();
        Self { account, keys }
    }

    fn doc(&self, version: u64, networks: &[&str]) -> VerifiedOwnDoc {
        let identity = self.account.identity().unwrap();
        let identity_pq = self.account.identity_pq().unwrap();
        let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
        let networks = networks.iter().copied().map(net).collect();
        self.verified(signer.identity_doc(version, networks, None).unwrap())
    }

    fn verified(&self, bytes: Vec<u8>) -> VerifiedOwnDoc {
        VerifiedOwnDoc::verify(bytes, &self.keys).unwrap()
    }

    fn join(
        &self,
        kept: &VerifiedOwnDoc,
        served: &VerifiedOwnDoc,
        network: &str,
    ) -> Result<VerifiedOwnDoc, CoreError> {
        match next_doc(kept, served, Some(&net(network))) {
            NextDoc::Kept => Ok(kept.clone()),
            NextDoc::Served => Ok(served.clone()),
            NextDoc::Unsigned(unsigned) => Ok(self.verified(unsigned.sign(&self.account)?)),
        }
    }
}

fn net(name: &str) -> NetworkId {
    let ids = network_ids(&[name.as_bytes().to_vec()]).unwrap();
    ids.into_iter().next().unwrap()
}

/// The version of `doc` and the networks it lists.
fn says(doc: &VerifiedOwnDoc) -> (u64, Vec<&str>) {
    let names = doc.doc.network_ids().iter();
    let names = names.map(|network| std::str::from_utf8(network.as_bytes()).unwrap());
    (doc.version(), names.collect())
}

fn refusal(outcome: Result<VerifiedOwnDoc, CoreError>) -> RecordError {
    match outcome {
        Err(CoreError::Record(error)) => error,
        other => panic!("no refusal of the record: {other:?}"),
    }
}

#[test]
fn a_new_network_is_added_in_the_next_version() {
    let alice = Alice::new();
    let first = alice.doc(1, &["public"]);

    let joined = alice.join(&first, &first, "family").unwrap();

    assert_eq!(says(&joined), (2, vec!["family", "public"]));
}

#[test]
fn a_document_that_lists_every_network_is_never_signed_again() {
    let alice = Alice::new();
    let old = alice.doc(1, &["public"]);
    let new = alice.doc(2, &["family", "public"]);

    for (case, kept, served) in [
        ("the node is behind", &new, &old),
        ("this device is behind", &old, &new),
        ("both have it", &new, &new),
    ] {
        let joined = alice.join(kept, served, "family").unwrap();
        assert_eq!(joined.bytes(), new.bytes(), "{case}");
    }
}

#[test]
fn the_networks_of_both_copies_stay() {
    let alice = Alice::new();
    let sibling = alice.doc(3, &["public", "work"]);
    let kept = alice.doc(2, &["family", "public"]);

    let again = alice.join(&kept, &sibling, "family").unwrap();
    let other = alice.join(&sibling, &kept, "family").unwrap();

    let all = (4, vec!["family", "public", "work"]);
    assert_eq!(says(&again), all);
    assert_eq!(says(&other), all);
}

/// A device that joins no network: what it learns from the served copy alone.
#[test]
fn a_served_copy_is_taken_only_when_it_is_newer_and_loses_no_network() {
    let alice = Alice::new();
    let kept = alice.doc(2, &["family", "public"]);
    let served = |version, networks: &[&str]| {
        let served = alice.doc(version, networks);
        match next_doc(&kept, &served, None) {
            NextDoc::Kept => "kept",
            NextDoc::Served => "served",
            NextDoc::Unsigned(_) => "a new version",
        }
    };

    assert_eq!(served(3, &["family", "public", "work"]), "served");
    assert_eq!(served(3, &["family", "public"]), "served");
    assert_eq!(served(1, &["public"]), "kept");
    assert_eq!(served(3, &["public", "work"]), "a new version");
    assert_eq!(served(1, &["public", "work"]), "a new version");
    assert_eq!(served(2, &["family", "public"]), "a new version", "a fork");
    assert!(matches!(next_doc(&kept, &kept, None), NextDoc::Kept));
}

/// Another signature over one version, even with the same content, has other bytes.
#[test]
fn a_fork_ends_with_a_higher_version() {
    let alice = Alice::new();
    let (one, other) = (alice.doc(2, &["family"]), alice.doc(2, &["family"]));
    assert_ne!(one.bytes(), other.bytes());

    let joined = alice.join(&one, &other, "family").unwrap();

    assert_eq!(says(&joined), (3, vec!["family"]));
}

#[test]
fn a_document_has_room_for_64_networks_and_no_more() {
    let alice = Alice::new();
    let names: Vec<String> = (0..MAX_NETWORKS).map(|n| format!("n{n:02}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let almost = alice.doc(1, &names[1..]);
    let full = alice.join(&almost, &almost, names[0]).unwrap();
    assert_eq!(says(&full), (2, names));

    let refused = alice.join(&full, &full, "one more");

    assert!(matches!(refusal(refused), RecordError::Encoding(_)));
}

#[test]
fn the_highest_version_has_no_next_one() {
    let alice = Alice::new();
    let last = alice.doc(u64::MAX, &["public"]);

    let refused = alice.join(&last, &last, "family");

    assert_eq!(refusal(refused), RecordError::VersionExhausted);
}

#[test]
fn a_document_of_another_account_does_not_verify() {
    let alice = Alice::new();
    let bob = Alice::of(pigeon_crypto::mothers::provisioning_b());
    let foreign = bob.doc(1, &["public"]);

    let refused = VerifiedOwnDoc::verify(foreign.bytes().to_vec(), &alice.keys);

    assert_eq!(refused.err(), Some(RecordError::WrongAccount));
}
