// SPDX-License-Identifier: AGPL-3.0-only
//! `Debug` of the node's store and blob types: the length, the id or the
//! timestamp, and never a blob byte, a path of the database or a key. Each type
//! is built over real data (a real signed record in a real database, a real
//! write proof, the real digest of the blob) and its `{:?}` and `{:#?}` print is
//! searched, with `pigeon_crypto::log_forms`, for every value that it must not show.

use crate::common::records::Account;
use clap::Parser as _;
use libp2p::{PeerId, identity::Keypair};
use pigeon_crypto::{
    log_forms::{MATCH_PREFIX, Watched, assert_no_leaks, leaks},
    mailbox_write_key::MailboxWriteKey,
    mailbox_write_proof::{BlobDigest, MailboxWriteProof},
    signature_gate::VerificationGate,
};
use pigeon_node::{
    config::Config,
    directory::DirectoryStores,
    intro::{IntroBlob, IntroBlobId, StoredIntroBlob},
    records::{
        RecordPublishOutcome,
        identity_doc::{IdentityDocStore as _, SqliteIdentityDocStore},
    },
    store::ProvenBlob,
};
use pigeon_platform::data_dir::private_tempdir;
use pigeon_proto::{mailbox_id::MailboxId, mailbox_v1::IntroBlobName};
use std::{fmt::Debug, num::NonZeroUsize, path::Path, sync::Arc};

/// A blob of ciphertext-looking bytes: sixty-four different values, none of
/// them the length that the `Debug` line prints.
fn blob() -> Vec<u8> {
    (0..64_u8)
        .map(|index| 0x90 ^ index.wrapping_mul(5))
        .collect()
}

type Secrets = Vec<(&'static str, Vec<u8>)>;

/// The text that a log call can print of `value`: its `{:?}` and its `{:#?}`
/// print, one after the other.
fn printed(value: &dyn Debug) -> String {
    format!("{value:?}\n{value:#?}")
}

/// Every byte value that a `Debug` line of these tests must not hold, as the
/// check watches it.
fn watched(secrets: &[(&str, Vec<u8>)]) -> Vec<Watched> {
    secrets
        .iter()
        .map(|(label, bytes)| Watched::bytes(label, bytes))
        .collect()
}

/// The texts that a `Debug` line of the directory stores must not hold: the
/// data directory, the database file in it, and the name of that file.
fn directory_texts(data: &Path) -> Vec<(&'static str, String)> {
    let file = pigeon_node::directory::DIRECTORY_DB_FILE;
    vec![
        ("the data directory", data.to_str().unwrap().to_owned()),
        (
            "the database file",
            data.join(file).to_str().unwrap().to_owned(),
        ),
        ("the name of the database file", file.to_owned()),
    ]
}

fn watched_texts(texts: &[(&str, String)]) -> Vec<Watched> {
    texts
        .iter()
        .map(|(label, text)| Watched::text(label, text))
        .collect()
}

/// A proven blob over `blob`, and the digest and the write signature it holds
/// but must not print.
fn proven_blob(blob: &[u8]) -> (ProvenBlob<'_>, Secrets) {
    let mailbox = MailboxId::new([0x21; 32]);
    let key = MailboxWriteKey::generate_for_tests().unwrap();
    let proof = MailboxWriteProof::sign(&key, &mailbox, 1_800_000_000_000, blob).unwrap();
    let signature = proof.signature().as_bytes().to_vec();
    let proven = ProvenBlob::new(blob, proof);
    let digest = proven.digest().as_bytes().to_vec();
    (
        proven,
        vec![("the digest", digest), ("the write signature", signature)],
    )
}

/// What the directory stores hold of `alice` and of the node `peer`, and must
/// not print.
fn account_secrets(alice: &Account, peer: &PeerId, doc: Vec<u8>) -> Secrets {
    let keys = alice.keys();
    vec![
        ("the account id", alice.account_id_bytes().to_vec()),
        (
            "the identity public key",
            keys.identity_public_key().serialize().to_vec(),
        ),
        (
            "the post-quantum public key",
            keys.identity_pq_public_key().as_bytes().to_vec(),
        ),
        ("the peer id of the node", peer.to_bytes()),
        ("the stored document", doc),
    ]
}

fn name_of(blob: &[u8]) -> IntroBlobName {
    IntroBlobName::new(*BlobDigest::of(blob).as_bytes())
}

/// Fails unless `watched` reports `label` in each print of one value.
fn assert_found_under(label: &str, bytes: &[u8], prints: [String; 2], watched: &[Watched]) {
    assert!(bytes.len() >= MATCH_PREFIX, "{label}: too short to watch");
    assert!(
        bytes.iter().any(|byte| *byte != bytes[0]),
        "{label}: uniform"
    );
    for print in prints {
        let found = leaks(&print, watched);
        assert!(
            found.iter().any(|leak| leak.label == label),
            "{label} in {print:.40}: {found:?}"
        );
    }
}

#[test]
fn the_check_finds_each_watched_value_in_a_pretty_and_in_a_hex_debug_print() {
    // The positive twin of the tests below: each watched value printed through
    // `{:#?}` (one byte per line) and through `{:x?}` is reported under its
    // label, so a pass of the others means absence.
    let blob = blob();
    let name_rest = name_of(&blob).as_bytes()[4..].to_vec();
    let alice = Account::alice();
    let peer = PeerId::from(Keypair::generate_ed25519().public());
    let doc = alice.doc(1, &[crate::common::records::SERVED_NETWORK]);
    let mut secrets: Secrets = vec![
        ("the blob", blob.clone()),
        ("the name after its prefix", name_rest),
    ];
    secrets.extend(proven_blob(&blob).1);
    secrets.extend(account_secrets(&alice, &peer, doc));
    let data = private_tempdir().unwrap();
    let texts = directory_texts(data.path());
    let mut watched = watched(&secrets);
    watched.extend(watched_texts(&texts));

    for (label, bytes) in &secrets {
        let prints = [format!("Leaky({bytes:#?})"), format!("Leaky({bytes:x?})")];
        assert_found_under(label, bytes, prints, &watched);
    }
    for (label, text) in &texts {
        let prints = [format!("Leaky({text:#?})"), format!("Leaky({text:x?})")];
        assert_found_under(label, text.as_bytes(), prints, &watched);
    }
}

#[test]
fn debug_of_an_intro_blob_shows_its_id_name_prefix_and_length_and_no_blob_byte() {
    let blob = blob();
    let name = name_of(&blob);
    let intro_blob = IntroBlob {
        id: IntroBlobId::new(7),
        name,
        bytes: blob.clone(),
    };

    let shown = format!("{intro_blob:?}");

    assert!(shown.starts_with("IntroBlob {"), "{shown}");
    assert!(shown.contains("id: IntroBlobId(7)"), "{shown}");
    assert!(shown.contains(&format!("len: {}", blob.len())), "{shown}");
    assert!(shown.contains(&format!("{name:?}")), "{shown}");
    // The name is the digest of the blob and is shown as its four-byte prefix.
    let name_rest = name.as_bytes()[4..].to_vec();
    assert_no_leaks(
        &printed(&intro_blob),
        &watched(&[("the blob", blob), ("the name after its prefix", name_rest)]),
    );
}

#[test]
fn debug_of_a_stored_intro_blob_shows_its_id_and_length_and_no_blob_byte() {
    let blob = blob();
    let stored = StoredIntroBlob {
        id: IntroBlobId::new(9),
        bytes: blob.clone(),
    };

    let shown = format!("{stored:?}");

    assert_eq!(
        shown,
        format!(
            "StoredIntroBlob {{ id: IntroBlobId(9), len: {} }}",
            blob.len()
        )
    );
    assert_no_leaks(&printed(&stored), &watched(&[("the blob", blob)]));
}

#[test]
fn debug_of_a_proven_blob_shows_its_length_and_timestamp_and_no_blob_digest_or_signature_byte() {
    let blob = blob();
    let (proven, mut secrets) = proven_blob(&blob);
    secrets.insert(0, ("the blob", blob.clone()));

    let shown = format!("{proven:?}");

    assert_eq!(
        shown,
        format!(
            "ProvenBlob {{ blob_len: {}, timestamp_ms: 1800000000000, .. }}",
            blob.len()
        )
    );
    assert_no_leaks(&printed(&proven), &watched(&secrets));
}

/// A node configuration whose data directory is `data` and that admits new
/// identities of the network `public`.
fn config_over(data: &Path) -> Config {
    Config::try_parse_from([
        "pigeon-node",
        "--listen",
        "/ip4/127.0.0.1/tcp/0",
        "--data-dir",
        data.to_str().unwrap(),
        "--allow-new-identities",
        "--max-identities",
        "10",
        "--served-network",
        crate::common::records::SERVED_NETWORK_HEX,
    ])
    .unwrap()
}

#[test]
fn debug_of_the_directory_stores_prints_only_its_name() {
    let data = private_tempdir().unwrap();
    let config = config_over(data.path());
    config.validate().unwrap();
    let alice = Account::alice();
    let gate = Arc::new(VerificationGate::for_tests(
        NonZeroUsize::new(2).unwrap(),
        NonZeroUsize::new(2).unwrap(),
    ));
    let path = data.path().join(pigeon_node::directory::DIRECTORY_DB_FILE);
    let doc = alice.doc(1, &[crate::common::records::SERVED_NETWORK]);
    // A real identity is in the file before the stores open on it.
    let docs = SqliteIdentityDocStore::open_with_admission(
        &path,
        config.identity_admission.policy().unwrap(),
        gate,
    )
    .unwrap();
    assert_eq!(
        docs.publish_from_client(&doc).unwrap(),
        RecordPublishOutcome::Accepted { version: 1 }
    );
    drop(docs);
    let peer = PeerId::from(Keypair::generate_ed25519().public());
    let stores = DirectoryStores::open_for(&config, &peer).unwrap();
    assert!(stores.has_identity_doc(&alice.account_id_bytes()).unwrap());

    let shown = format!("{stores:?}");

    assert_eq!(shown, "DirectoryStores { .. }");
    let mut watched = watched(&account_secrets(&alice, &peer, doc));
    watched.extend(watched_texts(&directory_texts(data.path())));
    assert_no_leaks(&printed(&stores), &watched);
}
