// SPDX-License-Identifier: AGPL-3.0-only
//! `Debug` of the node's store and blob types: the length, the id or the
//! timestamp, and never a blob byte, a path of the database or a key. Each type
//! is built over real data (a real signed record in a real database, a real
//! write proof, the real digest of the blob) and its `Debug` line is searched for
//! the hex and the decimal forms of every byte that it must not show.

use crate::common::records::Account;
use clap::Parser as _;
use libp2p::{PeerId, identity::Keypair};
use pigeon_crypto::{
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
use std::{num::NonZeroUsize, path::Path, sync::Arc};

/// A blob of ciphertext-looking bytes: sixty-four different values, none of
/// them the length that the `Debug` line prints.
fn blob() -> Vec<u8> {
    (0..64_u8)
        .map(|index| 0x90 ^ index.wrapping_mul(5))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

/// The forms a derived `Debug` or a hex dump prints for `bytes`: lowercase and
/// uppercase hex of the whole value and of its first eight bytes, the decimal
/// list of the whole value and the comma-joined run of the first eight.
fn forms(bytes: &[u8]) -> Vec<String> {
    let head = &bytes[..8];
    vec![
        hex(bytes),
        hex(bytes).to_uppercase(),
        hex(head),
        hex(head).to_uppercase(),
        format!("{bytes:?}"),
        head.iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(", "),
    ]
}

/// What `shown` holds of `secrets`, each as the form that was found.
fn leaks(shown: &str, secrets: &[(&str, Vec<u8>)]) -> Vec<String> {
    secrets
        .iter()
        .flat_map(|(label, bytes)| {
            forms(bytes)
                .into_iter()
                .filter(|form| shown.contains(form.as_str()))
                .map(move |form| format!("{label} as {form}"))
        })
        .collect()
}

fn assert_holds_none_of(shown: &str, secrets: &[(&str, Vec<u8>)]) {
    assert_eq!(leaks(shown, secrets), Vec::<String>::new(), "{shown}");
}

fn name_of(blob: &[u8]) -> IntroBlobName {
    IntroBlobName::new(*BlobDigest::of(blob).as_bytes())
}

#[test]
fn the_check_finds_every_form_of_a_secret_in_a_leaking_line() {
    // The positive twin of the tests below: a line that does hold the bytes is
    // reported in each form, so a pass of the others means absence.
    let blob = blob();
    let secrets = [("the blob", blob.clone())];
    for form in forms(&blob) {
        let found = leaks(&format!("Leaky({form})"), &secrets);
        assert!(
            found.contains(&format!("the blob as {form}")),
            "{form}: {found:?}"
        );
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
    assert_holds_none_of(
        &shown,
        &[("the blob", blob), ("the name after its prefix", name_rest)],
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
    assert_holds_none_of(&shown, &[("the blob", blob)]);
}

#[test]
fn debug_of_a_proven_blob_shows_its_length_and_timestamp_and_no_blob_digest_or_signature_byte() {
    let blob = blob();
    let mailbox = MailboxId::new([0x21; 32]);
    let key = MailboxWriteKey::generate_for_tests().unwrap();
    let proof = MailboxWriteProof::sign(&key, &mailbox, 1_800_000_000_000, &blob).unwrap();
    let signature = proof.signature().as_bytes().to_vec();
    let proven = ProvenBlob::new(&blob, proof);
    let digest = proven.digest().as_bytes().to_vec();

    let shown = format!("{proven:?}");

    assert_eq!(
        shown,
        format!(
            "ProvenBlob {{ blob_len: {}, timestamp_ms: 1800000000000, .. }}",
            blob.len()
        )
    );
    assert_holds_none_of(
        &shown,
        &[
            ("the blob", blob),
            ("the digest", digest),
            ("the write signature", signature),
        ],
    );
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
    let keys = alice.keys();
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
    assert!(stores.has_identity_doc(&alice.id()).unwrap());

    let shown = format!("{stores:?}");

    assert_eq!(shown, "DirectoryStores { .. }");
    assert_holds_none_of(
        &shown,
        &[
            ("the account id", alice.id().to_vec()),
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
        ],
    );
    let data_dir = data.path().to_str().unwrap();
    assert!(!shown.contains(data_dir), "{shown} holds {data_dir}");
    assert!(
        !shown.contains(pigeon_node::directory::DIRECTORY_DB_FILE),
        "{shown}"
    );
}
