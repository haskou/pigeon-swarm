// SPDX-License-Identifier: AGPL-3.0-only
//! What the node keeps of an invitation: its addresses and nothing else, and
//! what it refuses to read, without ever showing the text.

use std::{fs, path::PathBuf};

use libp2p::{Multiaddr, multiaddr::Protocol};
use pigeon_platform::{
    clock::ManualClock,
    data_dir::{private_tempdir, set_permission_bits},
    error_chain::chain_text,
};
use pigeon_proto::{
    invitation::{Invitation, InvitationEntry, MAX_TEXT_BYTES},
    mailbox_v1::AdmissionTokenBytes,
};

use super::{IntakeError, entries_of, read_entries};
use crate::{config::InvitationSource, identity::test_keypair};

const NOW_SECS: u64 = 1_800_000_000;
const NOW_MS: u64 = NOW_SECS * 1_000;
const TOKEN: [u8; 32] = *b"canary-token-0123456789-abcdefgh";

fn clock() -> ManualClock {
    ManualClock::at_unix_secs(NOW_SECS)
}

fn entry(text: &str) -> Vec<u8> {
    let address: Multiaddr = text.parse().unwrap();
    address
        .with(Protocol::P2p(test_keypair().public().to_peer_id()))
        .to_vec()
}

/// The text of an invitation made by the writer of `pigeon_proto`.
fn invitation(expires_at_ms: u64, token: Option<&[u8; 32]>, entries: &[Vec<u8>]) -> String {
    let entries = entries
        .iter()
        .map(|entry| InvitationEntry::from_bytes(entry).unwrap())
        .collect();
    let token = token.map(|token| (AdmissionTokenBytes::from_array(token), 0));
    Invitation::new(expires_at_ms, token, entries)
        .unwrap()
        .to_text()
        .to_string()
}

fn valid() -> String {
    let mut entries = vec![
        entry("/ip4/192.0.2.7/tcp/4001"),
        entry("/ip6/2001:db8::7/tcp/4001"),
    ];
    entries.sort();
    invitation(NOW_MS + 3_600_000, Some(&TOKEN), &entries)
}

fn file_with(text: &str, mode: u32) -> (tempfile::TempDir, InvitationSource) {
    let directory = private_tempdir().unwrap();
    let path = directory.path().join("invitation");
    fs::write(&path, text).unwrap();
    assert!(set_permission_bits(&path, mode).unwrap());
    (directory, InvitationSource::File(path))
}

fn refusal(source: &InvitationSource) -> IntakeError {
    read_entries(source, &clock()).expect_err("the invitation must be refused")
}

/// What the process prints for `error`: the chain of `main`, and the debug text
/// a log line could carry.
fn printed(error: &IntakeError) -> String {
    format!("{} {error:?}", chain_text(error))
}

#[test]
fn the_node_keeps_the_addresses_in_the_order_of_the_invitation() {
    let (_directory, source) = file_with(&valid(), 0o600);

    let kept = read_entries(&source, &clock()).unwrap();

    let texts: Vec<String> = kept.iter().map(ToString::to_string).collect();
    assert_eq!(texts.len(), 2);
    assert!(
        texts
            .iter()
            .any(|text| text.starts_with("/ip4/192.0.2.7/tcp/4001/p2p/")),
        "{texts:?}"
    );
    assert!(
        texts
            .iter()
            .any(|text| text.starts_with("/ip6/2001:db8::7/tcp/4001/p2p/")),
        "{texts:?}"
    );
}

#[test]
fn no_byte_of_the_token_reaches_what_the_node_keeps() {
    let kept = entries_of(valid().as_bytes(), NOW_MS).unwrap();

    for address in &kept {
        let bytes = address.to_vec();
        assert!(
            !bytes.windows(TOKEN.len()).any(|window| window == TOKEN),
            "the token is in {address}"
        );
        let shown = format!("{address} {address:?}");
        assert!(!shown.contains("canary-token"), "{shown}");
    }
}

#[test]
fn an_invitation_with_and_without_a_token_gives_the_same_addresses() {
    let entries = [entry("/ip4/192.0.2.7/tcp/4001")];
    let with = invitation(NOW_MS + 3_600_000, Some(&TOKEN), &entries);
    let without = invitation(NOW_MS + 3_600_000, None, &entries);

    assert_eq!(
        entries_of(with.as_bytes(), NOW_MS).unwrap(),
        entries_of(without.as_bytes(), NOW_MS).unwrap()
    );
}

#[test]
fn an_expired_invitation_is_refused() {
    // The reader owns the rule of the expiry, with its far bound; one case shows
    // that the node reads against its own clock.
    let text = invitation(NOW_MS, None, &[entry("/ip4/192.0.2.7/tcp/4001")]);
    let (_directory, source) = file_with(&text, 0o600);

    let error = refusal(&source);

    assert!(matches!(error, IntakeError::Invalid(_)), "{error:?}");
}

#[test]
fn the_refusal_of_a_bad_invitation_says_it_is_not_valid_and_shows_no_text() {
    let canary = "PIGEON://INVITE/CANARYCANARYCANARY\n";
    let (_directory, source) = file_with(canary, 0o600);

    let error = refusal(&source);

    let shown = printed(&error);
    assert!(matches!(error, IntakeError::Invalid(_)), "{shown}");
    assert!(
        chain_text(&error).ends_with("not a valid invitation"),
        "{shown}"
    );
    assert!(!shown.contains("CANARY"), "{shown}");
}

#[test]
fn a_file_open_to_others_is_refused_before_it_is_read() {
    // The platform holds every permission bit; one case shows the intake uses it.
    let (_directory, source) = file_with(&valid(), 0o644);

    let error = refusal(&source);

    assert!(matches!(error, IntakeError::File(_)), "{error:?}");
    assert!(
        !chain_text(&error).contains("PIGEON"),
        "{}",
        chain_text(&error)
    );
}

#[test]
fn a_file_over_the_cap_is_refused_and_one_at_the_cap_is_read() {
    let (_directory, over) = file_with(&"A".repeat(MAX_TEXT_BYTES + 1), 0o600);
    let (_other, at_cap) = file_with(&"A".repeat(MAX_TEXT_BYTES), 0o600);

    assert!(matches!(refusal(&over), IntakeError::File(_)));
    assert!(
        matches!(refusal(&at_cap), IntakeError::Invalid(_)),
        "a file of the cap is read, and then refused as an invitation"
    );
}

#[test]
fn a_missing_file_is_refused() {
    let directory = private_tempdir().unwrap();
    let source = InvitationSource::File(directory.path().join("nothing"));

    assert!(matches!(refusal(&source), IntakeError::File(_)));
}

/// A value that holds the invitation prefix, whatever stands before it, is the
/// invitation given where a path belongs: it is refused before any file is
/// looked at, so no failed open can print it as a path.
#[test]
fn an_invitation_given_as_the_value_is_refused_and_never_shown_wherever_the_prefix_stands() {
    for given in [
        "PIGEON://INVITE/CANARYCANARY",
        " PIGEON://INVITE/CANARYCANARY",
        "\"PIGEON://INVITE/CANARYCANARY\"",
        "\nPIGEON://INVITE/CANARYCANARY",
        "dir/PIGEON://INVITE/CANARYCANARY",
        "pigeon://invite/CANARYCANARY",
        "PiGeOn://InViTe/CANARYCANARY",
    ] {
        let source = InvitationSource::File(PathBuf::from(given));

        let error = refusal(&source);

        assert!(
            matches!(error, IntakeError::NotAPath),
            "{given:?}: {error:?}"
        );
        let shown = printed(&error);
        assert!(!shown.contains("CANARY"), "{given:?}: {shown}");
        assert!(!shown.to_ascii_lowercase().contains("pigeon://"), "{shown}");
    }
}

#[test]
fn a_path_that_holds_only_part_of_the_prefix_is_a_path() {
    let directory = private_tempdir().unwrap();
    for name in ["pigeon://x", "PIGEON://INVITE", "pigeon:/invite/x"] {
        let source = InvitationSource::File(directory.path().join(name));

        assert!(
            matches!(refusal(&source), IntakeError::File(_)),
            "{name}: a missing file, not a refusal of the form"
        );
    }
}
