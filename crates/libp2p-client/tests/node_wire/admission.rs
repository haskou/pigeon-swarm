// SPDX-License-Identifier: AGPL-3.0-only
//! A node that admits new mailboxes by token, on the real wire (ADR 0021
//! section 2.3.1): the client that took an invitation with the node's token
//! registers, one without a token is answered `REGISTRATION_CLOSED`, a spent
//! token is answered the same and dropped, and the token goes only to the
//! node that issued it. The tokens are issued by the real node
//! (`pigeon-node admission-token issue`).
//!
//! An invitation entry may not name a loopback address, so the invitations
//! here carry a documentation address (`192.0.2.0/24`) with the node's real
//! peer id; the client reaches the node at the address of its roles and binds
//! the token to the peer id its handshake proved, never to the entry address.
//! That a node which is not the issuer got no token byte cannot be seen on
//! this wire (it answers `REGISTRATION_CLOSED` to a missing and to an unknown
//! token alike): the SDK tests prove it with a node double.
//!
//! Expected support API (`tests/support/node_process.rs`):
//! `NodeProcess::token_node(tokens: usize) -> (NodeProcess, String, Vec<String>)`:
//! a node in `--mailbox-admission token` mode, its loopback address (taken
//! after the restart that follows the issue) and `tokens` printed tokens it
//! issued, on one data directory, so the peer id stays; the output of the
//! issue run is not part of `log_bytes`.

use std::sync::Arc;

use pigeon_crypto::admission_token::AdmissionToken;
use pigeon_crypto::log_forms::{self, Watched};
use pigeon_libp2p_client::{
    Libp2pConnector,
    libp2p_node::{ClassU, Libp2pNode},
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::invitation::{Invitation, InvitationEntry};
use pigeon_proto::mailbox_v1::ErrorCode;
use pigeon_sdk::{
    Messenger, Profile,
    error::{SdkError, TransportError},
};

use super::{BOB_SEED, profile_of, public, roles};
use crate::support::{log_capture::Capture, node_process::NodeProcess, now_ms};

const CAROL_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_c();
/// `/p2p` (421 as a varint) and the multihash length 38.
const P2P_PREFIX: [u8; 3] = [0xa5, 0x03, 0x26];
/// One hour, well inside the token lifetime the node gives.
const HOUR_MS: u64 = 3_600_000;

/// The peer id of the node at `address`, as a handshake proves it.
async fn peer_id_at(address: &str) -> Vec<u8> {
    Libp2pNode::<ClassU>::connect(address)
        .await
        .unwrap()
        .node_peer_id()
}

/// `/ip4/192.0.2.<last>/tcp/4001/p2p/<peer>`: a documentation address with a
/// real peer id.
fn entry(last: u8, peer: &[u8]) -> InvitationEntry {
    let mut bytes = vec![0x04, 192, 0, 2, last, 0x06];
    bytes.extend(4001_u16.to_be_bytes());
    bytes.extend(P2P_PREFIX);
    bytes.extend(peer);
    InvitationEntry::from_bytes(&bytes).unwrap()
}

/// The text of an invitation of `entries` (ascending) whose token `printed`
/// was issued by the entry at `issuer`.
fn invitation(printed: &str, issuer: usize, entries: Vec<InvitationEntry>) -> Vec<u8> {
    let token = AdmissionToken::from_printed(printed).unwrap().to_wire();
    Invitation::new(now_ms() + HOUR_MS, Some((token, issuer)), entries)
        .unwrap()
        .to_text()
        .as_bytes()
        .to_vec()
}

fn keep(profile: &Profile, text: &[u8]) {
    profile
        .keep_admission_token(&public(), text, &SystemClock)
        .unwrap();
}

fn held(profile: &Profile, peer: &[u8]) -> bool {
    profile.admission_held_for_test(&public(), peer).unwrap()
}

async fn publish(profile: &Profile, address: &str) -> Result<(), SdkError> {
    let messenger = Messenger::new(Libp2pConnector, profile, Arc::new(SystemClock)).unwrap();
    messenger
        .publish_inbox(&public(), &roles(&[address]))
        .await
        .map(drop)
}

fn closed() -> Result<(), SdkError> {
    Err(SdkError::Transport(TransportError::Rejected(
        ErrorCode::RegistrationClosed,
    )))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_node_admits_the_holder_of_its_invitation_token_and_the_token_is_spent() {
    let (_node, address, tokens) = NodeProcess::token_node(1);
    let peer = peer_id_at(&address).await;
    let (_directory, bob) = profile_of(BOB_SEED);
    keep(&bob, &invitation(&tokens[0], 0, vec![entry(1, &peer)]));

    assert_eq!(publish(&bob, &address).await, Ok(()));

    assert!(!held(&bob, &peer), "an accepted token is deleted");
    let stored = bob.mailbox_for_test(&public()).unwrap().expect("a mailbox");
    assert_eq!(stored.registration_version(), 1, "no rotation");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_node_answers_a_client_without_a_token_registration_closed() {
    let (_node, address, _tokens) = NodeProcess::token_node(1);
    let (_directory, bob) = profile_of(BOB_SEED);

    assert_eq!(publish(&bob, &address).await, closed());

    let stored = bob.mailbox_for_test(&public()).unwrap().expect("a mailbox");
    assert_eq!(stored.registration_version(), 1, "no rotation");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_spent_token_is_answered_registration_closed_and_its_second_holder_drops_it() {
    let (_node, address, tokens) = NodeProcess::token_node(1);
    let peer = peer_id_at(&address).await;
    let text = invitation(&tokens[0], 0, vec![entry(1, &peer)]);
    let (_bob_directory, bob) = profile_of(BOB_SEED);
    let (_carol_directory, carol) = profile_of(CAROL_SEED);
    keep(&bob, &text);
    keep(&carol, &text);

    assert_eq!(publish(&bob, &address).await, Ok(()));
    assert_eq!(publish(&carol, &address).await, closed());

    assert!(
        !held(&carol, &peer),
        "a closed answer to the token drops it"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn of_two_listed_token_nodes_only_the_issuer_is_sent_the_token() {
    let (_issuer_node, issuer_address, tokens) = NodeProcess::token_node(1);
    let (_other_node, other_address, _other_tokens) = NodeProcess::token_node(1);
    let (issuer, other) = (
        peer_id_at(&issuer_address).await,
        peer_id_at(&other_address).await,
    );
    let (_directory, bob) = profile_of(BOB_SEED);
    keep(
        &bob,
        &invitation(&tokens[0], 0, vec![entry(1, &issuer), entry(2, &other)]),
    );

    assert_eq!(publish(&bob, &other_address).await, closed());
    assert!(
        held(&bob, &issuer),
        "a closed answer without the token keeps it"
    );

    assert_eq!(publish(&bob, &issuer_address).await, Ok(()));
    assert!(!held(&bob, &issuer));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_token_is_in_no_log_of_the_client_or_the_node() {
    let capture = Capture::install();
    let (node, address, tokens) = NodeProcess::token_node(1);
    let peer = peer_id_at(&address).await;
    let (_directory, bob) = profile_of(BOB_SEED);
    let text = invitation(&tokens[0], 0, vec![entry(1, &peer)]);
    keep(&bob, &text);

    assert_eq!(publish(&bob, &address).await, Ok(()));

    let token_bytes = AdmissionToken::from_printed(&tokens[0])
        .unwrap()
        .to_wire()
        .as_wire_bytes()
        .to_vec();
    let logs = format!(
        "{}\n{}",
        capture.text(),
        String::from_utf8_lossy(&node.log_bytes())
    );
    log_forms::assert_no_leaks(
        &logs,
        &[
            Watched::text("the token", &tokens[0]),
            Watched::bytes("the token bytes", &token_bytes),
            Watched::text("the invitation", std::str::from_utf8(&text).unwrap()),
        ],
    );
}
