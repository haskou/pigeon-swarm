// SPDX-License-Identifier: AGPL-3.0-only
//! The entry that takes a public invitation and keeps its admission token
//! (ADR 0021 section 2.3.1), on a real profile over a `SQLCipher` file: what is
//! kept and under which name, what is refused and leaves nothing behind, the
//! replace, the sweep of expired records when a messenger starts, and that no
//! log and no error shows the token.
//!
//! Expected API (`crate::profile::admission`):
//! - `Profile::keep_admission_token(&self, network: &NetworkId,
//!   invitation_text: &[u8], clock: &dyn Clock) -> Result<(), SdkError>`:
//!   reads the text with `pigeon_proto::invitation::Invitation::parse` at the
//!   clock, converts the token once with `AdmissionToken::from_wire`, and keeps
//!   the issuer's entries in one transaction (`pigeon_store::admission_tokens`).
//! - Refusals: `SdkError::Invitation(InvitationError)` for every refusal of the
//!   reader (an expired invitation is `InvitationError::Expired`),
//!   `SdkError::InvitationWithoutToken` for an invitation with no token.
//! - `Messenger::new` deletes every record whose expiry is at or before the
//!   clock it is given.
//! - `Profile::admission_held_for_test(&self, network: &NetworkId,
//!   issuer_peer_id: &[u8]) -> Result<bool, StoreError>` (`test-support`).

use std::sync::Arc;

use pigeon_crypto::admission_token::AdmissionToken;
use pigeon_crypto::clock::Clock;
use pigeon_crypto::log_forms::{self, Watched};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::invitation::{Invitation, InvitationEntry, InvitationError};
use pigeon_store::admission_tokens::{self, HeldAdmission};
use zeroize::Zeroizing;

use crate::{
    Messenger, Profile, error::SdkError, identifiers::NetworkId,
    profile::tests::log_capture::Capture, test_profile_net::ProfileNet,
    test_type_probes::implements,
};

const SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();
const PASSWORD: &[u8] = b"admission token test password";
const TOKEN: &str = "00112233445566778899aabbccddeeff0123456789abcdef0f1e2d3c4b5a6978";
const OTHER_TOKEN: &str = "f0e1d2c3b4a5968778695a4b3c2d1e0ffedcba98765432100123456789abcdef";
/// The clock of every test, Unix seconds, and in milliseconds.
const NOW_SECS: u64 = 1_800_000_000;
const NOW_MS: u64 = NOW_SECS * 1_000;
/// One day, the lifetime of the invitations of these tests.
const DAY_MS: u64 = 86_400_000;
/// Ed25519 `PeerId` header: identity multihash, 36 bytes, protobuf type 1.
const PEER_ID_HEADER: [u8; 6] = [0x00, 0x24, 0x08, 0x01, 0x12, 0x20];
const P2P_PREFIX: [u8; 3] = [0xa5, 0x03, 0x26];
const ISSUER_KEY: u8 = 0x11;
const OTHER_KEY: u8 = 0x22;

fn peer_id(key: u8) -> Vec<u8> {
    let mut id = PEER_ID_HEADER.to_vec();
    id.extend([key; 32]);
    id
}

/// `/ip4/192.0.2.<last>/tcp/4001/p2p/<id of key>`, a documentation address.
fn tcp4(last: u8, key: u8) -> Vec<u8> {
    let mut entry = vec![0x04, 192, 0, 2, last, 0x06];
    entry.extend(4001_u16.to_be_bytes());
    entry.extend(P2P_PREFIX);
    entry.extend(peer_id(key));
    entry
}

/// Two entries of the issuer and one of another node, ascending; the issuer is
/// the first.
fn three_entries() -> Vec<Vec<u8>> {
    vec![tcp4(1, ISSUER_KEY), tcp4(2, ISSUER_KEY), tcp4(3, OTHER_KEY)]
}

/// The text of an invitation of `entries`, valid before `expires_at_ms`, with
/// `token` issued by the entry at `issuer` when there is one.
fn invitation_text(
    expires_at_ms: u64,
    token: Option<&str>,
    issuer: usize,
    entries: &[Vec<u8>],
) -> Zeroizing<String> {
    let token = token.map(|printed| {
        (
            AdmissionToken::from_printed(printed).unwrap().to_wire(),
            issuer,
        )
    });
    let entries = entries
        .iter()
        .map(|bytes| InvitationEntry::from_bytes(bytes).unwrap())
        .collect();
    Invitation::new(expires_at_ms, token, entries)
        .unwrap()
        .to_text()
}

fn network(name: &[u8]) -> NetworkId {
    NetworkId::new(name.to_vec()).unwrap()
}

fn clock() -> ManualClock {
    ManualClock::at_unix_secs(NOW_SECS)
}

struct Bench {
    _directory: tempfile::TempDir,
    profile: Profile,
}

impl Bench {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let profile =
            Profile::open_or_create(&directory.path().join("profile.db"), PASSWORD, SEED).unwrap();
        Self {
            _directory: directory,
            profile,
        }
    }

    fn keep(&self, network: &NetworkId, text: &str, clock: &dyn Clock) -> Result<(), SdkError> {
        self.profile
            .keep_admission_token(network, text.as_bytes(), clock)
    }

    fn held(&self, network: &NetworkId, issuer_key: u8) -> Option<HeldAdmission> {
        admission_tokens::load(
            &self.profile.database,
            network.as_proto(),
            &peer_id(issuer_key),
        )
        .unwrap()
    }

    fn record_count(&self) -> usize {
        self.profile
            .database
            .names_with_prefix("admission.token.v1.")
            .unwrap()
            .len()
    }
}

#[test]
fn an_invitation_with_a_token_keeps_the_token_and_only_the_issuer_entries() {
    let bench = Bench::new();
    let public = network(b"public");
    let text = invitation_text(NOW_MS + DAY_MS, Some(TOKEN), 0, &three_entries());

    bench.keep(&public, &text, &clock()).unwrap();

    let held = bench.held(&public, ISSUER_KEY).expect("the token is kept");
    assert_eq!(held.token().to_printed().as_str(), TOKEN);
    assert_eq!(held.expires_at_ms(), NOW_MS + DAY_MS);
    assert_eq!(held.issuer(), peer_id(ISSUER_KEY).as_slice());
    let entries: Vec<&[u8]> = held.entries().iter().map(AsRef::as_ref).collect();
    assert_eq!(
        entries,
        vec![
            tcp4(1, ISSUER_KEY).as_slice(),
            tcp4(2, ISSUER_KEY).as_slice()
        ]
    );
    assert!(bench.held(&public, OTHER_KEY).is_none());
    assert_eq!(bench.record_count(), 1);
    assert!(
        bench
            .profile
            .admission_held_for_test(&public, &peer_id(ISSUER_KEY))
            .unwrap()
    );
}

#[test]
fn the_issuer_is_the_entry_the_invitation_names_not_the_first_one() {
    let bench = Bench::new();
    let public = network(b"public");
    let text = invitation_text(NOW_MS + DAY_MS, Some(TOKEN), 2, &three_entries());

    bench.keep(&public, &text, &clock()).unwrap();

    assert!(bench.held(&public, ISSUER_KEY).is_none());
    let held = bench.held(&public, OTHER_KEY).expect("kept for the issuer");
    let entries: Vec<&[u8]> = held.entries().iter().map(AsRef::as_ref).collect();
    assert_eq!(entries, vec![tcp4(3, OTHER_KEY).as_slice()]);
}

#[test]
fn every_address_of_a_kept_invitation_is_a_known_node_of_its_network() {
    let bench = Bench::new();
    let public = network(b"public");
    let entries = three_entries();
    let text = invitation_text(NOW_MS + DAY_MS, Some(TOKEN), 0, &entries);

    bench.keep(&public, &text, &clock()).unwrap();

    let known = bench.profile.nodes_of_network(public.as_proto()).unwrap();
    let known: Vec<&[u8]> = known.iter().map(|node| node.address().as_ref()).collect();
    assert_eq!(known, entries);
}

#[test]
fn an_invitation_without_a_token_is_refused_and_keeps_nothing() {
    let bench = Bench::new();
    let text = invitation_text(NOW_MS + DAY_MS, None, 0, &three_entries());

    let public = network(b"public");
    let outcome = bench.keep(&public, &text, &clock());

    assert_eq!(outcome, Err(SdkError::InvitationWithoutToken));
    assert_eq!(bench.record_count(), 0);
    let known = bench.profile.nodes_of_network(public.as_proto()).unwrap();
    assert_eq!(known, []);
}

#[test]
fn an_invitation_is_kept_up_to_the_last_millisecond_before_its_expiry() {
    let bench = Bench::new();
    let public = network(b"public");
    let text = invitation_text(NOW_MS + 1_000, Some(TOKEN), 0, &three_entries());
    let at_last_millisecond = clock();
    at_last_millisecond.advance(std::time::Duration::from_millis(999));

    bench.keep(&public, &text, &at_last_millisecond).unwrap();

    assert!(bench.held(&public, ISSUER_KEY).is_some());
}

#[test]
fn an_expired_invitation_is_refused_and_keeps_nothing() {
    let bench = Bench::new();
    let text = invitation_text(NOW_MS + 1_000, Some(TOKEN), 0, &three_entries());
    let at_expiry = clock();
    at_expiry.advance(std::time::Duration::from_millis(1_000));

    let outcome = bench.keep(&network(b"public"), &text, &at_expiry);

    assert_eq!(outcome, Err(SdkError::Invitation(InvitationError::Expired)));
    assert_eq!(bench.record_count(), 0);
}

#[test]
fn a_text_the_reader_refuses_keeps_nothing_and_is_not_echoed() {
    let bench = Bench::new();
    let text = invitation_text(NOW_MS + DAY_MS, Some(TOKEN), 0, &three_entries());
    let damaged = format!("{}0", text.as_str());

    let outcome = bench.keep(&network(b"public"), &damaged, &clock());

    let Err(error) = outcome else {
        panic!("a damaged text was kept");
    };
    assert!(matches!(error, SdkError::Invitation(_)), "{error:?}");
    assert_eq!(bench.record_count(), 0);
    log_forms::assert_no_leaks(
        &format!("{error} {error:?}"),
        &[
            Watched::text("the invitation", text.as_str()),
            Watched::text("the token", TOKEN),
        ],
    );
}

#[test]
fn a_new_invitation_of_the_same_issuer_and_network_replaces_the_kept_token() {
    let bench = Bench::new();
    let public = network(b"public");
    let first = invitation_text(NOW_MS + DAY_MS, Some(TOKEN), 0, &three_entries());
    let second = invitation_text(NOW_MS + 2 * DAY_MS, Some(OTHER_TOKEN), 0, &three_entries());

    bench.keep(&public, &first, &clock()).unwrap();
    bench.keep(&public, &second, &clock()).unwrap();

    assert_eq!(bench.record_count(), 1);
    let held = bench.held(&public, ISSUER_KEY).expect("the new token");
    assert_eq!(held.token().to_printed().as_str(), OTHER_TOKEN);
    assert_eq!(held.expires_at_ms(), NOW_MS + 2 * DAY_MS);
}

#[test]
fn the_same_issuer_in_two_networks_keeps_two_tokens() {
    let bench = Bench::new();
    let text = invitation_text(NOW_MS + DAY_MS, Some(TOKEN), 0, &three_entries());

    bench.keep(&network(b"public"), &text, &clock()).unwrap();
    bench.keep(&network(b"private"), &text, &clock()).unwrap();

    assert_eq!(bench.record_count(), 2);
}

#[test]
fn a_messenger_start_deletes_the_expired_tokens_and_keeps_the_others() {
    let bench = Bench::new();
    let (soon, later) = (network(b"soon"), network(b"later"));
    let expiring = invitation_text(NOW_MS + 1_000, Some(TOKEN), 0, &three_entries());
    let lasting = invitation_text(NOW_MS + DAY_MS, Some(OTHER_TOKEN), 0, &three_entries());
    bench.keep(&soon, &expiring, &clock()).unwrap();
    bench.keep(&later, &lasting, &clock()).unwrap();

    let before_expiry = Arc::new(clock());
    before_expiry.advance(std::time::Duration::from_millis(999));
    drop(Messenger::new(ProfileNet::default(), &bench.profile, before_expiry).unwrap());
    assert!(bench.held(&soon, ISSUER_KEY).is_some(), "not expired yet");

    let at_expiry = Arc::new(clock());
    at_expiry.advance(std::time::Duration::from_millis(1_000));
    drop(Messenger::new(ProfileNet::default(), &bench.profile, at_expiry).unwrap());

    assert!(bench.held(&soon, ISSUER_KEY).is_none());
    assert!(bench.held(&later, ISSUER_KEY).is_some());
}

#[test]
fn the_kept_token_reaches_no_log_and_no_error() {
    let capture = Capture::install();
    let bench = Bench::new();
    let public = network(b"public");
    let kept = invitation_text(NOW_MS + DAY_MS, Some(TOKEN), 0, &three_entries());
    let expired = invitation_text(NOW_MS + 1, Some(OTHER_TOKEN), 0, &three_entries());
    bench.keep(&public, &kept, &clock()).unwrap();
    let late = clock();
    late.advance(std::time::Duration::from_millis(1));
    let refused = bench.keep(&public, &expired, &late).unwrap_err();

    let token_bytes = |printed: &str| {
        AdmissionToken::from_printed(printed)
            .unwrap()
            .to_wire()
            .as_wire_bytes()
            .to_vec()
    };
    let printed = format!("{}\n{refused} {refused:?}", capture.text());
    log_forms::assert_no_leaks(
        &printed,
        &[
            Watched::text("the kept token", TOKEN),
            Watched::bytes("the kept token bytes", &token_bytes(TOKEN)),
            Watched::text("the refused token", OTHER_TOKEN),
            Watched::bytes("the refused token bytes", &token_bytes(OTHER_TOKEN)),
            Watched::text("the kept invitation", kept.as_str()),
            Watched::text("the refused invitation", expired.as_str()),
        ],
    );
}

#[test]
fn the_held_record_type_cannot_be_copied_printed_or_serialized() {
    assert!(!implements!(HeldAdmission: Clone));
    assert!(!implements!(HeldAdmission: std::fmt::Debug));
    assert!(!implements!(HeldAdmission: std::fmt::Display));
    assert!(!implements!(HeldAdmission: serde::Serialize));
}
