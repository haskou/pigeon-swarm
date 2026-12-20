// SPDX-License-Identifier: AGPL-3.0-only
//! What the command turns its addresses into: the own `PeerId` on each, the
//! order, the refusals of an address with its place, and the invitation that
//! `pigeon_proto::invitation` writes from them and reads back. The shapes of
//! the text, the caps and the token coding are tested in `pigeon-proto`.

use std::{fs, io, path::PathBuf};

use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use pigeon_platform::error_chain::chain_text;
use pigeon_proto::{
    invitation::{Invitation, MAX_ENTRIES},
    mailbox_v1::AdmissionTokenBytes,
};

use super::{InvitationCliError, InvitationRequest, check_count_and_form, entries_of, run};
use crate::{
    admission_cli::tests::{DB_FILE, Place, TOKEN_NODE, clock},
    admission_tokens::{TokenId, TokenTtl},
    identity::test_keypair,
    millis::node_time_ms,
    store::AdmissionTokenFile,
};

const NOW_MS: u64 = 1_800_000_000_000;
const HOUR_MS: u64 = 3_600_000;
const TOKEN: [u8; 32] = *b"canary-token-0123456789-abcdefgh";

const SHAPES: [&str; 4] = [
    "/ip4/192.0.2.7/tcp/4001",
    "/ip6/2001:db8::7/tcp/4001",
    "/ip4/192.0.2.7/udp/4001/quic-v1",
    "/ip6/2001:db8::7/udp/4001/quic-v1",
];

fn peer() -> PeerId {
    test_keypair().public().to_peer_id()
}

fn address(text: &str) -> Multiaddr {
    text.parse().unwrap()
}

// ---- the addresses the operator gives ----

#[test]
fn no_address_and_nine_addresses_are_refused_and_eight_are_not() {
    let one = address(SHAPES[0]);
    assert!(matches!(
        check_count_and_form(&[]),
        Err(InvitationCliError::AddressCount)
    ));
    assert!(matches!(
        check_count_and_form(&vec![one.clone(); MAX_ENTRIES + 1]),
        Err(InvitationCliError::AddressCount)
    ));
    assert!(check_count_and_form(&vec![one; MAX_ENTRIES]).is_ok());
}

#[test]
fn an_address_that_names_a_node_is_refused_with_its_place() {
    let named = address(SHAPES[0]).with(Protocol::P2p(peer()));

    let outcome = check_count_and_form(&[address(SHAPES[1]), named]);

    assert!(
        matches!(
            outcome,
            Err(InvitationCliError::AddressNamesANode { position: 2 })
        ),
        "{outcome:?}"
    );
}

#[test]
fn the_entries_end_in_the_own_peer_id_and_come_out_in_ascending_order() {
    let own = peer();
    let given = [address(SHAPES[3]), address(SHAPES[0]), address(SHAPES[2])];

    let entries = entries_of(&given, own).unwrap();

    assert_eq!(entries.len(), 3);
    assert!(
        entries
            .windows(2)
            .all(|pair| pair[0].as_ref() < pair[1].as_ref())
    );
    for entry in &entries {
        let read = Multiaddr::try_from(entry.as_ref().to_vec()).unwrap();
        assert_eq!(read.iter().last(), Some(Protocol::P2p(own)));
    }
}

#[test]
fn the_same_address_twice_is_refused_with_the_place_of_the_second() {
    let given = [address(SHAPES[0]), address(SHAPES[1]), address(SHAPES[0])];

    let outcome = entries_of(&given, peer());

    assert!(
        matches!(
            outcome,
            Err(InvitationCliError::AddressTwice { position: 3 })
        ),
        "{:?}",
        outcome.err()
    );
}

#[test]
fn an_address_the_format_refuses_is_named_by_its_place() {
    // The entry table of shapes and address classes is tested in `pigeon-proto`;
    // here one refused address shows that its place, as given, reaches the error.
    let outcome = entries_of(
        &[address(SHAPES[0]), address("/ip4/127.0.0.1/tcp/4001")],
        peer(),
    );

    assert!(
        matches!(
            outcome,
            Err(InvitationCliError::AddressRefused { position: 2 })
        ),
        "{:?}",
        outcome.err()
    );
}

#[test]
fn a_private_address_is_taken_which_the_dialler_judges_later() {
    assert!(entries_of(&[address("/ip4/10.0.0.5/tcp/4001")], peer()).is_ok());
}

// ---- the invitation made from them ----

#[test]
fn the_entries_and_the_token_read_back_from_the_text_the_writer_makes() {
    let given = [address(SHAPES[1]), address(SHAPES[0])];
    let entries = entries_of(&given, peer()).unwrap();
    let first = entries[0].clone();

    let invitation = Invitation::new(
        NOW_MS + HOUR_MS,
        Some((AdmissionTokenBytes::from_array(&TOKEN), 0)),
        entries,
    )
    .unwrap();
    let read = Invitation::parse(invitation.to_text().as_bytes(), NOW_MS).unwrap();

    assert_eq!(read.entries().len(), 2);
    assert_eq!(read.entries()[0], first);
    assert_eq!(read.expires_at_ms(), NOW_MS + HOUR_MS);
    assert_eq!(read.admission_token().unwrap().as_wire_bytes(), &TOKEN);
    assert_eq!(read.issuer(), Some(&first));
}

#[test]
fn the_messages_name_the_place_and_never_an_address() {
    let refused = InvitationCliError::AddressRefused { position: 2 }.to_string();
    let named = InvitationCliError::AddressNamesANode { position: 1 }.to_string();

    assert!(refused.contains("address 2"), "{refused}");
    assert!(named.contains("address 1"), "{named}");
}

// ---- a token that was stored and could not be handed over ----

/// An output that fails on its first write, after it noted the ids of the
/// tokens the registry holds and, when asked, deleted the registry: the
/// command stored a token, then cannot hand the invitation over.
struct FailingOutput {
    registry: PathBuf,
    delete_registry: bool,
    stored: Vec<TokenId>,
    /// What the command tried to write: the text of the invitation.
    received: Vec<u8>,
}

impl io::Write for FailingOutput {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.received.extend_from_slice(buffer);
        let file = AdmissionTokenFile::open(&self.registry).unwrap();
        self.stored = file
            .list(node_time_ms(&clock()))
            .unwrap()
            .into_iter()
            .map(|entry| entry.id)
            .collect();
        drop(file);
        if self.delete_registry {
            fs::remove_file(&self.registry)?;
        }
        Err(io::Error::other("the output is closed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Bytes of `PIGEON://INVITE/`, and the length of the runs of symbols that must
/// not appear in a message.
const PREFIX_LEN: usize = 16;
const SYMBOL_RUN: usize = 8;

fn token_request() -> InvitationRequest {
    InvitationRequest {
        with_token: true,
        ttl: TokenTtl::DEFAULT,
        addresses: vec![address(SHAPES[0])],
        out: None,
    }
}

#[test]
fn a_token_that_could_not_be_handed_over_is_taken_out_again_and_the_cause_is_shown() {
    let place = Place::started(&TOKEN_NODE);
    let mut out = FailingOutput {
        registry: place.registry(),
        delete_registry: false,
        stored: Vec::new(),
        received: Vec::new(),
    };

    let error = run(&token_request(), &place.config, DB_FILE, &clock(), &mut out).unwrap_err();

    assert_eq!(
        out.stored.len(),
        1,
        "a token was stored before the hand over"
    );
    assert!(matches!(error, InvitationCliError::Output(_)), "{error:?}");
    assert!(place.tokens().is_empty(), "the token was taken out again");
}

#[test]
fn a_token_that_cannot_be_taken_out_again_is_named_by_its_id_and_never_by_its_bytes() {
    let place = Place::started(&TOKEN_NODE);
    let mut out = FailingOutput {
        registry: place.registry(),
        delete_registry: true,
        stored: Vec::new(),
        received: Vec::new(),
    };

    let error = run(&token_request(), &place.config, DB_FILE, &clock(), &mut out).unwrap_err();

    let [stored] = out.stored[..] else {
        panic!("one token was stored: {:?}", out.stored);
    };
    let shown = error.to_string();
    assert!(
        matches!(&error, InvitationCliError::TokenKept { id, .. } if *id == stored),
        "{error:?}"
    );
    assert!(shown.contains(&stored.to_string()), "{shown}");
    assert!(shown.contains("revoke"), "{shown}");
    assert!(
        chain_text(&error).ends_with(": cannot write the invitation: the output is closed"),
        "the cause of the failed hand over is kept: {}",
        chain_text(&error)
    );
    // The text the command tried to hand over holds the token symbols: no run
    // of them, and no prefix, reaches what the operator or a log sees.
    let text = std::str::from_utf8(&out.received).unwrap();
    let symbols = text.trim_end().split_at(PREFIX_LEN).1;
    assert!(symbols.len() > 2 * SYMBOL_RUN, "{text}");
    let shown = format!("{} {error:?}", chain_text(&error));
    for run in symbols.as_bytes().windows(SYMBOL_RUN) {
        let run = std::str::from_utf8(run).unwrap();
        assert!(!shown.contains(run), "a run of the token symbols is shown");
    }
    assert!(!shown.to_ascii_lowercase().contains("pigeon://"), "{shown}");
}
