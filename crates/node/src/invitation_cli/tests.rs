// SPDX-License-Identifier: AGPL-3.0-only
//! What the command turns its addresses into: the own `PeerId` on each, the
//! order, the refusals of an address with its place, and the invitation that
//! `pigeon_proto::invitation` writes from them and reads back. The shapes of
//! the text, the caps and the token coding are tested in `pigeon-proto`.

use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use pigeon_proto::{
    invitation::{Invitation, MAX_ENTRIES},
    mailbox_v1::AdmissionTokenBytes,
};

use super::{InvitationCliError, check_count_and_form, entries_of};
use crate::identity::test_keypair;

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
