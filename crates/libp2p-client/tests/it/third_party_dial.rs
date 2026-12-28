// SPDX-License-Identifier: AGPL-3.0-only
//! A node that a contact card or a linking code names is dialled only when the dial filter admits
//! it, unless the person typed that node (threat model section 2.1, "name lookup").
//!
//! The live node is a libp2p responder on a loopback port. The person typed it as
//! `/ip4/127.0.0.1/...`; the card and the code write it as `/dns/localhost/...` and as an address
//! on the local network, which the filter refuses before any socket opens. The dial of a card then
//! goes to the typed address, when that is the one typed node; the dial of a code does not.
//!
//! The nodes of one card are dialled at the same time, so the time between two of the dials tells
//! the author of the card nothing about a third.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{sync::Arc, time::Duration};

use libp2p::PeerId;
use pigeon_core::account::Account;
use pigeon_crypto::{
    clock::timeout,
    identity_records::linking_bundle::temporary::{TemporaryIdentity, sign_linking_bundle},
    mothers,
    registration_id::RegistrationId,
};
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::{clock::SystemClock, timer::TokioTimer};
use pigeon_sdk::node_address::ConnectFailure;
use pigeon_sdk::{
    ContactCard, LinkingCode, Messenger,
    error::{SdkError, TransportError},
    node_address::{ThirdPartyAddresses, TypedNodes},
    port::{DirectoryConnector as _, LinkingConnector as _, NodeConnector as _},
};
use tokio::net::TcpListener;

use crate::support::{
    self,
    ids::{sdk_account, sdk_temporary_id},
    raw_mailbox_responder::RawMailboxResponder,
    test_profile::TestProfile,
};

/// The live node and the three ways to write its address: as the person typed it, as a name, and
/// as an address on the local network with the same port and node id.
struct Node {
    _responder: RawMailboxResponder,
    typed: String,
    as_name: String,
    on_the_lan: String,
}

async fn live_node() -> Node {
    let responder = RawMailboxResponder::start(Vec::new()).await;
    let typed = responder.address().to_owned();
    let tail = typed.strip_prefix("/ip4/127.0.0.1/").unwrap().to_owned();
    Node {
        as_name: format!("/dns/localhost/{tail}"),
        on_the_lan: format!("/ip4/192.168.1.1/{tail}"),
        typed,
        _responder: responder,
    }
}

fn connector_typing(addresses: &[&str]) -> Libp2pConnector {
    Libp2pConnector::new(
        TypedNodes::new(addresses.iter().copied()),
        ThirdPartyAddresses::PublicOnly,
    )
}

fn card_naming(address: &str) -> ContactCard {
    let account =
        Account::from_seed_bytes(mothers::provisioning_a(), RegistrationId::generate()).unwrap();
    ContactCard::new(&sdk_account(&account), &[address.to_owned()]).unwrap()
}

fn code_naming(address: &str) -> LinkingCode {
    let identity = TemporaryIdentity::generate(&SystemClock).unwrap();
    let bundle = sign_linking_bundle(&identity, support::now_ms()).unwrap();
    identity.with_nonce(|nonce| {
        LinkingCode::new(
            address,
            &sdk_temporary_id(&identity),
            *bundle.fingerprint().as_bytes(),
            *nonce,
        )
        .unwrap()
    })
}

/// An address with the host of `written` and a node id that nobody typed.
fn with_another_id(written: &str) -> String {
    const OTHER_NODE: &str = "12D3KooWRwiPkkrH7V9ycCazhdbHNfuDiXaEHaSvCDnoKoyPRX6h";
    let (host, id) = written.rsplit_once("/p2p/").unwrap();
    assert_ne!(id, OTHER_NODE);
    format!("{host}/p2p/{OTHER_NODE}")
}

/// The state that the failed dial carries, which fails the test for any other result.
fn refusal_of<T>(result: Result<T, TransportError>) -> ConnectFailure {
    let Err(error) = result else {
        panic!("the dial must fail");
    };
    ConnectFailure::of(&error).unwrap_or_else(|| panic!("the failure has no state: {error:?}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_contact_card_that_names_the_typed_node_as_a_name_or_a_lan_address_reaches_it() {
    let node = live_node().await;
    let connector = connector_typing(&[&node.typed]);

    for written in [&node.as_name, &node.on_the_lan] {
        let card = card_naming(written);
        let address = card.node_addresses().next().unwrap();

        let by_outbound = connector
            .connect_outbound(pigeon_sdk::port::NetworkEntry::public(), address)
            .await;
        let by_directory = connector
            .connect_directory(pigeon_sdk::port::NetworkEntry::public(), address)
            .await;

        assert!(by_outbound.is_ok(), "{written}: {:?}", by_outbound.err());
        assert!(by_directory.is_ok(), "{written}: {:?}", by_directory.err());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn another_node_id_at_a_refused_address_stays_refused() {
    let node = live_node().await;
    let connector = connector_typing(&[&node.typed]);

    for written in [&node.typed, &node.as_name, &node.on_the_lan] {
        let card = card_naming(&with_another_id(written));
        let address = card.node_addresses().next().unwrap();

        let refused = refusal_of(
            connector
                .connect_outbound(pigeon_sdk::port::NetworkEntry::public(), address)
                .await,
        );

        assert_eq!(refused, ConnectFailure::DestinationRefused, "{written}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn with_two_typed_nodes_the_refusal_stays() {
    let node = live_node().await;
    let second = with_another_id(&node.typed);

    for typed in [[&node.typed, &second], [&second, &node.typed]] {
        let connector = connector_typing(&typed.map(String::as_str));
        for written in [&node.as_name, &node.on_the_lan] {
            let card = card_naming(written);
            let address = card.node_addresses().next().unwrap();

            let refused = refusal_of(
                connector
                    .connect_outbound(pigeon_sdk::port::NetworkEntry::public(), address)
                    .await,
            );

            assert_eq!(refused, ConnectFailure::DestinationRefused, "{written}");
        }
    }
}

/// A node of the person that is down is not an address that the filter refuses.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_address_of_a_stopped_typed_node_fails_as_the_dial_of_the_typed_address() {
    // Nothing listens on port 1 of the loopback.
    let stopped = with_another_id("/ip4/127.0.0.1/tcp/1/p2p/");
    let written = with_another_id("/dns/localhost/tcp/4001/p2p/");
    let connector = connector_typing(&[&stopped]);
    let card = card_naming(&written);

    let failure = refusal_of(
        connector
            .connect_outbound(
                pigeon_sdk::port::NetworkEntry::public(),
                card.node_addresses().next().unwrap(),
            )
            .await,
    );

    assert_eq!(failure, ConnectFailure::ConnectionRefused);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_linking_code_that_names_the_typed_node_as_a_name_or_a_lan_address_is_refused() {
    let node = live_node().await;
    let connector = connector_typing(&[&node.typed]);

    for written in [&node.as_name, &node.on_the_lan] {
        let code = code_naming(written);

        let refused = refusal_of(
            connector
                .connect_linking(
                    &pigeon_sdk::NetworkId::public(),
                    &code.node_address().to_string(),
                )
                .await,
        );

        assert_eq!(refused, ConnectFailure::DestinationRefused);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_node_the_person_typed_is_reached_from_a_card_and_from_a_code_that_write_it_alike() {
    let node = live_node().await;
    let connector = connector_typing(&[&node.typed]);
    let card = card_naming(&node.typed);
    let code = code_naming(&node.typed);

    let by_card = connector
        .connect_outbound(
            pigeon_sdk::port::NetworkEntry::public(),
            card.node_addresses().next().unwrap(),
        )
        .await;
    let by_code = connector
        .connect_linking(
            &pigeon_sdk::NetworkId::public(),
            &code.node_address().to_string(),
        )
        .await;

    assert!(by_card.is_ok(), "the typed node is dialled");
    assert!(by_code.is_ok(), "the typed node is dialled");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_who_typed_the_name_reaches_the_node_at_loopback() {
    let node = live_node().await;
    let connector = connector_typing(&[&node.as_name]);

    let reached = connector
        .connect_outbound(pigeon_sdk::port::NetworkEntry::public(), &node.as_name)
        .await;

    assert!(reached.is_ok(), "a typed name keeps loopback");
}

/// Two nodes of a card that take a TCP connection and send no byte: the dial at each runs until
/// its socket closes. The second is dialled while the first is still unanswered.
#[tokio::test(flavor = "multi_thread")]
async fn the_second_node_of_a_card_is_dialled_before_the_dial_at_the_first_ends() {
    /// Half of the 10 s after which libp2p ends the handshake with the first node by itself.
    const WHILE_THE_FIRST_IS_OPEN: Duration = Duration::from_secs(5);
    let (first, second) = (
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
    );
    let [mailbox, first_address, second_address] = [
        "/ip4/127.0.0.1/tcp/9".to_owned(),
        tcp_address(&first),
        tcp_address(&second),
    ]
    .map(|host| format!("{host}/p2p/{}", PeerId::random()));
    let account =
        Account::from_seed_bytes(mothers::provisioning_a(), RegistrationId::generate()).unwrap();
    let card = ContactCard::new(
        &sdk_account(&account),
        &[mailbox, first_address.clone(), second_address.clone()],
    )
    .unwrap();
    let profile = TestProfile::new();
    let messenger = Messenger::new(
        connector_typing(&[&first_address, &second_address]),
        &profile,
        Arc::new(SystemClock),
    )
    .unwrap();

    let both_dialled = async {
        let (first_dial, _) = first.accept().await.unwrap();
        let (second_dial, _) = timeout(&TokioTimer, WHILE_THE_FIRST_IS_OPEN, second.accept())
            .await
            .expect("the dial at the second node waits for the end of the first")
            .unwrap();
        drop((first_dial, second_dial));
    };
    let network = pigeon_sdk::NetworkId::public();
    let (added, ()) = tokio::join!(messenger.add_contact(&network, &card), both_dialled);

    assert!(
        matches!(added, Err(SdkError::Transport(_))),
        "{:?}",
        added.err()
    );
}

/// The address of `listener` with no node id.
fn tcp_address(listener: &TcpListener) -> String {
    format!(
        "/ip4/127.0.0.1/tcp/{}",
        listener.local_addr().unwrap().port()
    )
}
