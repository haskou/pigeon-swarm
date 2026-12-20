// SPDX-License-Identifier: AGPL-3.0-only
//! A node that a contact card or a linking code names is dialled only when the dial filter admits
//! it, unless the person typed that node (threat model section 2.1, "name lookup").
//!
//! The live node is a libp2p responder on a loopback port. The person typed it as
//! `/ip4/127.0.0.1/...`; the card and the code write the same node as `/dns/localhost/...` and as
//! an address on the local network, which are not the typed address, so the dial of each is
//! refused with the filter's refusal before any socket opens. A person who typed the name reaches
//! the node.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_core::account::Account;
use pigeon_crypto::{
    identity_records::linking_bundle::temporary::{TemporaryIdentity, sign_linking_bundle},
    mothers,
    registration_id::RegistrationId,
};
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_net::dial_filter::DialRefused;
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    ContactCard, LinkingCode,
    error::TransportError,
    node_address::{ThirdPartyAddresses, TypedNodes},
    port::{LinkingConnector as _, NodeConnector as _},
};

use crate::support::{
    self,
    ids::{sdk_account, sdk_temporary_id},
    raw_mailbox_responder::RawMailboxResponder,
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

/// The refusal that the dial filter gave, which fails the test for any other result.
fn refusal_of<T>(result: Result<T, TransportError>) -> DialRefused {
    let Err(TransportError::Connect(cause)) = result else {
        panic!("a dial the filter refuses is a connect failure");
    };
    *cause
        .inner()
        .downcast_ref::<DialRefused>()
        .unwrap_or_else(|| panic!("the cause is a dial refusal: {cause:?}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_contact_card_that_names_the_typed_node_as_a_name_or_a_lan_address_is_refused() {
    let node = live_node().await;
    let connector = connector_typing(&[&node.typed]);

    for written in [&node.as_name, &node.on_the_lan] {
        let card = card_naming(written);
        let address = card.node_addresses().next().unwrap();

        let refused = refusal_of(connector.connect_outbound(address).await);

        assert!(matches!(
            refused,
            DialRefused::Class(_) | DialRefused::Range(_)
        ));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_linking_code_that_names_the_typed_node_as_a_name_or_a_lan_address_is_refused() {
    let node = live_node().await;
    let connector = connector_typing(&[&node.typed]);

    for written in [&node.as_name, &node.on_the_lan] {
        let code = code_naming(written);

        let refused = refusal_of(
            connector
                .connect_linking(&code.node_address().to_string())
                .await,
        );

        assert!(matches!(
            refused,
            DialRefused::Class(_) | DialRefused::Range(_)
        ));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_node_the_person_typed_is_reached_from_a_card_and_from_a_code_that_write_it_alike() {
    let node = live_node().await;
    let connector = connector_typing(&[&node.typed]);
    let card = card_naming(&node.typed);
    let code = code_naming(&node.typed);

    let by_card = connector
        .connect_outbound(card.node_addresses().next().unwrap())
        .await;
    let by_code = connector
        .connect_linking(&code.node_address().to_string())
        .await;

    assert!(by_card.is_ok(), "the typed node is dialled");
    assert!(by_code.is_ok(), "the typed node is dialled");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_who_typed_the_name_reaches_the_node_at_loopback() {
    let node = live_node().await;
    let connector = connector_typing(&[&node.as_name]);

    let reached = connector.connect_outbound(&node.as_name).await;

    assert!(reached.is_ok(), "a typed name keeps loopback");
}
