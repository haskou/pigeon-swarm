// SPDX-License-Identifier: AGPL-3.0-only
//! The ids of an offer: the product build offers one id per protocol, an id below the floor is not
//! offered, and the ids that are offered go newest first.

use libp2p::StreamProtocol;

use super::{FloorRefusal, ProtocolOffer, directory_offer, mailbox_offer};

fn texts(offer: &ProtocolOffer) -> Vec<&str> {
    offer.ids().iter().map(AsRef::as_ref).collect()
}

fn probe(version: u32) -> (u32, StreamProtocol) {
    (
        version,
        StreamProtocol::try_from_owned(format!("/pigeon-test/probe/{version}")).unwrap(),
    )
}

#[test]
fn the_product_build_offers_exactly_one_id_per_protocol() {
    assert_eq!(texts(&mailbox_offer(1).unwrap()), ["/pigeon/mailbox/1"]);
    assert_eq!(texts(&directory_offer(0).unwrap()), ["/pigeon/directory/0"]);
}

#[test]
fn a_floor_above_the_version_of_the_release_leaves_nothing_to_offer() {
    assert_eq!(
        mailbox_offer(2),
        Err(FloorRefusal::NoVersionAtFloor {
            protocol: "mailbox",
            floor: 2
        })
    );
    assert_eq!(
        directory_offer(1),
        Err(FloorRefusal::NoVersionAtFloor {
            protocol: "directory",
            floor: 1
        })
    );
}

#[test]
fn the_ids_go_newest_first_whatever_the_order_they_are_given_in() {
    let offer = ProtocolOffer::new("probe", [probe(0), probe(1)], 0).unwrap();

    assert_eq!(
        texts(&offer),
        ["/pigeon-test/probe/1", "/pigeon-test/probe/0"]
    );
}

#[test]
fn an_id_below_the_floor_is_not_offered() {
    let offer = ProtocolOffer::new("probe", [probe(0), probe(1)], 1).unwrap();

    assert_eq!(texts(&offer), ["/pigeon-test/probe/1"]);
}

#[test]
fn the_refusal_of_a_node_names_the_protocol_and_the_floor() {
    let offer = ProtocolOffer::new("probe", [probe(1)], 1).unwrap();

    let text = offer.node_below_floor().to_string();

    assert_eq!(
        text,
        "the node serves no version of the probe protocol at or above the floor 1"
    );
}
