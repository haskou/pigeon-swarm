// SPDX-License-Identifier: AGPL-3.0-only
//! The node roles of a target: a card the recipient issued names the node of its mailbox, a target
//! this device made names none.

use super::*;
use crate::test_network::fixed_peer_id;

fn address(index: u8) -> String {
    format!("/ip4/10.0.0.{index}/tcp/4001/p2p/{}", fixed_peer_id(index))
}

fn account() -> AccountId {
    *pigeon_crypto::mothers::account_keys_b()
        .unwrap()
        .account_id()
}

#[test]
fn a_peer_issued_target_names_the_first_node_of_its_card_as_the_mailbox_node() {
    let card = ContactCard::new_crypto(&account(), &[address(1), address(2)]).unwrap();
    let target = MessagingTarget::from(&card);
    let addresses: Vec<&str> = target.card().node_addresses().collect();

    let nodes = target.nodes(&addresses).unwrap();

    assert_eq!(nodes.mailbox, Some(address(1).as_str()));
    assert_eq!(nodes.intro, [address(2).as_str()]);
}

#[test]
fn a_synthesized_target_names_no_mailbox_node_and_its_one_node_is_the_intro_node() {
    let target = MessagingTarget::synthesized(&account(), &address(2)).unwrap();
    let addresses: Vec<&str> = target.card().node_addresses().collect();

    let nodes = target.nodes(&addresses).unwrap();

    assert_eq!(nodes.mailbox, None);
    assert_eq!(nodes.intro, [address(2).as_str()]);
    assert_eq!(target.account_bytes(), account().as_bytes());
    assert_eq!(target.provenance(), TargetProvenance::Synthesized);
}

#[test]
fn a_node_a_card_cannot_carry_makes_no_target() {
    let refused = MessagingTarget::synthesized(&account(), "not an address");

    assert!(
        matches!(
            refused,
            Err(SdkError::Contact(
                crate::contact_card::ContactCardError::InvalidAddress
            ))
        ),
        "{refused:?}"
    );
}

#[test]
fn a_printed_target_shows_its_provenance_and_neither_its_account_nor_its_nodes() {
    let made = MessagingTarget::synthesized(&account(), &address(2)).unwrap();
    let card = ContactCard::new_crypto(&account(), &[address(1), address(2)]).unwrap();
    let issued = MessagingTarget::from(&card);
    let account_bytes = format!("{:?}", account().as_bytes());
    let account_hex = account()
        .as_bytes()
        .iter()
        .fold(String::new(), |mut hex, byte| {
            std::fmt::Write::write_fmt(&mut hex, format_args!("{byte:02x}")).unwrap();
            hex
        });

    for (target, shown) in [
        (&made, "MessagingTarget(Synthesized)"),
        (&issued, "MessagingTarget(PeerIssued)"),
    ] {
        let printed = format!("{target:?}");
        let pretty = format!("{target:#?}");

        assert_eq!(printed, shown, "a target names its provenance only");
        for text in [&printed, &pretty] {
            assert!(!text.contains(&account_bytes), "no account bytes: {text}");
            assert!(!text.contains(&account_hex), "no account hex: {text}");
            assert!(!text.contains("/ip4/"), "no node address: {text}");
            assert!(
                !text.contains(&fixed_peer_id(1).to_string()),
                "no peer id: {text}"
            );
            assert!(
                !text.contains(&fixed_peer_id(2).to_string()),
                "no peer id: {text}"
            );
        }
    }
}
