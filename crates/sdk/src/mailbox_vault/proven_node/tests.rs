// SPDX-License-Identifier: AGPL-3.0-only
//! The node of a connection and the comparison of two addresses, with real
//! multiaddrs; and [`RegisteredAt`], how the tests of the crate name a node.

use std::future::{Future, ready};

use pigeon_crypto::{
    mailbox_key::MailboxKey, mailbox_registration::MailboxRegistration, write_grant::GrantNode,
};
use pigeon_proto::mailbox_v1::MailboxBlobDigests;
use pigeon_store::{error::StoreError, own_mailboxes::OwnMailbox};

use super::{ProvenNode, same_node};
use crate::{
    error::{SdkError, TransportError},
    grant_node::node_of_address,
    mailbox_vault::{MailboxVault, RegisteringVault, SendPermit},
    node_address::ConnectFailure,
    port::OwnMailboxNode,
    profile::Profile,
    test_network::fixed_peer_id,
    test_profile_net::{ADDRESS_ONE, ADDRESS_TWO},
};

/// The record of an accepted version by the address of its node, as the tests
/// name one.
pub(crate) trait RegisteredAt: MailboxVault {
    /// The version the node of `address` accepted, as recorded.
    fn version_at(&self, mailbox: &OwnMailbox, address: &str) -> Result<Option<u64>, StoreError> {
        let node = ProvenNode::for_tests(address)?;
        let accepted = self.registered_version(mailbox, node.peer_id())?;
        Ok(accepted.map(|accepted| accepted.version()))
    }

    /// The address recorded for the node of `address`.
    fn address_at(
        &self,
        mailbox: &OwnMailbox,
        address: &str,
    ) -> Result<Option<GrantNode>, StoreError> {
        let node = ProvenNode::for_tests(address)?;
        let accepted = self.registered_version(mailbox, node.peer_id())?;
        Ok(accepted.map(|accepted| accepted.address().clone()))
    }

    /// Records that the node of `address`, reached there, accepted the version.
    fn mark_at(&self, mailbox: &OwnMailbox, address: &str) -> Result<(), StoreError>;
}

impl<V: RegisteringVault + ?Sized> RegisteredAt for V {
    fn mark_at(&self, mailbox: &OwnMailbox, address: &str) -> Result<(), StoreError> {
        self.mark_registered(mailbox, &ProvenNode::for_tests(address)?)
    }
}

/// A profile records it with no use of the network: the scene of a test, not a registration.
impl RegisteredAt for Profile {
    fn mark_at(&self, mailbox: &OwnMailbox, address: &str) -> Result<(), StoreError> {
        self.mark_registered_at(mailbox, &ProvenNode::for_tests(address)?)
    }
}

/// A connection whose handshake proved these bytes, or nothing.
struct Proves(Option<Vec<u8>>);

impl OwnMailboxNode for Proves {
    fn register(
        &mut self,
        _record: &MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        ready(Err(TransportError::UnexpectedResponse))
    }

    fn node_peer_id(&self) -> Option<Vec<u8>> {
        self.0.clone()
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        ready(Err(TransportError::UnexpectedResponse))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        ready(Err(TransportError::UnexpectedResponse))
    }
}

#[test]
fn a_connection_that_proves_the_id_of_its_address_is_that_node() {
    let connection = Proves(Some(fixed_peer_id(1).to_bytes()));

    let node = ProvenNode::of(&connection, ADDRESS_ONE).unwrap();

    assert_eq!(node.peer_id(), fixed_peer_id(1).to_bytes());
    assert_eq!(node.address(), &node_of_address(ADDRESS_ONE).unwrap());
}

#[test]
fn a_connection_that_proves_another_id_or_none_is_refused() {
    for proven in [None, Some(Vec::new()), Some(fixed_peer_id(2).to_bytes())] {
        let refused = ProvenNode::of(&Proves(proven), ADDRESS_ONE).err();
        let Some(SdkError::Transport(error)) = refused else {
            panic!("the node was not proven");
        };
        assert_eq!(
            ConnectFailure::of(&error),
            Some(ConnectFailure::NodeIdChanged)
        );
    }
}

#[test]
fn an_address_that_names_no_node_is_refused() {
    let connection = Proves(Some(fixed_peer_id(1).to_bytes()));

    let refused = ProvenNode::of(&connection, "/ip4/10.0.0.1/tcp/4001").err();

    assert_eq!(refused, Some(SdkError::GrantNodeInvalid));
}

#[test]
fn two_addresses_are_one_node_when_their_peer_ids_are_equal() {
    let node = |text: &str| node_of_address(text).unwrap();
    let relay = format!("/dns4/relay.example/tcp/9/p2p/{}", fixed_peer_id(1));
    let no_address = GrantNode::new(b"no address").unwrap();

    assert!(same_node(&node(ADDRESS_ONE), &node(&relay)));
    assert!(!same_node(&node(ADDRESS_ONE), &node(ADDRESS_TWO)));
    assert!(!same_node(&node(ADDRESS_ONE), &no_address));
    assert!(!same_node(&no_address, &no_address));
}
