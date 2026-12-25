// SPDX-License-Identifier: AGPL-3.0-only
//! The scripted linking node with a gate in front of its reservation, the first request that the
//! send of a linking makes.

use std::sync::{Arc, atomic::Ordering};

use pigeon_crypto::{
    account::ACCOUNT_ID_LEN,
    identity_records::linking_bundle::{
        temporary::TemporaryIdentity, verified::VerifiedLinkingBundle,
    },
};
use pigeon_proto::mailbox_v1::{IntroBlobNames, IntroTicket, LinkingBundleBytes};

use super::net::Script;
use crate::{
    error::TransportError,
    linking::test_support::ScriptedNode,
    port::{LinkingNode, SendPermit},
};

/// A linking connection of the connector double.
pub(super) struct HeldLinking {
    pub(super) node: ScriptedNode,
    pub(super) script: Arc<Script>,
}

impl LinkingNode for HeldLinking {
    fn node_peer_id(&self) -> Vec<u8> {
        self.node.node_peer_id()
    }

    fn publish_linking_bundle(
        &mut self,
        bundle: &VerifiedLinkingBundle,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.node.publish_linking_bundle(bundle)
    }

    fn fetch_linking_bundle(
        &mut self,
        account_id: &[u8; ACCOUNT_ID_LEN],
    ) -> impl Future<Output = Result<LinkingBundleBytes, TransportError>> + Send {
        self.node.fetch_linking_bundle(account_id)
    }

    fn close_linking(
        &mut self,
        identity: &TemporaryIdentity,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.node.close_linking(identity)
    }

    async fn reserve_linking_intro(
        &mut self,
        bundle: &VerifiedLinkingBundle,
        permit: SendPermit<'_>,
    ) -> Result<IntroTicket, TransportError> {
        self.script.linking_reserves.fetch_add(1, Ordering::SeqCst);
        self.script.pass_the_linking_gate().await;
        self.node.reserve_linking_intro(bundle, permit).await
    }

    fn put_linking_intro(
        &mut self,
        bundle: &VerifiedLinkingBundle,
        ticket: IntroTicket,
        blob: Vec<u8>,
        permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.node.put_linking_intro(bundle, ticket, blob, permit)
    }

    fn read_linking_intro(
        &mut self,
        identity: &TemporaryIdentity,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        self.node.read_linking_intro(identity)
    }

    fn confirm_linking_intro(
        &mut self,
        identity: &TemporaryIdentity,
        names: &IntroBlobNames,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.node.confirm_linking_intro(identity, names)
    }
}
