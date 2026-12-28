// SPDX-License-Identifier: AGPL-3.0-only
//! The connections of the owner thread: each request waits for its node or for the close of the
//! handle, whichever comes first. An answer that is there is used; from the request to close on no
//! node is asked, and a request ends as a failure of the wire, which is how every operation knows a
//! node that is gone.
//!
//! The wire error comes after one yield. A command that a close cuts must reach that cut before it
//! sees the error, also when the request to close came between two requests of one poll: its
//! caller gets `Closed`, and a rotation run notes no failure of a node.
//!
//! [`EndingNode`] forwards every method of the ports, the provided ones included: a method left
//! out would compile and answer that the connection cannot do it.

use pigeon_crypto::{
    account::ACCOUNT_ID_LEN,
    admission_token::AdmissionToken,
    clock::MaybeSend,
    identity_records::{
        device_list::RemoteDevice,
        linking_bundle::{temporary::TemporaryIdentity, verified::VerifiedLinkingBundle},
    },
    mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration,
    mailbox_write_proof::PutSigner,
};
use pigeon_proto::{
    directory::{DirectoryRequest, DirectoryResponse},
    mailbox_id::MailboxId,
    mailbox_v1::{IntroBlobNames, IntroTicket, LinkingBundleBytes, MailboxBlobDigests},
};
use tokio::task::yield_now;

use crate::{
    closing::{AccountCloses, Closing},
    error::{IntroSendError, TransportError},
    port::{
        DirectoryNode, IntroNode, IntroSigner, LinkingNode, NoticeEvent, NotifyError, OutboundNode,
        OwnIntroQueue, OwnMailboxNode, PutPermit, SendPermit, ViaClient,
    },
};

/// The answer of `asked`, or `None` when the handle closes first. `asked` must do nothing before it
/// is polled: once the close was requested it is dropped unpolled.
async fn answer_of<T>(closing: &Closing, asked: impl Future<Output = T>) -> Option<T> {
    if !closing.is_requested() {
        let mut closing = closing.clone();
        tokio::select! {
            biased;
            answer = asked => return Some(answer),
            () = closing.fired() => {}
        }
    }
    yield_now().await;
    None
}

/// The connection that `dialled` opens, whose requests end at the same close.
pub(super) async fn dial<N>(
    closing: &Closing,
    dialled: impl Future<Output = Result<N, TransportError>>,
) -> Result<EndingNode<N>, TransportError> {
    let node = answer_of(closing, dialled)
        .await
        .unwrap_or_else(|| Err(TransportError::connect(AccountCloses)))?;
    Ok(EndingNode {
        node,
        closing: closing.clone(),
    })
}

/// A connection of the owner thread and the close that ends its requests.
pub(in crate::handle) struct EndingNode<N> {
    node: N,
    closing: Closing,
}

/// The answer of a request, or the failure of the wire when the handle closes first.
pub(super) async fn request<T>(
    closing: &Closing,
    asked: impl Future<Output = Result<T, TransportError>>,
) -> Result<T, TransportError> {
    answer_of(closing, asked)
        .await
        .unwrap_or_else(|| Err(TransportError::request(AccountCloses)))
}

/// The end of a delivery into an intro queue, as [`request`].
async fn delivery(
    closing: &Closing,
    sent: impl Future<Output = Result<(), IntroSendError>>,
) -> Result<(), IntroSendError> {
    answer_of(closing, sent).await.unwrap_or_else(|| {
        Err(IntroSendError::Transport(TransportError::request(
            AccountCloses,
        )))
    })
}

/// The answer of a subscription, as [`request`].
async fn subscribe(
    closing: &Closing,
    asked: impl Future<Output = Result<(), NotifyError>>,
) -> Result<(), NotifyError> {
    answer_of(closing, asked)
        .await
        .unwrap_or_else(|| Err(NotifyError::Failed(TransportError::request(AccountCloses))))
}

impl<N: OwnMailboxNode> OwnMailboxNode for EndingNode<N> {
    fn register(
        &mut self,
        record: &MailboxRegistration,
        permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend {
        request(&self.closing, async {
            self.node.register(record, permit).await
        })
    }

    fn node_peer_id(&self) -> Option<Vec<u8>> {
        self.node.node_peer_id()
    }

    fn register_admitted(
        &mut self,
        record: &MailboxRegistration,
        token: &AdmissionToken,
        permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend {
        request(&self.closing, async {
            self.node.register_admitted(record, token, permit).await
        })
    }

    fn fetch(
        &mut self,
        mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + MaybeSend {
        request(&self.closing, async { self.node.fetch(mailbox_key).await })
    }

    fn fetch_on(
        &mut self,
        mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + MaybeSend {
        request(&self.closing, async {
            self.node.fetch_on(mailbox_key).await
        })
    }

    fn confirm(
        &mut self,
        mailbox_key: &MailboxKey,
        confirm_ts_ms: u64,
        digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend {
        let Self { node, closing } = self;
        request(closing, async move {
            node.confirm(mailbox_key, confirm_ts_ms, digests).await
        })
    }

    fn subscribe_mailbox(
        &mut self,
        mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<(), NotifyError>> + MaybeSend {
        subscribe(&self.closing, async {
            self.node.subscribe_mailbox(mailbox_key).await
        })
    }

    /// Not ended here: it asks nothing and waits between two reads, which a close drops whole.
    fn next_mailbox_notice(&mut self) -> impl Future<Output = NoticeEvent> + MaybeSend {
        self.node.next_mailbox_notice()
    }
}

impl<N: OutboundNode> OutboundNode for EndingNode<N> {
    fn put(
        &mut self,
        mailbox: &MailboxId,
        blob: Vec<u8>,
        write_key: &dyn PutSigner,
        timestamp_ms: u64,
        permit: PutPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend {
        let Self { node, closing } = self;
        request(closing, async move {
            node.put(mailbox, blob, write_key, timestamp_ms, permit)
                .await
        })
    }
}

impl<N: IntroNode> IntroNode for EndingNode<N> {
    fn is_spent(&self) -> bool {
        self.node.is_spent()
    }

    async fn send_intro(
        &mut self,
        device: &RemoteDevice,
        blob: Vec<u8>,
        permit: SendPermit<'_>,
    ) -> Result<(), IntroSendError> {
        let sent = async { self.node.send_intro(device, blob, permit).await };
        delivery(&self.closing, sent).await
    }

    async fn send_intro_on(
        &mut self,
        device: &RemoteDevice,
        blob: Vec<u8>,
        permit: SendPermit<'_>,
    ) -> Result<(), IntroSendError> {
        let sent = async { self.node.send_intro_on(device, blob, permit).await };
        delivery(&self.closing, sent).await
    }

    fn read_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + MaybeSend {
        request(&self.closing, async {
            self.node.read_own_intro(own, signer).await
        })
    }

    fn read_own_intro_on(
        &mut self,
        own: &OwnIntroQueue,
        signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + MaybeSend {
        request(&self.closing, async {
            self.node.read_own_intro_on(own, signer).await
        })
    }

    fn confirm_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        names: &IntroBlobNames,
        signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend {
        request(&self.closing, async {
            self.node.confirm_own_intro(own, names, signer).await
        })
    }

    fn subscribe_intro(
        &mut self,
        own: &OwnIntroQueue,
        signer: IntroSigner<'_>,
    ) -> impl Future<Output = Result<(), NotifyError>> + MaybeSend {
        subscribe(&self.closing, async {
            self.node.subscribe_intro(own, signer).await
        })
    }

    /// Not ended here, as the notices of the mailbox.
    fn next_intro_notice(&mut self) -> impl Future<Output = NoticeEvent> + MaybeSend {
        self.node.next_intro_notice()
    }
}

impl<N: DirectoryNode> DirectoryNode for EndingNode<N> {
    fn node_peer_id(&self) -> Vec<u8> {
        self.node.node_peer_id()
    }

    fn request(
        &mut self,
        asked: DirectoryRequest,
        via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + MaybeSend {
        request(&self.closing, async { self.node.request(asked, via).await })
    }

    fn request_on(
        &mut self,
        asked: DirectoryRequest,
        via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + MaybeSend {
        request(&self.closing, async {
            self.node.request_on(asked, via).await
        })
    }

    fn is_spent(&self) -> bool {
        self.node.is_spent()
    }

    fn forget_request(&mut self) {
        self.node.forget_request();
    }
}

impl<N: LinkingNode> LinkingNode for EndingNode<N> {
    fn node_peer_id(&self) -> Vec<u8> {
        self.node.node_peer_id()
    }

    fn publish_linking_bundle(
        &mut self,
        bundle: &VerifiedLinkingBundle,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend {
        request(&self.closing, async {
            self.node.publish_linking_bundle(bundle).await
        })
    }

    fn fetch_linking_bundle(
        &mut self,
        account_id: &[u8; ACCOUNT_ID_LEN],
    ) -> impl Future<Output = Result<LinkingBundleBytes, TransportError>> + MaybeSend {
        request(&self.closing, async {
            self.node.fetch_linking_bundle(account_id).await
        })
    }

    fn close_linking(
        &mut self,
        identity: &TemporaryIdentity,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend {
        request(&self.closing, async {
            self.node.close_linking(identity).await
        })
    }

    fn reserve_linking_intro(
        &mut self,
        bundle: &VerifiedLinkingBundle,
        permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<IntroTicket, TransportError>> + MaybeSend {
        request(&self.closing, async {
            self.node.reserve_linking_intro(bundle, permit).await
        })
    }

    fn put_linking_intro(
        &mut self,
        bundle: &VerifiedLinkingBundle,
        ticket: IntroTicket,
        blob: Vec<u8>,
        permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend {
        let Self { node, closing } = self;
        request(closing, async move {
            node.put_linking_intro(bundle, ticket, blob, permit).await
        })
    }

    fn read_linking_intro(
        &mut self,
        identity: &TemporaryIdentity,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + MaybeSend {
        request(&self.closing, async {
            self.node.read_linking_intro(identity).await
        })
    }

    fn confirm_linking_intro(
        &mut self,
        identity: &TemporaryIdentity,
        names: &IntroBlobNames,
    ) -> impl Future<Output = Result<(), TransportError>> + MaybeSend {
        request(&self.closing, async {
            self.node.confirm_linking_intro(identity, names).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        identifiers::NetworkId,
        port::{DirectoryConnector as _, NetworkEntry, NodeConnector as _},
        profile::own_observation::tests::Scene,
        test_support::mesh::Mesh,
    };

    /// A provided method that is not forwarded would say that no connection is ever spent, and
    /// nobody would open another one.
    #[tokio::test]
    async fn a_connection_of_the_owner_thread_is_spent_with_the_one_that_it_holds() {
        let (scene, mesh): (_, Mesh) = (Scene::new(), Mesh::default());
        let private = NetworkId::new(b"n1".to_vec()).unwrap();
        let entry = |network| scene.profile.network_entry(network).unwrap();
        let closing = Closing::never();
        let public = NetworkEntry::public();
        let outbound = dial(&closing, mesh.connect_outbound(entry(&private), "node"));
        let directory = dial(&closing, mesh.connect_directory(entry(&private), "node"));
        let kept = dial(&closing, mesh.connect_outbound(public, "node"));
        let (outbound, directory, kept) = (
            outbound.await.unwrap(),
            directory.await.unwrap(),
            kept.await.unwrap(),
        );
        assert!(!outbound.is_spent() && !directory.is_spent());

        mesh.lose_proven_connections();

        assert!(outbound.is_spent() && directory.is_spent());
        assert!(!kept.is_spent(), "one that proved nothing dials again");
    }
}
