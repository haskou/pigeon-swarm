// SPDX-License-Identifier: AGPL-3.0-only
//! The directory side of the wrapper: `DirectoryNode`, `DirectoryConnector` and the linking
//! connector, which passes everything through.

use std::future::Future;

use pigeon_crypto::clock::MaybeSend;
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse};

use super::{Action, Connection, Fault, Faulty, Op, settle};
use pigeon_sdk::{
    NetworkId,
    error::TransportError,
    port::{
        AccessList, AccessSigner, DirectoryConnector, DirectoryNode, LinkingConnector,
        NetworkEntry, ViaClient,
    },
};

/// The account a directory request names, if it names one.
fn account_of(request: &DirectoryRequest) -> Option<[u8; 32]> {
    match request {
        DirectoryRequest::FetchRecord { account_id, .. }
        | DirectoryRequest::FetchBundle { account_id, .. } => Some(*account_id),
        DirectoryRequest::PublishRecord { .. }
        | DirectoryRequest::PublishBundle(_)
        | DirectoryRequest::PublishPrekeys(_)
        | DirectoryRequest::PublishHandle { .. }
        | DirectoryRequest::LookupHandle { .. }
        | DirectoryRequest::SearchHandles { .. }
        | DirectoryRequest::ProveAccess(_)
        | DirectoryRequest::OpenNetwork { .. }
        | DirectoryRequest::UnreadableOpenNetwork(_)
        | DirectoryRequest::Unreadable(_) => None,
    }
}

impl<N: DirectoryNode> Faulty<N> {
    async fn run_effects(
        &mut self,
        effects: Vec<Action>,
        via: &ViaClient,
    ) -> Result<(), TransportError> {
        for effect in effects {
            match effect {
                Action::Precede(first) => {
                    let response = self.inner.request(first, via).await?;
                    assert!(
                        !matches!(response, DirectoryResponse::Error { .. }),
                        "the node refused the request that precedes the call: {response:?}"
                    );
                }
                Action::Before(hook) => hook(),
                Action::Fail(_)
                | Action::Lose
                | Action::Answer(_)
                | Action::Delay
                | Action::Substitute(_)
                | Action::Hold => {}
            }
        }
        Ok(())
    }
}

impl<N: DirectoryNode> DirectoryNode for Faulty<N> {
    fn node_peer_id(&self) -> Vec<u8> {
        self.inner.node_peer_id()
    }

    fn is_spent(&self) -> bool {
        self.inner.is_spent()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + MaybeSend {
        self.judged(request, via, Asking::Anew)
    }

    fn request_on(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + MaybeSend {
        self.judged(request, via, Asking::GoesOn)
    }

    fn forget_request(&mut self) {
        self.inner.forget_request();
    }
}

/// Which of the two requests of the port was called.
#[derive(Clone, Copy)]
enum Asking {
    Anew,
    GoesOn,
}

impl<N: DirectoryNode> Faulty<N> {
    /// `request` under the plan, which judges and counts each call of either kind.
    async fn judged(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
        asking: Asking,
    ) -> Result<DirectoryResponse, TransportError> {
        self.plan.note_request(&request);
        let mut call = self.call(Op::of(&request));
        call.account = account_of(&request);
        let verdict = self.plan.judge(&call);
        self.run_effects(verdict.effects, via).await?;
        match verdict.decision {
            None
            | Some(
                Action::Precede(_)
                | Action::Before(_)
                | Action::Hold
                | Action::Fail(Fault::TicketRefused),
            ) => match asking {
                Asking::Anew => self.inner.request(request, via).await,
                Asking::GoesOn => self.inner.request_on(request, via).await,
            },
            Some(Action::Fail(Fault::Transport(error))) => Err(error),
            Some(Action::Lose) => {
                let _ = self.inner.request(request, via).await;
                Err(TransportError::TimedOut)
            }
            Some(Action::Answer(response)) => Ok(response),
            Some(Action::Delay) => std::future::pending().await,
            Some(Action::Substitute(other)) => {
                self.inner.request(other, via).await?;
                Err(TransportError::TimedOut)
            }
        }
    }
}

impl<C: DirectoryConnector> DirectoryConnector for Faulty<C> {
    type Node = Faulty<C::Node>;

    async fn connect_directory(
        &self,
        entry: NetworkEntry<'_>,
        address: &str,
    ) -> Result<Self::Node, TransportError> {
        let verdict = self.dial(Connection::Directory, address);
        let node = settle(&verdict, || self.inner.connect_directory(entry, address)).await?;
        Ok(self.connection(node, Connection::Directory, address))
    }

    async fn networks_of_account(
        &self,
        signer: AccessSigner<'_>,
        address: &str,
    ) -> Result<AccessList, TransportError> {
        let verdict = self.dial(Connection::Directory, address);
        settle(&verdict, || self.inner.networks_of_account(signer, address)).await
    }
}

/// The linking side is no operation of the plan: its connections are the connector's, unchanged,
/// and the plan does not count them.
impl<C: LinkingConnector> LinkingConnector for Faulty<C> {
    type Node = C::Node;

    fn connect_linking(
        &self,
        network: &NetworkId,
        address: &str,
    ) -> impl Future<Output = Result<Self::Node, TransportError>> + MaybeSend {
        self.inner.connect_linking(network, address)
    }
}
