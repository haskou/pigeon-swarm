// SPDX-License-Identifier: AGPL-3.0-only
//! How a connection enters its network, between the handshake and its first request (ADR 0038
//! section 2.1, ADR 0039 section 2.1).
//!
//! | connection | sent before the first request |
//! | --- | --- |
//! | public network | nothing |
//! | private network, unlinked | `OpenNetwork` |
//! | private network, named | `OpenNetwork`, the challenge, `ProveAccess` |
//! | public network, for the list | the challenge, `ProveAccess`, and nothing after them |
//!
//! Each step waits for the answer of the one before it, and the whole has the time of one request.
//! Anything but the expected answer is an error, and the caller drops the swarm: that closes the
//! connection, so nothing more is sent on it and no request reaches another network. The list in
//! the answer to the proof opens nothing: the node judges each request.
//!
//! The handshake proved the node of the address before any of it, so another node at that address
//! sees neither the network nor the proof.

use libp2p::{
    PeerId, Swarm,
    futures::StreamExt as _,
    request_response,
    swarm::{NetworkBehaviour, SwarmEvent},
};

use pigeon_crypto::clock::timeout;
use pigeon_net::{directory::codec::DirectoryClientCodec, mailbox_v1::MailboxV1ClientCodec};
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::{
    directory::{DirectoryRequest, DirectoryResponse},
    identity_records::NetworkId,
    mailbox_v1::{ChallengeRequest, Request, Response},
};
use pigeon_sdk::{
    error::TransportError,
    port::{AccessList, AccessSigner, NetworkEntry},
    protocol_floor::WireProtocol,
};

use super::{Behaviour, BehaviourEvent, ClientCodec, OPERATION_TIMEOUT, requests_of, settled_by};
use crate::offer::{ProtocolOffer, directory_offer, mailbox_offer};

/// The network of a connection and who it says it is there. Outside this crate only the public
/// network can be named: a private one comes from the connector, which takes it from the port.
pub struct Access<'a>(Kind<'a>);

enum Kind<'a> {
    /// The public network.
    Public,
    /// A private network, on a connection that names no account.
    Unlinked(NetworkId),
    /// A private network, on a connection that proves the account.
    Proven(AccessSigner<'a>),
}

impl<'a> Access<'a> {
    /// The access of a connection in the public network.
    #[must_use]
    pub const fn public() -> Self {
        Self(Kind::Public)
    }

    /// The access of a connection that names no account.
    pub(crate) fn unlinked(network: &pigeon_sdk::NetworkId) -> Result<Self, TransportError> {
        if network.is_public() {
            return Ok(Self::public());
        }
        NetworkId::new(network.as_bytes().to_vec())
            .map(|network| Self(Kind::Unlinked(network)))
            .map_err(TransportError::build)
    }

    /// The access of a connection that names the account.
    pub(crate) fn named(entry: NetworkEntry<'a>) -> Self {
        Self(entry.into_signer().map_or(Kind::Public, Kind::Proven))
    }

    /// The access of the connection that takes the place of a lost one. `None` for one that
    /// proved the account: a proof needs the device key, which no connection keeps.
    pub(super) fn again(&self) -> Option<Access<'static>> {
        match &self.0 {
            Kind::Public => Some(Access::public()),
            Kind::Unlinked(network) => Some(Access(Kind::Unlinked(network.clone()))),
            Kind::Proven(_) => None,
        }
    }

    /// Enters the network on `swarm`, whose one connection is to `peer`.
    ///
    /// # Errors
    /// [`TransportError::TimedOut`] when the node does not answer in the time of one request,
    /// [`TransportError::UnexpectedResponse`] for another answer, the errors of the connection.
    pub(super) async fn enter<C: ClientCodec>(
        self,
        swarm: &mut Swarm<Behaviour<C>>,
        peer: PeerId,
    ) -> Result<(), TransportError> {
        match self.0 {
            Kind::Public => Ok(()),
            Kind::Unlinked(network) => in_time(open(swarm, peer, network)).await,
            Kind::Proven(signer) => access_list(swarm, peer, signer).await.map(drop),
        }
    }
}

/// Proves the account on `swarm`, whose one connection is to `peer`, in the network that `signer`
/// names, and returns the networks of the node that the account is in.
///
/// # Errors
/// As [`Access::enter`].
pub(super) async fn access_list<C: ClientCodec>(
    swarm: &mut Swarm<Behaviour<C>>,
    peer: PeerId,
    signer: AccessSigner<'_>,
) -> Result<AccessList, TransportError> {
    in_time(async {
        if !signer.network().is_public() {
            open(swarm, peer, signer.network().clone()).await?;
        }
        prove(swarm, peer, signer).await
    })
    .await
}

/// `entering` in the time of one request.
async fn in_time<T>(
    entering: impl Future<Output = Result<T, TransportError>>,
) -> Result<T, TransportError> {
    timeout(&TokioTimer, OPERATION_TIMEOUT, entering)
        .await
        .map_err(|_| TransportError::TimedOut)?
}

/// The two protocols on which a connection enters its network. A connection in the public network
/// holds them too and sends nothing on them.
#[derive(NetworkBehaviour)]
pub(crate) struct EntryRequests {
    directory: request_response::Behaviour<DirectoryClientCodec>,
    mailbox: request_response::Behaviour<MailboxV1ClientCodec>,
}

impl EntryRequests {
    pub(super) fn new() -> Result<Self, TransportError> {
        Ok(Self {
            directory: requests_of(&offer_of_directory()?),
            mailbox: requests_of(&offer_of_mailbox()?),
        })
    }
}

fn offer_of_directory() -> Result<ProtocolOffer, TransportError> {
    directory_offer(WireProtocol::Directory.newest()).map_err(TransportError::connect)
}

fn offer_of_mailbox() -> Result<ProtocolOffer, TransportError> {
    mailbox_offer(WireProtocol::Mailbox.newest()).map_err(TransportError::connect)
}

/// The first request of the connection, and the wait for its answer.
async fn open<C: ClientCodec>(
    swarm: &mut Swarm<Behaviour<C>>,
    peer: PeerId,
    network_id: NetworkId,
) -> Result<(), TransportError> {
    match ask_directory(swarm, peer, DirectoryRequest::OpenNetwork { network_id }).await? {
        DirectoryResponse::OpenNetwork => Ok(()),
        _ => Err(TransportError::UnexpectedResponse),
    }
}

/// The one proof of the connection, over the two peer ids that its handshake proved.
async fn prove<C: ClientCodec>(
    swarm: &mut Swarm<Behaviour<C>>,
    peer: PeerId,
    signer: AccessSigner<'_>,
) -> Result<AccessList, TransportError> {
    let challenge = ChallengeRequest::NetworkAccess(*signer.account_id().as_bytes());
    let Response::Challenge { nonce } = ask_mailbox(swarm, peer, challenge).await? else {
        return Err(TransportError::UnexpectedResponse);
    };
    let client = swarm.local_peer_id().to_bytes();
    let proof = signer
        .sign(&peer.to_bytes(), &client, &nonce)
        .map_err(TransportError::request)?;
    match ask_directory(swarm, peer, DirectoryRequest::ProveAccess(Box::new(proof))).await? {
        DirectoryResponse::ProveAccess {
            networks,
            incomplete,
        } => listed(&networks, incomplete),
        _ => Err(TransportError::UnexpectedResponse),
    }
}

/// The list in the answer to the proof, whose count and ids the codec checked.
fn listed(networks: &[NetworkId], incomplete: bool) -> Result<AccessList, TransportError> {
    let networks: Result<Vec<_>, _> = networks
        .iter()
        .map(|network| pigeon_sdk::NetworkId::new(network.as_bytes().to_vec()))
        .collect();
    let networks = networks.map_err(TransportError::request)?;
    Ok(AccessList::new(networks, incomplete))
}

async fn ask_directory<C: ClientCodec>(
    swarm: &mut Swarm<Behaviour<C>>,
    peer: PeerId,
    request: DirectoryRequest,
) -> Result<DirectoryResponse, TransportError> {
    let offer = offer_of_directory()?;
    let requests = &mut swarm.behaviour_mut().entry.directory;
    let id = requests.send_request(&peer, request);
    answer_of(swarm, |event| match event {
        EntryRequestsEvent::Directory(event) => {
            settled_by::<DirectoryClientCodec>(event, id, &offer)
        }
        EntryRequestsEvent::Mailbox(_) => None,
    })
    .await
}

async fn ask_mailbox<C: ClientCodec>(
    swarm: &mut Swarm<Behaviour<C>>,
    peer: PeerId,
    challenge: ChallengeRequest,
) -> Result<Response, TransportError> {
    let offer = offer_of_mailbox()?;
    let request = Request::Challenge(challenge).into();
    let requests = &mut swarm.behaviour_mut().entry.mailbox;
    let id = requests.send_request(&peer, request);
    answer_of(swarm, |event| match event {
        EntryRequestsEvent::Mailbox(event) => settled_by::<MailboxV1ClientCodec>(event, id, &offer),
        EntryRequestsEvent::Directory(_) => None,
    })
    .await
}

/// Polls `swarm` until `settled` takes the answer of the request that is out. A connection that is
/// lost fails that request, so its end needs no case of its own.
async fn answer_of<C: ClientCodec, R>(
    swarm: &mut Swarm<Behaviour<C>>,
    mut settled: impl FnMut(EntryRequestsEvent) -> Option<Result<R, TransportError>>,
) -> Result<R, TransportError> {
    loop {
        if let SwarmEvent::Behaviour(BehaviourEvent::Entry(event)) = swarm.select_next_some().await
            && let Some(answer) = settled(event)
        {
            return answer;
        }
    }
}
