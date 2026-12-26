// SPDX-License-Identifier: AGPL-3.0-only
//! One request of every kind on a connection, by somebody who holds the keys or by
//! somebody who does not.

use std::time::{Duration, Instant};

use libp2p::PeerId;
use pigeon_node::{intro::blob_name::intro_blob_name, networks::NetworkSet};
use pigeon_proto::{
    challenge::ChallengeNonce,
    directory::{DirectoryRequest, DirectoryResponse, HandleIndexKind, RecordKind},
    mailbox_v1::{
        ChallengeRequest, CloseLinking, ConfirmIntro, ConfirmLinkingIntro, FetchLinkingBundle, Get,
        INTRO_CONFIRM_DOMAIN, IntroBlobNames, IntroTicket, LinkingBundleBytes, Request, Response,
        node_bound_confirm_fields, notify::NotifyKind,
    },
};

use super::support::{
    answer, ask_set, client_in, intro_blob, proven_in, publish, username, username_key,
};
use crate::common::{
    TestClient, WAIT,
    intro_node::{
        IntroNode, ServedIntro, put_request, queue_key_of, read_request, reserve_request,
    },
    linking::Invitation,
    mailbox_owner::{Owner, fresh_write_key, register_request},
    notify_client::{Read, blob, now_ms},
    records::{Account, Device},
};

/// The number of kinds of [`directory_kind`], [`mailbox_kind`] and
/// [`notify_kind`] together.
const KINDS: usize = 30;

/// The number of a directory request. There is no catch-all arm: a new request
/// does not compile here until it has a number, and [`Asker::ask_all`] fails until
/// it is asked too.
const fn directory_kind(request: &DirectoryRequest) -> usize {
    match request {
        DirectoryRequest::PublishRecord {
            kind: RecordKind::IdentityDoc,
            ..
        } => 0,
        DirectoryRequest::PublishRecord {
            kind: RecordKind::DeviceList,
            ..
        } => 1,
        DirectoryRequest::PublishRecord {
            kind: RecordKind::Profile,
            ..
        } => 2,
        DirectoryRequest::FetchRecord {
            kind: RecordKind::IdentityDoc,
            ..
        } => 3,
        DirectoryRequest::FetchRecord {
            kind: RecordKind::DeviceList,
            ..
        } => 4,
        DirectoryRequest::FetchRecord {
            kind: RecordKind::Profile,
            ..
        } => 5,
        DirectoryRequest::PublishBundle(_) => 6,
        DirectoryRequest::PublishPrekeys(_) => 7,
        DirectoryRequest::FetchBundle { .. } => 8,
        DirectoryRequest::PublishHandle {
            index_kind: HandleIndexKind::FullHandle,
            ..
        } => 9,
        DirectoryRequest::PublishHandle {
            index_kind: HandleIndexKind::Name,
            ..
        } => 10,
        DirectoryRequest::LookupHandle { .. } => 11,
        DirectoryRequest::SearchHandles { .. } => 12,
        // They are about the connection, and no set answers them: `open_network`
        // and `access` have their tests.
        DirectoryRequest::OpenNetwork { .. }
        | DirectoryRequest::ProveAccess(_)
        | DirectoryRequest::Unreadable(_)
        | DirectoryRequest::UnreadableOpenNetwork(_) => KINDS,
    }
}

/// The number of a mailbox request, like [`directory_kind`].
const fn mailbox_kind(request: &Request) -> usize {
    match request {
        Request::Register(_) => 13,
        Request::Challenge(ChallengeRequest::MailboxRead(_)) => 14,
        Request::Get(_) => 15,
        Request::Put(_) => 16,
        Request::ConfirmMailbox(_) => 17,
        Request::ReserveIntro(_) => 18,
        Request::PutIntro(_) => 19,
        Request::Challenge(ChallengeRequest::IntroRead(_)) => 20,
        Request::ReadIntro(_) => 21,
        Request::ConfirmIntro(_) => 22,
        Request::PublishLinkingBundle(_) => 23,
        Request::FetchLinkingBundle(_) => 24,
        Request::Challenge(ChallengeRequest::LinkingClose(_)) => 25,
        Request::CloseLinking(_) => 26,
        Request::ConfirmLinkingIntro(_) => 27,
        // As above: it is about the connection.
        Request::Challenge(ChallengeRequest::NetworkAccess(_)) => KINDS,
    }
}

/// The number of a notify stream, like [`directory_kind`].
const fn notify_kind(kind: NotifyKind) -> usize {
    match kind {
        NotifyKind::Mailbox => 28,
        NotifyKind::Intro => 29,
    }
}

/// The numbers of the requests that only a success answers at once: the challenge
/// of a mailbox read, which the node gives to anybody.
pub const MAILBOX_CHALLENGE: usize = 14;

/// What the node said to one request.
#[derive(Debug)]
pub struct Said {
    /// The number of the kind.
    pub kind: usize,
    /// The bytes of the answer, with zeros for a nonce, which no two answers
    /// share.
    pub bytes: Vec<u8>,
    /// From the request to the answer, on the side of the client.
    pub took: Duration,
}

/// Who asks, and about what.
#[derive(Clone, Copy)]
pub struct Asker<'a> {
    pub served: &'a ServedIntro,
    /// The network of the connections.
    pub scope: &'a str,
    /// The network whose blobs the requests carry.
    pub network: &'a str,
    pub account: &'a Account,
    pub device: &'a Device,
    /// The mailbox the requests name.
    pub mailbox: &'a Owner,
    /// The version of the records it publishes.
    pub version: u64,
    /// Whether the asker holds the keys of `mailbox` and of `device`.
    pub holds_keys: bool,
}

/// Where the requests of an [`Asker`] go.
enum Line<'a> {
    /// A connection to the node.
    Connection(Box<TestClient>),
    /// The services of the sets, without the node before them.
    Sets(&'a IntroNode, &'a Sets<'a>),
}

/// The sets that answer a connection in one network with no account proven on it.
pub struct Sets<'a> {
    /// The one that answers the requests that a mailbox key holds.
    pub held_by_a_key: &'a NetworkSet,
    /// The one that answers all others.
    pub others: &'a NetworkSet,
}

impl Sets<'_> {
    const fn of(&self, request: &Request) -> &NetworkSet {
        match request {
            Request::Register(_)
            | Request::Challenge(ChallengeRequest::MailboxRead(_))
            | Request::Get(_)
            | Request::Put(_)
            | Request::ConfirmMailbox(_) => self.held_by_a_key,
            _ => self.others,
        }
    }
}

/// The requests of an [`Asker`] on one line, with what was said to them.
struct Talk<'a> {
    line: Line<'a>,
    peer: PeerId,
    /// The device that every connection proves to be, of the account of the asker.
    proven: Option<&'a Device>,
    said: Vec<Said>,
}

impl Talk<'_> {
    async fn directory(&mut self, request: DirectoryRequest) -> DirectoryResponse {
        let kind = directory_kind(&request);
        let start = Instant::now();
        let response = match &mut self.line {
            Line::Connection(client) => client.directory_request(self.peer, request).await.unwrap(),
            Line::Sets(_, sets) => answer(sets.others.directory(), request),
        };
        self.said.push(Said {
            kind,
            bytes: response.encode().unwrap(),
            took: start.elapsed(),
        });
        response
    }

    async fn mailbox(&mut self, request: Request) -> Response {
        let kind = mailbox_kind(&request);
        let start = Instant::now();
        let response = match &mut self.line {
            Line::Connection(client) => client.request_v1(self.peer, request).await.unwrap(),
            Line::Sets(node, sets) => ask_set(node, sets.of(&request), &request),
        };
        let took = start.elapsed();
        let without_nonce = match &response {
            Response::Challenge { .. } => Response::Challenge {
                nonce: ChallengeNonce::new([0; 32]),
            },
            other => other.clone(),
        };
        self.said.push(Said {
            kind,
            bytes: without_nonce.encode().unwrap(),
            took,
        });
        response
    }

    /// The nonce of a challenge, or one the node never gave when it refused.
    async fn challenge(&mut self, request: ChallengeRequest) -> ChallengeNonce {
        match self.mailbox(Request::Challenge(request)).await {
            Response::Challenge { nonce } => nonce,
            _ => ChallengeNonce::new([7; 32]),
        }
    }

    /// A notify stream on a connection of its own: one that sent requests of the
    /// other kinds may hold no stream (ADR 0036 rule 1).
    async fn notify(
        &mut self,
        asker: &Asker<'_>,
        kind: NotifyKind,
        subscribe: impl FnOnce(&PeerId, &ChallengeNonce) -> Vec<u8>,
    ) {
        if let Line::Sets(..) = self.line {
            return;
        }
        // A connection that proved an account holds no stream of a mailbox either.
        let proven = self.proven.filter(|_| matches!(kind, NotifyKind::Intro));
        let (mut client, peer) = asker.client(proven).await;
        let mut stream = client.open_unsubscribed(peer, kind).await;
        let nonce = stream.nonce(&mut client).await;
        let bytes = subscribe(&peer, &nonce);
        let start = Instant::now();
        assert!(stream.send(&mut client, &bytes).await);
        let Read::Byte(status) = stream.read(&mut client, WAIT).await else {
            panic!("a notify stream ended with no status");
        };
        self.said.push(Said {
            kind: notify_kind(kind),
            bytes: vec![status],
            took: start.elapsed(),
        });
    }
}

impl Asker<'_> {
    /// Sends one request of every kind, one after the other, and returns what the
    /// node said in the order of the kinds.
    pub async fn ask_all(&self) -> Vec<Said> {
        self.ask_all_as(None).await
    }

    /// The same on connections that prove to be the device of the asker.
    pub async fn ask_all_proven(&self) -> Vec<Said> {
        self.ask_all_as(Some(self.device)).await
    }

    async fn client(&self, proven: Option<&Device>) -> (TestClient, PeerId) {
        match proven {
            None => client_in(self.served, self.scope).await,
            Some(device) => proven_in(self.served, self.scope, (self.account, device)).await,
        }
    }

    async fn ask_all_as(&self, proven: Option<&Device>) -> Vec<Said> {
        let (client, peer) = self.client(proven).await;
        let line = Line::Connection(Box::new(client));
        let said = self.ask_on(line, peer, proven).await;
        let kinds: Vec<_> = said.iter().map(|said| said.kind).collect();
        assert_eq!(
            kinds,
            (0..KINDS).collect::<Vec<_>>(),
            "a kind was not asked"
        );
        said
    }

    /// The same requests, but the notify streams, to the services of `sets` themselves.
    pub async fn ask_sets(&self, sets: &Sets<'_>) -> Vec<Said> {
        let node = &self.served.node;
        self.ask_on(Line::Sets(node, sets), node.peer, None).await
    }

    async fn ask_on(&self, line: Line<'_>, peer: PeerId, proven: Option<&Device>) -> Vec<Said> {
        let mut talk = Talk {
            line,
            peer,
            proven,
            said: Vec::new(),
        };
        self.ask_directory(&mut talk).await;
        self.ask_mailbox(&mut talk).await;
        self.ask_intro(&mut talk).await;
        self.ask_linking(&mut talk).await;
        let mut said = talk.said;
        said.sort_by_key(|said| said.kind);
        said.dedup_by_key(|said| said.kind);
        said
    }

    async fn ask_directory(&self, talk: &mut Talk<'_>) {
        let (account, device, version) = (self.account, self.device, self.version);
        let account_id = account.account_id_bytes();
        let batch = account.batch(&talk.peer, device, version, 5);
        for request in [
            publish(
                RecordKind::IdentityDoc,
                account.doc(version, &[self.network]),
            ),
            publish(RecordKind::DeviceList, account.list(version, device)),
            publish(RecordKind::Profile, account.profile(version, "Alice again")),
            DirectoryRequest::PublishBundle(Box::new(account.bundle(device, version))),
            DirectoryRequest::PublishPrekeys(Box::new(batch)),
            username(account, self.network, HandleIndexKind::FullHandle),
            username(account, self.network, HandleIndexKind::Name),
            DirectoryRequest::FetchBundle {
                account_id,
                device_id: device.id,
            },
            DirectoryRequest::LookupHandle {
                index_key: username_key(account, HandleIndexKind::FullHandle),
            },
            DirectoryRequest::SearchHandles {
                name_key: username_key(account, HandleIndexKind::Name),
                after_account_id: None,
            },
        ] {
            talk.directory(request).await;
        }
        for kind in [
            RecordKind::IdentityDoc,
            RecordKind::DeviceList,
            RecordKind::Profile,
        ] {
            talk.directory(DirectoryRequest::FetchRecord { kind, account_id })
                .await;
        }
    }

    async fn ask_mailbox(&self, talk: &mut Talk<'_>) {
        let stranger = Owner::new();
        let signer = if self.holds_keys {
            self.mailbox
        } else {
            &stranger
        };
        talk.mailbox(register_request(&signer.record(1))).await;
        let nonce = talk
            .challenge(ChallengeRequest::MailboxRead(self.mailbox.id()))
            .await;
        talk.mailbox(Request::Get(Get {
            mailbox_id: self.mailbox.id(),
            auth_proof: signer.read_proof(&talk.peer, &nonce),
            challenge_nonce: nonce,
        }))
        .await;
        let (sent, now) = (blob(b'n'), now_ms(self.served));
        let put = if self.holds_keys {
            self.mailbox.put(&sent, now)
        } else {
            self.mailbox.put_signed_by(&fresh_write_key(), &sent, now)
        };
        talk.mailbox(Request::Put(put)).await;
        let first = blob(self.network.as_bytes()[0]);
        let mut confirm = signer.confirm(now, &[&first]);
        confirm.mailbox_id = self.mailbox.id();
        talk.mailbox(Request::ConfirmMailbox(confirm)).await;
        // A subscribe names the key, so a stranger can only name his own.
        talk.notify(self, NotifyKind::Mailbox, |peer, nonce| {
            signer.notify_subscribe(peer, nonce)
        })
        .await;
    }

    async fn ask_intro(&self, talk: &mut Talk<'_>) {
        let (account, device) = (self.account, self.device);
        let stranger = Device::new(device.id);
        let key_of = if self.holds_keys { device } else { &stranger };
        let reserved = talk.mailbox(reserve_request(account, device.id)).await;
        let ticket = match reserved {
            Response::ReserveIntro { ticket } => ticket,
            _ => IntroTicket::new([7; 32]),
        };
        talk.mailbox(put_request(account, device.id, ticket, b'i'))
            .await;
        let read_intro = ChallengeRequest::IntroRead(queue_key_of(account, device));
        let nonce = talk.challenge(read_intro).await;
        let proof = account.intro_read_proof(key_of, device.id, &talk.peer, &nonce);
        talk.mailbox(read_request(account, device.id, proof, nonce))
            .await;
        let nonce = talk.challenge(read_intro).await;
        let names = IntroBlobNames::new(vec![intro_blob_name(&intro_blob(self.network))]).unwrap();
        let signed = node_bound_confirm_fields(
            &talk.peer.to_bytes(),
            &queue_key_of(account, device),
            &nonce,
            &names,
        )
        .unwrap();
        talk.mailbox(Request::ConfirmIntro(ConfirmIntro {
            account_id: account.account_id_bytes(),
            device_id: device.id,
            names,
            auth_proof: key_of.sign(INTRO_CONFIRM_DOMAIN, &signed),
            challenge_nonce: nonce,
        }))
        .await;
        talk.notify(self, NotifyKind::Intro, |peer, nonce| {
            account.intro_notify_subscribe(key_of, device.id, peer, nonce)
        })
        .await;
    }

    async fn ask_linking(&self, talk: &mut Talk<'_>) {
        let invitation = Invitation::now(&self.served.node);
        let account_id = invitation.temporary_id();
        talk.mailbox(Request::PublishLinkingBundle(LinkingBundleBytes::new(
            *invitation.bytes(),
        )))
        .await;
        talk.mailbox(Request::FetchLinkingBundle(FetchLinkingBundle {
            account_id,
        }))
        .await;
        // No proof of the temporary key: every set refuses it, the public one too.
        let nonce = talk
            .challenge(ChallengeRequest::IntroRead(invitation.queue_key()))
            .await;
        talk.mailbox(Request::ConfirmLinkingIntro(ConfirmLinkingIntro {
            account_id,
            names: IntroBlobNames::new(vec![intro_blob_name(&intro_blob(self.network))]).unwrap(),
            auth_proof: [7; 64],
            challenge_nonce: nonce,
        }))
        .await;
        let nonce = talk
            .challenge(ChallengeRequest::LinkingClose(invitation.queue_key()))
            .await;
        talk.mailbox(Request::CloseLinking(CloseLinking {
            account_id,
            auth_proof: [7; 64],
            challenge_nonce: nonce,
        }))
        .await;
    }
}
