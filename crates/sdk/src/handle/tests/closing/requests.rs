// SPDX-License-Identifier: AGPL-3.0-only
//! Every dial and every request of the owner thread, one by one, at a node that never answers: a
//! close ends each as a failure of the wire, none is sent after it, and an answer that is there
//! when the close comes is used. The methods that the ports provide reach the node too.

use std::{
    future::{pending, ready},
    sync::{Arc, Mutex},
};

use pigeon_crypto::{
    account::ACCOUNT_ID_LEN,
    admission_token::AdmissionToken,
    identity_records::{
        device_list::{RemoteDevice, VerifiedDeviceList},
        linking_bundle::{
            temporary::{TemporaryIdentity, sign_linking_bundle},
            verified::VerifiedLinkingBundle,
        },
    },
    mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration,
    mailbox_write_key::MailboxWriteKey,
    mailbox_write_proof::PutSigner,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::{
    directory::{DirectoryRequest, DirectoryResponse, RecordKind},
    mailbox_id::MailboxId,
    mailbox_v1::{
        IntroBlobName, IntroBlobNames, IntroTicket, LinkingBundleBytes, MailboxBlobDigest,
        MailboxBlobDigests,
        limits::{INTRO_BLOB_NAME_BYTES, MAILBOX_BLOB_DIGEST_BYTES},
    },
};
use tokio::sync::watch;

use super::super::super::shared::SharedConnector;
use crate::{
    closing::Closing,
    error::{IntroSendError, TransportError},
    port::{
        DirectoryConnector, DirectoryNode, IntroNode, IntroSigner, LinkingConnector, LinkingNode,
        NodeConnector, NoticeEvent, NotifyError, OutboundNode, OwnIntroQueue, OwnMailboxNode,
        PutPermit, SendPermit, ViaClient,
    },
    profile::devices::own_observation::tests::Scene,
    test_profile_net::ADDRESS_ONE,
};

const TOKEN: &str = "00112233445566778899aabbccddeeff0123456789abcdef0f1e2d3c4b5a6978";

/// What the node does with a request, after the close was asked for while it waits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Node {
    /// It never answers.
    Silent,
    /// Its answer is there at the same moment.
    Answers,
}

/// A connector whose nodes take the name of each request and act as `node` says. A dial is a
/// request only when `at_the_dial` is set; it is answered at once otherwise.
#[derive(Clone)]
struct Net {
    node: Node,
    at_the_dial: bool,
    close: Arc<watch::Sender<bool>>,
    asked: Arc<Mutex<Vec<&'static str>>>,
}

impl Net {
    fn new(node: Node, at_the_dial: bool) -> Self {
        Self {
            node,
            at_the_dial,
            close: Arc::new(watch::Sender::new(false)),
            asked: Arc::default(),
        }
    }

    fn connector(&self) -> SharedConnector<Self> {
        SharedConnector::new(self.clone(), Closing::of(self.close.subscribe()))
    }

    fn asked(&self) -> Vec<&'static str> {
        self.asked.lock().unwrap().clone()
    }

    /// The request `name`: the close is asked for while it waits.
    async fn ask<T>(&self, name: &'static str, answer: T) -> T {
        self.asked.lock().unwrap().push(name);
        self.close.send_replace(true);
        match self.node {
            Node::Silent => pending().await,
            Node::Answers => answer,
        }
    }

    async fn dial(&self, name: &'static str) -> Result<Self, TransportError> {
        if self.at_the_dial {
            self.ask(name, ()).await;
        }
        Ok(self.clone())
    }
}

impl NodeConnector for Net {
    type Own = Self;
    type Outbound = Self;

    fn connect_own(
        &self,
        _network: &crate::NetworkId,
        _address: &str,
    ) -> impl Future<Output = Result<Self, TransportError>> + Send {
        self.dial("connect_own")
    }

    fn connect_outbound(
        &self,
        _entry: crate::port::NetworkEntry<'_>,
        _address: &str,
    ) -> impl Future<Output = Result<Self, TransportError>> + Send {
        self.dial("connect_outbound")
    }
}

impl DirectoryConnector for Net {
    type Node = Self;

    fn connect_directory(
        &self,
        _entry: crate::port::NetworkEntry<'_>,
        _address: &str,
    ) -> impl Future<Output = Result<Self, TransportError>> + Send {
        self.dial("connect_directory")
    }
}

impl LinkingConnector for Net {
    type Node = Self;

    fn connect_linking(
        &self,
        _network: &crate::NetworkId,
        _address: &str,
    ) -> impl Future<Output = Result<Self, TransportError>> + Send {
        self.dial("connect_linking")
    }
}

impl OwnMailboxNode for Net {
    async fn register(
        &mut self,
        _record: &MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> Result<(), TransportError> {
        self.ask("register", Ok(())).await
    }

    fn node_peer_id(&self) -> Option<Vec<u8>> {
        Some(b"node".to_vec())
    }

    async fn register_admitted(
        &mut self,
        _record: &MailboxRegistration,
        _token: &AdmissionToken,
        _permit: SendPermit<'_>,
    ) -> Result<(), TransportError> {
        self.ask("register_admitted", Ok(())).await
    }

    async fn fetch(&mut self, _mailbox_key: &MailboxKey) -> Result<Vec<Vec<u8>>, TransportError> {
        self.ask("fetch", Ok(Vec::new())).await
    }

    async fn fetch_on(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        self.ask("fetch_on", Ok(Vec::new())).await
    }

    async fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &MailboxBlobDigests,
    ) -> Result<(), TransportError> {
        self.ask("confirm", Ok(())).await
    }

    async fn subscribe_mailbox(&mut self, _mailbox_key: &MailboxKey) -> Result<(), NotifyError> {
        self.ask("subscribe_mailbox", Ok(())).await
    }

    fn next_mailbox_notice(&mut self) -> impl Future<Output = NoticeEvent> + Send {
        ready(NoticeEvent::Notice)
    }
}

impl OutboundNode for Net {
    async fn put(
        &mut self,
        _mailbox: &MailboxId,
        _blob: Vec<u8>,
        _write_key: &dyn PutSigner,
        _timestamp_ms: u64,
        _permit: PutPermit<'_>,
    ) -> Result<(), TransportError> {
        self.ask("put", Ok(())).await
    }
}

impl IntroNode for Net {
    async fn send_intro(
        &mut self,
        _device: &RemoteDevice,
        _blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> Result<(), IntroSendError> {
        self.ask("send_intro", Ok(())).await
    }

    async fn send_intro_on(
        &mut self,
        _device: &RemoteDevice,
        _blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> Result<(), IntroSendError> {
        self.ask("send_intro_on", Ok(())).await
    }

    async fn read_own_intro(
        &mut self,
        _own: &OwnIntroQueue,
        _signer: IntroSigner<'_>,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        self.ask("read_own_intro", Ok(Vec::new())).await
    }

    async fn read_own_intro_on(
        &mut self,
        _own: &OwnIntroQueue,
        _signer: IntroSigner<'_>,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        self.ask("read_own_intro_on", Ok(Vec::new())).await
    }

    async fn confirm_own_intro(
        &mut self,
        _own: &OwnIntroQueue,
        _names: &IntroBlobNames,
        _signer: IntroSigner<'_>,
    ) -> Result<(), TransportError> {
        self.ask("confirm_own_intro", Ok(())).await
    }

    async fn subscribe_intro(
        &mut self,
        _own: &OwnIntroQueue,
        _signer: IntroSigner<'_>,
    ) -> Result<(), NotifyError> {
        self.ask("subscribe_intro", Ok(())).await
    }

    fn next_intro_notice(&mut self) -> impl Future<Output = NoticeEvent> + Send {
        ready(NoticeEvent::Notice)
    }
}

impl DirectoryNode for Net {
    fn node_peer_id(&self) -> Vec<u8> {
        b"node".to_vec()
    }

    async fn request(
        &mut self,
        _asked: DirectoryRequest,
        _via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        self.ask(
            "request",
            Ok(DirectoryResponse::PublishRecord { version: 1 }),
        )
        .await
    }

    async fn request_on(
        &mut self,
        _asked: DirectoryRequest,
        _via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        self.ask(
            "request_on",
            Ok(DirectoryResponse::PublishRecord { version: 1 }),
        )
        .await
    }

    fn forget_request(&mut self) {
        self.asked.lock().unwrap().push("forget_request");
    }
}

impl LinkingNode for Net {
    fn node_peer_id(&self) -> Vec<u8> {
        b"node".to_vec()
    }

    async fn publish_linking_bundle(
        &mut self,
        _bundle: &VerifiedLinkingBundle,
    ) -> Result<(), TransportError> {
        self.ask("publish_linking_bundle", Ok(())).await
    }

    async fn fetch_linking_bundle(
        &mut self,
        _account_id: &[u8; ACCOUNT_ID_LEN],
    ) -> Result<LinkingBundleBytes, TransportError> {
        // The one answer with no value a test can make: another refusal than the wire's.
        self.ask(
            "fetch_linking_bundle",
            Err(TransportError::UnexpectedResponse),
        )
        .await
    }

    async fn close_linking(&mut self, _identity: &TemporaryIdentity) -> Result<(), TransportError> {
        self.ask("close_linking", Ok(())).await
    }

    async fn reserve_linking_intro(
        &mut self,
        _bundle: &VerifiedLinkingBundle,
        _permit: SendPermit<'_>,
    ) -> Result<IntroTicket, TransportError> {
        self.ask("reserve_linking_intro", Ok(IntroTicket::new([7; 32])))
            .await
    }

    async fn put_linking_intro(
        &mut self,
        _bundle: &VerifiedLinkingBundle,
        _ticket: IntroTicket,
        _blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> Result<(), TransportError> {
        self.ask("put_linking_intro", Ok(())).await
    }

    async fn read_linking_intro(
        &mut self,
        _identity: &TemporaryIdentity,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        self.ask("read_linking_intro", Ok(Vec::new())).await
    }

    async fn confirm_linking_intro(
        &mut self,
        _identity: &TemporaryIdentity,
        _names: &IntroBlobNames,
    ) -> Result<(), TransportError> {
        self.ask("confirm_linking_intro", Ok(())).await
    }
}

/// How a dial or a request ended.
#[derive(Debug, PartialEq, Eq)]
enum End {
    /// With what the node said.
    Answered,
    /// As at a node that cannot be reached.
    NoConnection,
    /// As at a node that is gone.
    NoAnswer,
}

fn end_of<T>(answer: &Result<T, TransportError>) -> End {
    match answer {
        Err(TransportError::Connect(_)) => End::NoConnection,
        Err(TransportError::Request(_)) => End::NoAnswer,
        Ok(_) | Err(_) => End::Answered,
    }
}

fn end_of_subscribe(answer: Result<(), NotifyError>) -> End {
    end_of(&answer.map_err(|refused| match refused {
        NotifyError::Failed(error) => error,
        _ => TransportError::UnexpectedResponse,
    }))
}

fn end_of_intro(answer: Result<(), IntroSendError>) -> End {
    end_of(&answer.map_err(|refused| match refused {
        IntroSendError::Transport(error) => error,
        _ => TransportError::UnexpectedResponse,
    }))
}

/// Real keys and records for the arguments of the requests.
struct Arguments {
    scene: Scene,
    mailbox_key: MailboxKey,
    write_key: MailboxWriteKey,
    device: RemoteDevice,
    identity: TemporaryIdentity,
    bundle: VerifiedLinkingBundle,
}

impl Arguments {
    fn new() -> Self {
        let scene = Scene::new();
        let list = scene.list(1, &scene.first_devices());
        let device = VerifiedDeviceList::verify(&list, &scene.keys(), None)
            .unwrap()
            .active_device(scene.own_id())
            .unwrap();
        let identity = TemporaryIdentity::generate(&SystemClock).unwrap();
        Self {
            scene,
            mailbox_key: MailboxKey::generate_for_tests().unwrap(),
            write_key: MailboxWriteKey::generate_for_tests().unwrap(),
            device,
            bundle: sign_linking_bundle(&identity, 1_700_000_000_000).unwrap(),
            identity,
        }
    }

    fn record(&self) -> MailboxRegistration {
        let write_key = MailboxWriteKey::public_key(&self.write_key).unwrap();
        MailboxRegistration::sign(&self.mailbox_key, 1, &write_key).unwrap()
    }

    fn signer(&self) -> IntroSigner<'_> {
        self.scene.profile.intro_signer_for_test().unwrap()
    }

    fn queue(&self) -> OwnIntroQueue {
        OwnIntroQueue::of(&self.scene.profile)
    }

    fn names() -> IntroBlobNames {
        IntroBlobNames::new(vec![IntroBlobName::new([1; INTRO_BLOB_NAME_BYTES])]).unwrap()
    }
}

const DIALS: [&str; 4] = [
    "connect_own",
    "connect_outbound",
    "connect_directory",
    "connect_linking",
];

const OWN: [&str; 6] = [
    "register",
    "register_admitted",
    "fetch",
    "fetch_on",
    "confirm",
    "subscribe_mailbox",
];

const OUTBOUND: [&str; 7] = [
    "put",
    "send_intro",
    "send_intro_on",
    "read_own_intro",
    "read_own_intro_on",
    "confirm_own_intro",
    "subscribe_intro",
];

const DIRECTORY: [&str; 2] = ["request", "request_on"];

const LINKING: [&str; 7] = [
    "publish_linking_bundle",
    "fetch_linking_bundle",
    "close_linking",
    "reserve_linking_intro",
    "put_linking_intro",
    "read_linking_intro",
    "confirm_linking_intro",
];

/// Every request, by its name.
fn requests() -> Vec<&'static str> {
    [&OWN[..], &OUTBOUND, &DIRECTORY, &LINKING].concat()
}

async fn dial(net: &Net, name: &str) -> End {
    let connector = net.connector();
    match name {
        "connect_own" => end_of(
            &connector
                .connect_own(&crate::NetworkId::public(), ADDRESS_ONE)
                .await,
        ),
        "connect_outbound" => end_of(
            &connector
                .connect_outbound(crate::port::NetworkEntry::public(), ADDRESS_ONE)
                .await,
        ),
        "connect_directory" => end_of(
            &connector
                .connect_directory(crate::port::NetworkEntry::public(), ADDRESS_ONE)
                .await,
        ),
        "connect_linking" => end_of(
            &connector
                .connect_linking(&crate::NetworkId::public(), ADDRESS_ONE)
                .await,
        ),
        other => panic!("no dial {other}"),
    }
}

async fn ask_own(node: &mut impl OwnMailboxNode, with: &Arguments, name: &str) -> End {
    let permit = SendPermit::for_test();
    match name {
        "register" => end_of(&node.register(&with.record(), permit).await),
        "register_admitted" => {
            let token = AdmissionToken::from_printed(TOKEN).unwrap();
            end_of(&node.register_admitted(&with.record(), &token, permit).await)
        }
        "fetch" => end_of(&node.fetch(&with.mailbox_key).await),
        "fetch_on" => end_of(&node.fetch_on(&with.mailbox_key).await),
        "confirm" => {
            let digest = MailboxBlobDigest::new([1; MAILBOX_BLOB_DIGEST_BYTES]);
            let digests = MailboxBlobDigests::new(vec![digest]).unwrap();
            end_of(&node.confirm(&with.mailbox_key, 1, &digests).await)
        }
        "subscribe_mailbox" => end_of_subscribe(node.subscribe_mailbox(&with.mailbox_key).await),
        other => panic!("no request {other}"),
    }
}

async fn ask_outbound(
    node: &mut (impl OutboundNode + IntroNode),
    with: &Arguments,
    name: &str,
) -> End {
    let permit = SendPermit::for_test();
    let queue = with.queue();
    match name {
        "put" => {
            let mailbox = MailboxId::new([3; 32]);
            let sent = node.put(&mailbox, vec![1], &with.write_key, 0, permit.into());
            end_of(&sent.await)
        }
        "send_intro" => end_of_intro(node.send_intro(&with.device, vec![1], permit).await),
        "send_intro_on" => end_of_intro(node.send_intro_on(&with.device, vec![1], permit).await),
        "read_own_intro" => end_of(&node.read_own_intro(&queue, with.signer()).await),
        "read_own_intro_on" => end_of(&node.read_own_intro_on(&queue, with.signer()).await),
        "confirm_own_intro" => {
            let names = Arguments::names();
            end_of(&node.confirm_own_intro(&queue, &names, with.signer()).await)
        }
        "subscribe_intro" => end_of_subscribe(node.subscribe_intro(&queue, with.signer()).await),
        other => panic!("no request {other}"),
    }
}

async fn ask_linking(node: &mut impl LinkingNode, with: &Arguments, name: &str) -> End {
    let permit = SendPermit::for_test();
    match name {
        "publish_linking_bundle" => end_of(&node.publish_linking_bundle(&with.bundle).await),
        "fetch_linking_bundle" => end_of(&node.fetch_linking_bundle(&[1; ACCOUNT_ID_LEN]).await),
        "close_linking" => end_of(&node.close_linking(&with.identity).await),
        "reserve_linking_intro" => end_of(&node.reserve_linking_intro(&with.bundle, permit).await),
        "put_linking_intro" => {
            let ticket = IntroTicket::new([7; 32]);
            let sent = node.put_linking_intro(&with.bundle, ticket, vec![1], permit);
            end_of(&sent.await)
        }
        "read_linking_intro" => end_of(&node.read_linking_intro(&with.identity).await),
        "confirm_linking_intro" => {
            let names = Arguments::names();
            end_of(&node.confirm_linking_intro(&with.identity, &names).await)
        }
        other => panic!("no request {other}"),
    }
}

/// The request `name` on a connection of its own, which `net` opens at once.
async fn ask(net: &Net, with: &Arguments, name: &str) -> End {
    let connector = net.connector();
    if OWN.contains(&name) {
        let mut node = connector
            .connect_own(&crate::NetworkId::public(), ADDRESS_ONE)
            .await
            .unwrap();
        ask_own(&mut node, with, name).await
    } else if OUTBOUND.contains(&name) {
        let mut node = connector
            .connect_outbound(crate::port::NetworkEntry::public(), ADDRESS_ONE)
            .await
            .unwrap();
        ask_outbound(&mut node, with, name).await
    } else if LINKING.contains(&name) {
        let mut node = connector
            .connect_linking(&crate::NetworkId::public(), ADDRESS_ONE)
            .await
            .unwrap();
        ask_linking(&mut node, with, name).await
    } else {
        let mut node = connector
            .connect_directory(crate::port::NetworkEntry::public(), ADDRESS_ONE)
            .await
            .unwrap();
        let request = DirectoryRequest::FetchRecord {
            kind: RecordKind::IdentityDoc,
            account_id: [1; 32],
        };
        let via = ViaClient::for_test();
        match name {
            "request" => end_of(&node.request(request, &via).await),
            "request_on" => end_of(&node.request_on(request, &via).await),
            other => panic!("no request {other}"),
        }
    }
}

#[tokio::test]
async fn a_close_ends_every_dial_at_a_silent_node_as_a_node_that_cannot_be_reached() {
    for name in DIALS {
        let net = Net::new(Node::Silent, true);

        assert_eq!(dial(&net, name).await, End::NoConnection, "{name}");

        assert_eq!(net.asked(), [name]);
        assert_eq!(dial(&net, name).await, End::NoConnection, "{name}, again");
        assert_eq!(net.asked(), [name], "no node is dialled after the close");
    }
}

#[tokio::test]
async fn a_close_ends_every_request_at_a_silent_node_as_a_node_that_is_gone() {
    let with = Arguments::new();
    for name in requests() {
        let net = Net::new(Node::Silent, false);

        assert_eq!(ask(&net, &with, name).await, End::NoAnswer, "{name}");

        assert_eq!(net.asked(), [name], "the request reached its node");
    }
}

#[tokio::test]
async fn an_answer_that_is_there_when_the_close_comes_is_used() {
    let with = Arguments::new();
    for name in DIALS {
        let net = Net::new(Node::Answers, true);
        assert_eq!(dial(&net, name).await, End::Answered, "{name}");
    }
    for name in requests() {
        let net = Net::new(Node::Answers, false);
        assert_eq!(ask(&net, &with, name).await, End::Answered, "{name}");
    }
}

#[tokio::test]
async fn no_request_reaches_its_node_once_a_close_was_requested() {
    let with = Arguments::new();
    let net = Net::new(Node::Answers, false);
    let mut own = net
        .connector()
        .connect_own(&crate::NetworkId::public(), ADDRESS_ONE)
        .await
        .unwrap();
    let mut outbound = net
        .connector()
        .connect_outbound(crate::port::NetworkEntry::public(), ADDRESS_ONE)
        .await
        .unwrap();
    let mut linking = net
        .connector()
        .connect_linking(&crate::NetworkId::public(), ADDRESS_ONE)
        .await
        .unwrap();

    net.close.send_replace(true);

    for name in OWN {
        let end = ask_own(&mut own, &with, name).await;
        assert_eq!(end, End::NoAnswer, "{name}");
    }
    for name in OUTBOUND {
        let end = ask_outbound(&mut outbound, &with, name).await;
        assert_eq!(end, End::NoAnswer, "{name}");
    }
    for name in LINKING {
        let end = ask_linking(&mut linking, &with, name).await;
        assert_eq!(end, End::NoAnswer, "{name}");
    }
    assert_eq!(net.asked(), Vec::<&str>::new());
}

#[tokio::test]
async fn a_connection_names_its_node_and_hands_over_the_notices_of_its_node() {
    let net = Net::new(Node::Silent, false);
    let connector = net.connector();
    let mut own = connector
        .connect_own(&crate::NetworkId::public(), ADDRESS_ONE)
        .await
        .unwrap();
    let mut outbound = connector
        .connect_outbound(crate::port::NetworkEntry::public(), ADDRESS_ONE)
        .await
        .unwrap();
    let directory = connector
        .connect_directory(crate::port::NetworkEntry::public(), ADDRESS_ONE)
        .await
        .unwrap();
    let linking = connector
        .connect_linking(&crate::NetworkId::public(), ADDRESS_ONE)
        .await
        .unwrap();

    assert_eq!(OwnMailboxNode::node_peer_id(&own), Some(b"node".to_vec()));
    assert_eq!(DirectoryNode::node_peer_id(&directory), b"node");
    assert_eq!(LinkingNode::node_peer_id(&linking), b"node");
    assert_eq!(own.next_mailbox_notice().await, NoticeEvent::Notice);
    assert_eq!(outbound.next_intro_notice().await, NoticeEvent::Notice);
}

/// Without it an answer from before a pause would go to the next equal request: a contact would
/// be judged by a device list of any age.
#[tokio::test]
async fn a_connection_hands_on_that_a_request_left_out_is_forgotten() {
    let net = Net::new(Node::Silent, false);
    let connector = net.connector();
    let mut directory = connector
        .connect_directory(crate::port::NetworkEntry::public(), ADDRESS_ONE)
        .await
        .unwrap();

    directory.forget_request();

    assert_eq!(net.asked(), ["forget_request"]);
}
