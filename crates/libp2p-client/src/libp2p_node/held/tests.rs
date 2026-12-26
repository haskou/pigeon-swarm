// SPDX-License-Identifier: AGPL-3.0-only
//! The state table of `held.rs`, one row at a time, through the calls of the ports. The test is the
//! driver of the connection: it takes each request and answers it, or leaves it. The clock is the
//! paused one of tokio, so the limits are exact.

use std::{
    marker::PhantomData,
    sync::{Arc, Mutex},
    time::Duration,
};

use pigeon_crypto::{
    clock::{Timer as _, timeout},
    device::DeviceId,
    identity_records::device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList},
    mailbox_key::MailboxKey,
    mothers,
};
use pigeon_net::mailbox_v1::{MailboxV1ClientCodec, WireRequest};
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        ChallengeRequest, ConfirmMailbox, ErrorCode, IntroBlobName, IntroBlobNames, IntroTicket,
        MailboxBlobDigest, MailboxBlobDigests, Request, Response,
        limits::{
            INTRO_BLOB_NAME_BYTES, INTRO_TICKET_BYTES, MAILBOX_BLOB_DIGEST_BYTES,
            MIN_INTRO_BLOB_BYTES,
        },
    },
};
use pigeon_sdk::{
    error::{IntroSendError, TransportError},
    port::{IntroNode as _, OwnIntroQueue, OwnMailboxNode as _},
};
use tokio::sync::mpsc;

use super::*;
use crate::{
    libp2p_node::{ClassN, ClassU, Libp2pNode, test_scene::Scene},
    transport::{Answered, Command, Presented, Reply},
};

const SECOND: Duration = Duration::from_secs(1);
/// The window of one receive of the app.
const WINDOW: Duration = Duration::from_secs(2);
const FIRST_NONCE: [u8; 32] = [1; 32];
const SECOND_NONCE: [u8; 32] = [2; 32];

/// The other end of the connection.
struct Node {
    commands: mpsc::Receiver<Command<MailboxV1ClientCodec>>,
    presented: Arc<Mutex<Presented>>,
}

/// A request that waits for its answer, with the identity it was sent under.
struct Asked {
    request: Request,
    reply: Reply<Response>,
    to: PeerId,
}

impl Asked {
    fn answer(self, response: Response) {
        let to = self.to;
        assert!(
            self.reply.send(Ok(Answered { response, to })).is_ok(),
            "somebody holds this request"
        );
    }

    fn fail(self, error: TransportError) {
        assert!(self.reply.send(Err(error)).is_ok());
    }

    fn give_number(self, nonce: [u8; 32]) {
        assert!(
            matches!(self.request, Request::Challenge(_)),
            "the number is asked for first"
        );
        self.answer(Response::Challenge {
            nonce: ChallengeNonce::new(nonce),
        });
    }
}

impl Node {
    /// A connection of the class `Class` whose driver is the returned node.
    fn connected<Class>() -> (Libp2pNode<Class>, Self) {
        let (commands, queue) = mpsc::channel(8);
        let presented = Arc::new(Mutex::new(Presented {
            peer: PeerId::random(),
            up: true,
        }));
        let connection = Connection::over(commands, PeerId::random(), Arc::clone(&presented));
        let client = Libp2pNode {
            connection,
            read: Slot::empty(),
            beside: Slot::empty(),
            class: PhantomData,
        };
        let node = Self {
            commands: queue,
            presented,
        };
        (client, node)
    }

    /// The next request that was sent.
    fn asked(&mut self) -> Asked {
        let Ok(Command::Request { request, reply }) = self.commands.try_recv() else {
            panic!("a request was sent");
        };
        let WireRequest::Request(request) = request else {
            panic!("a client sends requests only");
        };
        let to = self.presented.lock().unwrap().peer;
        Asked { request, reply, to }
    }

    fn assert_nothing_more_asked(&mut self, why: &str) {
        assert!(self.commands.try_recv().is_err(), "{why}");
    }

    /// The connection closes: what is out on it fails when the test says so.
    fn closes(&self) {
        self.presented.lock().unwrap().up = false;
    }

    /// The driver dialled again, under a new identity.
    fn is_dialled_again(&self) {
        *self.presented.lock().unwrap() = Presented {
            peer: PeerId::random(),
            up: true,
        };
    }
}

fn mailbox_key() -> MailboxKey {
    MailboxKey::generate_for_tests().unwrap()
}

/// Whether `asked` is the request that a read of the mailbox of `key` begins with.
fn is_the_number_for(asked: &Asked, key: &MailboxKey) -> bool {
    let id = key.public_key().unwrap().mailbox_id();
    matches!(&asked.request, Request::Challenge(ChallengeRequest::MailboxRead(of)) if *of == id)
}

/// Waits for `call` for one window and drops it.
async fn cut<T>(call: impl Future<Output = T>) {
    assert!(
        timeout(&TokioTimer, WINDOW, call).await.is_err(),
        "the call still waits"
    );
}

/// Calls `fetch_on` in windows until one ends; the seconds until then, and its end.
async fn windows_until_the_end(
    client: &mut Libp2pNode<ClassU>,
    key: &MailboxKey,
) -> (u64, Result<Vec<Vec<u8>>, TransportError>) {
    for seconds in 1..200 {
        // One window of a second, counted by its number: the clock moves only in it.
        if let Ok(ended) = timeout(&TokioTimer, SECOND, client.fetch_on(key)).await {
            return (seconds, ended);
        }
    }
    panic!("the read never ends");
}

fn page(byte: u8) -> Response {
    Response::Get { blobs: blobs(byte) }
}

fn blobs(byte: u8) -> Vec<Vec<u8>> {
    vec![vec![byte; 3]]
}

fn lost() -> TransportError {
    TransportError::request(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
}

fn nonce_signed_over(asked: &Asked) -> [u8; 32] {
    let Request::Get(get) = &asked.request else {
        panic!("a signed read was sent");
    };
    *get.challenge_nonce.as_bytes()
}

// The read goes on

#[tokio::test(start_paused = true)]
async fn a_read_goes_on_over_the_calls_with_two_requests_in_all() {
    let mailbox = mailbox_key();
    let (mut client, mut node) = Node::connected::<ClassU>();

    cut(client.fetch_on(&mailbox)).await;
    cut(client.fetch_on(&mailbox)).await;
    let number = node.asked();
    assert!(
        is_the_number_for(&number, &mailbox),
        "a number is asked for first"
    );
    node.assert_nothing_more_asked("the second call goes on with the first request");
    number.give_number(FIRST_NONCE);

    cut(client.fetch_on(&mailbox)).await;
    cut(client.fetch_on(&mailbox)).await;
    let read = node.asked();
    assert_eq!(nonce_signed_over(&read), FIRST_NONCE);
    node.assert_nothing_more_asked("nor is the signed request sent twice");
    read.answer(page(7));

    assert_eq!(client.fetch_on(&mailbox).await, Ok(blobs(7)));
    node.assert_nothing_more_asked("the read is over");
    cut(client.fetch_on(&mailbox)).await;
    drop(node.asked());
}

#[tokio::test(start_paused = true)]
async fn a_plain_fetch_drops_the_read_that_was_left_out() {
    let mailbox = mailbox_key();
    let (mut client, mut node) = Node::connected::<ClassU>();
    cut(client.fetch_on(&mailbox)).await;
    let earlier = node.asked();

    cut(client.fetch(&mailbox)).await;

    assert!(earlier.reply.is_closed(), "nobody holds the earlier read");
    node.asked().give_number(FIRST_NONCE);
    cut(client.fetch_on(&mailbox)).await;
    assert_eq!(nonce_signed_over(&node.asked()), FIRST_NONCE);
}

#[tokio::test(start_paused = true)]
async fn a_read_for_another_mailbox_drops_the_one_that_was_left_out() {
    let (first, second) = (mailbox_key(), mailbox_key());
    let (mut client, mut node) = Node::connected::<ClassU>();
    cut(client.fetch_on(&first)).await;
    node.asked().give_number(FIRST_NONCE);
    cut(client.fetch_on(&first)).await;
    let earlier = node.asked();

    cut(client.fetch_on(&second)).await;

    assert!(earlier.reply.is_closed(), "its page can reach nobody");
    let asked = node.asked();
    assert!(
        is_the_number_for(&asked, &second),
        "the read of the other mailbox begins at its number"
    );
}

#[tokio::test(start_paused = true)]
async fn a_read_that_was_left_out_goes_with_its_connection() {
    let mailbox = mailbox_key();
    let (mut client, mut node) = Node::connected::<ClassU>();
    cut(client.fetch_on(&mailbox)).await;
    let out = node.asked();

    drop(client);

    assert!(out.reply.is_closed());
}

// The limits

#[tokio::test(start_paused = true)]
async fn a_number_that_never_comes_ends_the_read_thirty_seconds_after_its_request() {
    let mailbox = mailbox_key();
    let (mut client, mut node) = Node::connected::<ClassU>();

    let (seconds, ended) = windows_until_the_end(&mut client, &mailbox).await;

    assert_eq!((seconds, ended), (30, Err(TransportError::TimedOut)));
    drop(node.asked());
    node.assert_nothing_more_asked("one request in all the windows");
    cut(client.fetch_on(&mailbox)).await;
    drop(node.asked());
}

#[tokio::test(start_paused = true)]
async fn a_page_that_never_comes_ends_the_read_thirty_seconds_after_the_signed_request() {
    let mailbox = mailbox_key();
    let (mut client, mut node) = Node::connected::<ClassU>();
    for _ in 0..5 {
        cut(client.fetch_on(&mailbox)).await;
    }
    node.asked().give_number(FIRST_NONCE);

    let (seconds, ended) = windows_until_the_end(&mut client, &mailbox).await;

    assert_eq!((seconds, ended), (30, Err(TransportError::TimedOut)));
}

#[tokio::test(start_paused = true)]
async fn a_page_that_came_while_nobody_waited_is_taken_after_the_limit() {
    let mailbox = mailbox_key();
    let (mut client, mut node) = Node::connected::<ClassU>();
    cut(client.fetch_on(&mailbox)).await;
    node.asked().give_number(FIRST_NONCE);
    cut(client.fetch_on(&mailbox)).await;
    node.asked().answer(page(7));

    TokioTimer.sleep(31 * SECOND).await;

    assert_eq!(client.fetch_on(&mailbox).await, Ok(blobs(7)));
}

#[tokio::test(start_paused = true)]
async fn a_number_is_signed_over_inside_its_thirty_seconds_and_never_after_them() {
    let mailbox = mailbox_key();
    for (idle, used) in [(27 * SECOND, true), (28 * SECOND, false)] {
        let (mut client, mut node) = Node::connected::<ClassU>();
        cut(client.fetch_on(&mailbox)).await;
        node.asked().give_number(FIRST_NONCE);

        TokioTimer.sleep(idle).await;
        cut(client.fetch_on(&mailbox)).await;

        let next = node.asked();
        if used {
            assert_eq!(nonce_signed_over(&next), FIRST_NONCE);
        } else {
            next.give_number(SECOND_NONCE);
            cut(client.fetch_on(&mailbox)).await;
            assert_eq!(nonce_signed_over(&node.asked()), SECOND_NONCE);
        }
    }
}

/// The node gives the number late, closes the connection at the page and then stays silent. The
/// second try has what is left of the 60 s, not limits of its own.
#[tokio::test(start_paused = true)]
async fn a_read_that_is_asked_anew_stays_inside_its_sixty_seconds() {
    let mailbox = mailbox_key();
    let (mut client, mut node) = Node::connected::<ClassU>();
    for _ in 0..14 {
        cut(client.fetch_on(&mailbox)).await;
    }
    node.asked().give_number(FIRST_NONCE);
    for _ in 0..8 {
        cut(client.fetch_on(&mailbox)).await;
    }
    node.asked().fail(lost());

    let (seconds, ended) = windows_until_the_end(&mut client, &mailbox).await;

    assert_eq!(
        (44 + seconds, ended),
        (60, Err(TransportError::TimedOut)),
        "30 s of a new request would end at 74 s"
    );
}

// Asked anew, once

#[tokio::test(start_paused = true)]
async fn a_page_lost_with_its_connection_is_asked_for_anew_in_the_same_call() {
    let mailbox = mailbox_key();
    let (mut client, mut node) = Node::connected::<ClassU>();
    cut(client.fetch_on(&mailbox)).await;
    node.asked().give_number(FIRST_NONCE);
    cut(client.fetch_on(&mailbox)).await;
    node.closes();
    node.asked().fail(lost());

    cut(client.fetch_on(&mailbox)).await;
    node.is_dialled_again();
    node.asked().give_number(SECOND_NONCE);
    cut(client.fetch_on(&mailbox)).await;
    let read = node.asked();
    assert_eq!(nonce_signed_over(&read), SECOND_NONCE);
    read.answer(page(7));

    assert_eq!(client.fetch_on(&mailbox).await, Ok(blobs(7)));
}

#[tokio::test(start_paused = true)]
async fn a_second_loss_of_one_read_is_its_error() {
    let mailbox = mailbox_key();
    let (mut client, mut node) = Node::connected::<ClassU>();
    cut(client.fetch_on(&mailbox)).await;
    node.asked().fail(lost());
    cut(client.fetch_on(&mailbox)).await;
    node.asked().fail(lost());

    let ended = client.fetch_on(&mailbox).await;

    assert!(
        matches!(ended, Err(TransportError::Request(_))),
        "{ended:?}"
    );
    node.assert_nothing_more_asked("not a third time");
}

#[tokio::test(start_paused = true)]
async fn a_number_whose_connection_is_gone_is_not_signed_over() {
    let mailbox = mailbox_key();
    for dialled_again in [false, true] {
        let (mut client, mut node) = Node::connected::<ClassU>();
        cut(client.fetch_on(&mailbox)).await;
        node.asked().give_number(FIRST_NONCE);
        node.closes();
        if dialled_again {
            node.is_dialled_again();
        }

        cut(client.fetch_on(&mailbox)).await;

        assert!(
            matches!(node.asked().request, Request::Challenge(_)),
            "another number is asked for, dialled again: {dialled_again}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_refusal_ends_the_call_that_sent_the_request_and_not_one_that_goes_on() {
    let mailbox = mailbox_key();
    let denied = || Response::Error(ErrorCode::Denied);
    let (mut client, mut node) = Node::connected::<ClassU>();
    cut(client.fetch_on(&mailbox)).await;
    node.asked().give_number(FIRST_NONCE);
    cut(client.fetch_on(&mailbox)).await;
    node.asked().answer(denied());

    let (ended, ()) = tokio::join!(client.fetch_on(&mailbox), async {
        TokioTimer.sleep(SECOND).await;
        node.asked().give_number(SECOND_NONCE);
        TokioTimer.sleep(SECOND).await;
        node.asked().answer(denied());
    });

    assert_eq!(ended, Err(TransportError::Rejected(ErrorCode::Denied)));
    node.assert_nothing_more_asked("the call that signed does not ask again");
}

#[tokio::test(start_paused = true)]
async fn a_number_request_lost_in_the_call_that_sent_it_is_the_error_of_that_call() {
    let mailbox = mailbox_key();
    let (mut client, mut node) = Node::connected::<ClassU>();

    let (ended, ()) = tokio::join!(client.fetch_on(&mailbox), async {
        TokioTimer.sleep(SECOND).await;
        node.asked().fail(lost());
    });

    assert!(
        matches!(ended, Err(TransportError::Request(_))),
        "{ended:?}"
    );
    node.assert_nothing_more_asked("the call that asked does not ask again");
}

#[tokio::test(start_paused = true)]
async fn a_refused_number_ends_the_call_that_asked_for_it_and_not_one_that_goes_on() {
    let mailbox = mailbox_key();
    let denied = || Response::Error(ErrorCode::Denied);
    let (mut client, mut node) = Node::connected::<ClassU>();
    cut(client.fetch_on(&mailbox)).await;
    node.asked().answer(denied());

    let (ended, ()) = tokio::join!(client.fetch_on(&mailbox), async {
        TokioTimer.sleep(SECOND).await;
        node.asked().answer(denied());
    });

    assert_eq!(ended, Err(TransportError::Rejected(ErrorCode::Denied)));
    node.assert_nothing_more_asked("the call that asked does not ask again");
}

#[tokio::test(start_paused = true)]
async fn a_number_refused_to_two_earlier_calls_is_not_asked_for_a_third_time() {
    let mailbox = mailbox_key();
    let (mut client, mut node) = Node::connected::<ClassU>();
    for _ in 0..2 {
        cut(client.fetch_on(&mailbox)).await;
        node.asked().answer(Response::Error(ErrorCode::Denied));
    }

    let ended = client.fetch_on(&mailbox).await;

    assert_eq!(ended, Err(TransportError::Rejected(ErrorCode::Denied)));
    node.assert_nothing_more_asked("once for the exchange, not for a call");
}

// The confirm of the queue

fn names(byte: u8) -> IntroBlobNames {
    IntroBlobNames::new(vec![IntroBlobName::new([byte; INTRO_BLOB_NAME_BYTES])]).unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_confirm_goes_on_for_the_same_blobs_only_and_leaves_the_read_out() {
    let scene = Scene::new();
    let queue = OwnIntroQueue::of(&scene.profile);
    let signer = || scene.profile.intro_signer_for_test().unwrap();
    let (mut client, mut node) = Node::connected::<ClassN>();
    cut(client.read_own_intro_on(&queue, signer())).await;
    let read = node.asked();

    cut(client.confirm_own_intro(&queue, &names(1), signer())).await;
    let other = node.asked();
    cut(client.confirm_own_intro(&queue, &names(2), signer())).await;
    assert!(
        other.reply.is_closed(),
        "a confirm of other blobs is dropped"
    );
    node.asked().give_number(FIRST_NONCE);
    cut(client.confirm_own_intro(&queue, &names(2), signer())).await;
    let confirm = node.asked();
    let Request::ConfirmIntro(sent) = &confirm.request else {
        panic!("the signed confirm was sent");
    };
    assert_eq!(sent.names, names(2));
    confirm.answer(Response::ConfirmIntro);
    let confirmed = client.confirm_own_intro(&queue, &names(2), signer()).await;
    assert_eq!(confirmed, Ok(()));

    assert!(!read.reply.is_closed(), "the read is still held");
    read.give_number(SECOND_NONCE);
    cut(client.read_own_intro_on(&queue, signer())).await;
    let page_asked = node.asked();
    assert!(matches!(&page_asked.request, Request::ReadIntro(read)
        if read.challenge_nonce == ChallengeNonce::new(SECOND_NONCE)));
    page_asked.answer(Response::ReadIntro {
        blobs: vec![vec![7; 3]],
        names: Vec::new(),
    });
    assert_eq!(
        client.read_own_intro_on(&queue, signer()).await,
        Ok(blobs(7))
    );
}

#[tokio::test(start_paused = true)]
async fn a_plain_read_of_the_queue_drops_the_one_that_was_left_out() {
    let scene = Scene::new();
    let queue = OwnIntroQueue::of(&scene.profile);
    let signer = || scene.profile.intro_signer_for_test().unwrap();
    let (mut client, mut node) = Node::connected::<ClassN>();
    cut(client.read_own_intro_on(&queue, signer())).await;
    let earlier = node.asked();

    cut(client.read_own_intro(&queue, signer())).await;

    assert!(earlier.reply.is_closed());
    drop(node.asked());
}

// The confirm of the mailbox, which is one request

/// The time of the first confirm of a test, on the clock of its reader.
const CONFIRMED_AT_MS: u64 = 1_790_000_000_000;

fn digests(byte: u8) -> MailboxBlobDigests {
    MailboxBlobDigests::new(vec![MailboxBlobDigest::new(
        [byte; MAILBOX_BLOB_DIGEST_BYTES],
    )])
    .unwrap()
}

fn confirm_of(asked: &Asked) -> &ConfirmMailbox {
    let Request::ConfirmMailbox(confirm) = &asked.request else {
        panic!("a confirm of the mailbox was sent");
    };
    confirm
}

#[tokio::test(start_paused = true)]
async fn a_confirm_of_the_mailbox_is_one_request_over_the_calls_whatever_their_time() {
    let mailbox = mailbox_key();
    let (mut client, mut node) = Node::connected::<ClassU>();
    cut(client.fetch_on(&mailbox)).await;
    let read = node.asked();

    for call in 0..3 {
        cut(client.confirm(&mailbox, CONFIRMED_AT_MS + call, &digests(1))).await;
    }

    let confirm = node.asked();
    assert_eq!(confirm_of(&confirm).confirm_ts_ms, CONFIRMED_AT_MS);
    node.assert_nothing_more_asked("each later call goes on with the first confirm");
    confirm.answer(Response::ConfirmMailbox);
    let time = CONFIRMED_AT_MS + 3;
    assert_eq!(client.confirm(&mailbox, time, &digests(1)).await, Ok(()));
    node.assert_nothing_more_asked("it was confirmed");
    assert!(!read.reply.is_closed(), "the read is still held");
}

#[tokio::test(start_paused = true)]
async fn a_confirm_of_other_blobs_or_of_another_mailbox_takes_no_answer_of_the_one_that_is_out() {
    let (mailbox, other) = (mailbox_key(), mailbox_key());
    for (key, blobs) in [(&mailbox, digests(2)), (&other, digests(1))] {
        let (mut client, mut node) = Node::connected::<ClassU>();
        cut(client.confirm(&mailbox, CONFIRMED_AT_MS, &digests(1))).await;
        let first = node.asked();

        cut(client.confirm(key, CONFIRMED_AT_MS, &blobs)).await;

        assert!(first.reply.is_closed(), "the first is dropped");
        let asked = node.asked();
        let sent = confirm_of(&asked);
        let named = key.public_key().unwrap().mailbox_id();
        assert_eq!((sent.mailbox_id, &sent.digests), (named, &blobs));
    }
}

#[tokio::test(start_paused = true)]
async fn a_confirm_whose_time_was_refused_ends_and_the_corrected_one_is_a_new_request() {
    let mailbox = mailbox_key();
    let (mut client, mut node) = Node::connected::<ClassU>();
    cut(client.confirm(&mailbox, CONFIRMED_AT_MS, &digests(1))).await;
    let node_time_ms = CONFIRMED_AT_MS - 600_000;
    node.asked()
        .answer(Response::TimestampRefused { node_time_ms });

    let refused = client.confirm(&mailbox, CONFIRMED_AT_MS, &digests(1)).await;

    let expected = TransportError::TimestampRefused { node_time_ms };
    assert_eq!(refused, Err(expected));
    node.assert_nothing_more_asked("only the caller knows the corrected time");
    cut(client.confirm(&mailbox, node_time_ms, &digests(1))).await;
    assert_eq!(confirm_of(&node.asked()).confirm_ts_ms, node_time_ms);
}

#[tokio::test(start_paused = true)]
async fn a_confirm_whose_connection_was_lost_is_sent_once_more_with_the_time_of_the_call() {
    let mailbox = mailbox_key();
    let (mut client, mut node) = Node::connected::<ClassU>();
    for call in 0..2 {
        cut(client.confirm(&mailbox, CONFIRMED_AT_MS + call, &digests(1))).await;
        let asked = node.asked();
        assert_eq!(confirm_of(&asked).confirm_ts_ms, CONFIRMED_AT_MS + call);
        asked.fail(lost());
    }

    let ended = client
        .confirm(&mailbox, CONFIRMED_AT_MS + 2, &digests(1))
        .await;

    assert!(matches!(ended, Err(TransportError::Request(_))));
    node.assert_nothing_more_asked("not a third time");
}

// The delivery of an answer

/// A device of a contact, from its signed list.
fn contact_device() -> RemoteDevice {
    let id = DeviceId::new(1).unwrap();
    let mut devices = DeviceSet::new();
    devices.add(id, mothers::device_auth_public_key()).unwrap();
    let bytes = mothers::Account::of(mothers::provisioning_b()).device_list(1, &devices);
    let keys = mothers::account_keys_b().unwrap();
    let list = VerifiedDeviceList::verify(&bytes, &keys, None).unwrap();
    list.active_device(id).unwrap()
}

fn sealed(byte: u8) -> Vec<u8> {
    vec![byte; MIN_INTRO_BLOB_BYTES]
}

fn ticket(byte: u8) -> IntroTicket {
    IntroTicket::new([byte; INTRO_TICKET_BYTES])
}

/// The ticket and the blob of the put that was sent.
fn put_of(asked: &Asked) -> (IntroTicket, Vec<u8>) {
    let Request::PutIntro(put) = &asked.request else {
        panic!("the blob was sent");
    };
    (put.ticket, put.blob.clone())
}

#[tokio::test(start_paused = true)]
async fn a_delivery_goes_on_over_the_calls_with_one_ticket_and_one_blob() {
    let (scene, device) = (Scene::new(), contact_device());
    let permit = || scene.profile.send_permit_for_test().unwrap();
    let (mut client, mut node) = Node::connected::<ClassN>();

    cut(client.send_intro_on(&device, sealed(1), permit())).await;
    let asked = node.asked();
    assert!(matches!(&asked.request, Request::ReserveIntro(_)));
    asked.answer(Response::ReserveIntro { ticket: ticket(1) });
    cut(client.send_intro_on(&device, sealed(1), permit())).await;
    let put = node.asked();
    assert_eq!(put_of(&put), (ticket(1), sealed(1)));
    cut(client.send_intro_on(&device, sealed(1), permit())).await;
    node.assert_nothing_more_asked("the blob is on its way");
    put.answer(Response::PutIntro);

    let ended = client.send_intro_on(&device, sealed(1), permit()).await;
    assert!(ended.is_ok());
    node.assert_nothing_more_asked("it was delivered");
}

#[tokio::test(start_paused = true)]
async fn a_delivery_of_another_blob_takes_neither_the_ticket_nor_the_answer_of_the_first() {
    let (scene, device) = (Scene::new(), contact_device());
    let permit = || scene.profile.send_permit_for_test().unwrap();
    let (mut client, mut node) = Node::connected::<ClassN>();
    cut(client.send_intro_on(&device, sealed(1), permit())).await;
    let first = node.asked();

    cut(client.send_intro_on(&device, sealed(2), permit())).await;

    assert!(first.reply.is_closed(), "the first is dropped");
    node.asked()
        .answer(Response::ReserveIntro { ticket: ticket(2) });
    cut(client.send_intro_on(&device, sealed(2), permit())).await;
    assert_eq!(put_of(&node.asked()), (ticket(2), sealed(2)));
}

#[tokio::test(start_paused = true)]
async fn a_refusal_of_a_delivery_reaches_the_sender_after_one_more_try() {
    let (scene, device) = (Scene::new(), contact_device());
    let permit = || scene.profile.send_permit_for_test().unwrap();
    let (mut client, mut node) = Node::connected::<ClassN>();
    let small = client.send_intro_on(&device, vec![0; 3], permit()).await;
    assert!(matches!(small, Err(IntroSendError::BlobSizeRefused)));
    node.assert_nothing_more_asked("no ticket for a blob that no node stores");

    cut(client.send_intro_on(&device, sealed(1), permit())).await;
    for number in 1..=2 {
        node.asked().answer(Response::ReserveIntro {
            ticket: ticket(number),
        });
        cut(client.send_intro_on(&device, sealed(1), permit())).await;
        let put = node.asked();
        assert_eq!(put_of(&put), (ticket(number), sealed(1)));
        put.answer(Response::Error(ErrorCode::QuotaExceeded));
        if number == 1 {
            // Its ticket may have been too old, so it takes a new one.
            cut(client.send_intro_on(&device, sealed(1), permit())).await;
        }
    }

    let ended = client.send_intro_on(&device, sealed(1), permit()).await;
    assert!(matches!(ended, Err(IntroSendError::QueueFull)));
}
