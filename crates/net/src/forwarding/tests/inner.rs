// SPDX-License-Identifier: AGPL-3.0-only
//! The inner channel: who proves what to whom before the first byte of the inner
//! protocol, and what a hostile forwarder or a hostile end gets.

use std::{future::Future, time::Duration};

use libp2p::{
    PeerId,
    core::upgrade::{InboundConnectionUpgrade as _, OutboundConnectionUpgrade as _},
    futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, future::join},
    tls,
};
use pigeon_proto::member_forwarding::{InnerProtocol::Blocks, OpeningError};
use tokio::time::{Instant, timeout};

use super::{
    super::{InnerError, InnerStream},
    HANDSHAKE, REQUESTER_PROOF, TARGET_PROOF, Takes, end,
    hello::{CLASSICAL, HYBRID, classical_server_hello, client_hello, offers_only},
    key, peer,
    pipe::{End, WINDOW, pipe},
};

const REQUESTER: u8 = 3;
const TARGET: u8 = 4;

type Opened = Result<InnerStream<End>, InnerError>;

/// The judge of the requester, which takes the honest target.
fn of_requester() -> Takes {
    Takes::only(peer(TARGET), Some(TARGET_PROOF))
}

/// The judge of the target, which takes the honest requester.
fn of_target() -> Takes {
    Takes::only(peer(REQUESTER), Some(REQUESTER_PROOF))
}

async fn request(path: End, target: PeerId, judge: Takes) -> Opened {
    let own = end(REQUESTER, Some(REQUESTER_PROOF));
    own.request(path, &target, Blocks, &judge).await
}

async fn accept(path: End, requester: PeerId, judge: Takes) -> Opened {
    let own = end(TARGET, Some(TARGET_PROOF));
    own.accept(path, &requester, Blocks, &judge).await
}

/// Both honest ends on one path.
async fn both() -> (InnerStream<End>, InnerStream<End>) {
    let (near, far) = pipe(WINDOW);
    let opened = join(
        request(near, peer(TARGET), of_requester()),
        accept(far, peer(REQUESTER), of_target()),
    );
    let (near, far) = opened.await;
    (near.expect("a channel"), far.expect("a channel"))
}

fn holds(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|window| window == part)
}

#[tokio::test(start_paused = true)]
async fn two_ends_that_take_each_other_have_a_channel_that_the_path_cannot_read() {
    let (near, far) = pipe(WINDOW);
    let (near_watch, far_watch) = (near.watch(), far.watch());
    let opened = join(
        request(near, peer(TARGET), of_requester()),
        accept(far, peer(REQUESTER), of_target()),
    );
    let (near, far) = opened.await;
    let (mut near, mut far) = (near.expect("a channel"), far.expect("a channel"));

    near.write_all(b"which blocks").await.expect("room");
    near.flush().await.expect("room");
    let mut asked = [0; 12];
    let reading = timeout(Duration::from_secs(1), far.read_exact(&mut asked)).await;
    reading.expect("no wait").expect("a request");
    far.write_all(b"these blocks").await.expect("room");
    far.flush().await.expect("room");
    let mut answered = [0; 12];
    let reading = timeout(Duration::from_secs(1), near.read_exact(&mut answered)).await;
    reading.expect("no wait").expect("an answer");

    assert_eq!((&asked, &answered), (b"which blocks", b"these blocks"));
    let (forth, back) = (near_watch.written(), far_watch.written());
    for secret in [&b"blocks"[..], &REQUESTER_PROOF, &TARGET_PROOF] {
        assert!(!holds(&forth, secret) && !holds(&back, secret));
    }
    assert!(offers_only(&forth, HYBRID), "one group and no other");
}

#[tokio::test(start_paused = true)]
async fn a_private_path_opens_without_proofs() {
    let (near, far) = pipe(WINDOW);
    let (from, to) = (end(REQUESTER, None), end(TARGET, None));
    let of_requester = Takes::only(peer(TARGET), None);
    let of_target = Takes::only(peer(REQUESTER), None);
    let (requester, target) = (peer(REQUESTER), peer(TARGET));
    let opened = join(
        from.request(near, &target, Blocks, &of_requester),
        to.accept(far, &requester, Blocks, &of_target),
    );
    let (near, far) = opened.await;
    assert!(near.is_ok() && far.is_ok(), "{near:?} {far:?}");

    // The kind of the network fixes the length of the frame, never the frame.
    let (near, far) = pipe(WINDOW);
    let judge = Takes::only(peer(REQUESTER), Some(REQUESTER_PROOF));
    let opened = join(
        from.request(near, &target, Blocks, &of_requester),
        accept(far, requester, judge),
    );
    let (near, far) = opened.await;
    assert!(near.is_err() && far.is_err(), "{near:?} {far:?}");
}

/// A forwarder that names another target joins the path to that one, and one
/// that names another requester is found out by the target.
#[tokio::test(start_paused = true)]
async fn an_end_closes_when_the_handshake_proves_another_peer_than_the_named_one() {
    let (near, far) = pipe(WINDOW);
    let sent = near.watch();
    let opened = join(
        request(near, peer(9), Takes::only(peer(TARGET), Some(TARGET_PROOF))),
        accept(far, peer(REQUESTER), of_target()),
    );
    let (near, far) = opened.await;
    assert!(matches!(near, Err(InnerError::WrongPeer)), "{near:?}");
    assert!(far.is_err(), "{far:?}");
    assert!(sent.is_closed());

    let (near, far) = pipe(WINDOW);
    let opened = join(
        request(near, peer(TARGET), of_requester()),
        accept(far, peer(9), of_target()),
    );
    let (near, far) = opened.await;
    assert!(matches!(far, Err(InnerError::WrongPeer)), "{far:?}");
    assert!(near.is_err(), "{near:?}");
}

#[tokio::test(start_paused = true)]
async fn an_end_whose_gate_denies_the_other_one_closes_before_any_inner_byte() {
    for target_denies in [true, false] {
        let (near, far) = pipe(WINDOW);
        let (mut requester, mut target) = (of_requester(), of_target());
        if target_denies {
            target = Takes::nobody();
        } else {
            requester = Takes::nobody();
        }
        let opened = join(
            request(near, peer(TARGET), requester),
            accept(far, peer(REQUESTER), target),
        );
        let (near, far) = opened.await;
        let denies = if target_denies { &far } else { &near };
        assert!(matches!(denies, Err(InnerError::NotAdmitted)), "{denies:?}");
        assert!(near.is_err(), "{target_denies}: {near:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_end_closes_on_a_key_that_proves_nothing_or_on_another_proof() {
    for (judge, is_key) in [
        (of_target().no_key(), true),
        (Takes::only(peer(REQUESTER), Some(TARGET_PROOF)), false),
        (Takes::only(peer(REQUESTER), None), false),
    ] {
        let (near, far) = pipe(WINDOW);
        let opened = join(
            request(near, peer(TARGET), of_requester()),
            accept(far, peer(REQUESTER), judge),
        );
        let (near, far) = opened.await;
        let expected = match &far {
            Err(InnerError::Key) => is_key,
            Err(InnerError::NotAdmitted) => !is_key,
            _ => false,
        };
        assert!(expected, "{far:?}");
        assert!(near.is_err(), "{near:?}");
    }
}

async fn say<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) {
    stream.write_all(bytes).await.expect("room");
    stream.flush().await.expect("room");
}

/// What comes on `stream` in one second.
async fn hear<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut heard = Vec::new();
    let _ = timeout(Duration::from_secs(1), stream.read_to_end(&mut heard)).await;
    heard
}

/// The TLS of a node on a path, with the test in place of the opening frames.
/// Without a handshake in one second it says and hears nothing.
struct Bare(Option<tls::TlsStream<End>>);

impl Bare {
    async fn shake<E>(
        handshake: impl Future<Output = Result<(PeerId, tls::TlsStream<End>), E>>,
    ) -> Self {
        let done = timeout(Duration::from_secs(1), handshake).await;
        Self(done.ok().and_then(Result::ok).map(|(_, stream)| stream))
    }

    async fn target(path: End) -> Self {
        let tls = tls::Config::new(&key(TARGET)).expect("a certificate");
        Self::shake(tls.upgrade_inbound(path, "/tls/1.0.0")).await
    }

    async fn requester(path: End) -> Self {
        let tls = tls::Config::new(&key(REQUESTER)).expect("a certificate");
        Self::shake(tls.upgrade_outbound(path, "/tls/1.0.0")).await
    }

    async fn say(&mut self, bytes: &[u8]) {
        if let Some(stream) = &mut self.0 {
            say(stream, bytes).await;
        }
    }

    async fn hear(&mut self) -> Vec<u8> {
        match &mut self.0 {
            Some(stream) => hear(stream).await,
            None => Vec::new(),
        }
    }
}

/// The first record on `path`, or nothing after one second.
async fn first_record(path: &mut End) -> Vec<u8> {
    let read = async {
        let mut record = vec![0; 5];
        path.read_exact(&mut record).await.ok()?;
        let len = usize::from(u16::from_be_bytes([record[3], record[4]]));
        record.resize(5 + len, 0);
        path.read_exact(&mut record[5..]).await.ok()?;
        Some(record)
    };
    let read = timeout(Duration::from_secs(1), read).await;
    read.ok().flatten().unwrap_or_default()
}

const FROM_REQUESTER: [u8; 11] = [1, 1, 1, 0x11, 0, 0, 0, 0, 0, 0, 0];
const FROM_TARGET: [u8; 11] = [1, 0, 1, 0x22, 0, 0, 0, 0, 0, 0, 0];

#[tokio::test(start_paused = true)]
async fn the_requester_opens_first_and_the_target_answers_only_a_good_proof() {
    let (near, far) = pipe(WINDOW);
    let target = async {
        let mut stream = Bare::target(far).await;
        let heard = stream.hear().await;
        stream.say(&FROM_TARGET).await;
        heard
    };
    let (heard, near) = join(target, request(near, peer(TARGET), of_requester())).await;
    assert_eq!(heard, FROM_REQUESTER);
    assert!(near.is_ok(), "{near:?}");

    let (near, far) = pipe(WINDOW);
    let requester = async {
        let mut stream = Bare::requester(near).await;
        let before = stream.hear().await;
        stream.say(&FROM_REQUESTER).await;
        (before, stream.hear().await)
    };
    let accepted = async {
        // The channel stays open while the requester listens.
        let accepted = accept(far, peer(REQUESTER), of_target()).await;
        tokio::time::sleep(HANDSHAKE).await;
        accepted
    };
    let ((before, after), far) = join(requester, accepted).await;
    assert_eq!((before, after), (Vec::new(), FROM_TARGET.to_vec()));
    assert!(far.is_ok(), "{far:?}");

    let (near, far) = pipe(WINDOW);
    let requester = async {
        let mut stream = Bare::requester(near).await;
        let mut bad = FROM_REQUESTER;
        bad[10] = 1;
        stream.say(&bad).await;
        stream.hear().await
    };
    let (after, far) = join(requester, accept(far, peer(REQUESTER), of_target())).await;
    assert_eq!(after, Vec::<u8>::new(), "no frame for a bad proof");
    assert!(matches!(far, Err(InnerError::NotAdmitted)), "{far:?}");
}

/// An ordinary connection has the same TLS and starts with the header of
/// multistream-select, so a forwarder can join a path to one.
#[tokio::test(start_paused = true)]
async fn an_ordinary_dialer_and_an_ordinary_listener_are_no_ends_of_a_path() {
    let header = b"\x13/multistream/1.0.0\n";
    let expected = OpeningError::Version(0x13);

    let (near, far) = pipe(WINDOW);
    let dialer = async {
        let mut stream = Bare::requester(near).await;
        stream.say(header).await;
        stream.hear().await
    };
    let (heard, far) = join(dialer, accept(far, peer(REQUESTER), of_target())).await;
    assert!(
        matches!(far, Err(InnerError::Opening(error)) if error == expected),
        "{far:?}"
    );
    assert_eq!(heard, Vec::<u8>::new());

    let (near, far) = pipe(WINDOW);
    let listener = async {
        let mut stream = Bare::target(far).await;
        stream.say(header).await;
        stream.hear().await
    };
    let (_, near) = join(listener, request(near, peer(TARGET), of_requester())).await;
    assert!(
        matches!(near, Err(InnerError::Opening(error)) if error == expected),
        "{near:?}"
    );
}

/// The hop frames are open to the forwarder. The protocol and the status inside
/// the channel are not, so a swap shows there.
#[tokio::test(start_paused = true)]
async fn a_forwarder_that_swaps_the_protocol_is_found_out_by_the_target() {
    let (near, far) = pipe(WINDOW);
    let requester = async {
        let mut stream = Bare::requester(near).await;
        let mut other = FROM_REQUESTER;
        other[1] = 0x02;
        stream.say(&other).await;
        stream.hear().await
    };
    let (heard, far) = join(requester, accept(far, peer(REQUESTER), of_target())).await;
    let expected = OpeningError::Second(0x02);
    assert!(
        matches!(far, Err(InnerError::Opening(error)) if error == expected),
        "{far:?}"
    );
    assert_eq!(heard, Vec::<u8>::new());

    let (near, far) = pipe(WINDOW);
    let target = async {
        let mut stream = Bare::target(far).await;
        let mut other = FROM_TARGET;
        other[1] = 0x01;
        stream.say(&other).await;
        stream.hear().await
    };
    let (_, near) = join(target, request(near, peer(TARGET), of_requester())).await;
    let expected = OpeningError::Second(0x01);
    assert!(
        matches!(near, Err(InnerError::Opening(error)) if error == expected),
        "{near:?}"
    );
}

/// What the target answers to the first bytes of a path that is no channel of a
/// node, and how its handshake ends.
async fn answer_to(first: &[u8]) -> (Vec<u8>, Opened) {
    let (mut near, far) = pipe(WINDOW);
    let forwarder = async {
        say(&mut near, first).await;
        hear(&mut near).await
    };
    join(forwarder, accept(far, peer(REQUESTER), of_target())).await
}

#[tokio::test(start_paused = true)]
async fn a_classical_key_exchange_is_refused_at_both_ends() {
    // The same hello with the group of a node is asked for its share, so what
    // the target refuses is the group and nothing else.
    let (answer, _) = answer_to(&client_hello(HYBRID)).await;
    assert_eq!(answer.first(), Some(&0x16), "a handshake that goes on");

    let (answer, far) = answer_to(&client_hello(CLASSICAL)).await;
    assert!(matches!(far, Err(InnerError::Tls(_))), "{far:?}");
    // One alert: fatal, handshake failure.
    assert_eq!(answer, [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);

    let (near, mut far) = pipe(WINDOW);
    let target = async {
        let hello = first_record(&mut far).await;
        if hello.is_empty() {
            return hello;
        }
        say(&mut far, &classical_server_hello(&hello)).await;
        hear(&mut far).await
    };
    let (after, near) = join(target, request(near, peer(TARGET), of_requester())).await;
    assert!(matches!(near, Err(InnerError::Tls(_))), "{near:?}");
    assert_eq!(after.first(), Some(&0x15), "an alert and no key exchange");
}

#[tokio::test(start_paused = true)]
async fn noise_is_refused_and_no_end_proposes_it() {
    let proposal = b"\x13/multistream/1.0.0\n\x07/noise\n";
    let (answer, far) = answer_to(proposal).await;
    assert!(matches!(far, Err(InnerError::Tls(_))), "{far:?}");
    assert!(!holds(&answer, b"/noise"));

    let (near, mut far) = pipe(WINDOW);
    let sent = near.watch();
    let target = async {
        say(&mut far, proposal).await;
        hear(&mut far).await
    };
    let (_, near) = join(target, request(near, peer(TARGET), of_requester())).await;
    assert!(matches!(near, Err(InnerError::Tls(_))), "{near:?}");
    let sent = sent.written();
    assert!(!holds(&sent, b"/noise") && !holds(&sent, b"/multistream"));
}

#[tokio::test(start_paused = true)]
async fn a_path_that_says_nothing_after_it_opened_ends_after_the_handshake_time() {
    let (near, _silent) = pipe(WINDOW);
    let start = Instant::now();
    let near = request(near, peer(TARGET), of_requester()).await;
    assert!(matches!(near, Err(InnerError::TimedOut)), "{near:?}");
    assert_eq!(start.elapsed().as_secs(), 5);

    // The time is that of the handshake and the opening frame together.
    let (near, far) = pipe(WINDOW);
    let start = Instant::now();
    let silent = async {
        let _stream = Bare::requester(near).await;
        tokio::time::sleep(HANDSHAKE * 2).await;
    };
    let accepted = async {
        let far = accept(far, peer(REQUESTER), of_target()).await;
        (far, start.elapsed().as_secs())
    };
    let ((), (far, after)) = join(silent, accepted).await;
    assert!(matches!(far, Err(InnerError::TimedOut)), "{far:?}");
    assert_eq!(after, 5);
}

/// Reads `far` to its end. An end that never comes, or bytes without one, fail the test
/// and do not hang it.
async fn to_the_end(far: &mut InnerStream<End>) -> (Vec<u8>, std::io::Result<usize>) {
    let mut read = Vec::new();
    let mut bounded = far.take(64);
    let reading = bounded.read_to_end(&mut read);
    let end = tokio::time::timeout(Duration::from_secs(5), reading).await;
    (read, end.expect("an end"))
}

#[tokio::test(start_paused = true)]
async fn a_path_that_is_cut_is_an_error_and_a_closed_channel_is_an_end() {
    let (mut near, mut far) = both().await;
    say(&mut near, b"half an ans").await;
    // The forwarder ends both hops: the channel had no closing alert.
    drop(near);
    let (read, end) = to_the_end(&mut far).await;
    assert_eq!(read, b"half an ans");
    let kind = end.err().map(|error| error.kind());
    assert_eq!(kind, Some(std::io::ErrorKind::UnexpectedEof));

    let (mut near, mut far) = both().await;
    say(&mut near, b"a whole one").await;
    near.close().await.expect("a close");
    let (_, end) = to_the_end(&mut far).await;
    assert!(end.is_ok(), "{end:?}");
}

#[tokio::test(start_paused = true)]
async fn progress_of_the_channel_is_progress_of_the_hop_below_it() {
    use crate::blocks::BlockStream as _;

    let (near, far) = pipe(WINDOW);
    let watch = far.watch();
    let opened = join(
        request(near, peer(TARGET), of_requester()),
        accept(far, peer(REQUESTER), of_target()),
    );
    let (_near, far) = opened.await;
    let before = watch.progress();
    far.expect("a channel").progress();
    assert_eq!(watch.progress(), before + 1);
}
