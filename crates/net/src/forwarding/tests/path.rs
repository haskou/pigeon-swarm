// SPDX-License-Identifier: AGPL-3.0-only
//! The way to a target through its forwarders: which one is asked, when the next
//! one is, and when none is left.

use std::{
    collections::HashMap,
    future::pending,
    sync::{Arc, Mutex, PoisonError},
};

use libp2p::{
    PeerId,
    futures::{AsyncReadExt as _, AsyncWriteExt as _},
};
use pigeon_proto::member_forwarding::{HopCode, InnerProtocol::Blocks};
use tokio::time::Instant;

use super::{
    super::{ForwardedSource, ForwarderHops, OwnPaths, PathNetwork, answer_hop, read_hop},
    HANDSHAKE, REQUESTER_PROOF, TARGET_PROOF, Takes, checked, end, peer, peer_bytes,
    pipe::{End, WINDOW, pipe},
};
use crate::{
    blocks::{BlockSource, BlockStream as _},
    bulk::OpenFailure,
};

const REQUESTER: u8 = 3;
const TARGET: u8 = 4;

/// What a forwarder does with a path.
#[derive(Debug, Clone, Copy)]
enum Does {
    /// It joins the path to the node with this key.
    Joins(u8),
    /// It answers the request with this code.
    Answers(HopCode),
    /// It never answers the request.
    Nothing,
    /// It answers ok and then never sends a byte.
    Stalls,
    /// No stream to it opens.
    NoStream(OpenFailure),
    /// The dial to it never ends.
    Hangs,
}

#[derive(Default)]
struct Log {
    asked: Vec<PeerId>,
    frames: Vec<Vec<u8>>,
}

type Shared = Arc<Mutex<Log>>;

struct Hops {
    forwarders: HashMap<PeerId, Does>,
    log: Shared,
}

impl ForwarderHops for Hops {
    type Stream = End;

    async fn open(&self, forwarder: PeerId) -> Result<End, OpenFailure> {
        write_log(&self.log, |log| log.asked.push(forwarder));
        let does = self.forwarders[&forwarder];
        match does {
            Does::NoStream(failure) => return Err(failure),
            Does::Hangs => pending::<()>().await,
            _ => {}
        }
        let (near, far) = pipe(WINDOW);
        let log = Arc::clone(&self.log);
        tokio::spawn(async move { serve(far, does, &log).await });
        Ok(near)
    }
}

fn write_log(log: &Shared, write: impl FnOnce(&mut Log)) {
    write(&mut log.lock().unwrap_or_else(PoisonError::into_inner));
}

/// The forwarder, and behind it the end that it joins the path to: that one
/// answers each byte with the same byte.
async fn serve(mut path: End, does: Does, log: &Shared) {
    if let Ok(frame) = read_hop(&mut path, HANDSHAKE).await {
        write_log(log, |log| log.frames.push(frame.encode().to_vec()));
    }
    let code = match does {
        Does::Answers(code) => code,
        Does::Nothing => return pending().await,
        _ => HopCode::Ok,
    };
    let _ = answer_hop(&mut path, code).await;
    let Does::Joins(target) = does else {
        return pending().await;
    };
    let judge = Takes::only(peer(REQUESTER), Some(REQUESTER_PROOF));
    let own = end(target, Some(TARGET_PROOF));
    let channel = own.accept(path, &peer(REQUESTER), Blocks, &judge).await;
    if let Ok(mut channel) = channel {
        let mut byte = [0; 1];
        while channel.read_exact(&mut byte).await.is_ok() {
            let _ = channel.write_all(&byte).await;
            let _ = channel.flush().await;
        }
    }
}

type Source = ForwardedSource<Hops, Takes>;

/// The way to the target through these forwarders, numbered from 10.
fn source(forwarders: &[Does], own: &OwnPaths) -> (Source, Shared) {
    let forwarders: Vec<_> = (10..)
        .zip(forwarders)
        .map(|(seed, does)| (peer(seed), *does))
        .collect();
    let log = Shared::default();
    let source = ForwardedSource::new(
        peer(TARGET),
        forwarders.iter().map(|(forwarder, _)| *forwarder).collect(),
        Hops {
            forwarders: forwarders.into_iter().collect(),
            log: Arc::clone(&log),
        },
        end(REQUESTER, Some(REQUESTER_PROOF)),
        Takes::only(peer(TARGET), Some(TARGET_PROOF)),
        own.clone(),
        &checked(PathNetwork::Public, |_| {}).expect("the defaults"),
    );
    (source, log)
}

/// The numbers of the forwarders that were asked so far.
fn asked(log: &Shared) -> Vec<u8> {
    let log = log.lock().unwrap_or_else(PoisonError::into_inner);
    let number = |forwarder: &PeerId| (10..20).find(|seed| peer(*seed) == *forwarder);
    log.asked.iter().filter_map(number).collect()
}

/// Whether `opened` is a channel to the target: a byte comes back.
async fn answers(opened: &mut Result<<Source as BlockSource>::Stream, OpenFailure>) -> bool {
    let Ok(stream) = opened else {
        return false;
    };
    let mut byte = [0; 1];
    let echo = async {
        stream.write_all(&[0x2a]).await.ok()?;
        stream.flush().await.ok()?;
        stream.read_exact(&mut byte).await.ok()
    };
    let echo = tokio::time::timeout(HANDSHAKE, echo).await;
    echo.is_ok_and(|echo| echo.is_some()) && byte == [0x2a]
}

#[tokio::test(start_paused = true)]
async fn a_stream_of_the_source_is_a_channel_to_the_target_through_a_forwarder() {
    let (source, log) = source(&[Does::Joins(TARGET)], &OwnPaths::default());
    let mut opened = source.open().await;
    assert!(answers(&mut opened).await, "{opened:?}");
    assert_eq!(source.peer(), peer(TARGET));
    let frames = log.lock().expect("a log").frames.clone();
    // A request, for blocks, that names the target.
    let expected = [&[0x01, 0x01][..], &peer_bytes(&peer(TARGET))].concat();
    assert_eq!(frames, [expected]);
}

#[tokio::test(start_paused = true)]
async fn a_source_carries_one_stream_for_each_forwarder_and_at_most_two() {
    let joins = [Does::Joins(TARGET); 3];
    let streams = [0, 1, 2, 3].map(|count| {
        let (source, _) = source(&joins[..count], &OwnPaths::default());
        source.streams()
    });
    assert_eq!(streams, [0, 1, 2, 2]);
}

#[tokio::test(start_paused = true)]
async fn after_a_forwarder_that_fails_the_next_one_is_asked_and_the_first_never_again() {
    let codes = [
        HopCode::ForwardingOff,
        HopCode::Malformed,
        HopCode::ProtocolNotAllowed,
        HopCode::Busy,
        HopCode::NotAllowed,
        HopCode::TargetUnavailable,
    ]
    .map(Does::Answers);
    let failures = [
        OpenFailure::Relayed,
        OpenFailure::ConnectionFull,
        OpenFailure::Unsupported,
        OpenFailure::TimedOut,
        OpenFailure::Failed,
    ]
    .map(Does::NoStream);
    // The last one joins the path to a node that nobody asked for.
    let others = [Does::Nothing, Does::Stalls, Does::Hangs, Does::Joins(9)];
    for does in codes.into_iter().chain(failures).chain(others) {
        let (source, log) = source(&[does, Does::Joins(TARGET)], &OwnPaths::default());
        let mut opened = source.open().await;
        assert!(answers(&mut opened).await, "{opened:?} after {does:?}");
        assert_eq!(asked(&log), [10, 11], "{does:?}");
        drop(opened);
        let _ = source.open().await;
        assert_eq!(asked(&log)[..2], [10, 11]);
        assert!(!asked(&log)[2..].contains(&10), "{does:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn one_try_takes_ten_seconds_at_most_and_a_silent_forwarder_five() {
    for (does, secs) in [(Does::Hangs, 10), (Does::Nothing, 5), (Does::Stalls, 5)] {
        let (source, log) = source(&[does; 3], &OwnPaths::default());
        let start = Instant::now();
        let ended = tokio::time::timeout(HANDSHAKE * 20, source.open()).await;
        let failure = ended.map(Result::err);
        assert_eq!(failure, Ok(Some(OpenFailure::Unsupported)), "{does:?}");
        assert_eq!(start.elapsed().as_secs(), 3 * secs, "{does:?}");
        assert_eq!(asked(&log), [10, 11, 12]);
    }
}

#[tokio::test(start_paused = true)]
async fn a_target_without_a_forwarder_left_is_out() {
    let refuses = Does::Answers(HopCode::ForwardingOff);
    let (source, log) = source(&[refuses, refuses], &OwnPaths::default());
    for _ in 0..2 {
        let failure = source.open().await.err();
        assert_eq!(failure, Some(OpenFailure::Unsupported));
        assert_eq!(asked(&log), [10, 11], "each one is asked once");
    }
}

#[tokio::test(start_paused = true)]
async fn two_streams_take_two_forwarders_and_no_third_one() {
    let joins = [Does::Joins(TARGET); 3];
    let (source, log) = source(&joins, &OwnPaths::default());
    let (mut first, mut second) = (source.open().await, source.open().await);
    assert!(answers(&mut first).await && answers(&mut second).await);
    assert_eq!(asked(&log), [10, 11]);
    let third = source.open().await.err();
    assert_eq!(third, Some(OpenFailure::ConnectionFull));
    assert_eq!(asked(&log), [10, 11], "nobody is asked without a place");
}

#[tokio::test(start_paused = true)]
async fn a_node_without_a_place_for_a_path_asks_no_forwarder() {
    let own = OwnPaths::default();
    let places: Vec<_> = (20..32)
        .map(|seed| own.take(peer(seed), peer(10)))
        .collect();
    let (source, log) = source(&[Does::Joins(TARGET)], &own);
    let failure = source.open().await.err();
    assert_eq!(failure, Some(OpenFailure::ConnectionFull));
    assert_eq!(asked(&log), [0; 0]);
    drop(places);
    let mut opened = source.open().await;
    assert!(answers(&mut opened).await, "{opened:?}");
}

#[tokio::test(start_paused = true)]
async fn a_forwarder_is_asked_again_only_after_a_path_that_delivered_a_range() {
    for delivered in [true, false] {
        let (source, log) = source(&[Does::Joins(TARGET)], &OwnPaths::default());
        let mut opened = source.open().await;
        assert!(answers(&mut opened).await, "{opened:?}");
        if delivered && let Ok(stream) = &opened {
            stream.progress();
        }
        drop(opened);
        let mut again = source.open().await;
        assert_eq!(answers(&mut again).await, delivered, "{again:?}");
        let expected: &[u8] = if delivered { &[10, 10] } else { &[10] };
        assert_eq!(asked(&log), expected);
    }
}
