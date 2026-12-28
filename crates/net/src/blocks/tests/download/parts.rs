// SPDX-License-Identifier: AGPL-3.0-only
//! What a download is made of, each part alone: its errors, its wait, and a stream
//! that its caller keeps.

use std::{
    error::Error,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use pigeon_proto::{block_protocol::ObjectUnavailable, object_manifest::ObjectRoot};
use tokio::task::yield_now;

use super::{
    DownloadError, DownloadLimits, WantedError, closed::Prepared, download, interval, object,
    stock::Store,
};
use crate::blocks::{
    BlockStream,
    tests::memory_stream::{Then, stream},
};

type Failure = DownloadError<std::fmt::Error>;

#[test]
fn every_error_of_a_download_says_what_ended_it_and_keeps_its_cause() {
    let unavailable = ObjectUnavailable {
        object: ObjectRoot::new([6; 32]),
        holders_asked: 3,
    };
    for (error, text, cause) in [
        (
            Failure::Wanted(WantedError::Empty),
            "cannot be asked for",
            "no block is wanted",
        ),
        (
            Failure::Wanted(WantedError::Order),
            "cannot be asked for",
            "overlap or are not in order",
        ),
        (
            Failure::Wanted(WantedError::PastObject),
            "cannot be asked for",
            "end after the last block",
        ),
        (
            Failure::Unavailable(unavailable),
            "no node can give the rest",
            "nodes asked: 3",
        ),
        (
            Failure::Sink(std::fmt::Error),
            "could not be kept",
            "formatting",
        ),
    ] {
        assert!(error.to_string().contains(text), "{error}");
        let source = error.source().expect("a cause").to_string();
        assert!(source.contains(cause), "{source}");
    }
}

/// Counts how often a future asked to be polled again.
#[derive(Default)]
struct Rings(AtomicUsize);

impl Wake for Rings {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

#[tokio::test(start_paused = true)]
async fn a_download_that_waits_asks_for_no_turn() {
    let object = object(1);
    let (replica, [_end]) = Prepared::new(1);
    let (sources, wanted) = ([replica], interval(0..1));
    let (mut store, limits) = (Store::new(), DownloadLimits::default());
    let download = download(
        object.root(),
        &object,
        &wanted,
        &sources,
        &mut store,
        &limits,
    );
    let mut download = pin!(download);
    let rings = Arc::new(Rings::default());
    let waker = Waker::from(Arc::clone(&rings));
    // The first turn starts the stream, and may ask for one more.
    for most in [1, 0] {
        rings.0.store(0, Ordering::Release);
        let ended = download.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(matches!(ended, Poll::Pending), "{ended:?}");
        // The runtime may hold a wake back until its next turn.
        yield_now().await;
        let rings = rings.0.load(Ordering::Acquire);
        assert!(rings <= most, "{rings} turns asked for");
    }
}

#[test]
fn a_borrowed_stream_reports_the_progress_of_its_stream() {
    fn report<S: BlockStream>(stream: &S) {
        stream.progress();
    }

    let (mut stream, end) = stream(Vec::new(), Then::End);
    report(&&mut stream);
    assert_eq!(end.progress(), [0]);
    report(&stream);
    assert_eq!(end.progress(), [0, 0]);
}
