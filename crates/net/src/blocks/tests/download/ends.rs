// SPDX-License-Identifier: AGPL-3.0-only
//! Downloads that no replica can serve: their exact time and their error.

use std::{
    future::{Future, pending},
    iter,
    time::Duration,
};

use libp2p::{PeerId, identity::Keypair};
use pigeon_proto::block_protocol::ObjectUnavailable;
use tokio::time::Instant;

use super::{
    DownloadError, DownloadLimits, DownloadSettings, Refusal, Shelf, download,
    field::Field,
    interval, object,
    stock::{Stock, Store},
};
use crate::{
    blocks::{BlockSource, tests::memory_stream::MemoryStream},
    bulk::OpenFailure,
};

/// A source whose streams never open and never fail.
struct NeverOpens;

impl BlockSource for NeverOpens {
    type Stream = MemoryStream;

    fn peer(&self) -> PeerId {
        let key = Keypair::ed25519_from_bytes([9; 32]).expect("a key");
        key.public().to_peer_id()
    }

    fn streams(&self) -> usize {
        1
    }

    fn open(&self) -> impl Future<Output = Result<MemoryStream, OpenFailure>> + Send {
        pending()
    }
}

/// More refusals than any download asks for.
const ALWAYS: usize = 100;

fn busy() -> Stock {
    let refusals: Vec<_> = iter::repeat_n(Refusal::Busy, ALWAYS).collect();
    Stock::of(Shelf::of(&[]).refusing(&refusals))
}

fn refusing() -> Stock {
    Stock::of(Shelf::of(&[]))
}

#[tokio::test(start_paused = true)]
async fn a_silent_a_busy_and_a_refusing_set_end_at_their_exact_times() {
    // One range of one block, so the replicas are asked one after the other.
    let object = object(1);
    for (name, mut field, seconds, holders_asked) in [
        ("one silent", Field::new([None]).await, 50, 1),
        ("three silent", Field::new([None, None, None]).await, 90, 3),
        ("one busy", Field::new([Some(busy())]).await, 20, 1),
        (
            "three busy",
            Field::new([Some(busy()), Some(busy()), Some(busy())]).await,
            20,
            3,
        ),
        ("one refusing", Field::new([Some(refusing())]).await, 0, 1),
        (
            "three refusing",
            Field::new([Some(refusing()), Some(refusing()), Some(refusing())]).await,
            0,
            3,
        ),
        ("nobody", Field::new([]).await, 0, 0),
    ] {
        let start = Instant::now();
        let store = Store::new();
        let settings = DownloadSettings::default();
        let whole = interval(0..1);
        let download = field.start(&object, whole, &store, settings).await;
        let time = Duration::from_secs(seconds);
        let ended = field.ends_at(download, start, time).await;
        let unavailable = ObjectUnavailable {
            object: *object.root(),
            holders_asked,
        };
        assert_eq!(
            ended,
            Err(DownloadError::Unavailable(unavailable)),
            "{name}"
        );
        assert_eq!(store.indices(), [0_u64; 0]);

        // The text has the number of nodes and no byte of the object root.
        let text = unavailable.to_string();
        assert!(text.contains(&format!("asked: {holders_asked}")), "{text}");
        assert!(!text.contains("06"), "{text}");
    }

    // A stream that never opens is given up with the download.
    let start = Instant::now();
    let (asked, mut store) = (object.clone(), Store::new());
    let download = tokio::spawn(async move {
        let whole = interval(0..1);
        let limits = DownloadLimits::default();
        download(
            asked.root(),
            &asked,
            &whole,
            &[NeverOpens],
            &mut store,
            &limits,
        )
        .await
    });
    let mut nobody = Field::new([]).await;
    nobody.settle().await;
    let time = Duration::from_secs(120);
    let ended = nobody.ends_at(download, start, time).await;
    let unavailable = ObjectUnavailable {
        object: *object.root(),
        holders_asked: 1,
    };
    assert_eq!(ended, Err(DownloadError::Unavailable(unavailable)));
}
