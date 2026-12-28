// SPDX-License-Identifier: AGPL-3.0-only
//! The end of a download from this side, and what a slow sink holds.

use std::time::Duration;

use tokio::time::Instant;

use super::{
    DownloadError, DownloadSettings, Object,
    field::{Field, stock},
    interval, object,
    stock::{DiskFull, Store},
};

/// Three replicas of `object`.
async fn three(object: &Object) -> Field {
    Field::new([
        Some(stock(object)),
        Some(stock(object)),
        Some(stock(object)),
    ])
    .await
}

#[tokio::test(start_paused = true)]
async fn a_dropped_download_drops_every_stream() {
    let object = object(200);
    let mut field = three(&object).await;
    let store = Store::waiting_after(2);
    let settings = DownloadSettings::default();
    let download = field
        .start(&object, interval(0..200), &store, settings)
        .await;
    // A range is longer than a window, so each replica is in the middle of one.
    assert_eq!(field.held(), [1, 1, 1], "streams of a running download");
    download.abort();
    field.settle().await;
    assert_eq!(field.held(), [0, 0, 0], "streams after the drop");
    let ended = download.await;
    assert!(ended.is_err_and(|error| error.is_cancelled()));
    assert_eq!(store.indices().len(), 2, "blocks that stay");
}

#[tokio::test(start_paused = true)]
async fn a_failing_sink_ends_the_download_and_a_slow_one_holds_one_block_a_stream() {
    let object = object(200);
    let mut field = three(&object).await;
    let start = Instant::now();
    let store = Store::full_after(7);
    let settings = DownloadSettings::default();
    let download = field
        .start(&object, interval(0..200), &store, settings)
        .await;
    let ended = field.ends_at(download, start, Duration::ZERO).await;
    assert_eq!(ended, Err(DownloadError::Sink(DiskFull)));
    assert_eq!(store.indices().len(), 7, "blocks that stay");
    field.settle().await;
    assert_eq!(field.held(), [0, 0, 0], "streams after the end");

    // The sink takes no block. Each stream read one, and not a byte after it.
    let mut field = three(&object).await;
    let store = Store::waiting_after(0);
    let download = field
        .start(&object, interval(0..200), &store, settings)
        .await;
    let one_block = |index| object.answer(index, 1).len();
    let mut read = field.read();
    read.sort_unstable();
    let mut expected = [0, 16, 32].map(one_block);
    expected.sort_unstable();
    assert_eq!(read, expected, "bytes that each stream read");
    assert!(!download.is_finished(), "an end with a sink that waits");
}
