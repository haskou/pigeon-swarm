// SPDX-License-Identifier: AGPL-3.0-only
//! Several replicas and several connections serve one object.

use std::time::Duration;

use tokio::time::Instant;

use super::{
    DownloadSettings, Flaw, Refusal, Shelf,
    field::{Field, stock},
    interval, object,
    stock::{Stock, Stop, Store},
};
use crate::blocks::DownloadError;

#[tokio::test(start_paused = true)]
async fn three_replicas_serve_at_the_same_time_and_the_object_is_equal() {
    let object = object(80);
    // No replica gives a byte of a block before two of them are asked for one.
    let stop = Stop::new(0, 2);
    let replica = || Some(stock(&object).with_stop(&stop));
    let mut field = Field::new([replica(), replica(), replica()]).await;
    let start = Instant::now();
    let store = Store::new();
    let settings = DownloadSettings::default();
    let download = field
        .start(&object, interval(0..80), &store, settings)
        .await;
    let ended = field.ends_at(download, start, Duration::ZERO).await;
    assert_eq!(ended, Ok(()));
    store.assert_has(&object, 80, 79);
    assert!(stop.here() >= 2, "{} replicas served", stop.here());

    // Every block was served once.
    let mut served: Vec<_> = (0..3).flat_map(|one| field.stock(one).served()).collect();
    served.sort_unstable();
    assert_eq!(served, Vec::from_iter(0..80));
    field.settle().await;
    assert_eq!(field.held(), [0, 0, 0], "streams after the end");
}

#[tokio::test(start_paused = true)]
async fn a_replica_with_a_bad_block_is_out_and_its_range_comes_from_another() {
    let object = object(40);
    let lying = stock(&object).with_wrong_block(5);
    let mut field = Field::new([Some(lying), Some(stock(&object))]).await;
    let start = Instant::now();
    let store = Store::new();
    let settings = DownloadSettings::default();
    let download = field
        .start(&object, interval(0..40), &store, settings)
        .await;
    let ended = field.ends_at(download, start, Duration::ZERO).await;
    assert_eq!(ended, Ok(()));
    store.assert_has(&object, 40, 39);
    // The five blocks before the bad one are kept, and nobody serves them again.
    assert_eq!(field.stock(0).requests(), 1, "requests to the bad replica");
    let mut served = field.stock(1).served();
    served.sort_unstable();
    assert_eq!(served, Vec::from_iter(5..40));
}

#[tokio::test(start_paused = true)]
async fn two_connections_of_one_replica_carry_ranges_at_once() {
    for (connections, held) in [(2, [2, 2, 0]), (1, [4, 0, 0])] {
        let object = object(200);
        // The first range comes, then every block waits.
        let stop = Stop::closed(16);
        let replica = stock(&object).with_stop(&stop);
        let mut field = Field::with_connections(replica, 3).await;
        let start = Instant::now();
        let store = Store::new();
        let settings = DownloadSettings {
            connections_per_replica: connections,
            ..DownloadSettings::default()
        };
        let download = field
            .start(&object, interval(0..200), &store, settings)
            .await;
        let network = field.network(0);
        let streams = [0, 1, 2].map(|connection| network.held(connection));
        assert_eq!(streams, held, "streams on three connections");
        stop.open();
        // The stop is no part of a network, so the field has to look again.
        field.settle().await;
        let ended = field.ends_at(download, start, Duration::ZERO).await;
        assert_eq!(ended, Ok(()));
        store.assert_has(&object, 200, 199);
    }
}

#[tokio::test(start_paused = true)]
async fn a_download_goes_on_where_it_stopped() {
    let object = object(60);
    // This replica loses the object after 20 blocks.
    let gone = Shelf::of(&[&object]).with_flaw(20, Flaw::Refused(Refusal::Unavailable));
    let mut field = Field::new([Some(Stock::of(gone))]).await;
    let start = Instant::now();
    let store = Store::new();
    let settings = DownloadSettings {
        streams_in_all: 1,
        ..DownloadSettings::default()
    };
    let whole = interval(0..60);
    let download = field.start(&object, whole.clone(), &store, settings).await;
    let ended = field.ends_at(download, start, Duration::ZERO).await;
    assert!(
        matches!(ended, Err(DownloadError::Unavailable(_))),
        "{ended:?}"
    );
    store.assert_has(&object, 20, 59);

    // Nothing is asked for that is there already.
    let mut field = Field::new([Some(stock(&object))]).await;
    let rest = vec![20..37, 37..60];
    let download = field.start(&object, rest, &store, settings).await;
    let ended = field.ends_at(download, start, Duration::ZERO).await;
    assert_eq!(ended, Ok(()));
    store.assert_has(&object, 60, 59);
    assert_eq!(field.stock(0).served(), Vec::from_iter(20..60));

    // Blocks that the object does not have open no stream.
    let mut field = Field::new([Some(stock(&object))]).await;
    let past = field
        .start(&object, interval(59..61), &store, settings)
        .await;
    let ended = field.ends_at(past, start, Duration::ZERO).await;
    let refused = DownloadError::Wanted(super::WantedError::PastObject);
    assert_eq!(ended, Err(refused));
    assert_eq!(field.read(), [0_usize; 0], "streams that were opened");
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_ends_in_the_middle_costs_one_block() {
    let object = object(32);
    // The first replica sends the code and the proof of block 3, then nothing.
    let stop = Stop::closed(3);
    let breaking = stock(&object).with_stop(&stop);
    let mut field = Field::new([Some(breaking), Some(stock(&object))]).await;
    let store = Store::new();
    let settings = DownloadSettings::default();
    let download = field
        .start(&object, interval(0..32), &store, settings)
        .await;
    assert_eq!(field.stock(0).served(), Vec::from_iter(0..4));
    assert!(!download.is_finished(), "an end without the first range");
    field.network(0).disconnect(0).await;
    let closed = Instant::now();
    field.settle().await;
    let ended = field.ends_at(download, closed, Duration::ZERO).await;
    assert_eq!(ended, Ok(()));
    store.assert_has(&object, 32, 31);
    let mut served = field.stock(1).served();
    served.sort_unstable();
    assert_eq!(
        served,
        Vec::from_iter(3..32),
        "only block 3 is served twice"
    );
}
