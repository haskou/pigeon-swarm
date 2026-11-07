// SPDX-License-Identifier: AGPL-3.0-only
//! The share of publishes per source prefix (spec 4.5, card PS-399, holder
//! SL-HOLD-PS399 cases 1 to 8, 10 and 14 to 16).

use std::num::NonZeroUsize;
use std::time::Instant;

use libp2p::PeerId;
use pigeon_net::directory::{DirectoryRequest, RecordKind};

use super::{
    Admitted, DEFAULT_PUBLISHES_PER_PREFIX, PublishShareError, PublishShares, publish_share,
};
use crate::connection_gate::SourcePrefix;
use crate::directory::Requester;
use crate::directory::test_support::{Account, Device};

fn size(count: usize) -> NonZeroUsize {
    NonZeroUsize::new(count).unwrap()
}

fn shares_of(limit: usize) -> PublishShares {
    PublishShares::new(size(limit))
}

fn requester(source: Option<SourcePrefix>) -> Requester {
    Requester {
        source,
        at: Instant::now(),
    }
}

fn v4(number: u32) -> SourcePrefix {
    SourcePrefix::V4(number)
}

fn publish_record() -> DirectoryRequest {
    DirectoryRequest::PublishRecord {
        kind: RecordKind::Profile,
        record: Vec::new(),
    }
}

fn publish_bundle() -> DirectoryRequest {
    DirectoryRequest::PublishBundle(Box::new(Account::alice().bundle(&Device::new(1), 1)))
}

fn publish_prekeys() -> DirectoryRequest {
    let batch = Account::alice().batch(&PeerId::random(), &Device::new(1), 1, 2);
    DirectoryRequest::PublishPrekeys(Box::new(batch))
}

fn fetch_record() -> DirectoryRequest {
    DirectoryRequest::FetchRecord {
        kind: RecordKind::Profile,
        account_id: [0; 32],
    }
}

fn fetch_bundle() -> DirectoryRequest {
    DirectoryRequest::FetchBundle {
        account_id: [0; 32],
        device_id: 1,
    }
}

fn unreadable() -> DirectoryRequest {
    DirectoryRequest::decode_or_unreadable(&[0xff, 0xff]).unwrap()
}

/// Every kind of request that takes a place of the share.
fn publishes() -> [DirectoryRequest; 3] {
    [publish_record(), publish_bundle(), publish_prekeys()]
}

/// Every kind of request that takes none.
fn reads() -> [DirectoryRequest; 3] {
    [fetch_record(), fetch_bundle(), unreadable()]
}

fn admit(shares: &PublishShares, source: Option<SourcePrefix>) -> Option<Admitted> {
    shares.admit(&requester(source), publish_record())
}

#[test]
fn publishes_within_the_share_are_admitted() {
    for share in [1, 2, 3] {
        let shares = shares_of(share);
        let held: Vec<_> = (0..share).map(|_| admit(&shares, Some(v4(1)))).collect();
        assert!(held.iter().all(Option::is_some), "share of {share}");
        assert_eq!(shares.in_flight_of(Some(v4(1))), share);
    }
}

#[test]
fn the_publish_over_the_share_is_refused_and_holds_nothing() {
    let shares = shares_of(2);
    let first = admit(&shares, Some(v4(1))).unwrap();
    let _second = admit(&shares, Some(v4(1))).unwrap();

    assert!(admit(&shares, Some(v4(1))).is_none());
    assert_eq!(
        shares.in_flight_of(Some(v4(1))),
        2,
        "the refusal took no place"
    );

    drop(first);
    assert_eq!(shares.in_flight_of(Some(v4(1))), 1);
    assert!(
        admit(&shares, Some(v4(1))).is_some(),
        "the freed place is usable"
    );
}

#[test]
fn every_publish_kind_takes_a_slot() {
    for first in publishes() {
        let shares = shares_of(1);
        let held = shares
            .admit(&requester(Some(v4(1))), first.clone())
            .unwrap();
        assert_eq!(shares.in_flight_of(Some(v4(1))), 1, "{first:?}");
        for second in publishes() {
            assert!(
                shares
                    .admit(&requester(Some(v4(1))), second.clone())
                    .is_none(),
                "{second:?} after {first:?}"
            );
        }
        drop(held);
    }
}

#[test]
fn fetches_and_unreadable_take_no_slot_while_the_share_is_full() {
    let shares = shares_of(1);
    let _held = admit(&shares, Some(v4(1))).unwrap();
    assert!(admit(&shares, Some(v4(1))).is_none(), "the share is full");

    let admitted: Vec<_> = reads()
        .into_iter()
        .map(|read| shares.admit(&requester(Some(v4(1))), read))
        .collect();

    assert!(admitted.iter().all(Option::is_some));
    assert_eq!(shares.in_flight_of(Some(v4(1))), 1, "no read took a place");
}

#[test]
fn another_prefix_keeps_its_own_share() {
    let shares = shares_of(1);
    let others = [
        Some(v4(2)),
        Some(SourcePrefix::V6(1)),
        Some(SourcePrefix::V6(2)),
    ];
    let _first = admit(&shares, Some(v4(1))).unwrap();
    assert!(admit(&shares, Some(v4(1))).is_none());

    let held: Vec<_> = others
        .iter()
        .map(|source| admit(&shares, *source))
        .collect();

    assert!(held.iter().all(Option::is_some), "each prefix has its own");
    assert_eq!(shares.prefixes_in_flight(), 4);
}

#[test]
fn an_ipv4_and_an_ipv6_prefix_of_equal_number_are_two_prefixes() {
    let shares = shares_of(1);
    let _v4 = admit(&shares, Some(v4(7))).unwrap();
    assert!(admit(&shares, Some(SourcePrefix::V6(7))).is_some());
}

#[test]
fn requests_with_no_source_share_one_bucket() {
    let shares = shares_of(2);
    let _one = admit(&shares, None).unwrap();
    let _two = admit(&shares, None).unwrap();

    // Not an exemption and not a bucket each: the third one finds it full.
    assert!(admit(&shares, None).is_none());
    assert!(
        admit(&shares, Some(v4(1))).is_some(),
        "a prefix is not affected"
    );
}

#[test]
fn dropping_a_slot_frees_it_and_forgets_an_empty_prefix() {
    let shares = shares_of(2);
    let first = admit(&shares, Some(v4(1))).unwrap();
    let second = admit(&shares, Some(v4(1))).unwrap();
    assert_eq!(shares.prefixes_in_flight(), 1);

    drop(first);
    assert_eq!(shares.prefixes_in_flight(), 1, "one is still in flight");
    drop(second);

    assert_eq!(shares.prefixes_in_flight(), 0, "an empty prefix is dropped");
    assert_eq!(shares.in_flight_of(Some(v4(1))), 0);
}

#[test]
fn reads_from_many_prefixes_leave_nothing_in_the_map() {
    let shares = shares_of(1);
    let _held = admit(&shares, Some(v4(1))).unwrap();
    for number in 2..6 {
        // A read takes no place, so a rotation of prefixes cannot grow the map.
        let _ = shares.admit(&requester(Some(v4(number))), fetch_record());
        let _ = shares.admit(&requester(Some(v4(number))), unreadable());
    }
    assert_eq!(shares.prefixes_in_flight(), 1);
}

#[test]
fn a_job_that_panics_gives_its_slot_back() {
    let shares = shares_of(1);
    let held = admit(&shares, Some(v4(1))).unwrap();

    let job = std::thread::spawn(move || {
        let _held = held;
        panic!("a store broke an invariant");
    });

    assert!(job.join().is_err());
    assert_eq!(shares.in_flight_of(Some(v4(1))), 0);
    assert!(admit(&shares, Some(v4(1))).is_some());
}

#[test]
fn a_poisoned_lock_does_not_stop_the_node_from_admitting() {
    let shares = shares_of(1);
    let helper = shares.clone();
    let panicking = std::thread::spawn(move || {
        let _guard = helper.in_flight.lock().unwrap();
        panic!("a holder of the map panicked");
    });
    assert!(panicking.join().is_err());
    assert!(shares.in_flight.is_poisoned());

    let held = admit(&shares, Some(v4(1))).unwrap();
    assert!(admit(&shares, Some(v4(1))).is_none());
    drop(held);
    assert_eq!(shares.prefixes_in_flight(), 0);
}

#[test]
fn debug_output_of_the_shares_holds_no_address_bits() {
    let shares = shares_of(2);
    let held = admit(&shares, Some(SourcePrefix::V4(0xC0A8_0101))).unwrap();
    let v6 = admit(&shares, Some(SourcePrefix::V6(0x2001_0DB8 << 96))).unwrap();

    let shown = format!("{shares:?} {held:?} {v6:?} {:?}", held.share);

    assert!(shown.contains("PublishShares"), "{shown}");
    for forbidden in [
        "V4",
        "V6",
        "3232235777",
        "c0a80101",
        "C0A80101",
        "2001",
        "db8",
        "DB8",
    ] {
        assert!(!shown.contains(forbidden), "{forbidden} in {shown}");
    }
}

#[test]
fn the_default_share_is_two_or_the_limit_when_that_is_smaller() {
    assert_eq!(DEFAULT_PUBLISHES_PER_PREFIX, 2, "the value of spec 4.5");
    for (limit, share) in [(1, 1), (2, 2), (3, 2), (64, 2), (256, 2)] {
        assert_eq!(publish_share(None, size(limit)), Ok(size(share)), "{limit}");
    }
}

#[test]
fn a_publish_share_of_zero_is_refused() {
    assert_eq!(
        publish_share(Some(0), size(8)),
        Err(PublishShareError::Zero)
    );
}

#[test]
fn a_publish_share_above_the_global_limit_is_refused() {
    // At the limit, one below it, and one above it.
    assert_eq!(publish_share(Some(8), size(8)), Ok(size(8)));
    assert_eq!(publish_share(Some(7), size(8)), Ok(size(7)));
    assert_eq!(
        publish_share(Some(9), size(8)),
        Err(PublishShareError::AboveLimit { limit: 8 })
    );
}

#[test]
fn a_share_above_the_limit_names_both_flags() {
    let message = publish_share(Some(9), size(8)).unwrap_err().to_string();
    assert!(
        message.contains("--max-concurrent-publishes-per-prefix"),
        "{message}"
    );
    assert!(
        message.contains("--max-concurrent-record-verifications"),
        "{message}"
    );
}

#[test]
fn a_share_dropped_early_holds_its_place_until_the_request_is_handled() {
    let shares = shares_of(1);
    let Admitted { request, share } = admit(&shares, Some(v4(1))).unwrap();

    // A caller that lets go of its share at once frees nothing: the request holds
    // the same place.
    drop(share);
    assert_eq!(shares.in_flight_of(Some(v4(1))), 1);
    assert!(admit(&shares, Some(v4(1))).is_none());

    drop(request);
    assert_eq!(shares.in_flight_of(Some(v4(1))), 0);
    assert!(admit(&shares, Some(v4(1))).is_some());
}

#[test]
fn a_request_dropped_early_leaves_its_place_to_the_share_until_that_drops() {
    let shares = shares_of(1);
    let Admitted { request, share } = admit(&shares, Some(v4(1))).unwrap();

    drop(request);
    assert_eq!(shares.in_flight_of(Some(v4(1))), 1);
    drop(share);

    assert_eq!(shares.in_flight_of(Some(v4(1))), 0);
}
