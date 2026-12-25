// SPDX-License-Identifier: AGPL-3.0-only
//! What the largest page of message requests costs through the handle (ADR 0028 section 2.10,
//! "Cost of the request list"). Every request of the fill is one that a stranger can make the
//! device keep: an identity document of the most networks, each with the longest id, a device list
//! of the most entries, a held profile at the largest size of every field, all really signed, one
//! longest text with a second one that fills the request, the notices of every revoked key and,
//! planted, the session rows of every device id at the bound of their bytes.
//! `revocation` measures what the first store of such a list costs beside those requests.
//! Every page asserts that each of its requests has a row with a name, so no figure is the time of
//! a request that was left out.

use std::{ops::Range, time::Duration};

use pigeon_core::profile_record::PictureSlot;
use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    identity_records::{device_list::DeviceSet, profile::ProfileContent},
    mothers::device_auth_public_key,
};
use pigeon_platform::monotonic::{MonotonicClock as _, SuspendCountingClock};
use pigeon_proto::identity_records::{
    IMAGE_SHA256_BYTES, ImageFormat, ImageReference, MAX_AVATAR_ORIGINAL_BYTES,
    MAX_AVATAR_ORIGINAL_HEIGHT, MAX_AVATAR_ORIGINAL_WIDTH, MAX_AVATAR_THUMBNAIL_BYTES,
    MAX_BANNER_ORIGINAL_BYTES, MAX_BANNER_ORIGINAL_HEIGHT, MAX_BANNER_ORIGINAL_WIDTH,
    MAX_BANNER_THUMBNAIL_BYTES, MAX_BIO_CHARS, MAX_DEVICE_ENTRIES, MAX_DISPLAY_NAME_BYTES,
    MAX_NETWORK_ID_BYTES, MAX_NETWORKS, NetworkId,
};

use super::*;
use crate::{handle::MessageRequestCursor, test_profile_net::webp};

mod revocation;

/// The requests a profile holds at most.
const REQUESTS: usize = pigeon_core::message_requests::REQUEST_CAP;

/// The longest text a message holds.
const LONGEST_TEXT: usize = pigeon_proto::payload_envelope::MAX_TEXT_BYTES;

/// What one kept text takes of the bound of its request beside its own bytes: the 42 of its header
/// and the 1 024 that a row is charged (ADR 0028 section 2.10).
const TEXT_OVERHEAD: u64 = 42 + 1024;

/// The bytes of the text that fills the request after one of [`LONGEST_TEXT`].
const FILLING_TEXT: u64 =
    pigeon_core::message_requests::REQUEST_TEXT_BYTES - 2 * TEXT_OVERHEAD - LONGEST_TEXT as u64;

/// Revoked device keys for the lists of the fill: two accounts may list the same key, and one list
/// never holds a key twice.
fn revoked_keys() -> Vec<DeviceAuthPublicKey> {
    (1..MAX_DEVICE_ENTRIES)
        .map(|_| device_auth_public_key())
        .collect()
}

/// The first device of `peer` and every key of `revoked`, each listed and revoked under one id.
pub(super) fn longest_list(peer: &Peer, revoked: &[DeviceAuthPublicKey]) -> DeviceSet {
    let mut devices = peer.first_devices();
    for key in revoked {
        devices.add(DeviceId::new(2).unwrap(), *key).unwrap();
        devices.revoke(key).unwrap();
    }
    devices
}

/// The identity document of `peer` with the most networks, each with the longest id.
fn longest_doc(peer: &Peer) -> Vec<u8> {
    let networks = (0..MAX_NETWORKS)
        .map(|index| {
            let mut id = vec![b'n'; MAX_NETWORK_ID_BYTES];
            id[0] = u8::try_from(index).unwrap() + 1;
            NetworkId::new(id).unwrap()
        })
        .collect();
    peer.signed(|signer| signer.identity_doc(1, networks, None).unwrap())
}

/// A profile of `peer` with every field at its largest size.
fn largest_profile(peer: &Peer) -> Vec<u8> {
    let picture = |slot: PictureSlot, bytes: usize| {
        let mut file = webp(1, 1);
        file.resize(bytes, 0);
        Some(slot.thumbnail(file))
    };
    let original = |byte_length: u32, width: u16, height: u16| {
        Some(ImageReference {
            format: ImageFormat::Webp,
            sha256: [0x5A; IMAGE_SHA256_BYTES],
            byte_length,
            width,
            height,
        })
    };
    peer.profile_of(
        1,
        ProfileContent {
            display_name: "n".repeat(MAX_DISPLAY_NAME_BYTES),
            bio: "\u{1F54A}".repeat(MAX_BIO_CHARS),
            avatar_thumbnail: picture(PictureSlot::Avatar, MAX_AVATAR_THUMBNAIL_BYTES),
            banner_thumbnail: picture(PictureSlot::Banner, MAX_BANNER_THUMBNAIL_BYTES),
            avatar_original: original(
                MAX_AVATAR_ORIGINAL_BYTES,
                MAX_AVATAR_ORIGINAL_WIDTH,
                MAX_AVATAR_ORIGINAL_HEIGHT,
            ),
            banner_original: original(
                MAX_BANNER_ORIGINAL_BYTES,
                MAX_BANNER_ORIGINAL_WIDTH,
                MAX_BANNER_ORIGINAL_HEIGHT,
            ),
        },
    )
}

/// What every request of a fill shares.
struct Shared {
    revoked: Vec<DeviceAuthPublicKey>,
    longest: Vec<u8>,
    filling: Vec<u8>,
}

impl Shared {
    fn new() -> Self {
        Self {
            revoked: revoked_keys(),
            longest: vec![b'x'; LONGEST_TEXT],
            filling: vec![b'x'; usize::try_from(FILLING_TEXT).unwrap()],
        }
    }
}

/// The account number `number` of the fill.
fn peer_number(number: usize) -> Peer {
    let mut seed = [b'c'; 64];
    seed[0] = b'a' + u8::try_from(number / 26).unwrap();
    seed[1] = b'a' + u8::try_from(number % 26).unwrap();
    Peer::new(&seed)
}

/// Makes the accounts `numbers` the largest requests of `profile`, first seen a second apart from
/// `first_seen` on, and returns them with their documents.
fn keep_the_largest(
    profile: &Profile,
    shared: &Shared,
    numbers: Range<usize>,
    first_seen: u64,
) -> Vec<(Peer, Vec<u8>)> {
    let keep = |number| {
        let peer = peer_number(number);
        let account = peer.account_id();
        let doc = longest_doc(&peer);
        // The second list raises the notices: the first sight of an account raises none.
        for (version, devices) in [
            (1, peer.first_devices()),
            (2, longest_list(&peer, &shared.revoked)),
        ] {
            let list = peer.device_list(version, &devices);
            profile
                .accept_contact_crypto(&account, &doc, &list)
                .unwrap();
        }
        let lines = profile.contact_device_changes(of(&peer)).unwrap();
        assert_eq!(lines.len(), 1, "the removed devices have their notices");
        let first_seen = first_seen + u64::try_from(number).unwrap();
        profile
            .write_request_head_for_a_test(&account, first_seen)
            .unwrap();
        hold_profile(profile, &peer, largest_profile(&peer));
        let (_, live) = peer.first_devices().active()[0];
        profile.plant_sessions_at_their_bound_for_a_test(&account, |_| live);
        let kept =
            |text: &[u8]| profile.keep_request_text_for_a_test(&account, (first_seen, text), true);
        assert!(kept(&shared.longest) && kept(&shared.filling));
        assert!(!kept(b"x"), "the request is full");
        (peer, doc)
    };
    numbers.map(keep).collect()
}

/// The profile file with `count` of the largest requests.
fn home_of_the_largest(count: usize) -> Home {
    home_with(|profile| {
        drop(keep_the_largest(
            profile,
            &Shared::new(),
            0..count,
            FIRST_SEEN,
        ));
    })
}

/// The page of `rows` requests at `cursor`, every one of them with a row and a name.
async fn whole_page(
    handle: &Handle,
    cursor: Option<MessageRequestCursor>,
    rows: usize,
) -> MessageRequestPage {
    let page = handle.message_requests(cursor, size(rows)).await.unwrap();
    assert_eq!(
        page.rows().len(),
        rows,
        "every request of the page is shown"
    );
    assert_eq!((page.left_out(), page.unreadable()), (0, 0));
    assert!(page.rows().iter().all(|row| {
        row.display_name()
            .is_some_and(|name| name.len() == MAX_DISPLAY_NAME_BYTES)
    }));
    page
}

/// The median of five times of `work`.
async fn median_of_five(mut work: impl AsyncFnMut()) -> Duration {
    let clock = SuspendCountingClock::process();
    let mut times = Vec::new();
    for _ in 0..5 {
        let started = clock.now();
        work().await;
        times.push(clock.now().saturating_sub(started));
    }
    times.sort();
    times[2]
}

#[tokio::test]
async fn the_largest_request_is_kept_and_shown_with_its_name() {
    let home = home_of_the_largest(1);
    within(async {
        let (handle, _script) = running(&home).await;

        let page = whole_page(&handle, None, 1).await;

        assert_eq!(page.total(), 1);
    })
    .await;
}

/// The cost of the largest page of the largest requests, of the last position and of a cursor that
/// no longer holds. Printed, never asserted; the profile file is in memory when `TMPDIR` is on
/// a tmpfs.
#[tokio::test]
#[ignore = "measurement of the page of message requests, run by hand in the release profile"]
async fn measure_the_page_of_the_largest_message_requests() {
    let home = home_of_the_largest(REQUESTS);
    within(async {
        let (handle, _script) = running(&home).await;
        let rows = MAX_MESSAGE_REQUEST_PAGE_SIZE;
        let page = median_of_five(async || drop(whole_page(&handle, None, rows).await)).await;
        println!("request list: page of {rows} of the {REQUESTS} largest requests {page:?}");
        let mut last = None;
        for _ in 1..REQUESTS {
            last = whole_page(&handle, last, 1).await.next_cursor();
        }
        let at_the_end = median_of_five(async || {
            let page = whole_page(&handle, last, 1).await;
            assert_eq!(page.next_cursor(), None);
        })
        .await;
        let first = whole_page(&handle, None, 1).await;
        let stale = first.next_cursor();
        handle
            .delete_message_request(&first.rows()[0].account_id())
            .await
            .unwrap();
        let refused = median_of_five(async || {
            let read = handle
                .message_requests(stale, size(MAX_MESSAGE_REQUEST_PAGE_SIZE))
                .await;
            assert!(matches!(read, Err(HandleError::MessageRequestsChanged)));
        })
        .await;
        println!(
            "request list: page at the last position {at_the_end:?}, the largest page of a cursor \
             that no longer holds {refused:?}"
        );
    })
    .await;
}
