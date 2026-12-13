// SPDX-License-Identifier: AGPL-3.0-only
//! The most bytes one request can hold (`W`), computed from the constants and the codecs and not
//! typed: the open of a profile reads them all, so the count of requests is sized with it. The
//! figure here is the stored values plus the names of the seen base key rows; the whole-open
//! measurement prints the same request with the names of every row.

use pigeon_core::base_key_list::REQUEST_BASE_KEY_CAP;
use pigeon_core::message_requests::SESSION_BYTES_BOUND;
use pigeon_proto::identity_records::{DEVICE_AUTH_PUBLIC_KEY_BYTES, MAX_DEVICE_ENTRIES};

use super::fixtures::{Stranger, entries, plant_request, revoked_key};
use crate::contacts;
use crate::contacts::{ContactRecord, MAX_REVOKED_KEYS, MAX_SIGNED_RECORD_BYTES, SignedRecord};
use crate::message_requests::HEAD_LEN;
use crate::seen_base_keys::ENTRY_LEN;
use crate::test_fixture::{Holding, Profile};

/// The bytes the stored row `name` holds.
fn stored_len(profile: &Profile, name: &str) -> usize {
    profile.database.get(name).unwrap().unwrap().len()
}

fn contact_with(stranger: &Stranger, doc: usize, list: usize) -> ContactRecord {
    ContactRecord::new(
        &stranger.account,
        stranger.contact().identity_pq().clone(),
        SignedRecord::new(1, vec![1; doc]).unwrap(),
        SignedRecord::new(1, vec![2; list]).unwrap(),
    )
}

/// The bytes of the largest contact record: the header, the pin, both signed records at their cap
/// and a reload guard, measured from what the codec stores, plus one stored entry for each of the
/// `MAX_DEVICE_ENTRIES` keys a record holds (revoked keys and guard pairs together), the entry
/// measured as the difference of two stored records.
fn largest_contact_bytes() -> usize {
    let stranger = Stranger::new(1);
    let name = format!("contact.v1.{}", stranger.digits());
    let stored = |record: &ContactRecord| {
        let profile = Profile::new();
        contacts::replace(&profile.database, &stranger.account, None, record).unwrap();
        stored_len(&profile, &name)
    };
    let capped = || {
        Holding::default()
            .guard(Vec::new(), Vec::new())
            .on(contact_with(
                &stranger,
                MAX_SIGNED_RECORD_BYTES,
                MAX_SIGNED_RECORD_BYTES,
            ))
            .unwrap()
    };
    let bare = stored(&capped());
    let key = revoked_key(1);
    let revoked = Holding::revoking(vec![key])
        .guard(Vec::new(), Vec::new())
        .on(contact_with(
            &stranger,
            MAX_SIGNED_RECORD_BYTES,
            MAX_SIGNED_RECORD_BYTES,
        ))
        .unwrap();
    let entry_len = stored(&revoked) - bare;
    assert!(entry_len > DEVICE_AUTH_PUBLIC_KEY_BYTES, "{entry_len}");
    bare + entry_len * MAX_DEVICE_ENTRIES
}

#[test]
fn the_worst_request_is_computed_from_the_constants_and_the_codecs() {
    let largest_contact = largest_contact_bytes();
    let notice_entry = 1 + 1 + DEVICE_AUTH_PUBLIC_KEY_BYTES + 8;
    let aggregate_entry = 1 + 4 + 8;
    let notices = 1 + 2 + MAX_REVOKED_KEYS * notice_entry + aggregate_entry;
    let head_and_list = HEAD_LEN + 2 + REQUEST_BASE_KEY_CAP * ENTRY_LEN;

    let profile = Profile::new();
    let stranger = Stranger::new(2);
    plant_request(&profile.database, &stranger, 1, false, &entries(1));
    let seen_names = profile
        .database
        .names_with_prefix("seen-base-key.v1.")
        .unwrap();
    assert_eq!(seen_names.len(), 1);
    let seen_row = stored_len(&profile, &seen_names[0]) + seen_names[0].len();
    let seen = REQUEST_BASE_KEY_CAP * seen_row;

    let worst = largest_contact
        + usize::try_from(SESSION_BYTES_BOUND).unwrap()
        + notices
        + head_and_list
        + seen;
    assert_eq!(worst, 492_039, "W without the names of the other rows");
    assert!(largest_contact > 2 * MAX_SIGNED_RECORD_BYTES);
}
