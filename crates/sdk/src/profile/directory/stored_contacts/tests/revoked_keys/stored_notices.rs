// SPDX-License-Identifier: AGPL-3.0-only
//! What the profile file holds pending about the devices of a contact, read from the bytes of the
//! record by hand: a test sees which devices are named and which are only counted, which no public
//! call says, and a change of the layout is a visible format change.

use std::fmt::Write as _;

use pigeon_crypto::account::AccountId;
use tokio::sync::watch;

use crate::{ContactDeviceChangeKind, identifiers::AccountId as SdkAccountId, profile::Profile};

/// The name prefix of the notices records, pinned here so a rename is a visible format change.
pub(super) const NOTICE_PREFIX: &str = "contact.device_notices.v1.";

/// Bytes of one notice that names a device: subject, id, key and time.
const NAMED_LEN: usize = 1 + 1 + 33 + 8;

/// A pending notice that names a removed device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Named {
    pub(super) device_id: u8,
    pub(super) key: [u8; 33],
    pub(super) raised_at: u64,
}

/// What is pending for one contact.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Stored {
    /// The notices that name a device, ascending by key.
    pub(super) named: Vec<Named>,
    /// The count and the time of the removals that no notice names.
    pub(super) counted: Option<(u32, u64)>,
    /// The count and the time of the added devices.
    pub(super) added: Option<(u32, u64)>,
}

/// Takes the aggregate after `subject` off the front of `rest`, if it is there.
fn take_aggregate(rest: &mut &[u8], subject: u8) -> Option<(u32, u64)> {
    if rest.first() != Some(&subject) {
        return None;
    }
    let (aggregate, left) = rest.split_at(1 + 4 + 8);
    *rest = left;
    Some((
        u32::from_be_bytes(aggregate[1..5].try_into().unwrap()),
        u64::from_be_bytes(aggregate[5..].try_into().unwrap()),
    ))
}

/// The name of the notices record of `account`.
pub(super) fn record_name(account: &AccountId) -> String {
    let mut name = String::from(NOTICE_PREFIX);
    for byte in account.as_bytes() {
        write!(name, "{byte:02x}").unwrap();
    }
    name
}

/// What `profile` holds pending for `account`.
pub(super) fn stored(profile: &Profile, account: &AccountId) -> Stored {
    let Some(record) = profile.database.get(&record_name(account)).unwrap() else {
        return Stored::default();
    };
    assert_eq!(record[0], 0x03, "the format byte");
    let mut rest = &record[3..];
    let mut stored = Stored::default();
    while let [0x01, ..] = rest {
        let (named, left) = rest.split_at(NAMED_LEN);
        stored.named.push(Named {
            device_id: named[1],
            key: named[2..35].try_into().unwrap(),
            raised_at: u64::from_be_bytes(named[35..].try_into().unwrap()),
        });
        rest = left;
    }
    stored.counted = take_aggregate(&mut rest, 0x02);
    stored.added = take_aggregate(&mut rest, 0x03);
    assert!(rest.is_empty(), "an entry of another subject");
    stored
}

/// The lines about the devices of `account`, each kind with its count, as they are listed.
pub(super) fn lines(profile: &Profile, account: &AccountId) -> Vec<(ContactDeviceChangeKind, u32)> {
    let changes = profile
        .contact_device_changes(SdkAccountId::from_crypto(*account))
        .unwrap();
    changes
        .iter()
        .map(|change| (change.kind(), change.count()))
        .collect()
}

/// The count of the one line about the removed devices of `account`, or none.
pub(super) fn listed(profile: &Profile, account: &AccountId) -> Option<u32> {
    count_of(profile, account, ContactDeviceChangeKind::Removed)
}

/// The count of the one line about the added devices of `account`, or none.
pub(super) fn listed_added(profile: &Profile, account: &AccountId) -> Option<u32> {
    count_of(profile, account, ContactDeviceChangeKind::Added)
}

fn count_of(profile: &Profile, account: &AccountId, kind: ContactDeviceChangeKind) -> Option<u32> {
    let mut counts = lines(profile, account)
        .into_iter()
        .filter(|(listed, _)| *listed == kind);
    let count = counts.next().map(|(_, count)| count);
    assert_eq!(counts.next(), None, "one line of one kind");
    count
}

/// Whether `wake` fired since the last call.
pub(super) fn woke(wake: &mut watch::Receiver<()>) -> bool {
    let fired = wake.has_changed().unwrap();
    wake.mark_unchanged();
    fired
}
