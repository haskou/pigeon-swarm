// SPDX-License-Identifier: AGPL-3.0-only
//! The receipt of `start_pending`: what the profile read left out and what the
//! seal left out add up in `correspondents_not_carried`, with real libsignal
//! sealing.

use std::sync::Arc;

use pigeon_core::linking::payload::MAX_CARRIED_CORRESPONDENTS;
use pigeon_crypto::{
    clock::Clock, identity_records::linking_bundle::temporary::LINKING_NONCE_BYTES,
    local_protection::MonotonicClock,
};

use super::*;
use crate::linking::test_support::{Existing, ManualMonotonic, NewDevice, manual_clock, seal_only};
use crate::test_support::signing::listing_grant;

const NONCE: [u8; LINKING_NONCE_BYTES] = [6; LINKING_NONCE_BYTES];

/// `count` distinct accounts in ascending byte order.
fn ascending_accounts(count: usize) -> Vec<[u8; 32]> {
    (0..count)
        .map(|index| {
            let mut account = [0x11_u8; 32];
            account[..4].copy_from_slice(&u32::try_from(index).expect("an index").to_be_bytes());
            account
        })
        .collect()
}

/// A device with a linking pending for `candidates` correspondents, `skipped`
/// of which the profile read left out, and the receipt of the start.
fn started(candidates: usize, skipped: usize) -> (ExistingDevice, ProvisioningReceipt) {
    let clock = manual_clock();
    let existing = Existing::new(clock.as_ref());
    let new = NewDevice::new(clock.as_ref(), 0);
    let sealed = seal_only(
        &existing,
        &new,
        &NONCE,
        Vec::new(),
        ascending_accounts(candidates),
        &clock,
    );
    let mut device = ExistingDevice::new(
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::new(ManualMonotonic::stopped()) as Arc<dyn MonotonicClock>,
    );
    let own = existing.own();
    let own_account = own.account.account().account_id().expect("account id");
    let grant = listing_grant(own.account.account());
    let receipt = device.start_pending(own_account, grant, &own, &new.bundle, sealed, skipped);
    (device, receipt)
}

#[test]
fn the_receipt_adds_the_contacts_the_read_skipped_to_the_ones_the_seal_left_out() {
    let candidates = MAX_CARRIED_CORRESPONDENTS + 5;
    let skipped = 2;
    let (mut device, receipt) = started(candidates, skipped);
    let left_out = candidates - receipt.correspondents_sent;
    assert!(left_out > 0, "the set is larger than the room");
    assert_eq!(receipt.correspondents_not_carried, skipped + left_out);
    assert!(device.pending().is_some(), "the linking is pending");
}

/// The grant of the password confirmation reaches step four once: a second
/// take finds none, so no unit signs a second list on one confirmation.
#[test]
fn the_pending_linking_hands_out_its_grant_once() {
    let (mut device, _receipt) = started(1, 0);
    let pending = device.pending.as_mut().expect("the linking is pending");
    let mut grant = pending.take_grant().expect("the confirmation's grant");
    assert!(pending.take_grant().is_none(), "the grant leaves once");
    assert!(
        grant.take().is_some(),
        "it is the grant of the confirmation"
    );
}
