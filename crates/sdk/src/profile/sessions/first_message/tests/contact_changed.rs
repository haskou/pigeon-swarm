// SPDX-License-Identifier: AGPL-3.0-only
//! A contact that did not change between the read and the transaction is still
//! checked inside the transaction: another handle may have stored a revocation
//! in that gap (ADR 0011 section 2.6, decrypt-then-bind list, step 6).

use super::*;

#[test]
fn a_revocation_stored_by_another_handle_after_an_unchanged_read_stops_the_message() {
    let bob = receiver(3);
    let alice = sender("alice");
    let first = bob.first_message_from(&alice, 0, b"first");
    bob.profile
        .inbox(clock())
        .read(&bob.device.account, &first)
        .unwrap();
    // The records of the second message are the ones Bob holds: the contact
    // does not change, but the transaction still checks it by compare-and-swap.
    let second = bob.first_message_from(&alice, 1, b"second, from a device revoked meanwhile");
    let held_after_first = sorted(bob.held_ids());
    let identity = alice.device.account.identity().unwrap();
    let identity_pq = alice.device.account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let mut devices = DeviceSet::new();
    let key = alice.key.public_key().unwrap();
    devices.add(alice.device.account.device_id(), key).unwrap();
    devices.revoke(&key).unwrap();
    let revoking_list =
        crate::test_support::signing::device_list(&signer, FIRST_VERSION + 1, &devices).unwrap();
    let other = bob.restarted();
    let (alice_id, doc) = (alice.account_id(), alice.device.doc_bytes.clone());
    let mut fired = false;
    let _hook = set_before_contact_store(move || {
        if !fired {
            fired = true;
            other
                .accept_contact_crypto(&alice_id, &doc, &revoking_list)
                .unwrap();
        }
    });

    let refused = bob
        .profile
        .inbox(clock())
        .read(&bob.device.account, &second);

    // The first round was decided on the read before the revocation; its
    // transaction found the contact changed, and the second round refused.
    assert!(matches!(refused, Err(ReceiveError::NoActiveHolder)));
    assert_eq!(sorted(bob.held_ids()), held_after_first, "no prekey spent");
}
