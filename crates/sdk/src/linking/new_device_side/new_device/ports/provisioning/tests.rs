// SPDX-License-Identifier: AGPL-3.0-only
//! The two secret holders of the provisioning port copy and print nothing (the
//! compiler answers, so an implementation in any module or crate shows here),
//! and the reply goes to the grant of the device that provisioned.

use pigeon_crypto::{mailbox_write_key::MailboxWriteKey, write_grant::WriteGrant};
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};

use super::{RegisteredGrants, SdkRounds, initiator_grant};
use crate::{
    identifiers::DeviceAuthPublicKey,
    linking::{
        CarriedGrant, GrantSender,
        test_support::{Existing, NewDevice, accepted_provisioning, manual_clock, millis_now},
    },
    test_type_probes::assert_no_copy_or_print,
};

#[test]
fn the_secret_holders_of_the_provisioning_port_implement_no_copy_or_print() {
    assert_no_copy_or_print!(RegisteredGrants, SdkRounds);
}

/// What the lookup takes from grants of `(sender, network, mailbox byte)`, carried in that order;
/// the sender is the initiator or another device of its account.
fn taken_from(carried: &[(Sender, &[u8], u8)]) -> Option<MailboxId> {
    let clock = manual_clock();
    let networks = [b"n1".to_vec(), b"public".to_vec()];
    let existing = Existing::listing_networks(&[b'a'; 64], &networks, clock.as_ref());
    let new = NewDevice::new(clock.as_ref(), millis_now(clock.as_ref()));
    let account_id = existing.account.account_id().unwrap();
    let grants = carried
        .iter()
        .map(|(sender, network, byte)| {
            let sender = match sender {
                Sender::Other => GrantSender::from_parts(*account_id.as_bytes(), [0; 32]),
                Sender::Initiator => GrantSender::of_device(
                    &account_id,
                    &DeviceAuthPublicKey::from_crypto(existing.device_public_key()),
                ),
            };
            let grant = WriteGrant::new(
                NetworkId::new(network.to_vec()).unwrap(),
                MailboxId::new([*byte; 32]),
                &MailboxWriteKey::generate_for_tests().unwrap(),
                1,
                crate::grant_node::node_for_tests(1),
            );
            CarriedGrant::new(sender, grant)
        })
        .collect();
    let provisioning = accepted_provisioning(&existing, &new, grants, &clock);
    assert_eq!(provisioning.grants().len(), carried.len());
    initiator_grant(&provisioning).map(|taken| *taken.grant().mailbox_id())
}

#[derive(Clone, Copy)]
enum Sender {
    Other,
    Initiator,
}

/// Grants are held in the order of their senders and an all-zero device hash sorts before every
/// real one, so the grant of the other device is the first.
#[test]
fn the_reply_goes_to_the_grant_of_the_initiator_and_not_to_the_first_one() {
    let taken = taken_from(&[
        (Sender::Other, b"public", 1),
        (Sender::Initiator, b"public", 2),
    ]);

    assert_eq!(taken, Some(MailboxId::new([2; 32])));
}

/// The new device is in no list yet, so it enters no private network, and the mailbox id of one
/// must not be shown to a node outside it.
#[test]
fn the_reply_never_goes_to_a_mailbox_in_a_private_network() {
    let private = (Sender::Initiator, b"n1".as_slice(), 1);

    assert_eq!(taken_from(&[private]), None);
    let public = (Sender::Initiator, b"public".as_slice(), 2);
    assert_eq!(
        taken_from(&[private, public]),
        Some(MailboxId::new([2; 32]))
    );
}
