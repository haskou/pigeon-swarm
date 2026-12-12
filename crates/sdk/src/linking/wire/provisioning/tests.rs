// SPDX-License-Identifier: AGPL-3.0-only
//! The sealed provisioning on real libsignal sessions (ADR 0025 sections 2.8.1
//! and 2.8.2, ADR 0021 section 2.7 writer side): what the new device reads
//! back, the always-full bucket, the grant room and the overflow.

use crate::identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey;
use pigeon_core::{
    envelope::{ENVELOPE_HEADER_BYTES, Envelope},
    frame::FrameLayout,
    linking::payload::MAX_CARRIED_CORRESPONDENTS,
};
use pigeon_crypto::session::linking::{error::ProvisioningError, responder::BoundProvisioning};
use pigeon_crypto::{
    mailbox_write_key::MailboxWriteKey,
    session::linking::plaintext::{MAX_PROVISIONING_FRAME_BYTES, PROVISIONING_PLAINTEXT_BYTES},
    write_grant::WriteGrant,
};
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};

use super::*;
use crate::linking::{
    GrantSender, SendError,
    wire::test_support::{
        Existing, NewDevice, SEED, early_grants, full_account_networks, grant, long_network,
        manual_clock, parse_bound, provision, provision_with_correspondents,
    },
    wire::{grants::GrantError, payload::provisioned_seed},
};

mod removed;

const NONCE: [u8; LINKING_NONCE_BYTES] = [5; LINKING_NONCE_BYTES];

/// The most two sealed blobs of the same shape may differ by. The session
/// message around the bucket carries random ids as protobuf varints: the signed
/// and the Kyber prekey ids are drawn from `1..=0xFF_FFFF` (`MAX_PREKEY_ID`),
/// which takes 1 to 4 bytes, so each id adds up to 3 bytes more than the
/// shortest; the registration id is in `1..=0x3FFC` (`RegistrationId`), 1 to 2
/// bytes, so it adds at most 1. Total: 3 + 3 + 1 = 7.
const MAX_VARINT_JITTER_BYTES: usize = 7;

/// What a blob carries besides the bucket when every random varint is at its
/// longest (4 bytes for each prekey id, 2 for the registration id): the 67-byte
/// `Envelope` header, then 1 768 bytes of session message headers, ratchet and
/// Kyber material and AEAD tag. Measured on the real session; a change of the
/// wire format moves it and this test with it, on purpose.
const LONGEST_VARINT_OVERHEAD_BYTES: usize = ENVELOPE_HEADER_BYTES + 1_768;

fn devices() -> (
    std::sync::Arc<pigeon_platform::clock::ManualClock>,
    Existing,
    NewDevice,
) {
    let clock = manual_clock();
    let existing = Existing::new(clock.as_ref());
    let new = NewDevice::new(clock.as_ref(), 0);
    (clock, existing, new)
}

/// An existing device whose `IdentityDoc` lists exactly `listed`, and a new
/// device.
fn devices_listing(
    listed: &[Vec<u8>],
) -> (
    std::sync::Arc<pigeon_platform::clock::ManualClock>,
    Existing,
    NewDevice,
) {
    let clock = manual_clock();
    let existing = Existing::listing_networks(SEED, listed, clock.as_ref());
    let new = NewDevice::new(clock.as_ref(), 0);
    (clock, existing, new)
}

#[test]
fn the_new_device_reads_the_frame_the_existing_device_sealed() {
    let (clock, existing, new) = devices();
    let (_sealed, bound) = provision(&existing, &new, &NONCE, Vec::new(), &clock);
    let layout = FrameLayout::locate(bound.frame()).expect("frame layout of the core reader");
    assert_eq!(layout.identity_doc(bound.frame()), existing.identity_doc);
    assert_eq!(layout.device_list(bound.frame()), existing.device_list);
    assert_eq!(bound.initiator().device_id(), existing.account.device_id());
}

#[test]
fn the_seed_and_the_nonce_arrive_and_the_seed_is_the_senders_account() {
    let (clock, existing, new) = devices();
    let (_sealed, bound) = provision(&existing, &new, &NONCE, Vec::new(), &clock);
    let parsed = parse_bound(&bound).expect("strict reader");
    assert_eq!(parsed.nonce(), &NONCE);
    let seed = provisioned_seed(&parsed).expect("canonical seed");
    // N5: the public key of the seed is the identity key libsignal authenticated.
    assert_eq!(
        &seed
            .identity()
            .expect("identity")
            .public_key()
            .expect("key"),
        bound.sender_identity_key()
    );
}

/// The seed sent is read from the account of `OwnDevice`: two accounts of two
/// seeds send two different seeds, each the one its own identity key proves.
#[test]
fn the_seed_sent_is_the_seed_of_the_account_the_own_device_borrows() {
    let clock = manual_clock();
    let first = Existing::new(clock.as_ref());
    let second = Existing::with_seed(pigeon_crypto::mothers::provisioning_b(), clock.as_ref());
    let mut sent = Vec::new();
    for existing in [&first, &second] {
        let new = NewDevice::new(clock.as_ref(), 0);
        let (_sealed, bound) = provision(existing, &new, &NONCE, Vec::new(), &clock);
        let parsed = parse_bound(&bound).expect("strict reader");
        let seed = provisioned_seed(&parsed).expect("canonical seed");
        let received = seed
            .identity()
            .expect("identity")
            .public_key()
            .expect("key");
        let own = existing
            .account
            .identity()
            .expect("identity")
            .public_key()
            .expect("key");
        assert_eq!(received, own);
        sent.push(received);
    }
    assert_ne!(sent[0], sent[1]);
}

/// The envelope names the sender by the identity and the device id of the
/// borrowed account, not by values passed in beside it.
#[test]
fn the_envelope_names_the_identity_and_device_id_of_the_borrowed_account() {
    let (clock, existing, new) = devices();
    let (sealed, _bound) = provision(&existing, &new, &NONCE, Vec::new(), &clock);
    let envelope = Envelope::decode(&sealed.blob).expect("envelope");
    assert_eq!(envelope.sender_device, existing.account.device_id());
    assert_eq!(
        envelope.sender_identity,
        existing
            .account
            .identity()
            .expect("identity")
            .public_key()
            .expect("key")
    );
}

/// The own grant sender is derived from the keys this device holds:
/// the account part is the `AccountId` of the verified `DeviceList`, the device
/// part the `pigeon-crypto` address hash of this device's key as that list
/// publishes it.
#[test]
fn the_own_grant_sender_names_this_device_by_its_listed_key() {
    let (_clock, existing, _new) = devices();
    let sender = existing.profile().own_grant_sender().expect("derived");
    let listed = existing
        .verified_list
        .active_device(existing.account.device_id())
        .expect("this device is active");
    assert_eq!(
        sender.account_id(),
        existing.verified_list.account_id().as_bytes()
    );
    assert_eq!(
        sender.device_key_hash(),
        &listed.key().device_address_hash()
    );
    assert_eq!(
        sender,
        GrantSender::of_device(
            listed.account_id(),
            &SdkDeviceAuthPublicKey::from_crypto(*listed.key())
        )
    );
}

/// An own grant (ADR 0025 section 2.8.2: an entry whose sender is the existing
/// device itself) reaches the new device under the sender the keys derive.
#[test]
fn an_own_grant_arrives_under_the_derived_own_sender() {
    let (clock, existing, new) = devices();
    let own_sender = existing.profile().own_grant_sender().expect("derived");
    let own_grant = own_grant(&existing, b"public".to_vec());
    let (_sealed, bound) = provision(&existing, &new, &NONCE, vec![own_grant], &clock);
    let parsed = parse_bound(&bound).expect("strict reader");
    let senders: Vec<GrantSender> = parsed
        .grants()
        .iter()
        .map(|carried| GrantSender::from_carried(carried.sender()))
        .collect();
    assert_eq!(senders, vec![own_sender]);
}

/// `OwnDevice` carries the account by reference and no `Seed` of its own: the
/// type has no way to hold a second copy of the secret (ADR 0001 section
/// 2.5). The destructuring names every field: a `Seed`, a `DeviceId` or a
/// `RegistrationId` added next to the account would stop this from compiling.
const _: for<'a> fn(OwnDevice<'a>) -> &'a crate::DeviceAccount =
    |OwnDevice {
         account,
         identity_doc: _,
         device_list: _,
         verified_device_list: _,
     }| account;

#[test]
fn the_grants_arrive_in_order_whatever_the_order_they_were_given_in() {
    let (clock, existing, new) = devices_listing(&[
        b"public".to_vec(),
        b"private-a".to_vec(),
        b"private-b".to_vec(),
    ]);
    let grants = vec![
        grant(3, b"public"),
        grant(1, b"private-b"),
        grant(1, b"private-a"),
    ];
    let (sealed, bound) = provision(&existing, &new, &NONCE, grants, &clock);
    assert_eq!(
        (sealed.in_message, sealed.total, sealed.overflow.len()),
        (3, 3, 0)
    );
    let parsed = parse_bound(&bound).expect("strict reader");
    let received: Vec<(u8, Vec<u8>)> = parsed
        .grants()
        .iter()
        .map(|carried| {
            (
                carried.sender().account_id()[0],
                carried.grant().network_id().as_bytes().to_vec(),
            )
        })
        .collect();
    assert_eq!(
        received,
        vec![
            (1, b"private-a".to_vec()),
            (1, b"private-b".to_vec()),
            (3, b"public".to_vec()),
        ]
    );
}

#[test]
fn the_grant_the_new_device_reads_holds_the_write_key_the_sender_held() {
    let (clock, existing, new) = devices();
    let sent = grant(4, b"public");
    let sent_public_key = sent
        .received_grant()
        .expect("a received grant")
        .write_key()
        .public_key()
        .expect("public key");
    let (_sealed, bound) = provision(&existing, &new, &NONCE, vec![sent], &clock);
    let parsed = parse_bound(&bound).expect("strict reader");
    let [received] = parsed.grants() else {
        panic!("one grant expected");
    };
    assert_eq!(
        received
            .grant()
            .write_key()
            .public_key()
            .expect("public key"),
        sent_public_key
    );
}

#[test]
fn the_ciphertext_has_the_same_size_for_no_grant_and_for_many() {
    let (clock, existing, new) = devices();
    let (empty, _) = provision(&existing, &new, &NONCE, Vec::new(), &clock);
    let (other_clock, other_existing, other_new) = devices();
    let many = (1..=20).map(|sender| grant(sender, b"public")).collect();
    let (full, _) = provision(&other_existing, &other_new, &NONCE, many, &other_clock);
    // The plaintext is always the 256 KiB bucket (ADR 0025 section 2.8.1, LV8):
    // the node learns no coarse grant count from the blob's length. Twenty
    // grants unpadded would add thousands of bytes; the band allows only the
    // varint jitter above the fixed overhead.
    let longest = PROVISIONING_PLAINTEXT_BYTES + LONGEST_VARINT_OVERHEAD_BYTES;
    let shortest = longest - MAX_VARINT_JITTER_BYTES;
    for blob in [&empty.blob, &full.blob] {
        assert!(
            (shortest..=longest).contains(&blob.len()),
            "{} outside {shortest}..={longest}",
            blob.len()
        );
    }
    assert!(empty.blob.len().abs_diff(full.blob.len()) <= MAX_VARINT_JITTER_BYTES);
}

#[test]
fn grants_that_do_not_fit_go_to_the_overflow_and_the_total_counts_them_all() {
    let listed = full_account_networks();
    let (clock, existing, new) = devices_listing(&listed);
    // 255-byte network ids make the longest entries: 393 bytes each, so about
    // 590 fit beside the two records (the `IdentityDoc` of 64 such networks is
    // 17 KiB) and 700 do not.
    let grants = early_grants(700, &listed);
    let (sealed, bound) = provision(&existing, &new, &NONCE, grants, &clock);
    assert_eq!(sealed.total, 700);
    assert_eq!(sealed.in_message + sealed.overflow.len(), 700);
    assert!(
        (500..700).contains(&sealed.in_message),
        "{}",
        sealed.in_message
    );

    let parsed = parse_bound(&bound).expect("strict reader");
    assert_eq!(parsed.total_grant_count(), 700);
    assert_eq!(parsed.grants().len(), sealed.in_message);

    // None of these grants is the device's own, so the message is a plain
    // prefix: the first grant left is above the last one sent. (With own
    // grants the message may hold an entry above the overflow, which is the
    // point of the own-grants tests below.)
    let last_sent = parsed.grants().last().expect("grants sent");
    let first_left = sealed.overflow.first().expect("overflow");
    let last_sender = GrantSender::from_carried(last_sent.sender());
    let last_network = last_sent.grant().network_id().as_bytes();
    assert!((&last_sender, last_network) < first_left.order_key());
}

/// A grant of the existing device itself for `network`.
fn own_grant(existing: &Existing, network: Vec<u8>) -> CarriedGrant {
    let write_key = MailboxWriteKey::generate_for_tests().expect("write key");
    CarriedGrant::new(
        existing.profile().own_grant_sender().expect("derived"),
        WriteGrant::new(
            NetworkId::new(network).expect("network id"),
            MailboxId::new([7; 32]),
            &write_key,
            1,
            crate::grant_node::node_for_tests(1),
        ),
    )
}

/// ADR 0025 section 2.8.2 (amendment): the new device needs an own
/// grant of the existing device to send the step-3 reply, so the message
/// carries them whatever the account holds. The other grants are 700 whose
/// sender sorts before the own one, so a plain canonical prefix would fill the
/// room with them and push the own grant into the overflow.
#[test]
fn the_provisioning_always_carries_the_existing_device_own_grants() {
    let mut listed: Vec<Vec<u8>> = (0..63_u32).map(long_network).collect();
    listed.push(b"public".to_vec());
    let (clock, existing, new) = devices_listing(&listed);
    let own_sender = existing.profile().own_grant_sender().expect("derived");
    let mut grants = early_grants(700, &listed);
    assert!(
        grants.iter().all(|other| *other.sender() < own_sender),
        "the own sender must sort last for this test to mean anything"
    );
    grants.push(own_grant(&existing, b"public".to_vec()));

    let (sealed, bound) = provision(&existing, &new, &NONCE, grants, &clock);

    assert_eq!(sealed.total, 701);
    assert!(
        sealed
            .overflow
            .iter()
            .all(|left| *left.sender() != own_sender)
    );
    let parsed = parse_bound(&bound).expect("strict reader");
    // The test the new device runs to find the grant it replies with
    // (`put_reply`): the initiator's own address.
    let initiator = existing
        .verified_list
        .active_device(existing.account.device_id())
        .expect("this device is active");
    let initiator_address = GrantSender::of_device(
        initiator.account_id(),
        &SdkDeviceAuthPublicKey::from_crypto(*initiator.key()),
    );
    assert!(
        parsed
            .grants()
            .iter()
            .any(|carried| GrantSender::from_carried(carried.sender()) == initiator_address),
        "the new device finds no grant of the initiator to reply with"
    );
    assert_eq!(initiator_address, own_sender);
}

#[test]
fn sixty_four_own_grants_all_arrive_beside_a_full_account() {
    let listed = full_account_networks();
    let (clock, existing, new) = devices_listing(&listed);
    let mut grants = early_grants(700, &listed);
    grants.extend(
        listed
            .iter()
            .map(|network| own_grant(&existing, network.clone())),
    );

    let (sealed, bound) = provision(&existing, &new, &NONCE, grants, &clock);

    let own_sender = existing.profile().own_grant_sender().expect("derived");
    let parsed = parse_bound(&bound).expect("strict reader");
    let own_in_message = parsed
        .grants()
        .iter()
        .filter(|carried| GrantSender::from_carried(carried.sender()) == own_sender)
        .count();
    assert_eq!(own_in_message, 64);
    assert_eq!(sealed.total, 764);
    assert_eq!(parsed.grants().len(), sealed.in_message);
}

#[test]
fn more_than_sixty_four_own_grants_of_listed_networks_are_refused_not_truncated() {
    // An `IdentityDoc` lists at most 64 networks, so 65 listed ones come from a
    // caller that built its list by hand: the plan still refuses them.
    let (clock, existing, new) = devices();
    let listed: Vec<NetworkId> = (0..65_u32)
        .map(|index| NetworkId::new(long_network(index)).expect("network id"))
        .collect();
    let grants: Vec<CarriedGrant> = (0..65_u32)
        .map(|index| own_grant(&existing, long_network(index)))
        .collect();
    let refused = super::seal_for_networks_unchecked(
        &SealingDevice {
            own: &existing.own(),
            profile: existing.profile(),
        },
        &new.target(),
        &NONCE,
        grants,
        Vec::new(),
        clock as std::sync::Arc<dyn pigeon_crypto::clock::Clock>,
        &listed,
    );
    assert!(matches!(
        refused.err(),
        Some(SendError::Grants(GrantError::TooManyOwnGrants))
    ));
}

#[test]
fn the_message_never_passes_the_bucket_even_with_more_grants_than_fit() {
    let listed = full_account_networks();
    let (clock, existing, new) = devices_listing(&listed);
    let grants = early_grants(900, &listed);
    let (sealed, bound) = provision(&existing, &new, &NONCE, grants, &clock);
    assert!(sealed.overflow.len() >= 200);
    assert!(bound.frame().len() < PROVISIONING_PLAINTEXT_BYTES);
}

#[test]
fn two_grants_for_one_sender_and_network_are_refused() {
    let (clock, existing, new) = devices();
    let grants = vec![grant(1, b"public"), grant(1, b"public")];
    let refused = seal_provisioning(
        &existing.own(),
        existing.profile(),
        &new.target(),
        &NONCE,
        grants,
        Vec::new(),
        clock as std::sync::Arc<dyn pigeon_crypto::clock::Clock>,
    );
    assert!(matches!(
        refused.err(),
        Some(SendError::Grants(GrantError::Duplicate))
    ));
}

#[test]
fn an_empty_or_oversized_own_record_is_refused_before_anything_is_sealed() {
    let (clock, existing, new) = devices();
    let mut own = existing.own();
    own.identity_doc = &[];
    let empty = seal_provisioning(
        &own,
        existing.profile(),
        &new.target(),
        &NONCE,
        Vec::new(),
        Vec::new(),
        clock.clone(),
    );
    assert!(matches!(empty.err(), Some(SendError::OwnRecordUnusable)));
    let huge = vec![1_u8; MAX_RECORD_BYTES + 1];
    own.identity_doc = &existing.identity_doc;
    own.device_list = &huge;
    let oversized = seal_provisioning(
        &own,
        existing.profile(),
        &new.target(),
        &NONCE,
        Vec::new(),
        Vec::new(),
        clock,
    );
    assert!(matches!(
        oversized.err(),
        Some(SendError::OwnRecordUnusable)
    ));
}

#[test]
fn the_provisioning_session_accepts_no_second_seal() {
    let (clock, existing, new) = devices();
    let (mut sealed, _bound) = provision(&existing, &new, &NONCE, Vec::new(), &clock);
    let again = sealed
        .session
        .bind(existing.device_key(), &existing.verified_list)
        .err();
    assert!(
        matches!(again, Some(ProvisioningError::AlreadySealed)),
        "a sealed session binds nothing more: {again:?}"
    );
}

/// The network names of the grants a provisioning carries, in payload order.
fn carried_networks(bound: &BoundProvisioning) -> Vec<Vec<u8>> {
    parse_bound(bound)
        .expect("strict reader")
        .grants()
        .iter()
        .map(|carried| carried.grant().network_id().as_bytes().to_vec())
        .collect()
}

/// ADR 0025 section 2.8.2 ("Only the networks of the `IdentityDoc`"):
/// the new device refuses a grant for a network its frame's `IdentityDoc` does
/// not list (N2), and the store keeps grants of networks the account left, so
/// the plan drops them, the existing device's own ones and the others, and
/// `total_grant_count` counts only what remains.
#[test]
fn the_plan_carries_only_grants_for_networks_of_the_identity_doc() {
    let (clock, existing, new) = devices();
    let grants = vec![
        own_grant(&existing, b"public".to_vec()),
        own_grant(&existing, b"left-network".to_vec()),
        grant(1, b"public"),
        grant(2, b"left-network"),
    ];

    let (sealed, bound) = provision(&existing, &new, &NONCE, grants, &clock);

    assert_eq!(
        carried_networks(&bound),
        vec![b"public".to_vec(), b"public".to_vec()]
    );
    assert_eq!(sealed.total, 2);
    assert_eq!(sealed.in_message, 2);
    assert!(sealed.overflow.is_empty());
}

/// Stale own grants of networks the account left must not
/// keep blocking a linking. 64 listed networks with an own grant each, plus an
/// own grant of a left network: 65 own grants in the store, 64 in the plan.
#[test]
fn stale_own_grants_of_left_networks_do_not_count_against_the_sixty_four_own_grants() {
    let clock = manual_clock();
    let listed: Vec<Vec<u8>> = (0..64_u32).map(long_network).collect();
    let existing = Existing::listing_networks(SEED, &listed, clock.as_ref());
    let new = NewDevice::new(clock.as_ref(), 0);
    let mut grants: Vec<CarriedGrant> = listed
        .iter()
        .map(|network| own_grant(&existing, network.clone()))
        .collect();
    grants.push(own_grant(&existing, long_network(1_000)));
    assert_eq!(grants.len(), 65);

    let (sealed, bound) = provision(&existing, &new, &NONCE, grants, &clock);

    assert_eq!(sealed.total, 64);
    assert_eq!(carried_networks(&bound), listed);
}

/// The product seals only a record that is its own account's: a foreign
/// `IdentityDoc` gives no listing to filter by.
#[test]
fn an_identity_doc_of_another_account_is_refused_before_anything_is_sealed() {
    let (clock, existing, new) = devices();
    let stranger = Existing::with_seed(pigeon_crypto::mothers::provisioning_b(), clock.as_ref());
    let mut own = existing.own();
    own.identity_doc = &stranger.identity_doc;
    let refused = seal_provisioning(
        &own,
        existing.profile(),
        &new.target(),
        &NONCE,
        Vec::new(),
        Vec::new(),
        clock,
    );
    assert!(matches!(refused.err(), Some(SendError::OwnRecordUnusable)));
}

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

/// ADR 0025 section 2.8.2, "Room": the own grants first, then the accepted
/// correspondents, then the received grants. A correspondent that does not
/// arrive heals only by a new acceptance, a grant that does not arrive heals
/// when the correspondent writes, so the set takes the room before the grants
/// that are not the device's own.
#[test]
fn the_carried_set_is_planned_after_the_own_grants_and_before_the_received_grants() {
    let listed = full_account_networks();
    let (clock, existing, new) = devices_listing(&listed);
    let grants_of = |existing: &Existing| -> Vec<CarriedGrant> {
        let mut grants = early_grants(700, &listed);
        grants.push(own_grant(existing, listed[0].clone()));
        grants.push(own_grant(existing, listed[1].clone()));
        grants
    };
    let set = ascending_accounts(2_000);

    let (without, _) = provision(&existing, &new, &NONCE, grants_of(&existing), &clock);
    let (with, bound) = provision_with_correspondents(
        &existing,
        &new,
        &NONCE,
        grants_of(&existing),
        set.clone(),
        &clock,
    );

    // The whole set is in, so it took its room before the received grants,
    // which therefore overflow more than without it.
    assert_eq!(with.correspondents_in_message, 2_000);
    assert_eq!(with.correspondents_left_out, 0);
    assert!(with.in_message < without.in_message);
    let parsed = parse_bound(&bound).expect("strict reader");
    assert_eq!(parsed.correspondents(), set.as_slice());
    // The own grants are in whatever the set takes.
    let own_sender = existing.profile().own_grant_sender().expect("derived");
    let own_in_message = parsed
        .grants()
        .iter()
        .filter(|carried| GrantSender::from_carried(carried.sender()) == own_sender)
        .count();
    assert_eq!(own_in_message, 2);
    assert_eq!(parsed.total_grant_count(), 702);
}

#[test]
fn a_set_larger_than_the_room_carries_its_longest_ascending_prefix_and_reports_the_rest() {
    let (clock, existing, new) = devices();
    let candidates = MAX_CARRIED_CORRESPONDENTS + 5;
    let set = ascending_accounts(candidates);

    let (sealed, bound) =
        provision_with_correspondents(&existing, &new, &NONCE, Vec::new(), set.clone(), &clock);

    let carried = sealed.correspondents_in_message;
    assert!(
        carried < MAX_CARRIED_CORRESPONDENTS,
        "the two records take room"
    );
    assert_eq!(sealed.correspondents_left_out, candidates - carried);
    let parsed = parse_bound(&bound).expect("strict reader");
    assert_eq!(parsed.correspondents(), &set[..carried]);
    // Longest prefix: the frame is full to within one more account.
    let frame_bytes = bound.frame().len();
    assert!(frame_bytes <= MAX_PROVISIONING_FRAME_BYTES);
    assert!(frame_bytes + ACCOUNT_ID_LEN > MAX_PROVISIONING_FRAME_BYTES);
}

#[test]
fn the_account_of_the_existing_device_is_not_sealed_into_its_own_set() {
    let (clock, existing, new) = devices();
    let own = *existing
        .profile()
        .own_grant_sender()
        .expect("derived")
        .account_id();

    let (sealed, bound) =
        provision_with_correspondents(&existing, &new, &NONCE, Vec::new(), vec![own], &clock);

    assert_eq!(sealed.correspondents_in_message, 0);
    assert_eq!(sealed.correspondents_left_out, 1);
    assert_eq!(
        parse_bound(&bound).expect("strict reader").correspondents(),
        &[] as &[[u8; 32]]
    );
}
