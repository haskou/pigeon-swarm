// SPDX-License-Identifier: AGPL-3.0-only
//! The seal of a message to a contact is refused for a removed device, whatever
//! the send checked before (ADR 0027 section 2.4).

use std::{cell::Cell, rc::Rc, sync::Arc};

use pigeon_core::payload::SizeClass;
use pigeon_crypto::device_bundle::VerifiedDeviceBundle;

use super::*;
use crate::{
    profile::{devices::own_observation::tests::Scene as Own, sessions::device_send::test_hook},
    test_network::network,
};

/// The seal of a text to a contact, called with no refusal of the send before
/// it, and how often the hook between the seal and the commit ran.
fn seal_to_contact(own: &Own) -> (Option<SdkError>, usize) {
    let contact = Account::for_device(
        pigeon_crypto::mothers::seed_b().unwrap(),
        DeviceId::new(1).unwrap(),
        RegistrationId::generate(),
    );
    let first = signing::first_records(
        &contact,
        &DeviceAuthKey::generate_for_tests().unwrap(),
        network_ids(&[b"public".to_vec()]).unwrap(),
        &TestClock,
    )
    .unwrap();
    let basis = own
        .profile
        .accept_answers_into_basis(
            Source::Served,
            &contact.account_id().unwrap(),
            &[(&first.identity_doc, &first.device_list)],
        )
        .unwrap();
    let holder = basis
        .contact
        .device_list_crypto()
        .active_device(contact.device_id())
        .unwrap();
    let bundle =
        VerifiedDeviceBundle::verify(&first.device_bundle, contact.keys().unwrap(), &holder)
            .unwrap();
    let mut conversation = OutboundConversation::start_to_device(
        &own.profile.stored_account().unwrap(),
        &holder,
        &bundle,
        None,
        Arc::new(TestClock),
    )
    .unwrap();
    let records = own.profile.sibling_records().unwrap();
    let seals = Rc::new(Cell::new(0_usize));
    let _hook = test_hook::set({
        let seals = Rc::clone(&seals);
        move || seals.set(seals.get() + 1)
    });

    let refused = own
        .profile
        .seal_and_commit(
            &mut conversation,
            &SendContent::text(
                b"text",
                pigeon_core::outbox::MessageId::from_bytes([0x4D; 16]),
                1_700_000_000_000,
                &network(b"public"),
                SizeClass::MailboxPut,
            ),
            &records,
            DeviceAndBasis {
                basis: &basis,
                device: &holder,
            },
            None,
            None,
        )
        .err();

    (refused, seals.get())
}

/// The refusal is at the seal, before the signature: the hook between the seal
/// and the commit does not run. A listed device seals once.
#[test]
fn device_seal_signs_nothing_for_a_removed_device() {
    let listed = Own::new();
    listed.baseline();
    assert_eq!(seal_to_contact(&listed), (None, 1));
    let removed = Own::new();
    removed.remove_this_device();

    assert_eq!(
        seal_to_contact(&removed),
        (Some(SdkError::OwnDeviceRemoved), 0)
    );
}
