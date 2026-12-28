// SPDX-License-Identifier: AGPL-3.0-only
//! What one run of the rotation touches (spec section 4.5.7; rows W5, W8 and
//! W10 of section 3.2.1; ADR 0021 sections 2.5 and 2.13):
//!
//! - one run is for one network, the one whose nodes it is given: the round of
//!   the mailbox in another network stays due, makes no key and registers
//!   nothing at those nodes;
//! - a correspondent whose `IdentityDoc` does not list the network is asked
//!   nothing and gets no message;
//! - a correspondent whose stored records can no longer be read is passed over,
//!   and the other correspondents still get their messages.

use pigeon_core::{outbox::MessageId, registration::FIRST_VERSION};
use pigeon_crypto::{
    device::DeviceId,
    identity_records::{RecordSigner, device_list::DeviceSet},
    mothers,
};
use pigeon_store::error::{ContactError, StoreError};

use super::{
    AFTER_EVERY_DEADLINE, SEED_B, SEED_C, outcomes,
    scene::{Correspondent, Scene, two_node_roles},
};
use crate::{
    error::{SdkError, StoreCause},
    identifiers::NetworkId as SdkNetworkId,
    messenger::{RoundOutcome, RoundReport},
    profile::{devices::own_observation::tests::new_key, test_mailboxes::add_own_mailbox},
    test_network::network,
    test_support::signing,
};

/// The network of the second own mailbox of these tests.
const SECOND: &[u8] = b"second";

/// A device with its mailbox in `public` and one in `second`, both due after the revocation of a
/// sibling, and one accepted correspondent whose `IdentityDoc` lists `public` only.
fn two_networks_and_a_correspondent() -> Scene {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    add_own_mailbox(&scene.profile, SECOND);
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    assert_eq!(scene.rotated_versions(), vec![None, None], "one each");
    scene
}

#[tokio::test]
async fn a_run_over_the_nodes_of_one_network_leaves_the_round_of_another_network_due_and_registers_nothing_for_it()
 {
    let scene = two_networks_and_a_correspondent();
    let public_mailbox = scene.mailbox().mailbox_id();

    let run = scene.run().await;

    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    let rounds = run.unwrap();
    let networks: Vec<&SdkNetworkId> = rounds.rounds().iter().map(RoundReport::network).collect();
    let public = SdkNetworkId::from_proto(network(b"public"));
    assert_eq!(networks, vec![&public], "the network of the run only");
    assert_eq!(
        scene.mesh.registered_mailboxes(),
        vec![public_mailbox],
        "the mailbox of the other network is never shown to these nodes"
    );
    assert_eq!(
        scene.rotated_versions(),
        vec![None],
        "the round of the other network stays due, with no new key"
    );
    assert_eq!(scene.told(), vec![(scene.correspondents[0].bytes(), 1)]);
}

#[tokio::test]
async fn a_correspondent_whose_identity_doc_does_not_list_the_network_is_asked_nothing_and_gets_no_message()
 {
    let scene = two_networks_and_a_correspondent();
    let contact = scene.correspondents[0].bytes();
    let second = SdkNetworkId::from_proto(network(SECOND));

    let run = scene
        .messenger()
        .run_due_rotations(&second, &two_node_roles())
        .await;

    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    assert_eq!(scene.mesh.asks_about(contact), 0, "nothing is asked for");
    assert_eq!(scene.told(), Vec::new(), "no message");
    // The control: the run in a network its document lists asks about it.
    let listed = scene.run().await;
    assert_eq!(outcomes(&listed), vec![RoundOutcome::Completed]);
    assert!(scene.mesh.asks_about(contact) > 0);
}

/// The first contact is still listed and its record no longer verifies; the record of the third
/// does not decode; the list of the fourth decodes and names its account, and only its load in the
/// run finds that it does not verify.
#[tokio::test]
async fn a_correspondent_whose_stored_records_cannot_be_read_is_passed_over_and_the_round_completes()
 {
    let seeds = [
        SEED_B,
        SEED_C,
        mothers::provisioning_d(),
        mothers::provisioning_e(),
    ];
    let mut scene = Scene::new(b"public", &seeds.map(|seed| (seed, 1)));
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    let [unverifiable, sound, undecodable, broken] =
        [0, 1, 2, 3].map(|index| &scene.correspondents[index]);
    let profile = &scene.profile;
    profile.break_contact_list_signature_for_tests(&unverifiable.id());
    profile.damage_correspondent_record_for_tests(&undecodable.id());
    profile.break_stored_list_signature_for_tests(&broken.id());

    let run = scene.run().await;

    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    assert_eq!(scene.told(), vec![(sound.bytes(), 1)]);
    for passed_over in [unverifiable, undecodable, broken] {
        assert_eq!(scene.mesh.asks_about(passed_over.bytes()), 0);
    }
    assert_eq!(scene.due_rounds(), Vec::new(), "the round is gone");
}

/// The contact `scene` holds of `correspondent` holds one revoked key, and that key is not
/// canonical: the one fault of the record.
fn give_a_bad_revoked_key(scene: &Scene, correspondent: &Correspondent) {
    let sibling = new_key();
    let mut devices = DeviceSet::new();
    devices
        .add(DeviceId::new(1).unwrap(), correspondent.key(1))
        .unwrap();
    devices.add(DeviceId::new(2).unwrap(), sibling).unwrap();
    devices.revoke(&sibling).unwrap();
    let identity = correspondent.account.identity().unwrap();
    let identity_pq = correspondent.account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let list = signing::device_list(&signer, FIRST_VERSION + 1, &devices).unwrap();
    let profile = &scene.profile;
    profile
        .accept_contact_crypto(&correspondent.id(), &correspondent.identity_doc, &list)
        .unwrap();
    profile.make_revoked_key_bad_for_tests(&correspondent.id(), &sibling);
}

#[tokio::test]
async fn a_bad_key_contact_holds_no_rotation_no_linking_and_no_settle() {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1), (SEED_C, 1)]);
    let owed = MessageId::from_bytes([7; 16]);
    for correspondent in &scene.correspondents {
        scene.profile.plant_owed_id_for_a_test(
            &correspondent.id(),
            &owed,
            DeviceId::new(1).unwrap(),
        );
    }
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    let (bad, sound) = (&scene.correspondents[0], &scene.correspondents[1]);
    give_a_bad_revoked_key(&scene, bad);
    let profile = &scene.profile;
    assert_eq!(
        profile.contact_crypto(&bad.id()).err(),
        Some(SdkError::Store(StoreCause(StoreError::Contact(
            ContactError::ContactMalformed
        ))))
    );

    // The settle: the sound account is listed, the entry of the other stays.
    assert_eq!(profile.owed_acks(None).len(), 1);
    assert!(profile.holds_seen_id_for_a_test(&bad.id(), &owed));

    // The linking carries accounts, and the record still names its own.
    let carried = profile.carried_correspondents().unwrap();
    let mut both = vec![bad.bytes(), sound.bytes()];
    both.sort_unstable();
    assert_eq!((carried.accounts, carried.skipped), (both, 0));

    // The rotation: the round completes, and its message goes to the sound account alone.
    let run = scene.run().await;
    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    assert_eq!(scene.told(), vec![(sound.bytes(), 1)]);
    assert_eq!(scene.due_rounds(), Vec::new(), "the round is gone");
}
