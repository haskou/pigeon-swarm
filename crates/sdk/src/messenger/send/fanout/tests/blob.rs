// SPDX-License-Identifier: AGPL-3.0-only
//! What the correspondent device reads in the message of the fan-out, on two
//! real profiles with no node and no fake crypto (spec section 4.5.5, "New
//! device"; ADR 0021 section 2.5).
//!
//! The message starts a session, so the correspondent device opens it on an
//! empty record: the core inbox hands out the grant of the new device's own
//! mailbox with the provenance `0x01` (`BoundNotConfirmed`), and the receive
//! gate of the profile drops a grant on that provenance, so **today the grant is
//! not stored**. That is pinned here on purpose: the receive-side confirmation
//! that keeps such a grant (the card of the receive gate) must flip the last
//! assertion of the first test, so the change shows in its diff. A scripted
//! receiver that applied that rule would emulate a rule nobody has written.

use pigeon_crypto::session::provenance::SessionProvenance;

use super::{SEED_B, Scene, opens_as_control, run, scene::clock};
use crate::mailbox_vault::MailboxVault as _;

#[tokio::test]
async fn the_correspondent_reads_the_grant_of_the_new_device_and_the_receive_gate_stores_nothing() {
    let scene = Scene::new(&[(SEED_B, 1)]);
    run(&scene).await;
    let correspondent = &scene.correspondents[0];
    let blob = scene.mesh.stored_in(correspondent.mailbox(1)).remove(0);
    let own_mailbox = scene.profile.load(&scene.network).unwrap().unwrap();

    // What the core inbox reads, on a copy of the sessions table.
    let mut outcome =
        correspondent
            .profile
            .open_first_message_on_a_copy(&correspondent.account, &blob, &clock());
    assert!(outcome.is_control(), "a grant-only message has no text");
    assert_eq!(outcome.provenance(), SessionProvenance::BoundNotConfirmed);
    let grant = outcome
        .take_write_grant()
        .expect("the message carries a grant");
    assert_eq!(grant.network_id(), &scene.network);
    assert_eq!(grant.mailbox_id(), &own_mailbox.mailbox_id());
    assert_eq!(
        grant.registration_version(),
        own_mailbox.registration_version()
    );

    // The real receive path of the same blob.
    assert!(opens_as_control(correspondent, &blob).await);
    let own_account = scene.account.account_id().unwrap();
    let new_device = correspondent
        .profile
        .contact(&own_account)
        .unwrap()
        .expect("the first message made the new device's account a contact")
        .device_list()
        .active_device(scene.profile.device_id())
        .expect("the new device is listed");
    assert!(
        correspondent
            .profile
            .held_grant(&new_device, &scene.network)
            .unwrap()
            .is_none(),
        "PS-1307 flips this pin: the grant is kept once the receive-side list fetch confirms it"
    );
}
