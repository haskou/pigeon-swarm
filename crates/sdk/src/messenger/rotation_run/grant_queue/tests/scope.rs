// SPDX-License-Identifier: AGPL-3.0-only
//! What one run of the rotation touches (spec section 4.5.7; rows W5, W8 and
//! W10 of section 3.2.1; ADR 0021 sections 2.5 and 2.13), on the harness of the
//! killer tests:
//!
//! - one run is for one network, the one whose nodes it is given: the round of
//!   the mailbox in another network stays due, makes no key and registers
//!   nothing at those nodes;
//! - the grant gate is asked on the held contact before the learning
//!   `DeviceList` fetch, so a correspondent whose `IdentityDoc` does not list
//!   the network is asked nothing and gets no message;
//! - a correspondent whose stored records can no longer be read is passed over
//!   and counted, and the other correspondents still get their messages.

use pigeon_crypto::{account::AccountId, mothers};

use super::people::{Correspondent, PUBLIC, Rotating, TakingQueue, outcomes};
use crate::identifiers::NetworkId as SdkNetworkId;
use crate::messenger::{RoundOutcome, RoundReport};
use crate::test_network::network;

/// The network of the second own mailbox of these tests.
const SECOND: &[u8] = b"second";

/// A device with its mailbox in `public` and one in `second`, both due after
/// the revocation of a sibling, and one accepted correspondent of one device
/// whose `IdentityDoc` lists `public` only.
fn two_networks_and_a_correspondent() -> (Rotating, Correspondent) {
    let mut rotating = Rotating::new();
    rotating.add_mailbox(SECOND);
    let correspondent = Correspondent::new(&rotating, mothers::provisioning_b(), 1);
    rotating.befriend(&correspondent);
    rotating.revoke_a_sibling();
    rotating.pass_every_deadline();
    assert_eq!(rotating.links(), vec![None, None], "a round per mailbox");
    (rotating, correspondent)
}

#[tokio::test]
async fn a_run_over_the_nodes_of_one_network_leaves_the_round_of_another_network_due_and_registers_nothing_for_it()
 {
    let (rotating, _correspondent) = two_networks_and_a_correspondent();
    let public_mailbox = rotating.mailbox(PUBLIC).mailbox_id();
    let queue = TakingQueue::default();

    let report = rotating.run_in_into(PUBLIC, &queue).await;

    assert_eq!(outcomes(&report), vec![RoundOutcome::Completed]);
    let networks: Vec<SdkNetworkId> = report
        .as_ref()
        .unwrap()
        .rounds()
        .iter()
        .map(|round| round.network().clone())
        .collect();
    assert_eq!(
        networks,
        vec![SdkNetworkId::from_proto(network(PUBLIC))],
        "the run's network only"
    );
    assert_eq!(
        rotating.nodes.registered_mailboxes(),
        vec![public_mailbox],
        "the mailbox of the other network is never shown to these nodes"
    );
    assert_eq!(
        rotating.mailbox(SECOND).registration_version(),
        1,
        "no new key in the other network"
    );
    assert_eq!(
        rotating.links(),
        vec![None],
        "the round of the other network stays due, unlinked"
    );
    assert_eq!(
        queue.taken().len(),
        1,
        "one message, of the mailbox in public"
    );
}

#[tokio::test]
async fn a_correspondent_whose_identity_doc_does_not_list_the_network_is_asked_nothing_and_gets_no_message()
 {
    let (rotating, correspondent) = two_networks_and_a_correspondent();
    let queue = TakingQueue::default();

    let report = rotating.run_in_into(SECOND, &queue).await;

    assert_eq!(outcomes(&report), vec![RoundOutcome::Completed]);
    let asked = rotating.nodes.accounts_asked_about();
    assert!(
        !asked.contains(correspondent.id().as_bytes()),
        "no record and no bundle of the correspondent is asked for"
    );
    assert!(queue.taken().is_empty(), "no message");
    // The control: the run in a network its document lists asks about it.
    let listed = rotating.run_in(PUBLIC).await;
    assert_eq!(outcomes(&listed), vec![RoundOutcome::Completed]);
    assert!(
        rotating
            .nodes
            .accounts_asked_about()
            .contains(correspondent.id().as_bytes())
    );
}

#[tokio::test]
async fn a_correspondent_whose_stored_records_cannot_be_read_is_passed_over_and_counted_and_the_round_completes()
 {
    let mut rotating = Rotating::new();
    let unverifiable = Correspondent::new(&rotating, mothers::provisioning_b(), 1);
    let sound = Correspondent::new(&rotating, mothers::provisioning_c(), 1);
    let undecodable = Correspondent::new(&rotating, mothers::provisioning_d(), 1);
    for correspondent in [&unverifiable, &sound, &undecodable] {
        rotating.befriend(correspondent);
    }
    rotating.revoke_a_sibling();
    rotating.pass_every_deadline();
    let profile = &rotating.scene.profile;
    // A contact that is still listed but no longer verifies when it is loaded,
    // and a correspondent record the store cannot decode.
    profile.break_contact_list_signature_for_tests(&unverifiable.id());
    profile.damage_correspondent_record_for_tests(&undecodable.id());
    let queue = TakingQueue::default();

    let report = rotating.run_into(&queue).await;

    assert_eq!(outcomes(&report), vec![RoundOutcome::Completed]);
    let counted: Vec<usize> = report
        .as_ref()
        .unwrap()
        .rounds()
        .iter()
        .map(RoundReport::unreadable_contacts)
        .collect();
    assert_eq!(counted, vec![2], "each unreadable correspondent is counted");
    let recipients: Vec<AccountId> = queue.taken().iter().map(|taken| taken.peer).collect();
    assert_eq!(recipients, vec![sound.id()]);
    assert_eq!(rotating.links(), Vec::new(), "the round is gone");
}

#[tokio::test]
async fn a_correspondent_whose_stored_list_no_longer_verifies_is_passed_over_and_counted_by_the_round()
 {
    let mut rotating = Rotating::new();
    let broken = Correspondent::new(&rotating, mothers::provisioning_b(), 1);
    let sound = Correspondent::new(&rotating, mothers::provisioning_c(), 1);
    for correspondent in [&broken, &sound] {
        rotating.befriend(correspondent);
    }
    rotating.revoke_a_sibling();
    rotating.pass_every_deadline();
    // The record still decodes and names its account, so the listing of the grantees reads it
    // and only the load of the contact in the round finds that it does not verify.
    rotating
        .scene
        .profile
        .break_stored_list_signature_for_tests(&broken.id());
    let queue = TakingQueue::default();

    let report = rotating.run_into(&queue).await;

    assert_eq!(outcomes(&report), vec![RoundOutcome::Completed]);
    let counted: Vec<usize> = report
        .as_ref()
        .unwrap()
        .rounds()
        .iter()
        .map(RoundReport::unreadable_contacts)
        .collect();
    assert_eq!(
        counted,
        vec![1],
        "the correspondent that no longer verifies is counted"
    );
    let recipients: Vec<AccountId> = queue.taken().iter().map(|taken| taken.peer).collect();
    assert_eq!(recipients, vec![sound.id()]);
}
