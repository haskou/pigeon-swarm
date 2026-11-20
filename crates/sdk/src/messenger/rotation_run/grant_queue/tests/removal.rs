// SPDX-License-Identifier: AGPL-3.0-only
//! A removal that the sibling step of a round learns stops the run (rows W11
//! and D16 of spec section 3.2.1; spec section 4.5.7, "The account's own
//! remaining devices"): the step fetches the own `DeviceList` before it seals
//! for the siblings, and when the list a node serves revokes this device's own
//! key, the run ends with the removal instead of a completed round, and nothing
//! after it makes another key or registers anything.

use super::people::{PUBLIC, Rotating, TakingQueue};
use crate::error::SdkError;

#[tokio::test]
async fn a_removal_the_sibling_step_learns_stops_the_run_instead_of_completing_its_round() {
    let mut rotating = Rotating::new();
    rotating.revoke_a_sibling();
    rotating.pass_every_deadline();
    // The nodes serve an own list that revokes this device: only the own-list
    // fetch of the sibling step reads it, after version 2 was registered.
    rotating.nodes.serve_records(
        *rotating.account_id().as_bytes(),
        rotating.scene.identity_doc(),
        rotating.list_revoking_this_device(),
    );

    let report = rotating.run_into(&TakingQueue::default()).await;

    assert!(
        matches!(report, Err(SdkError::OwnDeviceRemoved)),
        "the removal stops the run"
    );
    // A removed device has no due round to read (`due_rotation_rounds` is
    // empty once the own key is revoked), so the stop shows in the report and
    // in what the nodes and the mailbox hold.
    assert_eq!(
        rotating.mailbox(PUBLIC).registration_version(),
        2,
        "no key after the removal"
    );
    assert_eq!(
        rotating.nodes.registrations_sent(),
        vec![2],
        "no further registration"
    );
}
