// SPDX-License-Identifier: AGPL-3.0-only
//! A recovery against a node that serves an older `DeviceList` than the account
//! has (ADR 0014 section 2.9 row 2; ADR 0011 section 2.6, merge list, points 2
//! and 4). The recovery takes the lowest free device id of the
//! list **the node serves**, which a stale node serves without the device that a
//! newer list added: the id can be taken in the current list. The publication
//! then meets `STALE`, `CONFLICT` or `DeviceIdTaken` at a current node (the
//! recovered device cannot be listed until a current node is reached), and a
//! contact that holds the newer list refuses what was signed over the stale one
//! (`profile/sessions/first_message/tests/sessions/first_send_after_open.rs`).

use super::*;
use crate::identifiers::DeviceId as SdkDeviceId;

#[tokio::test]
async fn a_recovery_from_a_stale_node_takes_the_free_id_of_the_list_it_serves() {
    // The account's current list (version 5) holds devices 1 and 2. A stale node
    // still serves version 2, which holds device 1 only.
    let (stale_doc, stale_list) = records(SEED, 2, &[1]);
    let stale_node = OneNode::answering(vec![record(stale_doc), record(stale_list)]);
    let (current_doc, current_list) = records(SEED, 5, &[1, 2]);
    let current_node = OneNode::answering(vec![record(current_doc), record(current_list)]);

    let from_the_stale_node = begin(&stale_node, SEED).await.unwrap();
    let from_the_current_node = begin(&current_node, SEED).await.unwrap();

    assert_eq!(from_the_stale_node.list_version(), 2);
    assert_eq!(
        from_the_stale_node.device_id().unwrap(),
        SdkDeviceId::from_crypto(id(2)),
        "the id the stale list leaves free is taken in the current list"
    );
    assert_eq!(from_the_current_node.list_version(), 5);
    assert_eq!(
        from_the_current_node.device_id().unwrap(),
        SdkDeviceId::from_crypto(id(3)),
        "control: a current node leaves the next id"
    );
}
