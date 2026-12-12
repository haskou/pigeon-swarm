// SPDX-License-Identifier: AGPL-3.0-only
//! A new node key takes the process start time from the clock port (ADR 0013
//! rows 39 and 40): a clock before 1970 on the first value of the process
//! refuses the seal with its own error and consumes nothing. Each test runs in
//! its own process (`cargo nextest`), so the start time is read here first.

use std::time::{Duration, UNIX_EPOCH};

use pigeon_node_charter::NodeCharter;
use pigeon_platform::locked_memory::LockedBytes;

use super::{NodeInstance, NodeKeyFileError, OperatorKey, seal_new_node_secret};
use crate::clock::tests::FixedClock;

/// Before the epoch: [`NodeKeyFileError::ClockBeforeEpoch`]; one millisecond
/// after it, the same seal succeeds.
#[test]
fn a_clock_before_the_epoch_refuses_a_new_node_secret() {
    let charter = NodeCharter::mint();
    let mut block = LockedBytes::<32>::zeroed();
    block.bytes_mut().fill(0x40);
    let key = OperatorKey::from_file_block(&charter, block).expect("a non-zero key");
    let before = FixedClock(UNIX_EPOCH - Duration::from_millis(1));
    assert_eq!(
        seal_new_node_secret(&charter, &key, &NodeInstance::Public, &before).err(),
        Some(NodeKeyFileError::ClockBeforeEpoch)
    );
    let after = FixedClock(UNIX_EPOCH + Duration::from_millis(1));
    assert!(seal_new_node_secret(&charter, &key, &NodeInstance::Public, &after).is_ok());
}
