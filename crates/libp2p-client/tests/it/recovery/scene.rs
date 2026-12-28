// SPDX-License-Identifier: AGPL-3.0-only
//! The starting scene of the recovery tests: a real node, the first device of an
//! account published at it, and an empty folder for the profile a recovery
//! makes.

use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{DeviceIdentity, PublishRequest, new_device_draft::ProfileEnvironment};

use super::{NETWORK, PASSWORD, PREKEYS, support};
use support::displayed_seed::{SeedTexts, confirm_new_identity};
use support::node_process::NodeProcess;

/// The name of the profile of the first device in its folder.
pub(super) const FIRST_PROFILE_FILE: &str = "first.db";

/// The account's first device, created and published the way F01 does.
pub(super) struct FirstDevice {
    /// The seed as the account's records are signed under it: 64 characters.
    pub(super) seed: String,
    /// The seed as the user saw it on creation: 80 characters with check letters.
    pub(super) checked_seed: String,
    pub(super) identity: DeviceIdentity,
    pub(super) directory: tempfile::TempDir,
}

pub(super) async fn first_device(address: &str) -> FirstDevice {
    first_device_in(address, support::test_cost_environment()).await
}

/// As `first_device`, with its profile in `environment`: the race of
/// `resume::race::two_activations_on_one_path_leave_one_profile_and_the_loser_removes_nothing`
/// keeps every profile at the product cost.
pub(super) async fn first_device_in(address: &str, environment: ProfileEnvironment) -> FirstDevice {
    let (confirmed, SeedTexts { checked, canonical }) = confirm_new_identity();
    let directory = tempfile::tempdir().unwrap();
    let mut identity = {
        confirmed
            .open_profile_in(
                &directory.path().join(FIRST_PROFILE_FILE),
                PASSWORD.as_bytes(),
                &environment,
            )
            .unwrap()
    };
    identity
        .publish(
            &crate::support::connector(),
            &PublishRequest {
                node_address: address.to_owned(),
                networks: vec![NETWORK.to_vec()],
                one_time_prekeys: PREKEYS,
            },
            &SystemClock,
        )
        .await
        .unwrap();
    FirstDevice {
        seed: canonical,
        checked_seed: checked,
        identity,
        directory,
    }
}

/// A node that takes new identities, the first device of one account published
/// at it, and the empty folder that a recovery of the account writes into.
///
/// The node serves the busy request rate of [`NodeProcess::busy_identities`]:
/// at the test cost a recovery and its checks send their requests faster than
/// the default bucket refills (the `restored_beyond_window` tests met
/// unanswered requests at the default), and no test of this module is about
/// the limiter, which has its own tests in `pigeon-node`.
///
/// The fields drop in the order they are declared: the folder and the device
/// go before the node, as the locals of a test did.
pub(super) struct RecoveryScene {
    /// The folder that holds the profile a recovery makes.
    pub(super) directory: tempfile::TempDir,
    /// The account's first device, published at the node.
    pub(super) first: FirstDevice,
    /// The address of the node.
    pub(super) address: String,
    _node: NodeProcess,
}

impl RecoveryScene {
    /// Starts the node and publishes the first device at it.
    pub(super) async fn start() -> Self {
        let (node, address) = NodeProcess::busy_identities();
        let first = first_device(&address).await;
        Self {
            directory: tempfile::tempdir().unwrap(),
            first,
            address,
            _node: node,
        }
    }
}
