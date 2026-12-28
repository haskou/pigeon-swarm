// SPDX-License-Identifier: AGPL-3.0-only
//! The first registration of a mailbox at a node, on the real wire: a node that takes no new
//! mailbox (the default of `pigeon-node`) answers `REGISTRATION_CLOSED` on the authenticated
//! connection, and the join reports that as its own state; the same device joins a node started
//! with `--mailbox-admission open`. The state shows only after the attempt: the node has no
//! answer for it before (ADR 0021 section 2.3.1). The rule that maps the answer is tested where
//! it lives, in `registration::admission::tests` of `pigeon-sdk`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{Messenger, NodeRoles, error::SdkError};

use crate::support::{TestProfile, networks::network, node_process::NodeProcess};

/// The first registration of a new mailbox of a new profile at the node `address`.
async fn join(address: &str) -> Result<(), SdkError> {
    let profile = TestProfile::new();
    let roles = NodeRoles::choose(&[address.to_owned()]).unwrap();
    let messenger =
        Messenger::new(crate::support::connector(), &profile, Arc::new(SystemClock)).unwrap();
    messenger
        .publish_inbox(&network(), &roles)
        .await
        .map(|_| ())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_closed_by_default_is_a_closed_join_and_an_open_node_takes_the_mailbox() {
    let closed = NodeProcess::spawn_with(&[]);
    let open = NodeProcess::spawn();

    let refused = join(&closed.address()).await;
    let taken = join(&open.address()).await;

    assert_eq!(refused, Err(SdkError::RegistrationClosed));
    assert_eq!(taken, Ok(()));
}
