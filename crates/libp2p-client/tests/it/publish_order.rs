// SPDX-License-Identifier: AGPL-3.0-only
//! The first publication against the real `pigeon-node` binary at its default handshake timeout
//! (5 s): the records are signed before the connection opens, so a build that outlasts the
//! timeout does not cost the connection.
//!
//! The slowness is a clock that stalls the first time the signer asks for the time, which is
//! inside the build of the first records. A publication that connects first holds an idle
//! connection through the stall, and the node drops it.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, SystemTime},
};

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::{Clock, SystemClock};
use pigeon_sdk::PublishRequest;

use crate::support::{self, displayed_seed::confirm_new_identity, node_process::NodeProcess};

const PASSWORD: &[u8] = b"publish order password";

/// Longer than the 5 s handshake timeout that `pigeon-node` runs with unless told otherwise.
const BUILD_STALL: Duration = Duration::from_secs(6);

/// The system clock, which stalls for [`BUILD_STALL`] on its first reading.
struct StallingClock {
    stalled: AtomicBool,
}

impl Clock for StallingClock {
    fn now(&self) -> SystemTime {
        if !self.stalled.swap(true, Ordering::SeqCst) {
            // `Clock::now` is sync, so the stall holds the thread as a key build does; a parked
            // thread wakes early now and then, hence the deadline.
            let deadline = SystemClock.now() + BUILD_STALL;
            while let Ok(left) = deadline.duration_since(SystemClock.now()) {
                std::thread::park_timeout(left);
            }
        }
        SystemClock.now()
    }
}

#[tokio::test]
async fn a_publication_whose_records_take_longer_than_the_handshake_timeout_still_reaches_the_node()
{
    let (_node, address) = NodeProcess::identities();
    let (confirmed, _) = confirm_new_identity();
    let directory = tempfile::tempdir().unwrap();
    let mut identity = confirmed
        .open_profile_in(
            &directory.path().join("profile.db"),
            PASSWORD,
            &support::test_cost_environment(),
        )
        .unwrap();
    let request = PublishRequest {
        node_address: address,
        networks: vec![b"public".to_vec()],
        one_time_prekeys: 3,
    };
    let clock = StallingClock {
        stalled: AtomicBool::new(false),
    };

    let published = identity
        .publish(&Libp2pConnector, &request, &clock)
        .await
        .unwrap();

    assert!(
        clock.stalled.load(Ordering::SeqCst),
        "the records were built slower than the handshake timeout"
    );
    assert_eq!(published.one_time_prekeys_stored, 3);
    assert_eq!(published.one_time_prekeys_rejected, 0);
}
