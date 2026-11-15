// SPDX-License-Identifier: AGPL-3.0-only
//! The warning of `create-identity` when the node did not add some of the
//! one-time prekeys (card PS-1245, rows 63 to 65 of the gate mutant campaign of
//! PS-1159), against a real `pigeon-node`: the warning is logged when the node
//! rejected prekeys, with their count, and is not logged when it took them all.
//! The node's cap per device (`--max-one-time-prekeys-per-device`) makes it
//! reject.

use std::sync::{Arc, Mutex};

use tracing_subscriber::fmt::MakeWriter;

use super::super::publish_identity;
use super::*;
use crate::{
    args::CreateIdentityArgs,
    notice_support::{identity_node_with, new_identity},
};

/// A log writer that keeps what is written.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'w> MakeWriter<'w> for Capture {
    type Writer = Self;

    fn make_writer(&'w self) -> Self::Writer {
        self.clone()
    }
}

/// What `create-identity` logs at `warn` while it publishes `prekeys` one-time
/// prekeys to a node started with `node_flags`.
fn warnings_of_a_publication(node_flags: &[&str], prekeys: usize) -> String {
    let _lock = crate::profile::kdf_slots::exclusive_memory_lock();
    let (_node, address) = identity_node_with(node_flags);
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("new.db");
    let (identity, _seed) = new_identity(&profile);
    let creating = CreateIdentityArgs {
        profile: ProfileArgs {
            profile,
            password_file: None,
        },
        node: address,
        networks: vec![b"public".to_vec()],
        one_time_prekeys: prekeys,
        allow_non_terminal_seed_output: true,
        first_run: pigeon_sdk::profile::FirstRunChoice::FollowSelection,
    };
    let capture = Capture::default();

    // The warning is logged by the future that `block_on` polls on this thread.
    tracing::subscriber::with_default(
        crate::logging::subscriber(capture.clone(), Some("warn")),
        || run(publish_identity(&creating, &identity)).unwrap(),
    );

    let bytes = capture.0.lock().unwrap().clone();
    String::from_utf8(bytes).unwrap()
}

#[test]
fn prekeys_above_the_cap_of_the_node_are_warned_about_with_their_count() {
    let logged = warnings_of_a_publication(&["--max-one-time-prekeys-per-device", "2"], 5);

    assert!(
        logged.contains("the node did not add some one-time prekeys"),
        "{logged}"
    );
    assert!(logged.contains("rejected=3"), "{logged}");
}

#[test]
fn prekeys_that_the_node_took_all_are_not_warned_about() {
    let logged = warnings_of_a_publication(&["--max-one-time-prekeys-per-device", "5"], 5);

    assert!(!logged.contains("one-time prekeys"), "{logged}");
    assert!(!logged.contains("rejected"), "{logged}");
}
