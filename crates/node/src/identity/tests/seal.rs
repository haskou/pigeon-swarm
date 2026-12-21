// SPDX-License-Identifier: AGPL-3.0-only
//! A new key file that cannot be sealed because the clock reads before 1970: the error names the
//! file, and nothing is left in the data directory.
//!
//! The seal reads the clock once for the whole process, at its first draw of a hedged value, so
//! each test needs a process of its own (nextest runs every test in one) and a node secret that
//! was sealed by another process: `NODE_SECRET_HEX` is the file that a first start of the public
//! instance made under the operator key `operator_key(1)`.

use std::time::{Duration, UNIX_EPOCH};

use pigeon_platform::clock::ManualClock;

use super::*;

/// `node-secret.public.v1` of the public instance under `operator_key(1)`, in hex.
const NODE_SECRET_HEX: &str = "0102007c6eca3bf5fec2c6d78ceb4e65aa1d06f105af899ebedaece7c111387d44cfe858f5cfa19290312a595dcb0d97fd7e033c5110fe4d48f9b101652452";

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// A clock one second before the epoch.
fn before_the_epoch() -> ManualClock {
    ManualClock::at(UNIX_EPOCH - Duration::from_secs(1))
}

impl Place {
    /// Opens (and makes what is missing of) the public identity under `operator_key(1)`
    /// with `clock`.
    fn open_with(&mut self, clock: &dyn Clock) -> Result<NodeKeypair, IdentityError> {
        let directory = self.data();
        open_identity(
            &mut KeyFiles {
                charter: &NodeCharter::mint(),
                operator_key: &operator_key(1),
                lock: &mut self.lock,
                directory: &directory,
                clock,
            },
            &NodeInstance::Public,
        )
        .map(|opened| opened.keypair)
    }
}

#[test]
fn a_clock_before_the_epoch_refuses_a_new_node_secret_and_leaves_no_file() {
    let mut place = Place::new();
    let (secret_file, identity_file) = files(&NodeInstance::Public);

    let error = place.open_with(&before_the_epoch()).err().unwrap();

    let IdentityError::Seal { path, source } = error else {
        panic!("the seal refuses: {error:?}");
    };
    assert_eq!(path, place.file(&secret_file));
    assert_eq!(source, NodeKeyFileError::ClockBeforeEpoch);
    assert!(!place.file(&secret_file).exists());
    assert!(!place.file(&identity_file).exists());
}

#[test]
fn a_clock_before_the_epoch_refuses_a_new_identity_seed_and_leaves_no_identity_file() {
    let mut place = Place::new();
    let (secret_file, identity_file) = files(&NodeInstance::Public);
    let name = NodeInstanceName::new(&NodeInstance::Public.locator()).unwrap();
    create_node_key_or_read(
        &mut place.lock,
        &NewNodeKey::NodeSecret(name),
        &unhex(NODE_SECRET_HEX),
    )
    .unwrap();

    let error = place.open_with(&before_the_epoch()).err().unwrap();

    let IdentityError::Seal { path, source } = error else {
        panic!("the seal refuses: {error:?}");
    };
    assert_eq!(path, place.file(&identity_file));
    assert_eq!(source, NodeKeyFileError::ClockBeforeEpoch);
    assert!(place.file(&secret_file).is_file(), "the node secret stays");
    assert!(!place.file(&identity_file).exists());
}
