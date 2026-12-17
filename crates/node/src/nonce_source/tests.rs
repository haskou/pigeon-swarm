// SPDX-License-Identifier: AGPL-3.0-only
//! The hedged nonce source of the node (ADR 0013 row 12): fresh nonces from a
//! node hedge key, a typed error and an untouched buffer when the clock cannot
//! give the process start time, and the abort path that stays with the draw.
//!
//! The node secret of these tests is the sealed public node secret file of
//! `crates/crypto/tests/vectors/node_key_file.txt`, opened under its operator
//! key: opening reads no clock, so the failing clock below is the first read of
//! its process (each test runs in its own process under `cargo nextest`).

use std::{
    sync::atomic::{AtomicBool, AtomicU8, Ordering},
    time::{Duration, UNIX_EPOCH},
};

use pigeon_crypto::node_keys::{NodeInstance, NodeSecret, OperatorKey, open_node_secret};
use pigeon_platform::{clock::ManualClock, locked_memory::LockedBytes};

use super::*;

const VECTORS: &str = include_str!("../../../crypto/tests/vectors/node_key_file.txt");

/// The bytes of a row of the vector file.
fn vector(name: &str) -> Vec<u8> {
    let prefix = format!("{name} = ");
    let text = VECTORS
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .unwrap_or_else(|| panic!("no row {name}"));
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// The public node secret of the vector file, opened under its operator key.
pub(crate) fn node_secret() -> NodeSecret {
    let charter = NodeCharter::mint();
    let mut block = LockedBytes::<32>::zeroed();
    block.bytes_mut().copy_from_slice(&vector("operator-key"));
    let key = OperatorKey::from_file_block(&charter, block).unwrap();
    open_node_secret(
        &charter,
        &key,
        &NodeInstance::Public,
        &vector("node-secret-public"),
    )
    .unwrap()
}

/// A hedged source over [`node_secret`] and `clock`.
fn source_on(clock: Arc<dyn Clock>) -> SystemNonceSource {
    SystemNonceSource::new(&NodeCharter::mint(), &node_secret(), clock)
}

/// The nonce source the unit tests of the node use: the real hedged source
/// over [`node_secret`] and a clock that shows a time after 1970.
pub(crate) fn test_source() -> Arc<dyn NonceSource> {
    Arc::new(source_on(Arc::new(ManualClock::at_unix_secs(
        1_800_000_000,
    ))))
}

/// The double of the unit tests that need a source to fail: it can be switched
/// to failing, and otherwise hands out one repeated byte per draw, a new byte
/// each time.
pub(crate) struct SwitchableSource {
    failing: AtomicBool,
    next_byte: AtomicU8,
}

impl SwitchableSource {
    /// A source that fails from the start when `failing` is set; its first
    /// nonce is all ones.
    pub(crate) const fn new(failing: bool) -> Self {
        Self {
            failing: AtomicBool::new(failing),
            next_byte: AtomicU8::new(1),
        }
    }

    /// Makes every later draw fail (`true`) or succeed (`false`).
    pub(crate) fn set_failing(&self, failing: bool) {
        self.failing.store(failing, Ordering::SeqCst);
    }
}

impl NonceSource for SwitchableSource {
    fn fill(&self, bytes: &mut [u8; CHALLENGE_NONCE_BYTES]) -> Result<(), NonceSourceError> {
        if self.failing.load(Ordering::SeqCst) {
            return Err(NonceSourceError);
        }
        *bytes = [self.next_byte.fetch_add(1, Ordering::SeqCst); CHALLENGE_NONCE_BYTES];
        Ok(())
    }
}

#[test]
fn the_system_source_fills_the_buffer_with_different_bytes_each_time() {
    let source = source_on(Arc::new(ManualClock::at_unix_secs(1_800_000_000)));
    let mut first = [0_u8; CHALLENGE_NONCE_BYTES];
    let mut second = [0_u8; CHALLENGE_NONCE_BYTES];
    source.fill(&mut first).unwrap();
    source.fill(&mut second).unwrap();
    assert_ne!(first, [0; CHALLENGE_NONCE_BYTES]);
    assert_ne!(first, second);
}

/// ADR 0013 section 3.6 for row 12: a clock before 1970 on the first value of
/// the process is the typed error, no nonce is written and the buffer stays as
/// it was; a later fill under a good clock works, so the failure consumed
/// nothing and left no state behind.
#[test]
fn a_clock_before_the_epoch_is_an_error_and_leaves_the_buffer_as_it_was() {
    let clock = ManualClock::at(UNIX_EPOCH - Duration::from_secs(1));
    let source = source_on(Arc::new(clock.clone()));
    let mut buffer = [0xab_u8; CHALLENGE_NONCE_BYTES];
    assert_eq!(source.fill(&mut buffer), Err(NonceSourceError));
    assert_eq!(buffer, [0xab; CHALLENGE_NONCE_BYTES]);
    clock.advance(Duration::from_secs(1_800_000_001));
    source.fill(&mut buffer).unwrap();
    assert_ne!(buffer, [0xab; CHALLENGE_NONCE_BYTES]);
}

#[test]
fn the_error_of_a_source_names_no_byte() {
    assert_eq!(
        NonceSourceError.to_string(),
        "the challenge nonce source could not deliver a nonce"
    );
    assert_eq!(format!("{NonceSourceError:?}"), "NonceSourceError");
}
