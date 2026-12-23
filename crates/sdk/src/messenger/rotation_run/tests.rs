// SPDX-License-Identifier: AGPL-3.0-only
//! Acceptance tests of the own-device revoke rotation (spec section 4.5.7; state
//! table rows W3, W5, W8, W10, W11 and D16 of section 3.2.1), on
//! real profiles with real keys, real signed records, real bundles and real
//! libsignal sessions. Only the nodes and the queue are doubles (`mesh`,
//! `queue`). The clock is the wall clock of the profile, moved by hand.

mod at_open;
mod completion;
mod driver;
mod grants;
mod mesh;
mod node_move;
mod pacing;
mod queue;
mod registration;
mod removed;
mod scene;
mod siblings;
mod sizes;
mod telling;
mod timing;

use std::time::Duration;

use pigeon_crypto::mothers;

use crate::{
    error::SdkError,
    messenger::{RotationRunReport, RoundOutcome, RoundReport},
};
use queue::Run;

/// The seeds of the correspondents: the test mothers B and C.
const SEED_B: &[u8; 64] = mothers::provisioning_b();
const SEED_C: &[u8; 64] = mothers::provisioning_c();

/// A deadline is drawn between 1 h and 48 h after the revocation was learned
/// (spec section 4.5.7, Q12): this is before every possible deadline.
const BEFORE_EVERY_DEADLINE: Duration = Duration::from_secs(3_599);

/// And this is after every possible deadline.
const AFTER_EVERY_DEADLINE: Duration = Duration::from_hours(48);

/// A scene with one accepted correspondent, a revoked sibling and a round that
/// is due.
fn due_scene() -> scene::Scene {
    let mut scene = scene::Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    scene
}

/// How the rounds of a run ended; empty when the run failed or nothing was due.
fn outcomes(run: &Run) -> Vec<RoundOutcome> {
    outcomes_of(&run.report)
}

/// How the rounds of `report` ended; empty when the run failed or nothing was due.
fn outcomes_of(report: &Result<RotationRunReport, SdkError>) -> Vec<RoundOutcome> {
    report.as_ref().map_or_else(
        |_| Vec::new(),
        |report| report.rounds().iter().map(RoundReport::outcome).collect(),
    )
}

/// Whether a stored blob is of the 16 KiB bucket: a session-starting message
/// never goes below it (spec section 3.11.1), and the blob is a little shorter
/// than its bucket (`pigeon_core::padding`).
fn in_16_kib_bucket(blob: &[u8]) -> bool {
    (12 * 1024..=16 * 1024).contains(&blob.len())
}

/// Whether a stored blob is of the 64 KiB bucket.
fn in_64_kib_bucket(blob: &[u8]) -> bool {
    (16 * 1024 + 1..=64 * 1024).contains(&blob.len())
}
