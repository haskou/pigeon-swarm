// SPDX-License-Identifier: AGPL-3.0-only
//! The target refusal at the start of `pigeon-node` (card PS-1469 criterion 3,
//! holder note SL-HOLD-M15-UNIX): the hardening refusal reaches `main` as a
//! [`StartupError`] that prints the one line of the target refusal, which
//! `main` writes after `pigeon-node: ` before it returns `ExitCode::FAILURE`.

use pigeon_platform::HardenError;
use pigeon_platform::target_gate::TargetRefused;

use super::StartupError;

#[test]
fn the_start_refusal_of_a_refused_target_prints_the_line_of_the_target_refusal() {
    let refused = StartupError::from(HardenError::TargetRefused(TargetRefused));

    assert_eq!(refused.to_string(), TargetRefused.to_string());
}
