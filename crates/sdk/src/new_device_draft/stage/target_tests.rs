// SPDX-License-Identifier: AGPL-3.0-only
//! The target refusal of the profile lock reaches the activation of a new
//! device typed (card PS-1469, holder note SL-HOLD-M15-UNIX):
//! `LockError::TargetRefused` becomes [`ActivationError::TargetRefused`],
//! never `AlreadyExists` or a failed step.

use pigeon_platform::profile_lock::LockError;
use pigeon_platform::target_gate::TargetRefused;

use super::lock_failure;
use crate::new_device_draft::ActivationError;

#[test]
fn a_lock_refused_for_the_target_is_the_activation_refusal() {
    let mapped = lock_failure(LockError::TargetRefused(TargetRefused));

    assert!(
        matches!(mapped, ActivationError::TargetRefused(TargetRefused)),
        "{mapped:?}"
    );
}
