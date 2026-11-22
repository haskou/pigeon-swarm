// SPDX-License-Identifier: AGPL-3.0-only
//! The target refusal of the profile lock reaches an SDK caller typed (card
//! PS-1469, holder note SL-HOLD-M15-UNIX): `LockError::TargetRefused` becomes
//! [`ProfileError::TargetRefused`], never a store I/O error or `AlreadyOpen`.

use pigeon_platform::profile_lock::LockError;
use pigeon_platform::target_gate::TargetRefused;

use super::{ProfileError, lock_error};

#[test]
fn a_lock_refused_for_the_target_is_the_profile_refusal() {
    let mapped = lock_error(LockError::TargetRefused(TargetRefused));

    assert!(
        matches!(mapped, ProfileError::TargetRefused(TargetRefused)),
        "{mapped:?}"
    );
}
