// SPDX-License-Identifier: AGPL-3.0-only
//! The profile paths that hold the seed hedge the root key with it (ADR 0013
//! section 3.2, row 3): creating a profile, and creating one for a
//! recovery from the seed. `crate::hedge_probe` explains how a clock before
//! 1970 shows the hedge.

use super::*;
use crate::error::ProtectionCause;
use crate::hedge_probe::{PASSED_LINE, child_case, clock_before_1970, clock_in_2026, run_child};

const CHILD_TEST: &str = "profile::tests::root_key_hedge::child";

fn environment(wall_clock: pigeon_platform::clock::WallClock) -> Environment {
    Environment::for_open().with_wall_clock(wall_clock)
}

/// What the child does. Without a case it does nothing, so the plain run of the
/// test binary is not affected.
#[test]
fn child() {
    let Some(case) = child_case() else {
        return;
    };
    match case.as_str() {
        "creation-and-recovery-refuse-a-clock-before-1970" => {
            let directory = tempfile::tempdir().unwrap();
            let creation = Profile::open_in(
                &directory.path().join("created.db"),
                PASSWORD.as_bytes(),
                &seed(),
                &PlatformFiles,
                &environment(clock_before_1970()),
            );
            assert!(matches!(
                creation.err(),
                Some(ProfileError::Protection(ProtectionCause(
                    LocalProtectionError::Internal
                )))
            ));
            let recovery = Profile::open_in_as(
                &directory.path().join("recovered.db"),
                PASSWORD.as_bytes(),
                &seed(),
                OpenRequest {
                    device_id: Some(DeviceId::new(2).unwrap()),
                    mode: OpenMode::CreateNew,
                },
                &PlatformFiles,
                &environment(clock_before_1970()),
            );
            assert!(matches!(
                recovery.err(),
                Some(ProfileError::Protection(ProtectionCause(
                    LocalProtectionError::Internal
                )))
            ));
            assert!(file_names(directory.path()).is_empty(), "nothing written");
        }
        "creation-accepts-a-clock-in-2026" => {
            let directory = tempfile::tempdir().unwrap();
            Profile::open_in(
                &directory.path().join("created.db"),
                PASSWORD.as_bytes(),
                &seed(),
                &PlatformFiles,
                &environment(clock_in_2026()),
            )
            .unwrap();
        }
        other => panic!("unknown case {other}"),
    }
    println!("{PASSED_LINE}");
}

/// A clock before 1970 is refused only by the hedged derivation, so a creation
/// and a recovery that fail on it did call `create_password_only_with_seed`.
#[test]
fn creating_and_recovering_a_profile_hedge_the_root_key_with_the_seed() {
    run_child(
        CHILD_TEST,
        "creation-and-recovery-refuse-a-clock-before-1970",
    );
}

/// The control of the test above: the same creation succeeds with a normal
/// clock, so the refusal came from the clock reading and not from elsewhere.
#[test]
fn a_profile_is_created_when_the_hedge_clock_is_sound() {
    run_child(CHILD_TEST, "creation-accepts-a-clock-in-2026");
}
