// SPDX-License-Identifier: AGPL-3.0-only
//! A process whose cryptographic self-test fails (ADR 0001 section 2.15) makes
//! no draft, so it links no device and activates no profile. The fault is
//! planted from outside (`pigeon_test_support::argon2_fault`).

use pigeon_test_support::{argon2_fault, child_test::run_child_test};

use super::{drafter, seed};
use crate::linking::{DeviceDrafter as _, DraftError, ProvisionedSeed};

/// Set on the child only.
const CHILD: &str = "PIGEON_SDK_SELF_TEST_DRAFT";
const CHILD_TEST: &str = "new_device_draft::tests::self_test::child_makes_a_draft";

/// Runs only inside the child started by the tests below.
#[test]
fn child_makes_a_draft() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let outcome = match drafter().draft(&ProvisionedSeed::new(&seed())) {
        Ok(_) => "a draft",
        Err(DraftError) => "DraftError",
    };
    println!("DRAFT {outcome}");
}

#[test]
fn a_failed_self_test_refuses_the_draft_of_a_new_device() {
    let plant = tempfile::tempdir().unwrap();
    let Some(library) = argon2_fault::build(plant.path()) else {
        return;
    };

    let output = run_child_test(
        CHILD_TEST,
        &[(CHILD, "1".as_ref()), ("LD_PRELOAD", library.as_os_str())],
        &[],
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("DRAFT DraftError\n"), "{stdout}");
}

/// The control of the test above: the same child without the planted fault.
#[test]
fn without_the_fault_the_same_child_makes_a_draft() {
    let output = run_child_test(CHILD_TEST, &[(CHILD, "1")], &["LD_PRELOAD"]);

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("DRAFT a draft\n"), "{stdout}");
}
