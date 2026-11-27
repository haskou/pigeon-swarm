// SPDX-License-Identifier: AGPL-3.0-only
//! The package-subset wiring of the passes (card PS-1396): `subset-wiring-selftest.sh` runs the workspace and merge stages
//! against a fake cargo and a fake helper and judges the logged command lines, then plants sixteen bugs in copies of the library
//! (the parity result ignored, a stage or row not gated by the selection, a scope dropped, the clean not narrowed, an
//! unknown package not refused, the real check without the arguments of its unit graph) and requires each to turn a scenario red for its own reason. This test runs that script, so
//! the keylint build stage holds the wiring without docker.

use std::path::Path;
use std::process::Command;

#[test]
fn the_package_subset_wiring_of_the_passes_holds_and_every_planted_bug_is_caught() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../subset-wiring-selftest.sh");
    let output = Command::new("bash")
        .arg(&script)
        .output()
        .expect("bash runs the wiring selftest");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    assert!(
        stdout.contains("all checks passed (16 planted bugs caught"),
        "{stdout}\n{stderr}"
    );
}
