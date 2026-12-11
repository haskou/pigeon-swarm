// SPDX-License-Identifier: AGPL-3.0-only
//! Test-only: the steps that `create_identity_key_store.rs` and
//! `recover_key_store.rs` share. Both spawn the product binary over the
//! Secret Service keyring of `just secret-service`.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use pigeon_test_support::files;

/// Starts the keyring of the stage, or fails when the stage is not running:
/// these tests never skip.
pub fn in_the_stage() {
    assert!(
        std::env::var_os("PIGEON_SECRET_SERVICE_SESSION").is_some(),
        "no test daemons: run `DEV_WASM=1 ./dev just secret-service`; this test never skips"
    );
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/dev/secret-service/control.py");
    let output = Command::new("python3")
        .arg("-I")
        .arg(script)
        .arg("start-keyring")
        .output()
        .expect("python3 can be started");
    assert!(
        output.status.success(),
        "start-keyring: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A profile path in a directory that holds a damaged attempt list: the store
/// answers, the check passes, and the record of the T1 attempt is refused.
pub fn profile_with_a_damaged_attempt_list(directory: &tempfile::TempDir) -> PathBuf {
    let profile = directory.path().join("profile.db");
    files::write(
        directory.path().join("profile.db.t1-attempts"),
        b"not a list",
    )
    .unwrap();
    profile
}
