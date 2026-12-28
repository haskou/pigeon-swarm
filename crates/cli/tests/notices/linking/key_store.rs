// SPDX-License-Identifier: AGPL-3.0-only
//! Test L9: the key store of the approving device stops answering after
//! the send question is shown and before the gate reads its password. The gate
//! refuses with the key-store line, nothing is sent and no list is signed. The
//! profile of the existing device is made inside the session of the stage, so
//! the system key store holds its key (T1): a profile without one would pass
//! the gate and fail this test.
//!
//! It needs the test daemons, so it is `#[ignore]`d and runs in `just
//! secret-service` (`tools/dev/secret-service/run.sh`), where each test process
//! has its own session bus and keyring; without them it panics and never skips.

use std::{path::Path, process::Command};

use pigeon_sdk::new_device_draft::ProfileEnvironment;

use super::{PASSWORD, SENT_LINE, Scene, memory_slot, shown_code, up_to_the_send_question};

/// The retryable line of ADR 0008 section 2.3 rule 1, for a key store that
/// cannot serve now.
const RETRY_TEXT: &str = "The key store is not available right now";

/// Runs one command of the stage's oracle of the Secret Service.
fn control(command: &str) {
    assert!(
        std::env::var_os("PIGEON_SECRET_SERVICE_SESSION").is_some(),
        "no test daemons: run `DEV_WASM=1 ./dev just secret-service`; this test never skips"
    );
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/dev/secret-service/control.py");
    let output = Command::new("python3")
        .arg("-I")
        .arg(script)
        .arg(command)
        .output()
        .expect("python3 can be started");
    assert!(
        output.status.success(),
        "{command}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "needs the test daemons: just secret-service"]
fn an_unavailable_key_store_on_the_approving_device_sends_nothing() {
    control("start-keyring");
    let scene = Scene::in_environment(&ProfileEnvironment::for_open().with_real_key_store());
    let before = scene.served_version();
    let _slot = memory_slot();
    let mut new = scene.link_device("warn");
    let (code, _) = shown_code(&mut new);
    let mut existing = scene.approve_link("warn");
    up_to_the_send_question(&mut existing, &code);
    control("stop-keyring");
    existing.write_line("yes");
    existing.write_line(PASSWORD);
    let run = existing.finish();
    run.expect_code(1).expect_no_password();
    let lines: Vec<&str> = run.stderr.lines().collect();
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("pigeon-cli: nothing was sent: ")),
        "{}",
        run.stderr
    );
    assert!(run.stderr.contains(RETRY_TEXT), "{}", run.stderr);
    assert!(!run.stderr.contains(SENT_LINE), "{}", run.stderr);

    // A fixed 3 s (about six reads of the new device): its reads of the node
    // leave no line or event that a test can wait on, and an absence needs them.
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert!(!new.err_has("Account number: "), "{}", new.err.text());
    new.interrupt();
    new.finish().expect_code(1);
    assert!(!scene.new_profile.exists());
    assert_eq!(scene.served_version(), before, "no list was signed");
}
