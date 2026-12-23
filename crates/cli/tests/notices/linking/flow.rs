// SPDX-License-Identifier: AGPL-3.0-only
//! Tests L1 and L11: a new device is linked by the two commands, both sides
//! show the same check code and the same account number, the listing gives
//! both the same fingerprint, the warnings stand where the screens place them,
//! and at `RUST_LOG=trace` no secret reaches either stream.

use crate::notice_support::sdk_key;
use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    log_forms::{self, Watched},
};
use pigeon_sdk::DeviceFingerprint;
use pigeon_test_support::login_keychain;

use super::{
    Live, NEW_PASSWORD, NUMBERS_QUESTION_END, PASSWORD, Run, SENT_LINE, Scene, W1, W2, memory_slot,
    position, shown_code, up_to_the_account_numbers, value_of,
};

/// The sentence every own-device notice carries (ADR 0027 section 2.4).
const SEED_SENTENCE: &str = "someone else holds the recovery seed";

/// A command that reads only its password line, run to its end.
fn with_password(arguments: &[&str], password: &str) -> super::Run {
    let mut live = Live::spawn("a command", arguments, "warn");
    live.write_line(password);
    live.close();
    live.finish()
}

#[test]
fn a_device_is_linked_end_to_end_by_two_cli_processes() {
    if login_keychain::is_the_key_store_of(std::env::consts::OS) {
        eprintln!("{}", login_keychain::NOT_RUN);
        return;
    }
    let scene = Scene::new();
    let before = scene.served_version();
    let _slot = memory_slot();

    let mut new = scene.link_device("trace");
    let (code, new_check) = shown_code(&mut new);
    let mut existing = scene.approve_link("trace");
    let (new_number, existing_number) = up_to_the_account_numbers(&mut new, &mut existing, &code);
    let existing_check = existing.wait_err("Check code: ");
    assert_eq!(
        value_of(&new_check, "Check code"),
        value_of(&existing_check, "Check code"),
        "both devices show the check code of the one invitation"
    );
    assert_eq!(
        value_of(&new_number, "Account number"),
        value_of(&existing_number, "Account number")
    );
    assert_ne!(
        value_of(&new_number, "Account number"),
        value_of(&new_check, "Check code"),
        "the account number is not the check code"
    );
    new.write_line("yes");
    existing.write_line("yes");
    let existing_run = existing.finish();
    let new_run = new.finish();
    existing_run.expect_code(0).expect_no_password();
    new_run.expect_code(0).expect_no_password();

    // The listing: both sides name the same device and fingerprint, the one of
    // the key the node now serves as active under that id.
    let listed = existing_run
        .stdout
        .lines()
        .find(|line| line.contains(" linked: fingerprint "))
        .unwrap_or_else(|| panic!("no listing line:\n{}", existing_run.stdout));
    let linked = new_run
        .stdout
        .lines()
        .find(|line| line.starts_with("linked: this device is device "))
        .unwrap_or_else(|| panic!("no linked line:\n{}", new_run.stdout));
    let device: u8 = listed
        .strip_prefix("device ")
        .and_then(|rest| rest.split(' ').next())
        .unwrap()
        .parse()
        .unwrap();
    let fingerprint = listed
        .split_once(" linked: fingerprint ")
        .and_then(|(_, rest)| rest.split(',').next())
        .unwrap()
        .to_owned();
    assert_eq!(fingerprint.len(), 19, "{listed}");
    assert_eq!(
        linked,
        format!("linked: this device is device {device} of the account, fingerprint {fingerprint}")
    );
    let after = scene.served_version();
    assert!(after > before, "a new list is served");
    assert!(
        listed.ends_with(&format!(", device list version {after}")),
        "{listed}"
    );
    let active = scene.served_active();
    assert_eq!(active.len(), 2, "two active devices are served");
    let (_, new_key) = active
        .iter()
        .find(|(id, _)| id.get() == device)
        .expect("the new device is active under its id");
    assert_eq!(
        DeviceFingerprint::of(&sdk_key(new_key)).to_string(),
        fingerprint
    );

    // L11: W2 before the acceptance on the new device; W1 before the code and
    // W2 before the send on the existing one.
    assert!(position(&new_run.stderr, W2) < position(&new_run.stderr, NUMBERS_QUESTION_END));
    assert!(position(&existing_run.stderr, W1) < position(&existing_run.stderr, "Check code: "));
    assert!(position(&existing_run.stderr, W2) < position(&existing_run.stderr, SENT_LINE));

    // No grant line: the account's grants fit the provisioning, and no line
    // says that grants follow or arrive.
    for run in [&existing_run, &new_run] {
        let all = format!("{}{}", run.stdout, run.stderr);
        for claim in ["write grants did not fit", "grants follow", "grants arrive"] {
            assert!(!all.contains(claim), "{claim}: {all}");
        }
        assert!(!all.to_lowercase().contains("quantum"), "{all}");
    }

    no_secret_at_trace(&scene, &code, &active, [&existing_run, &new_run]);
    the_profiles_agree(&scene, device, &fingerprint);
}

/// At trace level no password, seed, code (outside the new device's standard
/// output) or device key reaches a stream.
fn no_secret_at_trace(
    scene: &Scene,
    code: &str,
    active: &[(DeviceId, DeviceAuthPublicKey)],
    [existing_run, new_run]: [&Run; 2],
) {
    let mut watched = vec![
        Watched::text("the account password", PASSWORD),
        Watched::text("the new device password", NEW_PASSWORD),
        Watched::text("the seed", &scene.account.seed),
        Watched::text("the seed with its letters", &scene.account.checked_seed),
        Watched::text("the code", code),
    ];
    for (id, key) in active {
        watched.push(Watched::bytes(
            &format!("device key {}", id.get()),
            &key.serialize(),
        ));
    }
    let streams = format!(
        "{}\n{}\n{}",
        existing_run.stdout, existing_run.stderr, new_run.stderr
    );
    assert!(
        streams.contains("TRACE") || streams.contains("trace"),
        "the trace log is on, so the check is not vacuous"
    );
    log_forms::assert_no_leaks(&streams, &watched);
}

/// The new profile opens with its password; the existing device lists both
/// devices as active and raises no notice for the key it listed itself.
fn the_profiles_agree(scene: &Scene, device: u8, fingerprint: &str) {
    with_password(
        &["unlock", "--profile", &scene.new_profile.to_string_lossy()],
        NEW_PASSWORD,
    )
    .expect_code(0);
    let devices = with_password(
        &[
            "devices",
            "--profile",
            &scene.existing_profile().to_string_lossy(),
        ],
        PASSWORD,
    );
    devices.expect_code(0);
    let rows: Vec<&str> = devices
        .stdout
        .lines()
        .filter(|line| line.starts_with("device "))
        .collect();
    assert_eq!(rows.len(), 2, "{}", devices.stdout);
    assert!(rows.iter().all(|row| row.contains("  active")), "{rows:?}");
    assert!(
        rows.contains(&format!("device {device}  fingerprint {fingerprint}  active").as_str()),
        "{rows:?}"
    );
    assert!(
        !devices.stderr.contains(SEED_SENTENCE),
        "{}",
        devices.stderr
    );
}
