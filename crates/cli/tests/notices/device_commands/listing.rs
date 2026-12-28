// SPDX-License-Identifier: AGPL-3.0-only
//! The surface, the rows of `devices` and the rows of the `sdk` read behind them.

use crate::notice_support::{sdk_device, sdk_key};
use std::{collections::BTreeSet, fmt::Write as _};

use pigeon_crypto::{
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::device_list::{DeviceSet, observation::observed_set::ObservedSet},
};
use pigeon_sdk::{DeviceFingerprint, OwnDeviceRow, OwnDeviceState};

use super::{
    Fixture, Input, Known, PASSWORD, assert_served, devices, kept_version, linked_account,
    remove_at_the_node, revoke, row, rows_of, run_light, served_list,
};
use pigeon_sdk::directory::DirectoryClient;
use pigeon_sdk::port::DirectoryConnector;

/// A node address that parses and is never dialled: the parser tests stop
/// before any network.
const NODE: &str = "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// The long flags a help text of one command names, without the generated
/// `--version`.
fn flags_of(help: &str) -> BTreeSet<String> {
    help.lines()
        .map(str::trim_start)
        .filter(|line| line.starts_with('-'))
        .flat_map(|line| line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')))
        .filter(|word| word.starts_with("--"))
        .map(str::to_owned)
        .collect()
}

/// T8. Kills: a command left hidden or not wired, a `--password`, `--fingerprint`,
/// `--key` or `--prefix` argument (the id alone names the device; no code parses
/// or compares a fingerprint, spec section 3.13.8 rule 4), an argument that reads
/// an environment variable, a device id outside 1 to 127 that gets through the
/// parser.
#[test]
fn the_help_names_both_commands_and_revoke_device_takes_no_secret_and_reads_no_variable() {
    let root = run_light(&["--help"]);
    let named = |name: &str| {
        root.stdout
            .lines()
            .any(|line| line.split_whitespace().next() == Some(name))
    };
    assert!(
        named("devices") && named("revoke-device"),
        "the help of the program lists both commands: {}",
        root.stdout
    );

    let help = run_light(&["revoke-device", "--help"]);
    assert_eq!(help.code, Some(0), "{}", help.stderr);
    let expected: BTreeSet<String> = [
        "--profile",
        "--password-file",
        "--node",
        "--device",
        "--help",
        "--allow-internal-addresses",
    ]
    .map(str::to_owned)
    .into();
    assert_eq!(
        flags_of(&help.stdout),
        expected,
        "no argument carries a password, a fingerprint, a key or a prefix: {}",
        help.stdout
    );
    assert!(
        help.stdout.matches("[env:").count() == 1
            && help
                .stdout
                .contains("[env: PIGEON_ALLOW_INTERNAL_ADDRESSES="),
        "no argument but the switch of internal addresses reads a variable of the environment: {}",
        help.stdout
    );

    for bad in ["0", "128", "255", "256", "-1", "x", ""] {
        let run = run_light(&[
            "revoke-device",
            "--profile",
            "p",
            "--node",
            NODE,
            "--device",
            bad,
        ]);
        assert_eq!(run.code, Some(2), "--device {bad:?}: {}", run.stderr);
        assert_eq!(run.stdout, "", "--device {bad:?}");
    }
    let without_a_device = run_light(&["revoke-device", "--profile", "p", "--node", NODE]);
    assert_eq!(
        without_a_device.code,
        Some(2),
        "{}",
        without_a_device.stderr
    );
    let without_a_node = run_light(&["revoke-device", "--profile", "p", "--device", "1"]);
    assert_eq!(without_a_node.code, Some(2), "{}", without_a_node.stderr);
}

/// T9. Kills: a row that misses the id, the fingerprint, the state or the
/// This-device mark; a mark on the wrong row (`==` turned into `!=`); a
/// fingerprint that is not `DeviceFingerprint::of` of the key; a second form of
/// the key (hex of the 33 bytes) next to the fingerprint; a secret
/// on standard output.
#[test]
fn devices_prints_each_row_with_its_state_mark_and_fingerprint_and_no_key_bytes() {
    let fixture = linked_account();
    let known = Known::of(&fixture);

    let run = devices(&fixture.first_profile, PASSWORD);

    run.expect_code(0).expect_no_secret(&fixture);
    let mut rows = rows_of(&run.stdout);
    rows.sort_unstable();
    let mut expected = [
        row(known.a_id, &known.a_fingerprint(), "active", true),
        row(known.b_id, &known.b_fingerprint(), "active", false),
    ];
    expected.sort_unstable();
    assert_eq!(rows, expected, "stdout: {}", run.stdout);
    for fingerprint in [known.a_fingerprint(), known.b_fingerprint()] {
        assert_eq!(fingerprint.len(), 19, "four groups of four symbols");
        assert_eq!(
            run.stdout.matches(&fingerprint).count(),
            1,
            "one form per key, shown once: {}",
            run.stdout
        );
    }
    for key in [&known.a_key, &known.b_key] {
        let bytes = key.serialize();
        let mut lower = String::new();
        for byte in bytes {
            write!(lower, "{byte:02x}").unwrap();
        }
        assert!(!run.stdout.to_lowercase().contains(&lower), "hex of a key");
    }
    assert!(
        !has_hex_run(&run.stdout, 66),
        "no run of 66 hexadecimal digits: {}",
        run.stdout
    );
    // The command contacts no node and signs nothing.
    assert_eq!(
        kept_version(&fixture.first_profile, &fixture),
        served_list(&fixture).version()
    );
}

/// Whether `text` holds a run of at least `length` hexadecimal digits.
fn has_hex_run(text: &str, length: usize) -> bool {
    let mut run = 0;
    for character in text.chars() {
        if character.is_ascii_hexdigit() {
            run += 1;
            if run >= length {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// A key that only the observed set shows revoked
/// (a served list the device observed without adopting it) is printed `revoked`
/// and cannot be named by `revoke-device`: refused before the question, nothing
/// signed. An id no row holds is refused the same way. Kills: rows built from
/// the held list alone (a copy of the revoked predicate that misses the observed
/// set), a revocation of a key that is already revoked, a resolver that asks the
/// question for an id with no active key.
#[test]
fn a_key_only_the_observed_set_shows_revoked_is_listed_revoked_and_cannot_be_revoked_again() {
    let fixture = linked_account();
    let known = Known::of(&fixture);
    let before = served_list(&fixture).version();
    remove_at_the_node(&fixture, &fixture.second_profile);
    observe_without_adopting(&fixture);
    let revoked_version = served_list(&fixture).version();
    assert_eq!(
        revoked_version,
        before + 1,
        "the second device removed itself"
    );
    let kept_before = kept_version(&fixture.first_profile, &fixture);
    assert_eq!(kept_before, before, "the held list was not replaced");

    let listed = devices(&fixture.first_profile, PASSWORD);

    listed.expect_code(0);
    let mut rows = rows_of(&listed.stdout);
    rows.sort_unstable();
    let mut expected = [
        row(known.a_id, &known.a_fingerprint(), "active", true),
        row(known.b_id, &known.b_fingerprint(), "revoked", false),
    ];
    expected.sort_unstable();
    assert_eq!(rows, expected, "stdout: {}", listed.stdout);

    // The id that only the observed set shows revoked, and an id no row holds.
    for device in [known.b_id, 99] {
        let run = revoke(
            &fixture.first_profile,
            &fixture.address,
            device,
            &format!("{PASSWORD}\n"),
            Input::Closed,
        );
        run.expect_code(1).expect_no_secret(&fixture);
        assert!(
            !run.stderr.contains(super::QUESTION_START) && !run.stderr.contains(super::NOT_YES),
            "device {device}: refused before the question: {}",
            run.stderr
        );
        assert!(
            run.stderr.contains("pigeon-cli:"),
            "device {device}: one `pigeon-cli:` line: {}",
            run.stderr
        );
        assert_served(&fixture, revoked_version, &[&known.b_key]);
        assert_eq!(kept_version(&fixture.first_profile, &fixture), kept_before);
    }
}

/// The first device fetches the served list and observes it the way a list
/// attached to a message is observed: into the observed set, which only denies,
/// and never into the held list.
fn observe_without_adopting(fixture: &Fixture) {
    let keys = super::holder(fixture);
    let _slot = super::exclusive_memory_lock();
    let profile = super::reopen(&fixture.first_profile, PASSWORD.as_bytes());
    super::runtime().block_on(async {
        let mut directory: DirectoryClient<_> = DirectoryClient::new(
            crate::notice_support::connector()
                .connect_directory(pigeon_sdk::port::NetworkEntry::public(), &fixture.address)
                .await
                .unwrap(),
        );
        let account_id = crate::notice_support::sdk_account_of(&keys);
        let records = profile.published_records(&account_id).unwrap().unwrap();
        directory
            .fetch_device_list(*account_id.as_bytes())
            .await
            .unwrap()
            .observe(&profile, &account_id, records.identity_doc().keys())
            .unwrap();
    });
}

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

fn new_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// The one `sdk` read says what each key is. Two lists that hold
/// different keys under id 2 join into an active key and a standby one; a key
/// the list revokes is revoked, and the own key revoked is removed; the mark is
/// on the own key and on no other. Kills: `==` turned into `!=` in the mark, a
/// standby shown as active (a state the CLI would otherwise compute), a removed
/// key shown as revoked, a row dropped (the standby row is listed), a
/// fingerprint that is not the one of the key.
#[test]
fn the_rows_of_the_sdk_say_active_standby_revoked_and_removed_and_mark_only_the_own_key() {
    let mut keys: Vec<DeviceAuthPublicKey> = (0..5).map(|_| new_key()).collect();
    keys.sort_by_key(DeviceAuthPublicKey::serialize);
    let [small, large, own, gone, spare] = [0, 1, 2, 3, 4].map(|index| keys[index]);
    let account_id = *pigeon_crypto::mothers::account_keys_a()
        .unwrap()
        .account_id();
    let observed = ObservedSet::empty(account_id);

    let mut first = DeviceSet::new();
    first.add(id(1), own).unwrap();
    first.add(id(2), small).unwrap();
    first.add(id(3), gone).unwrap();
    first.add(id(4), spare).unwrap();
    first.revoke(&gone).unwrap();
    let mut second = DeviceSet::new();
    second.add(id(1), own).unwrap();
    second.add(id(2), large).unwrap();
    let held = first.merge(&second).unwrap();
    assert_eq!(
        held.active().len(),
        3,
        "premise: own, large and spare are active"
    );

    let rows = OwnDeviceRow::rows_for_test(&held, &observed, &sdk_key(&own));

    let state_of = |key: &DeviceAuthPublicKey| {
        let found: Vec<_> = rows
            .iter()
            .filter(|row| row.key() == &sdk_key(key))
            .collect();
        assert_eq!(found.len(), 1, "one row per key");
        found[0].state()
    };
    assert_eq!(rows.len(), 5, "every key has a row, the standby one too");
    assert_eq!(state_of(&own), OwnDeviceState::Active);
    assert_eq!(state_of(&large), OwnDeviceState::Active);
    assert_eq!(state_of(&small), OwnDeviceState::Standby);
    assert_eq!(state_of(&gone), OwnDeviceState::Revoked);
    assert_eq!(state_of(&spare), OwnDeviceState::Active);
    let marked: Vec<_> = rows.iter().filter(|row| row.is_this_device()).collect();
    assert_eq!(marked.len(), 1, "one row is this device");
    assert_eq!(
        marked[0].key(),
        &sdk_key(&own),
        "the mark is on the own key"
    );
    for row in &rows {
        assert_eq!(
            row.fingerprint().to_string(),
            DeviceFingerprint::of(row.key()).to_string()
        );
        assert_eq!(row.fingerprint().to_string().len(), 19);
    }
    let own_id = rows
        .iter()
        .find(|row| row.key() == &sdk_key(&own))
        .unwrap()
        .device_id();
    assert_eq!(own_id, sdk_device(id(1)));

    // The own key revoked is `Removed`, and no other row changes its name.
    let mut removing = held.clone();
    removing.revoke(&own).unwrap();
    let removed_rows = OwnDeviceRow::rows_for_test(&removing, &observed, &sdk_key(&own));
    let removed = removed_rows
        .iter()
        .find(|row| row.key() == &sdk_key(&own))
        .unwrap();
    assert_eq!(removed.state(), OwnDeviceState::Removed);
    assert!(removed.is_this_device());
    assert!(
        removed_rows
            .iter()
            .filter(|row| row.key() != &sdk_key(&own))
            .all(|row| row.state() != OwnDeviceState::Removed),
        "only the own key is removed"
    );
}
