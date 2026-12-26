// SPDX-License-Identifier: AGPL-3.0-only
//! `revoke-device` and `devices` for an account of two networks against a real `pigeon-node` that
//! serves only one of them: the network that did not take the revocation is named by the command,
//! and by a later command on the profile opened again. The SDK tests cover what
//! reaches that network later.

use pigeon_sdk::Profile;

use crate::{
    args::{DialArgs, ProfileArgs, RevokeDeviceArgs},
    commands::{
        devices::list_devices_to, revoke_device::revoke_device_to, unreached::write_what_is_left,
    },
    notice_support::{
        Fixture, PASSWORD, connector, create_first_device, identity_node_with, observe_own_list,
        recovery_of, reopen, runtime,
    },
    scripted::Scripted,
};

/// The network that the node does not serve, and its id as the texts show it.
const FAMILY: &[u8] = b"family";
const FAMILY_HEX: &str = "66616d696c79";
const PUBLIC_HEX: &str = "7075626c6963";

/// An account in `networks` with two devices, at a node that serves the public network only; the
/// first device holds the list with both.
fn account_in(networks: &[&[u8]]) -> (Fixture, Profile) {
    let (node, address) = identity_node_with(&[]);
    let directory = tempfile::tempdir().unwrap();
    let first_profile = directory.path().join("first.db");
    let second_profile = directory.path().join("second.db");
    let seed = runtime().block_on(async {
        let environment = crate::notice_fixture_environment();
        let seed = create_first_device(&address, &first_profile, &environment, networks)
            .await
            .canonical;
        let candidate = recovery_of(&address, &seed).await;
        let (password, clock) = (PASSWORD.as_bytes(), &pigeon_platform::clock::SystemClock);
        candidate
            .activate(&connector(), &second_profile, password, 3, clock)
            .await
            .unwrap();
        seed
    });
    let fixture = Fixture {
        node,
        address,
        seed,
        first_profile,
        second_profile,
        directory,
    };
    let (profile, _events) = observe_own_list(&fixture);
    (fixture, profile)
}

/// `revoke-device` of this device (`own`) or of the other one: standard output and standard error.
fn revoke(fixture: &Fixture, profile: &Profile, own: bool) -> (String, String) {
    let rows = profile.own_device_rows().unwrap();
    let row = rows.iter().find(|row| row.is_this_device() == own).unwrap();
    let args = RevokeDeviceArgs {
        profile: ProfileArgs {
            profile: fixture.first_profile.clone(),
            password_file: None,
        },
        node: fixture.address.clone(),
        device: row.device_id(),
        dial: DialArgs::default(),
    };
    let mut stdin = Scripted::piped(format!("yes\n{PASSWORD}\n").as_bytes());
    let (mut out, mut notes) = (Vec::new(), Vec::new());
    let runtime = runtime();
    revoke_device_to(
        &args,
        profile,
        &mut stdin,
        runtime.handle(),
        &mut out,
        &mut notes,
    )
    .unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (text(out), text(notes))
}

fn devices(profile: &Profile) -> String {
    let mut out = Vec::new();
    list_devices_to(profile, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn a_network_that_did_not_take_the_revocation_is_named_now_and_after_a_restart() {
    let (fixture, profile) = account_in(&[FAMILY, b"public"]);
    assert!(!devices(&profile).contains("revocation"));

    let (out, notes) = revoke(&fixture, &profile, false);

    assert_eq!(out, "device 2 revoked: list version 3\n");
    let line = format!(
        "revocation not known in network {FAMILY_HEX}: waiting: pigeon-cli receive with \
         --network {FAMILY_HEX} tries again\n"
    );
    let told = format!(
        "The device is removed. These networks do not know it yet: {FAMILY_HEX}. Until they do, \
         it can still read there who is in the network, and contacts there can still send it \
         messages.\n{line}"
    );
    assert!(notes.ends_with(&told), "{notes}");
    drop(profile);
    let profile = reopen(&fixture.first_profile, PASSWORD.as_bytes());
    let listed = devices(&profile);
    assert!(listed.ends_with(&line), "{listed}");
    assert!(!listed.contains(&format!("known in network {PUBLIC_HEX}")));
    let mut left = Vec::new();
    write_what_is_left(&profile, &mut left).unwrap();
    assert_eq!(String::from_utf8(left).unwrap(), line);
}

#[test]
fn a_revocation_that_every_network_took_names_none() {
    let (fixture, profile) = account_in(&[b"public"]);

    let (out, notes) = revoke(&fixture, &profile, false);

    assert_eq!(out, "device 2 revoked: list version 3\n");
    assert!(notes.ends_with("Type yes to revoke device 2:\n"), "{notes}");
    assert!(!devices(&profile).contains("revocation"));
}

#[test]
fn a_device_that_removes_itself_points_to_another_device() {
    let (fixture, profile) = account_in(&[FAMILY, b"public"]);

    let (_, notes) = revoke(&fixture, &profile, true);

    let told = format!("These networks do not know it yet: {FAMILY_HEX}.");
    assert!(notes.contains(&told), "{notes}");
    assert!(notes.contains("Open another device of the account"));
    assert!(!notes.contains("pigeon-cli receive"), "{notes}");
    assert!(!devices(&profile).contains("revocation"));
}
