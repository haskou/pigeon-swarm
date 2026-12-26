// SPDX-License-Identifier: AGPL-3.0-only
//! `revoke-device` and `devices` for an account of two networks against a real `pigeon-node`: a
//! network that the node does not serve is named by the command, and by a later command on the
//! profile opened again; so is one that only the other device knew, unless the node serves it. The
//! SDK tests cover what reaches a named network later.

use std::{
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

use pigeon_sdk::{
    AccountId, NetworkId, NetworkStanding, Profile,
    directory::{DirectoryClient, ServedDeviceList},
    error::TransportError,
    port::DirectoryConnector,
};

use crate::{
    args::{
        DialArgs, EndNetworkArgs, NetworkIdBytes, ProfileArgs, ReceiveArgs, RevokeDeviceArgs,
        UseNetworkArgs,
    },
    commands::{
        CommandError, devices::list_devices_to, end_network, receive,
        revoke_device::revoke_device_to, tests::block_on, unreached::write_what_is_left,
        use_network,
    },
    notice_support::{
        Fixture, PASSWORD, check_own_list_in, connector, create_first_device, identity_node_with,
        node_process::{NodeProcess, PRIVATE_NETWORK},
        observe_own_list, recovery_of, reopen, runtime,
    },
    scripted::Scripted,
};

/// The network that the node does not serve, and its id as the texts show it.
const FAMILY: &[u8] = b"family";
const FAMILY_HEX: &str = "66616d696c79";
const PUBLIC_HEX: &str = "7075626c6963";
/// The id of [`PRIVATE_NETWORK`], which a node can serve.
const PRIVATE_NAME: &[u8] = b"n1";
/// How long the node may take to see an account that its owner added: it looks once a second.
const TAKEN_WITHIN: Duration = Duration::from_secs(30);

/// An account in `networks` with two devices, at a node that serves the public network only; the
/// first device holds the list with both.
fn account_in(networks: &[&[u8]]) -> (Fixture, Profile) {
    // A test sends in half a second what people send in days, all from one address.
    account_at(identity_node_with(&["--request-burst", "200"]), networks)
}

/// As [`account_in`], at a node that runs already.
fn account_at((node, address): (NodeProcess, String), networks: &[&[u8]]) -> (Fixture, Profile) {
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

/// The second device joins `network`: the file for the owner of a node.
fn second_device_joins(fixture: &Fixture, network: &[u8]) -> PathBuf {
    let profile = reopen(&fixture.second_profile, PASSWORD.as_bytes());
    let network = NetworkId::new(network.to_vec()).unwrap();
    let connector = connector();
    let joined = profile.join_network(&connector, &network, &fixture.address);
    let file = fixture.directory.path().join("member");
    pigeon_test_support::files::write(&file, block_on(joined).unwrap().member_file).unwrap();
    file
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

/// `receive` in the network [`FAMILY`], which no node here serves: its failure.
fn receive_in_family(fixture: &Fixture, profile: &Profile) -> CommandError {
    let args = ReceiveArgs {
        profile: ProfileArgs {
            profile: fixture.first_profile.clone(),
            password_file: None,
        },
        node: vec![fixture.address.clone()],
        network: NetworkIdBytes(FAMILY.to_vec()),
        card_out: fixture.directory.path().join("me.card"),
        timeout_secs: 1,
        expect_stdin: false,
        expect_sender: None,
        dial: DialArgs::default(),
    };
    let input = crate::input::read_input(&b""[..], false).unwrap();
    let mut notices = crate::profile::notice_reporter(profile).unwrap();
    let received = runtime().block_on(receive(&args, &input, profile, &mut notices));
    received.expect_err("no node here serves the network")
}

/// `end-network` of [`FAMILY`]: what it wrote.
fn end_family(
    fixture: &Fixture,
    profile: &Profile,
    even_if_revocation_waits: bool,
) -> Result<String, CommandError> {
    let args = EndNetworkArgs {
        profile: ProfileArgs {
            profile: fixture.first_profile.clone(),
            password_file: None,
        },
        network: NetworkIdBytes(FAMILY.to_vec()),
        even_if_revocation_waits,
    };
    let mut out = Vec::new();
    end_network(&args, profile, &mut out)?;
    Ok(String::from_utf8(out).unwrap())
}

/// The line of the network as `devices` and the note of the other two commands show it.
fn line_of_family(profile: &Profile) -> String {
    let listed = devices(profile);
    let mut left = Vec::new();
    write_what_is_left(profile, &mut left).unwrap();
    let left = String::from_utf8(left).unwrap();
    assert!(listed.ends_with(&left), "{listed}");
    left
}

#[test]
fn after_the_end_of_a_network_the_waiting_revocation_names_a_command_that_works_there() {
    let (fixture, profile) = account_in(&[FAMILY, b"public"]);
    drop(profile);
    let profile = reopen(&fixture.first_profile, PASSWORD.as_bytes());
    // The mailbox is made before the node is asked, so this device uses the network from here.
    let failed = receive_in_family(&fixture, &profile);
    assert!(!matches!(failed, CommandError::NetworkUseEnded { .. }));
    drop(profile);
    let profile = reopen(&fixture.first_profile, PASSWORD.as_bytes());
    revoke(&fixture, &profile, false);
    drop(profile);
    let profile = reopen(&fixture.first_profile, PASSWORD.as_bytes());
    let rotation = format!("mailbox rotation not finished in network {FAMILY_HEX}: ");
    assert!(devices(&profile).contains(&rotation), "receive finishes it");
    let by_receive = line_of_family(&profile);
    assert!(by_receive.contains("pigeon-cli receive"), "{by_receive}");

    let refused = end_family(&fixture, &profile, false);
    assert!(
        matches!(
            &refused,
            Err(CommandError::RevocationWaits { network, record_unreadable: false })
                if network == FAMILY_HEX
        ),
        "{refused:?}"
    );
    assert_eq!(line_of_family(&profile), by_receive, "nothing was changed");
    let ended = end_family(&fixture, &profile, true).unwrap();

    let last = format!(
        "This device now uses no network and receives no messages.\nA removed device may still \
         have access to network {FAMILY_HEX}. Run publish-device-list with a node of that network \
         to finish.\n"
    );
    assert!(ended.ends_with(&last), "{ended}");
    let by_publishing = format!(
        "revocation not known in network {FAMILY_HEX}: this device no longer uses it: run \
         pigeon-cli publish-device-list --profile <PROFILE> --node <NODE> --network \
         {FAMILY_HEX}\n"
    );
    assert_eq!(line_of_family(&profile), by_publishing);
    assert!(!devices(&profile).contains(&rotation), "receive would not");
    drop(profile);
    let profile = reopen(&fixture.first_profile, PASSWORD.as_bytes());
    assert_eq!(line_of_family(&profile), by_publishing, "after a restart");
    let failed = receive_in_family(&fixture, &profile);
    assert_eq!(
        crate::failure::lines(&failed),
        [format!(
            "this device no longer uses network {FAMILY_HEX}. Run use-network to use it again."
        )]
    );

    let args = UseNetworkArgs {
        profile: ProfileArgs {
            profile: fixture.first_profile.clone(),
            password_file: None,
        },
        network: NetworkIdBytes(FAMILY.to_vec()),
    };
    use_network(&args, &profile, &mut Vec::new()).unwrap();
    assert_eq!(line_of_family(&profile), by_receive, "after the new use");
}

#[test]
fn a_revocation_that_every_network_took_names_none() {
    let (fixture, profile) = account_in(&[b"public"]);

    let (out, notes) = revoke(&fixture, &profile, false);

    assert_eq!(out, "device 2 revoked: list version 3\n");
    assert!(notes.ends_with("Type yes to revoke device 2:\n"), "{notes}");
    assert!(!devices(&profile).contains("revocation"));
}

/// The device that is revoked joined a network that this one never heard of.
#[test]
fn a_network_that_the_other_device_joined_is_named() {
    let (fixture, profile) = account_in(&[b"public"]);
    second_device_joins(&fixture, FAMILY);

    let (_, notes) = revoke(&fixture, &profile, false);

    let told = format!("These networks do not know it yet: {FAMILY_HEX}.");
    assert!(notes.contains(&told), "{notes}");
    let line = format!("revocation not known in network {FAMILY_HEX}: waiting");
    assert!(devices(&profile).contains(&line));
}

#[test]
fn a_network_that_the_other_device_joined_gets_the_revocation() {
    let node = identity_node_with(&[
        "--private-network",
        PRIVATE_NETWORK,
        "--request-burst",
        "200",
    ]);
    let (fixture, profile) = account_at(node, &[b"public"]);
    let file = second_device_joins(&fixture, PRIVATE_NAME);
    fixture.node.add_member(&file);
    // The node looks once a second for the accounts that its owner added.
    let added = Instant::now();
    while !is_served_to_the_second_device(&fixture) {
        assert!(added.elapsed() < TAKEN_WITHIN, "the member is not served");
        thread::sleep(Duration::from_millis(250));
    }

    let (out, notes) = revoke(&fixture, &profile, false);

    assert_eq!(out, "device 2 revoked: list version 3\n");
    assert!(notes.ends_with("Type yes to revoke device 2:\n"), "{notes}");
    assert!(!devices(&profile).contains("revocation"));
}

/// Whether the node serves [`PRIVATE_NAME`] to the second device.
fn is_served_to_the_second_device(fixture: &Fixture) -> bool {
    let profile = reopen(&fixture.second_profile, PASSWORD.as_bytes());
    let network = NetworkId::new(PRIVATE_NAME.to_vec()).unwrap();
    let connector = connector();
    let networks = profile.networks_at_node(&connector, &fixture.address);
    let networks = block_on(networks).unwrap();
    let served = networks.iter().find(|entry| entry.network == network);
    served.is_some_and(|entry| entry.standing == NetworkStanding::Available)
}

/// The file of a join with `list`, a device list of the account, in the place of the one it holds:
/// the length of each record in 4 bytes, big-endian, and its bytes (ADR 0038 section 2.2).
fn with_the_list(member_file: &[u8], list: &[u8]) -> Vec<u8> {
    let (length, _) = member_file.split_first_chunk::<4>().unwrap();
    let document = 4 + usize::try_from(u32::from_be_bytes(*length)).unwrap();
    let length = u32::try_from(list.len()).unwrap().to_be_bytes();
    [&member_file[..document], &length, list].concat()
}

/// A connection of the device of `profile` in [`PRIVATE_NAME`]. The node answers a stranger as a
/// member until the first request, so only what it serves there says who may enter.
async fn enter(
    profile: &Profile,
    address: &str,
) -> DirectoryClient<<pigeon_libp2p_client::Libp2pConnector as DirectoryConnector>::Node> {
    let network = NetworkId::new(PRIVATE_NAME.to_vec()).unwrap();
    let entry = profile.network_entry(&network).unwrap();
    DirectoryClient::connect(&connector(), entry, address)
        .await
        .unwrap()
}

/// The device list that the node serves on a new connection of the device of `profile` in
/// [`PRIVATE_NAME`].
async fn served_there(
    profile: &Profile,
    address: &str,
    account_id: &AccountId,
) -> Result<ServedDeviceList, TransportError> {
    let mut directory = enter(profile, address).await;
    directory.fetch_device_list(*account_id.as_bytes()).await
}

/// Somebody gives the owner of a node a member file with the device list from before a revocation
/// that every network took. The next check of the device that stayed closes the network to the
/// revoked one, also on a connection that it has open.
#[test]
fn an_older_member_file_lets_a_revoked_device_in_until_the_next_check_only() {
    let node = identity_node_with(&[
        "--private-network",
        PRIVATE_NETWORK,
        "--request-burst",
        "200",
    ]);
    let (fixture, profile) = account_at(node, &[b"public"]);
    let address = &fixture.address;
    let network = NetworkId::new(PRIVATE_NAME.to_vec()).unwrap();
    let kept = |account_id: &AccountId| {
        let records = profile.published_records(account_id).unwrap().unwrap();
        records.records_to_hand_out().unwrap().1.to_vec()
    };
    let joined = |profile: &Profile| {
        let connector = connector();
        block_on(profile.join_network(&connector, &network, address)).unwrap()
    };
    let account_id = pigeon_sdk::DeviceAccount::from_seed_bytes(
        fixture.seed.as_bytes(),
        pigeon_sdk::RegistrationId::generate(),
    )
    .unwrap()
    .account_id()
    .unwrap();
    let before = kept(&account_id);
    revoke(&fixture, &profile, false);
    let member_file = with_the_list(&joined(&profile).member_file, &before);
    assert!(!devices(&profile).contains("revocation"), "none waits");
    let file = fixture.directory.path().join("older-member");
    pigeon_test_support::files::write(&file, member_file).unwrap();

    let added = fixture.node.add_member(&file);

    assert!(
        added.ends_with("\ndevice-list-version 2\nactive-devices 2\n"),
        "the owner sees the older list: {added}"
    );
    let revoked = reopen(&fixture.second_profile, PASSWORD.as_bytes());
    // One runtime for every connection: the open one lives on it.
    let runtime = runtime();
    let since = Instant::now();
    while runtime
        .block_on(served_there(&revoked, address, &account_id))
        .is_err()
    {
        assert!(since.elapsed() < TAKEN_WITHIN, "the member is not served");
        thread::sleep(Duration::from_millis(250));
    }
    let mut open = runtime.block_on(enter(&revoked, address));
    let let_in = runtime.block_on(open.fetch_device_list(*account_id.as_bytes()));
    assert!(let_in.unwrap().is(&before), "the revoked device is let in");

    check_own_list_in(&profile, &account_id, &network, address);

    let served = runtime.block_on(served_there(&profile, address, &account_id));
    assert!(
        served.unwrap().is(&kept(&account_id)),
        "the node serves the list with the revocation"
    );
    assert!(
        !devices(&profile).contains("revocation"),
        "it took the list"
    );
    // `ERROR_CODE_NOT_FOUND` of `directory.proto`.
    let not_found = 6.try_into().unwrap();
    let refused = |answer: Result<ServedDeviceList, TransportError>, connection| {
        assert!(
            matches!(&answer, Err(TransportError::DirectoryRefused { code, .. }) if *code == not_found),
            "the revoked device is served on {connection}"
        );
    };
    refused(
        runtime.block_on(open.fetch_device_list(*account_id.as_bytes())),
        "its open connection",
    );
    refused(
        runtime.block_on(served_there(&revoked, address, &account_id)),
        "a new connection",
    );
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
