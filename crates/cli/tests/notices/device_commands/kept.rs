// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-cli publish-device-list --profile P --node N --network H [--password-file F]`
//! through the real binary and a real `pigeon-node` (spec section 3.2, "A
//! revocation that no node confirmed").
//!
//! The contract: the profile opens with its password line; the standing
//! of this device is read from the rows of the SDK before any password is read
//! (a removed device gets the `OwnDeviceRemoved` text, a standby device the
//! `OwnKeyStandby` text, exit 1, with no Argon2id for the gate); then the
//! notice line goes to standard error, then a fresh password is read and checked
//! by the gate; then the node is contacted. Exit 0 prints
//! `device list published: list version <v>` or, when the node serves what is
//! kept already, `the node already serves the device list kept here: list
//! version <v>; nothing was signed`. A wrong password is `the password is wrong;
//! nothing was signed`.
//!
//! KC1 (a kept list that the node asked does not serve, finished by the
//! command) runs two real nodes with no wrapper of the connection: the `cli`
//! crate cannot name the request types of `pigeon-net` (ADR 0004). Both nodes
//! start from one copy of the data directory of a node that serves the account
//! of two devices, so both hold its `IdentityDoc` and list v2 and no replication
//! joins them; the binary then revokes device `B` through node 1 only.
//!
//! The kept=true wiring of the CLI (the three construction sites
//! `kept: <sdk error>.kept()` of `revoke_device::publish`, sibling and own, and
//! of `publish_device_list::publish`) is review evidence, not a test:
//! `cargo-mutants` has no operator for a struct field initializer, and the fact
//! itself is proven in the `sdk` by K1, KR2, KR6 and K6.

use super::{
    Fixture, Input, Known, PASSWORD, WRONG_PASSWORD, assert_listed, assert_served, confirmed,
    kept_version, linked_account, open, remove_at_the_node, revoke, run, runtime, served_list,
};
use crate::notice_support::lower_key;
use crate::{
    NETWORK_HEX,
    kdf_slots::exclusive_memory_lock,
    notice_support::{
        new_identity,
        node_process::{node_binary, operator_key_file, provision_identity},
        observe_served_list, recovery_of, reopen,
    },
};
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;

use std::{
    fs,
    io::{BufRead as _, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
};

use pigeon_crypto::{
    identity_records::{AccountKeys, RecordSigner, device_list::DeviceStatus},
    seed::Seed,
};
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{PublishRequest, directory::DirectoryClient, port::DirectoryConnector};
use pigeon_test_support::files;

/// The line the command writes to standard error before it asks for the
/// password (spec section 3.2, "A revocation that no node confirmed").
const NOTICE: &str = "This publishes the device list kept on this device: it revokes no device \
                      that this device has not revoked already, and nodes and contacts then \
                      learn every revocation made here.";

/// The log directive of the two success runs: every target at trace, libp2p's
/// transport and TLS handshake included (the libsignal cap still holds). A
/// log write that waits for a lock the command holds hangs the binary here.
const LOG: &str = "trace";

/// An event the binary emits with a `pigeon_*` target on the success path, so
/// that the secret check reads a log that is not empty.
const PIGEON_EVENT: &str = "pigeon_cli::profile: profile opened";

/// `publish-device-list` on the profile at `profile` against the node at
/// `address` in the public network, with `stdin` and `input`, at the log level `log`.
fn publish_list(profile: &Path, address: &str, stdin: &str, input: Input, log: &str) -> super::Run {
    publish_list_in(NETWORK_HEX, profile, address, stdin, input, log)
}

/// As [`publish_list`], in the network whose id is `network` in hexadecimal.
fn publish_list_in(
    network: &str,
    profile: &Path,
    address: &str,
    stdin: &str,
    input: Input,
    log: &str,
) -> super::Run {
    run(
        &[
            "publish-device-list",
            "--profile",
            &profile.to_string_lossy(),
            "--node",
            address,
            "--network",
            network,
        ],
        stdin,
        input,
        log,
    )
}

/// KC2. The node serves what this device kept: the command says so, signs
/// nothing and publishes nothing, the notice line comes on standard error, the
/// version the node serves and the kept version are unchanged, and no password
/// byte is printed, not even at the trace level of every target (`LOG`). Kills:
/// a command that always signs (a burned version), a settle read the wrong way,
/// a missing notice line, a password in the log.
#[test]
fn a_node_that_serves_what_is_kept_is_told_so_and_nothing_is_signed() {
    let fixture = linked_account();
    let version = served_list(&fixture).version();
    let kept = kept_version(&fixture.first_profile, &fixture);

    let run = publish_list(
        &fixture.first_profile,
        &fixture.address,
        &format!("{PASSWORD}\n{PASSWORD}\n"),
        Input::Closed,
        LOG,
    );

    run.expect_code(0).expect_no_secret(&fixture);
    assert!(
        run.stderr.contains(PIGEON_EVENT),
        "the log holds a pigeon event, so the secret check is not vacuous: {}",
        run.stderr
    );
    assert_eq!(
        run.stdout.trim_end(),
        format!(
            "the node already serves the device list kept here: list version {version}; \
             nothing was signed"
        ),
        "stderr: {}",
        run.stderr
    );
    assert!(run.stderr.contains(NOTICE), "stderr: {}", run.stderr);
    assert_served(&fixture, version, &[]);
    assert_eq!(kept_version(&fixture.first_profile, &fixture), kept);
}

/// KC5. The node does not serve the private network of the command, though it serves the account in
/// the public one: the connection enters that network with the proof of the account, the command
/// says that no node confirmed the list, and the public copy is not asked for or changed. Kills: a
/// command that drops its network, a fallback to the public one (which would exit 0 here).
#[test]
fn a_private_network_that_the_node_does_not_serve_gets_no_list_and_the_public_copy_stays() {
    let fixture = linked_account();
    let version = served_list(&fixture).version();

    let run = publish_list_in(
        "6e31",
        &fixture.first_profile,
        &fixture.address,
        &format!("{PASSWORD}\n{PASSWORD}\n"),
        Input::Closed,
        "warn",
    );

    run.expect_code(1).expect_no_secret(&fixture);
    assert!(
        run.stderr.contains("run publish-device-list again"),
        "stderr: {}",
        run.stderr
    );
    assert_eq!(run.stdout, "");
    assert_served(&fixture, version, &[]);
}

/// KC3. A wrong password at the gate signs nothing: exit 1, the one refusal
/// text, nothing on standard output, the node serves the version it served, the
/// profile kept nothing new, and no byte of either password is printed. Kills:
/// the result of `Profile::authorize` ignored, a text that says more, a password
/// in the log.
fn a_wrong_password_at_the_gate_signs_nothing_and_prints_no_password(
    fixture: &Fixture,
    known: &Known,
) {
    let version = served_list(fixture).version();
    let kept = kept_version(&fixture.first_profile, fixture);

    let run = publish_list(
        &fixture.first_profile,
        &fixture.address,
        &format!("{PASSWORD}\n{WRONG_PASSWORD}\n"),
        Input::Closed,
        "trace",
    );

    run.expect_code(1).expect_no_secret(fixture);
    assert!(
        run.stderr
            .contains("pigeon-cli: the password is wrong; nothing was signed"),
        "stderr: {}",
        run.stderr
    );
    assert_eq!(
        run.stdout, "",
        "a refusal prints nothing on standard output"
    );
    assert_served(fixture, version, &[]);
    assert_listed(fixture, &known.b_key);
    assert_eq!(kept_version(&fixture.first_profile, fixture), kept);
}

/// KC4. A removed device publishes nothing (ADR 0027 section 2.4): the refusal
/// is the typed error of the SDK, it comes from the standing read before any
/// password is read (standard input holds only the password that opens the
/// profile and is closed: a command that reads the gate's password first stops
/// on "no password was read" instead), no notice line is written, and the node
/// serves what it served. Kills: the refusal moved after the password read or
/// after a request, a removed device that reaches the gate.
fn a_removed_device_is_refused_before_any_password_is_read(fixture: &Fixture, known: &Known) {
    remove_at_the_node(fixture, &fixture.second_profile);
    let version = served_list(fixture).version();

    let run = publish_list(
        &fixture.second_profile,
        &fixture.address,
        &format!("{PASSWORD}\n"),
        Input::Closed,
        "warn",
    );

    run.expect_code(1).expect_no_secret(fixture);
    assert!(
        run.stderr
            .contains(&pigeon_sdk::error::SdkError::OwnDeviceRemoved.to_string()),
        "the typed error of the sdk: {}",
        run.stderr
    );
    assert!(
        !run.stderr.contains(NOTICE) && !run.stderr.contains("no password was read"),
        "refused before the password: {}",
        run.stderr
    );
    assert_eq!(run.stdout, "");
    assert_served(fixture, version, &[&known.b_key]);
    assert_listed(fixture, &known.a_key);
}

/// The gate of `publish-device-list` through the real binary: a wrong password
/// and a removed device each sign nothing. One account serves both, the wrong
/// password first, because the removal cannot be undone.
#[test]
fn publish_device_list_signs_nothing_for_a_wrong_password_or_a_removed_device() {
    let fixture = linked_account();
    let known = Known::of(&fixture);
    a_wrong_password_at_the_gate_signs_nothing_and_prints_no_password(&fixture, &known);
    a_removed_device_is_refused_before_any_password_is_read(&fixture, &known);
}

/// The network the nodes serve.
const NETWORK: &[u8] = b"public";

/// A real `pigeon-node` on a data directory that the test owns, so the
/// directory can be copied while no node runs on it. Killed when dropped.
struct OwnedNode {
    child: Child,
    address: String,
    data: Option<tempfile::TempDir>,
    /// The operator key file's directory; the same key opens a copied data
    /// directory, so each node writes the same bytes.
    _operator_key: tempfile::TempDir,
}

impl OwnedNode {
    /// Starts the prebuilt node on `data`, which takes new identities for the
    /// network `public`, and waits until it says where it listens.
    fn start(data: tempfile::TempDir) -> Self {
        let (operator_key, operator_key_file) = operator_key_file();
        let mut child = Command::new(node_binary())
            .args(["--listen", "/ip4/127.0.0.1/tcp/0"])
            .args(["--mailbox-admission", "open", "--max-mailboxes", "16"])
            .args(["--allow-new-identities", "--max-identities", "10"])
            .arg("--data-dir")
            .arg(data.path())
            .arg("--operator-key-file")
            .arg(&operator_key_file)
            .env("NO_COLOR", "1")
            .env("RUST_LOG", "warn")
            .env_remove("SSLKEYLOGFILE")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("cannot start pigeon-node");
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let address = lines
            .by_ref()
            .map_while(Result::ok)
            .find_map(|line| {
                line.strip_prefix("LISTEN ")
                    .filter(|address| address.contains("127.0.0.1") && address.contains("/tcp/"))
                    .map(str::to_owned)
            })
            .expect("the node did not report a loopback TCP address");
        // The party of the test typed the node it started.
        crate::notice_support::type_node(&address);
        // The node keeps writing lines; an unread pipe would stop it.
        std::thread::spawn(move || lines.for_each(drop));
        Self {
            child,
            address,
            data: Some(data),
            _operator_key: operator_key,
        }
    }

    /// Stops the node and gives back its data directory.
    fn stop(mut self) -> tempfile::TempDir {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        self.data.take().unwrap()
    }
}

impl Drop for OwnedNode {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Copies the files of `from` into `to`, with their permission bits (the node
/// refuses a data directory that others can reach).
fn copy_directory(from: &Path, to: &Path) {
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        let permissions = entry.metadata().unwrap().permissions();
        if entry.file_type().unwrap().is_dir() {
            files::create_dir_all(&target).unwrap();
            files::set_permissions(&target, permissions).unwrap();
            copy_directory(&entry.path(), &target);
        } else {
            files::write(&target, fs::read(entry.path()).unwrap()).unwrap();
            files::set_permissions(&target, permissions).unwrap();
        }
    }
}

/// Two nodes that serve the same account of two devices at list v2 (`B` is
/// active), with no replication between them, and the first device's profile,
/// which has observed v2.
struct TwoNodes {
    first: OwnedNode,
    second: OwnedNode,
    seed: String,
    first_profile: std::path::PathBuf,
    second_profile: std::path::PathBuf,
    /// Keeps the profiles.
    _profiles: tempfile::TempDir,
}

impl TwoNodes {
    /// An account of two devices on one node, then a copy of the node's data
    /// directory under a second node: the way the replication of the swarms
    /// would leave the same records on two nodes.
    fn linked() -> Self {
        let first_data = pigeon_platform::data_dir::private_tempdir().unwrap();
        provision_identity(first_data.path());
        let node = OwnedNode::start(first_data);
        let profiles = tempfile::tempdir().unwrap();
        let first_profile = profiles.path().join("first.db");
        let second_profile = profiles.path().join("second.db");
        let seed = {
            let _slot = exclusive_memory_lock();
            let (mut identity, seed) = new_identity(&first_profile);
            let request = PublishRequest {
                node_address: node.address.clone(),
                networks: vec![NETWORK.to_vec()],
                one_time_prekeys: 3,
            };
            runtime()
                .block_on(identity.publish(
                    &crate::notice_support::connector(),
                    &request,
                    &SystemClock,
                ))
                .unwrap();
            drop(identity);
            let candidate = runtime().block_on(recovery_of(&node.address, &seed.canonical));
            runtime()
                .block_on(candidate.activate(
                    &crate::notice_support::connector(),
                    &second_profile,
                    PASSWORD.as_bytes(),
                    3,
                    &SystemClock,
                ))
                .unwrap();
            seed.canonical
        };
        {
            let _slot = exclusive_memory_lock();
            let profile = reopen(&first_profile, PASSWORD.as_bytes());
            observe_served_list(&profile, &seed, &node.address);
        }
        // Nothing runs on the directory while it is copied.
        let first_data = node.stop();
        let second_data = pigeon_platform::data_dir::private_tempdir().unwrap();
        copy_directory(first_data.path(), second_data.path());
        let nodes = Self {
            first: OwnedNode::start(first_data),
            second: OwnedNode::start(second_data),
            seed,
            first_profile,
            second_profile,
            _profiles: profiles,
        };
        assert_eq!(nodes.served(&nodes.first.address).version(), 2);
        assert_eq!(nodes.served(&nodes.second.address).version(), 2);
        nodes
    }

    fn keys(&self) -> AccountKeys {
        let seed = Seed::from_provisioning(self.seed.as_bytes()).unwrap();
        RecordSigner::new(&seed.identity().unwrap(), &seed.identity_pq().unwrap())
            .unwrap()
            .keys()
            .clone()
    }

    /// The `DeviceList` the node at `address` serves, verified under the
    /// account's keys.
    fn served(&self, address: &str) -> VerifiedDeviceList {
        let keys = self.keys();
        runtime().block_on(async {
            let mut directory = DirectoryClient::new(
                crate::notice_support::connector()
                    .connect_directory(pigeon_sdk::port::NetworkEntry::public(), address)
                    .await
                    .unwrap(),
            );
            let bytes = directory
                .fetch_device_list(*keys.account_id().as_bytes())
                .await
                .unwrap()
                .of_contact(&crate::another_account())
                .unwrap();
            VerifiedDeviceList::verify(&bytes, &keys, None).unwrap()
        })
    }

    /// The version of the `DeviceList` that the first device kept.
    fn kept_version(&self) -> u64 {
        let keys = self.keys();
        open(&self.first_profile)
            .published_records(&crate::notice_support::sdk_account_of(&keys))
            .unwrap()
            .expect("the profile kept a list")
            .device_list()
            .version()
    }
}

/// KC1. The first device revokes `B` through node 1 only; node 2 still serves
/// v2 with `B` active. The command then publishes the kept list to node 2: it
/// exits 0, says list version 4 (the reconcile signs above the kept v3, ADR
/// 0027), and node 2 serves a list that revokes `B` and keeps `A` active, the
/// kept version is 4, and no password or seed byte is printed, not even at the
/// trace level of every target (`LOG`). Kills: a command that publishes the
/// kept v3 again or nothing, a list that drops the tombstone of `B` or loses
/// `A`, a version that is not above the kept one, a password in the log.
#[test]
fn a_kept_revocation_that_a_node_does_not_serve_is_finished_by_the_command() {
    let nodes = TwoNodes::linked();
    let a = open(&nodes.first_profile);
    let b = open(&nodes.second_profile);
    let a_key = a.device_public_key().unwrap();
    let b_key = b.device_public_key().unwrap();
    let b_id = b.device_id().get();
    drop((a, b));

    revoke(
        &nodes.first_profile,
        &nodes.first.address,
        b_id,
        &confirmed(),
        Input::Closed,
    )
    .expect_code(0);
    let at_node_one = nodes.served(&nodes.first.address);
    assert_eq!(at_node_one.version(), 3, "node 1 serves the revocation");
    assert!(matches!(
        at_node_one.devices().status(&lower_key(&b_key)),
        Some(DeviceStatus::Revoked(_))
    ));
    let at_node_two = nodes.served(&nodes.second.address);
    assert_eq!(at_node_two.version(), 2, "node 2 never saw the revocation");
    assert!(!matches!(
        at_node_two.devices().status(&lower_key(&b_key)),
        None | Some(DeviceStatus::Revoked(_))
    ));
    assert_eq!(nodes.kept_version(), 3);

    let run = publish_list(
        &nodes.first_profile,
        &nodes.second.address,
        &format!("{PASSWORD}\n{PASSWORD}\n"),
        Input::Closed,
        LOG,
    );

    run.expect_code(0);
    assert!(
        run.stderr.contains(PIGEON_EVENT),
        "the log holds a pigeon event, so the secret check is not vacuous: {}",
        run.stderr
    );
    assert_eq!(
        run.stdout.trim_end(),
        "device list published: list version 4",
        "stderr: {}",
        run.stderr
    );
    let all = format!("{}{}", run.stdout, run.stderr);
    for secret in [PASSWORD, nodes.seed.as_str()] {
        assert!(!all.contains(secret), "a secret is printed: {all}");
    }
    let finished = nodes.served(&nodes.second.address);
    assert_eq!(finished.version(), 4, "the version node 2 serves");
    assert!(
        matches!(
            finished.devices().status(&lower_key(&b_key)),
            Some(DeviceStatus::Revoked(_))
        ),
        "node 2 serves B as revoked"
    );
    assert!(
        !matches!(
            finished.devices().status(&lower_key(&a_key)),
            None | Some(DeviceStatus::Revoked(_))
        ),
        "node 2 keeps A listed"
    );
    assert_eq!(nodes.kept_version(), 4);
}
