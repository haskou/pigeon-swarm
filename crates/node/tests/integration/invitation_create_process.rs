// SPDX-License-Identifier: AGPL-3.0-only
//! With the real binary: `pigeon-node invitation create` makes the public
//! invitation of a stopped node. It takes the lock of the data directory with a try, so it refuses
//! while a node serves; it reads the sealed identity and never makes a key; each
//! address is completed with the own `PeerId`; with `--token` the invitation
//! expires with the token row; `--out` makes a new `0600` file and never
//! replaces one; and what it prints reads back through `pigeon_proto`.

use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::Path,
    process::Output,
    time::{SystemTime, UNIX_EPOCH},
};

use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use pigeon_crypto::admission_token::AdmissionToken;
use pigeon_proto::invitation::Invitation;

use crate::node_identity::fixture::{IDENTITY_FILE, Place, bare, file_set, serve, served_once};

const TCP: &str = "/ip4/192.0.2.7/tcp/4001";
const QUIC: &str = "/ip6/2001:db8::7/udp/4001/quic-v1";

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// `pigeon-node` on `place` as a token node, with the arguments after
/// `invitation create`.
fn create(place: &Place, arguments: &[&str]) -> Output {
    bare(place, "info")
        .arg("--operator-key-file")
        .arg(&place.key_file)
        .args(["--mailbox-admission", "token", "--max-mailboxes", "4"])
        .args(["invitation", "create"])
        .args(arguments)
        .output()
        .expect("cannot run pigeon-node")
}

fn admission_token(place: &Place, arguments: &[&str]) -> Output {
    bare(place, "info")
        .arg("--operator-key-file")
        .arg(&place.key_file)
        .args(["--mailbox-admission", "token", "--max-mailboxes", "4"])
        .arg("admission-token")
        .args(arguments)
        .output()
        .expect("cannot run pigeon-node")
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The value after `label` on its line of `text`.
fn value_of<'text>(text: &'text str, label: &str) -> &'text str {
    text.lines()
        .find_map(|line| line.strip_prefix(label)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("no `{label}` line in {text:?}"))
}

/// A place whose node ran once and stopped, and the `PeerId` it had.
fn started_place() -> (Place, PeerId) {
    let place = Place::new();
    let peer = served_once(&place);
    (place, peer)
}

fn read(text: &str) -> Invitation {
    Invitation::parse(text.as_bytes(), now_ms())
        .unwrap_or_else(|_| panic!("the reader refuses what the command made"))
}

/// The entries of `invitation` as multiaddresses.
fn addresses(invitation: &Invitation) -> Vec<Multiaddr> {
    invitation
        .entries()
        .iter()
        .map(|entry| Multiaddr::try_from(entry.as_ref().to_vec()).unwrap())
        .collect()
}

#[test]
fn each_address_comes_out_completed_with_the_own_peer_id_and_reads_back() {
    let (place, peer) = started_place();

    let output = create(&place, &["--address", TCP, "--address", QUIC]);

    assert!(output.status.success(), "{}", stderr_of(&output));
    let printed = stdout_of(&output);
    assert!(printed.ends_with('\n'), "the one line ends in a line feed");
    assert_eq!(printed.matches('\n').count(), 1);
    let invitation = read(&printed);
    let found = addresses(&invitation);
    assert_eq!(found.len(), 2);
    for address in &found {
        assert_eq!(
            address.iter().last(),
            Some(Protocol::P2p(peer)),
            "{address}"
        );
    }
    let shown: Vec<String> = found.iter().map(ToString::to_string).collect();
    assert!(shown.contains(&format!("{TCP}/p2p/{peer}")), "{shown:?}");
    assert!(shown.contains(&format!("{QUIC}/p2p/{peer}")), "{shown:?}");
    assert!(invitation.admission_token().is_none());
}

#[test]
fn without_a_token_the_invitation_expires_after_the_lifetime() {
    let (place, _) = started_place();
    let before = now_ms();

    let output = create(&place, &["--address", TCP, "--ttl", "3h"]);

    assert!(output.status.success(), "{}", stderr_of(&output));
    let expires = read(&stdout_of(&output)).expires_at_ms();
    let after = now_ms();
    assert!(
        (before + 3 * 3_600_000..=after + 3 * 3_600_000).contains(&expires),
        "{expires} not 3 h after {before}"
    );
    assert_eq!(
        value_of(&stderr_of(&output), "expires_at_ms"),
        expires.to_string()
    );
}

#[test]
fn with_a_token_the_invitation_carries_it_and_expires_with_the_token_row() {
    let (place, _) = started_place();

    let output = create(&place, &["--token", "--ttl", "2h", "--address", TCP]);

    assert!(output.status.success(), "{}", stderr_of(&output));
    let invitation = read(&stdout_of(&output));
    let token = AdmissionToken::from_wire(invitation.admission_token().unwrap());
    let id = format!(
        "{}",
        pigeon_node::admission_tokens::TokenId::of(&token.hash())
    );
    let stderr = stderr_of(&output);
    assert_eq!(value_of(&stderr, "token id"), id);
    let listed = stdout_of(&admission_token(&place, &["list"]));
    assert_eq!(
        listed,
        format!("{id} expires_at_ms {}\n", invitation.expires_at_ms()),
        "the expiry of the invitation is the expiry of the token row"
    );
    assert_eq!(
        value_of(&stderr, "expires_at_ms"),
        invitation.expires_at_ms().to_string()
    );
}

#[test]
fn out_makes_a_new_owner_only_file_and_prints_the_invitation_nowhere() {
    let (place, _) = started_place();
    let file = place.root.join("invitation.txt");

    let output = create(&place, &["--token", "--address", TCP, "--out", path(&file)]);

    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(stdout_of(&output), "");
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    let text = fs::read_to_string(&file).unwrap();
    assert!(text.starts_with("PIGEON://INVITE/"), "{text}");
    assert!(read(&text).admission_token().is_some());
    assert!(!stderr_of(&output).contains(text.trim_end()));
}

#[test]
fn out_never_replaces_a_file_and_the_token_that_was_stored_is_taken_out_again() {
    let (place, _) = started_place();
    let file = place.root.join("invitation.txt");
    let first = create(&place, &["--token", "--address", TCP, "--out", path(&file)]);
    assert!(first.status.success(), "{}", stderr_of(&first));
    let kept = fs::read(&file).unwrap();
    let listed = stdout_of(&admission_token(&place, &["list"]));
    assert_eq!(listed.lines().count(), 1);

    let second = create(&place, &["--token", "--address", TCP, "--out", path(&file)]);

    assert!(!second.status.success(), "{second:?}");
    assert!(
        stderr_of(&second).contains("already exists"),
        "{}",
        stderr_of(&second)
    );
    assert_eq!(fs::read(&file).unwrap(), kept, "the file is not replaced");
    assert_eq!(
        stdout_of(&admission_token(&place, &["list"])),
        listed,
        "the second token was taken out of the registry again"
    );
}

#[test]
fn it_refuses_while_a_node_serves_and_makes_and_prints_nothing() {
    let (place, _) = started_place();
    let _node = serve(place.node());
    let file = place.root.join("invitation.txt");

    let output = create(&place, &["--address", TCP, "--out", path(&file)]);

    assert!(!output.status.success(), "{output:?}");
    assert_eq!(stdout_of(&output), "");
    let stderr = stderr_of(&output);
    assert!(stderr.contains("data directory"), "{stderr}");
    assert!(stderr.contains("in use"), "{stderr}");
    assert!(!file.exists());
}

#[test]
fn it_refuses_without_a_sealed_identity_and_makes_no_key_file() {
    let place = Place::empty();
    drop(pigeon_platform::data_dir::prepare_locked(&place.data_dir).unwrap());
    let before = file_set(&place.data_dir);

    let output = create(&place, &["--address", TCP]);

    assert!(!output.status.success(), "{output:?}");
    assert_eq!(stdout_of(&output), "");
    assert!(
        stderr_of(&output).contains(IDENTITY_FILE),
        "{}",
        stderr_of(&output)
    );
    assert_eq!(file_set(&place.data_dir), before, "no key file was made");
}

#[test]
fn it_refuses_a_data_directory_that_does_not_exist_and_makes_none() {
    let place = Place::empty();

    let output = create(&place, &["--address", TCP]);

    assert!(!output.status.success(), "{output:?}");
    assert!(!place.data_dir.exists());
}

#[test]
fn it_refuses_another_operator_key_and_stores_no_token() {
    let (place, _) = started_place();
    crate::node_identity::fixture::write_key_file(&place.key_file, &[0x77; 32]);

    let output = create(&place, &["--token", "--address", TCP]);

    assert!(!output.status.success(), "{output:?}");
    assert_eq!(stdout_of(&output), "");
    assert_eq!(stdout_of(&admission_token(&place, &["list"])), "");
}

#[test]
fn the_token_needs_a_token_node_and_an_open_node_stores_none() {
    let (place, _) = started_place();

    let output = bare(&place, "info")
        .arg("--operator-key-file")
        .arg(&place.key_file)
        .args(["--mailbox-admission", "open", "--max-mailboxes", "4"])
        .args(["invitation", "create", "--token", "--address", TCP])
        .output()
        .unwrap();

    assert!(!output.status.success(), "{output:?}");
    assert_eq!(stdout_of(&output), "");
    assert!(stderr_of(&output).contains("issue needs --mailbox-admission token"));
}

#[test]
fn an_address_the_reader_would_refuse_is_named_by_its_place_and_stores_no_token() {
    let (place, _) = started_place();
    for refused in [
        "/ip4/127.0.0.1/tcp/4001",
        "/ip4/192.0.2.7/tcp/0",
        "/dns4/example.invalid/tcp/4001",
    ] {
        let output = create(&place, &["--token", "--address", TCP, "--address", refused]);

        assert!(!output.status.success(), "{refused}: {output:?}");
        assert_eq!(stdout_of(&output), "");
        let stderr = stderr_of(&output);
        assert!(stderr.contains("address 2"), "{refused}: {stderr}");
        assert!(
            !stderr.contains(refused),
            "the address is not echoed: {stderr}"
        );
    }
    assert_eq!(stdout_of(&admission_token(&place, &["list"])), "");
}

#[test]
fn nine_addresses_and_none_are_refused_and_eight_are_made() {
    let (place, _) = started_place();
    let many = |count: u16| -> Vec<String> {
        (1..=count)
            .flat_map(|index| {
                [
                    "--address".to_owned(),
                    format!("/ip4/192.0.2.7/tcp/{}", 4000 + index),
                ]
            })
            .collect()
    };
    let run = |arguments: Vec<String>| {
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        create(&place, &arguments)
    };

    assert!(!run(Vec::new()).status.success(), "none");
    let nine = run(many(9));
    assert!(!nine.status.success(), "nine");
    assert!(
        stderr_of(&nine).contains("1 to 8 addresses"),
        "{}",
        stderr_of(&nine)
    );
    let eight = run(many(8));
    assert!(eight.status.success(), "{}", stderr_of(&eight));
    assert_eq!(read(&stdout_of(&eight)).entries().len(), 8);
}

fn path(path: &Path) -> &str {
    path.to_str().unwrap()
}
