// SPDX-License-Identifier: AGPL-3.0-only
//! Private networks with the real binary: which key files let a network run,
//! which stop the start, that no log holds the `pnet` key (ADR 0031 sections
//! 5.3, 5.6 and 5.8), and that a client needs no key while a private listener
//! refuses it (ADR 0018 section 8, O8). The key comes only from sealed files.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{fs, net::TcpListener, path::Path, process::Command};

use libp2p::{Multiaddr, pnet::PreSharedKey};
use pigeon_crypto::node_keys::{
    NodeInstance, OperatorKey, open_network_key, seal_network_key_for_tests,
};
use pigeon_node_charter::NodeCharter;
use pigeon_platform::{data_dir::private_tempdir, locked_memory::LockedBytes};
use pigeon_proto::{
    directory::{DirectoryRequest, RecordKind},
    identity_records::NetworkId,
};

use crate::{
    common::{NodeProcess, OPERATOR_KEY_BYTES, TestClient, raw_streams::RawClient, test_keypair},
    key_canary::assert_log_clean,
    node_identity::fixture::{
        OPERATOR_KEY, OTHER_OPERATOR_KEY, Place, file_set, log_until, node, refuse, serve,
        write_key_file,
    },
};

/// The network of these tests and another one.
const NETWORK: u8 = 0x0a;
const OTHER_NETWORK: u8 = 0x0b;
/// A key with no repeated byte, so that no other text matches its forms.
const PNET_KEY: [u8; 32] = *b"\x91\x1c\xe7\x3a\x5d\xf2\x08\xb4\x6e\xc9\x27\xd1\x83\x4b\xfa\x10\
                             \xa5\x76\x0f\xdc\x39\x62\xbe\x15\xc8\x9d\x54\xe3\x2b\x70\x8a\xf6";

fn network(byte: u8) -> NetworkId {
    NetworkId::new(vec![byte]).unwrap()
}

/// The name of the `pnet` key file of `byte`.
fn key_file(byte: u8) -> String {
    format!("pnet.{}.v1", NodeInstance::Private(network(byte)).locator())
}

fn block(bytes: &[u8; 32]) -> LockedBytes<32> {
    let mut block = LockedBytes::<32>::zeroed();
    block.bytes_mut().copy_from_slice(bytes);
    block
}

/// Seals [`PNET_KEY`] for the network `sealed_for` under `operator_key` and
/// writes it as the key file of the network `slot` in `data_dir`.
pub fn seal_key_file(data_dir: &Path, operator_key: &[u8; 32], sealed_for: u8, slot: u8) {
    let charter = NodeCharter::mint();
    let operator_key = OperatorKey::from_file_block(&charter, block(operator_key)).unwrap();
    let sealed = seal_network_key_for_tests(
        &charter,
        &operator_key,
        &network(sealed_for),
        block(&PNET_KEY),
    )
    .unwrap();
    write_key_file(&data_dir.join(key_file(slot)), sealed.as_bytes());
}

/// The key that the file of `byte` in `data_dir` holds, for a client that is no
/// node: it comes from the sealed file too.
pub fn network_key(data_dir: &Path, operator_key: &[u8; 32], byte: u8) -> PreSharedKey {
    let charter = NodeCharter::mint();
    let operator_key = OperatorKey::from_file_block(&charter, block(operator_key)).unwrap();
    let sealed = fs::read(data_dir.join(key_file(byte))).unwrap();
    open_network_key(&charter, &operator_key, &network(byte), &sealed)
        .unwrap()
        .with_pnet_key_bytes(|bytes| PreSharedKey::new(*bytes))
}

/// Writes a key file of [`NETWORK`] on `place`.
fn seal(place: &Place, operator_key: &[u8; 32], sealed_for: u8) {
    seal_key_file(&place.data_dir, operator_key, sealed_for, NETWORK);
}

/// The node on `place` at the most verbose log level with [`NETWORK`] and `more`.
fn private_node(place: &Place, more: &[&str]) -> Command {
    let mut command = node(place, Some(&place.key_file), "trace");
    command.args(["--private-network", "0a"]).args(more);
    command
}

/// Every printed form of the key is searched in `log`.
fn assert_no_key(log: &str) {
    assert_log_clean(
        log,
        &[
            ("network key", PNET_KEY.to_vec()),
            ("operator key", OPERATOR_KEY.to_vec()),
        ],
    );
}

#[test]
fn a_network_without_a_key_file_warns_once_and_the_public_instance_serves() {
    let place = Place::new();
    let log = serve(private_node(&place, &[])).stop();
    let path = place.file(&key_file(NETWORK));
    let warnings: Vec<_> = log
        .lines()
        .filter(|line| line.contains("a private network has no key file"))
        .collect();
    assert_eq!(warnings.len(), 1, "{log}");
    assert!(warnings[0].contains("WARN"), "{}", warnings[0]);
    assert!(
        warnings[0].contains(&path.display().to_string()),
        "{}",
        warnings[0]
    );
    assert!(!log.contains("private network listening"), "{log}");
    let raised = log
        .lines()
        .find(|line| line.contains("the default intro budget is raised"));
    assert!(
        raised.is_some_and(|line| line.contains("134217728")),
        "{log}"
    );
}

#[test]
fn a_node_with_three_private_networks_starts_with_the_defaults() {
    let place = Place::new();
    let networks = ["--private-network", "0b,0c"];
    serve(private_node(&place, &networks)).stop();
}

#[test]
fn a_key_file_that_does_not_open_stops_the_start_beside_good_identity_files() {
    for (label, operator_key, sealed_for) in [
        ("another operator key", &OTHER_OPERATOR_KEY, NETWORK),
        ("another network", &OPERATOR_KEY, OTHER_NETWORK),
    ] {
        let place = Place::new();
        // The first start makes the node secret and the identity of the network.
        seal(&place, &OPERATOR_KEY, NETWORK);
        serve(private_node(&place, &[])).stop();
        fs::remove_file(place.file(&key_file(NETWORK))).unwrap();
        seal(&place, operator_key, sealed_for);
        let before = file_set(&place.data_dir);

        let refusal = refuse(private_node(&place, &[]));
        let path = place.file(&key_file(NETWORK));
        let expected = format!("cannot open node key file {}", path.display());
        assert!(
            refusal.reason().contains(&expected),
            "{label}: {}",
            refusal.reason()
        );
        assert_eq!(file_set(&place.data_dir), before, "{label}");
        assert_no_key(&format!("{}{}", refusal.stdout, refusal.stderr));
    }
}

/// A port of the loopback address that was free a moment ago.
pub fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
fn a_private_listen_address_that_the_host_does_not_have_stops_the_start_and_is_named() {
    let place = Place::new();
    seal(&place, &OPERATOR_KEY, NETWORK);
    let port = free_port();
    let listening_on = |host: &str| {
        let listen = format!("0a=/ip4/{host}/tcp/{port}");
        private_node(&place, &["--private-listen", &listen])
    };

    // An address of the documentation block (RFC 5737), which no host has.
    let refusal = refuse(listening_on("192.0.2.1"));
    let expected = format!("cannot listen on /ip4/192.0.2.1/tcp/{port}");
    assert!(refusal.reason().contains(&expected), "{}", refusal.reason());

    let log = serve(listening_on("127.0.0.1")).stop();
    assert!(log.contains("private network listening"), "{log}");
}

/// The `/p2p/<peer-id>` part of the line that reports the private listener.
pub fn private_peer(log: &str) -> String {
    let line = log
        .lines()
        .find(|line| line.contains("private network listening"))
        .unwrap_or_else(|| panic!("no private listener in:\n{log}"));
    let start = line.find("/p2p/").unwrap();
    line[start..]
        .split_whitespace()
        .next()
        .unwrap()
        .trim_end_matches('"')
        .to_owned()
}

#[test]
fn two_members_connect_and_no_log_holds_the_network_key() {
    let (there, here) = (Place::new(), Place::new());
    seal(&there, &OPERATOR_KEY, NETWORK);
    seal(&here, &OPERATOR_KEY, NETWORK);
    let listen = format!("0a=/ip4/127.0.0.1/tcp/{}", free_port());
    // One start reports the identity that the next start keeps.
    let first = serve(private_node(&there, &["--private-listen", &listen])).stop();
    let peer = format!("{listen}{}", private_peer(&first));
    let mut listener = serve(private_node(&there, &["--private-listen", &listen]));
    let dialer = {
        let network = ["--private-network", "0a", "--private-peer", &peer];
        log_until(&here, "trace", &network, "private peer connected")
    };
    let of_listener = listener.stop();
    assert!(
        of_listener.contains("private peer connected"),
        "{of_listener}"
    );
    for log in [&first, &dialer, &of_listener] {
        assert_no_key(log);
    }
}

/// A client is no member of a network, so the check of a private listener must never reach the
/// endpoint that serves clients. What a private instance does with a connection that is not TCP is
/// in `private_network_gate`.
#[tokio::test]
async fn a_client_without_the_network_key_is_served_and_the_private_listener_refuses_it() {
    let dir = private_tempdir().unwrap();
    seal_key_file(dir.path(), &OPERATOR_KEY_BYTES, NETWORK, NETWORK);
    let private = format!("/ip4/127.0.0.1/tcp/{}", free_port());
    let node = NodeProcess::spawn(
        dir.path(),
        &[
            "--listen",
            "/ip4/127.0.0.1/tcp/0",
            "--private-network",
            "0a",
            "--private-listen",
            &format!("0a={private}"),
            "--handshake-timeout-secs",
            "2",
        ],
    );
    let public = node.listen_addr("/tcp/");
    let peer = private_peer(&node.wait_log(&["private network listening"]));
    let private: Multiaddr = format!("{private}{peer}").parse().unwrap();
    let request = || DirectoryRequest::FetchRecord {
        kind: RecordKind::Profile,
        account_id: [1; 32],
    };

    let mut client = TestClient::new();
    let endpoint = client.connect(&public).await;
    let answer = client.directory_request(endpoint, request()).await;
    let admitted = client.try_connect(&private).await;
    let later = client.directory_request(endpoint, request()).await;

    assert!(answer.is_ok(), "the client endpoint answers: {answer:?}");
    assert!(
        !admitted,
        "a client without the key is on the private listener"
    );
    assert!(
        later.is_ok(),
        "the refusal does not reach the client endpoint"
    );
    // It panics when the handshake fails: the listener is up and the key alone opens it.
    let key = network_key(dir.path(), &OPERATOR_KEY_BYTES, NETWORK);
    RawClient::connect_pnet_as(&private, &test_keypair(), key).await;
}
