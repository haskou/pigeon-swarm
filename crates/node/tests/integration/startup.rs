// SPDX-License-Identifier: AGPL-3.0-only
//! The node binary refuses configurations that could never serve a read.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_platform::data_dir::private_tempdir;
use std::{
    io::Read as _,
    net::SocketAddr,
    num::NonZeroU64,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use clap::Parser as _;
use libp2p::{
    Multiaddr, Swarm,
    futures::StreamExt as _,
    multiaddr::Protocol,
    swarm::{ListenError, SwarmEvent},
};
use pigeon_node::{
    config::Config,
    connection_gate::Refusal,
    node::{Behaviour, build_swarm_with_identity},
    registration::{Admission, AdmissionPolicy},
    registry::MailboxRegistry as _,
    store::{MIN_MAILBOX_BYTES, SqliteMailboxStore, StoreLimits},
};
use tokio::net::{TcpSocket, UdpSocket};

use crate::common::{
    NodeProcess, TestClient, client_read_budget,
    fixture::{Fixture, provision_if_fresh},
    is_probe_answer,
    mailbox_owner::{Owner, seed_blob},
    probe_request,
};

/// How long a node that was told to refuse may take to exit before the test
/// calls it a node that started. A refusal comes before the node opens
/// anything, so it takes milliseconds; the wait stays under the 20 s floor of
/// the timeout `cargo-mutants` sets for a mutant run, so that a mutant that
/// lets the node start fails this test (a `FAIL` line) before the run is
/// ended as a timeout.
const REFUSAL_WAIT: Duration = Duration::from_secs(10);

/// Runs the node with `args` and returns what it printed on stderr after it
/// refused to start. A node that starts instead is killed after
/// [`REFUSAL_WAIT`] and fails the test, so a refusal that is missing cannot
/// hang the run.
fn refused_start_stderr(args: &[&str]) -> String {
    refused_start_stderr_in(args, private_tempdir().unwrap().path())
}

/// Like [`refused_start_stderr`] on the data directory `data_dir`, which may
/// already hold a database.
fn refused_start_stderr_in(args: &[&str], data_dir: &Path) -> String {
    let operator_key = crate::common::OperatorKeyDir::new();
    provision_if_fresh(data_dir, Fixture::A);
    let mut child = Command::new(env!("CARGO_BIN_EXE_pigeon-node"))
        .args(args)
        .args(["--listen", "/ip4/127.0.0.1/tcp/0"])
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--operator-key-file")
        .arg(operator_key.file())
        .env("NO_COLOR", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot start pigeon-node");
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > REFUSAL_WAIT {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("the node did not refuse to start with {args:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(!status.success(), "the node must not start: {stderr}");
    stderr
}

// The mailbox byte share (spec section 4.5): the start is refused, with the fix
// named, when the total cannot give every mailbox the floor.

/// The intro budget is its own and may not go below 16 MiB, which is more than
/// one sixteenth of these small totals; the tests set it.
const INTRO_BUDGET_FLAG: &str = "--intro-budget-bytes";
const INTRO_BUDGET: &str = "16777216";
/// Half of these small totals is the largest handle share, and the share must hold
/// the room of one account (1.4 MiB), so every total here is at least 3 MiB.
const SHARE_FLAG: &str = "--max-handle-share-percent";
const SHARE: &str = "50";

/// Flags of a node that admits `max_mailboxes` new mailboxes with `total` bytes.
fn open_node_flags(max_mailboxes: &'static str, total: &str) -> Vec<String> {
    [
        "--mailbox-admission",
        "open",
        "--max-mailboxes",
        max_mailboxes,
        "--max-total-bytes",
        total,
        SHARE_FLAG,
        SHARE,
        INTRO_BUDGET_FLAG,
        INTRO_BUDGET,
    ]
    .map(str::to_owned)
    .to_vec()
}

#[test]
fn a_node_that_cannot_give_each_mailbox_one_mib_refuses_to_start_and_names_both_fixes() {
    // Four slots over one byte less than 4 MiB: each would get 1 MiB - 1.
    let total = (4 * MIN_MAILBOX_BYTES - 1).to_string();
    let flags = open_node_flags("4", &total);
    let args: Vec<&str> = flags.iter().map(String::as_str).collect();
    let stderr = refused_start_stderr(&args);
    let raise = format!(
        "raise --max-total-bytes to at least {}",
        4 * MIN_MAILBOX_BYTES
    );
    assert!(stderr.contains(&raise), "{stderr}");
    assert!(
        stderr.contains("lower --max-mailboxes to at most 3"),
        "{stderr}"
    );
}

#[test]
fn a_node_that_holds_too_many_mailboxes_for_its_total_is_told_only_to_raise_the_total() {
    let data_dir = private_tempdir().unwrap();
    {
        let store = SqliteMailboxStore::open(
            &data_dir.path().join("mailboxes.db"),
            StoreLimits {
                max_total_bytes: 1 << 30,
                max_blobs_per_mailbox: 100,
                mailbox_slots: None,
            },
        )
        .unwrap();
        let admission = Admission::under(AdmissionPolicy::open(NonZeroU64::new(8).unwrap()));
        for _ in 0..3 {
            store.register(&Owner::new().record(1), admission).unwrap();
        }
    }
    // Closed admission (the default), three held mailboxes, 3 MiB - 1.
    let total = (3 * MIN_MAILBOX_BYTES - 1).to_string();
    let stderr = refused_start_stderr_in(
        &[
            "--max-total-bytes",
            &total,
            SHARE_FLAG,
            SHARE,
            INTRO_BUDGET_FLAG,
            INTRO_BUDGET,
        ],
        data_dir.path(),
    );
    let raise = format!(
        "raise --max-total-bytes to at least {}",
        3 * MIN_MAILBOX_BYTES
    );
    assert!(stderr.contains(&raise), "{stderr}");
    assert!(!stderr.contains("--max-mailboxes"), "{stderr}");
}

#[test]
fn a_node_that_opens_admission_over_a_mailbox_that_filled_the_total_refuses_and_the_named_total_starts()
 {
    let data_dir = private_tempdir().unwrap();
    let mib = usize::try_from(MIN_MAILBOX_BYTES).unwrap();
    {
        // Closed admission and no mailbox held: the one mailbox may hold the
        // whole 4 MiB total, and holds 3 MiB of it.
        let store = SqliteMailboxStore::open(
            &data_dir.path().join("mailboxes.db"),
            StoreLimits {
                max_total_bytes: 4 * MIN_MAILBOX_BYTES,
                max_blobs_per_mailbox: 100,
                mailbox_slots: None,
            },
        )
        .unwrap();
        let mailbox_id = Owner::new().id();
        seed_blob(&store, &mailbox_id, &vec![7; 3 * mib]);
    }
    // Two slots over the same total: a share of 2 MiB, 1 MiB over it.
    let total = (4 * MIN_MAILBOX_BYTES).to_string();
    let flags = open_node_flags("2", &total);
    let args: Vec<&str> = flags.iter().map(String::as_str).collect();
    let stderr = refused_start_stderr_in(&args, data_dir.path());
    let raise = format!(
        "raise --max-total-bytes to at least {}",
        6 * MIN_MAILBOX_BYTES
    );
    assert!(stderr.contains(&raise), "{stderr}");
    assert!(
        stderr.contains("lower --max-mailboxes to at most 1"),
        "{stderr}"
    );
    // The total it names starts the node on the same database.
    let named_total = (6 * MIN_MAILBOX_BYTES).to_string();
    let named = open_node_flags("2", &named_total);
    let named_args: Vec<&str> = named.iter().map(String::as_str).collect();
    let mut node = NodeProcess::spawn(data_dir.path(), &named_args);
    node.wait_log(&["listening", "/tcp/"]);
    node.stop_gracefully();
}

/// Settings that stop the node at start-up, each with the flags that set it
/// and the words its refusal names. Every refusal comes before the node
/// listens or opens a database.
const SETTINGS_THAT_STOP_THE_NODE: &[(&[&str], &str)] = &[
    // A time to live that overflows the clock is stopped by the 300 s cap
    // before the book is built; the book's own overflow check has a unit test
    // in `challenge.rs`.
    (
        &["--challenge-ttl-secs", "18446744073709551615"],
        "--challenge-ttl-secs must not exceed 300",
    ),
    (
        &["--max-challenges", "262145"],
        "--max-challenges must not exceed 262144",
    ),
    (
        &["--max-challenges", "4", "--max-challenges-per-peer", "5"],
        "must not exceed --max-challenges",
    ),
    (
        &["--max-challenges-per-prefix", "0"],
        "--max-challenges-per-prefix must be greater than zero",
    ),
    (
        &[
            "--max-challenges",
            "4",
            "--max-challenges-per-peer",
            "4",
            "--max-challenges-per-prefix",
            "5",
        ],
        "--max-challenges-per-prefix must not exceed --max-challenges",
    ),
    (
        &[
            "--max-incoming-connections",
            "600",
            "--max-parked-request-buckets",
            "599",
        ],
        "--max-parked-request-buckets must not be below --max-incoming-connections",
    ),
    (
        &["--max-parked-request-buckets", "262145"],
        "--max-parked-request-buckets must not exceed 262144",
    ),
    // 100 is the default of `libp2p-request-response`: the flag must not be
    // able to restore it (spec 4.5, "Streams per connection").
    (
        &["--max-streams-per-connection", "0"],
        "--max-streams-per-connection must be 1 to 99",
    ),
    (
        &["--max-streams-per-connection", "100"],
        "--max-streams-per-connection must be 1 to 99",
    ),
    // The request holds and the read-budget holds last as long as this timeout
    // (threat model 2.9), so the bound is checked before the node listens.
    (&["--request-timeout-secs", "121"], "--request-timeout-secs"),
    // The directory stores open at start-up: a setting that cannot work stops
    // the node before it listens.
    (
        &["--allow-new-identities", "--served-network", "7075626c6963"],
        "--max-identities",
    ),
    (&["--max-identities", "5"], "--allow-new-identities"),
    // The intro queues open at start-up, and the sweep interval is checked first.
    (
        &["--intro-expiry-sweep-secs", "0"],
        "--intro-expiry-sweep-secs must be between 60 and 86400",
    ),
    (
        &["--intro-expiry-sweep-secs", "59"],
        "--intro-expiry-sweep-secs must be between 60 and 86400",
    ),
    (
        &["--intro-expiry-sweep-secs", "86401"],
        "--intro-expiry-sweep-secs must be between 60 and 86400",
    ),
    // The publish rate of device linking is validated by `Config::validate`
    // before the node opens anything. The text is the range refusal of the
    // validation, not a parser message.
    (
        &["--linking-publish-per-hour", "61"],
        "--linking-publish-per-hour must be 1 to 60",
    ),
    (
        &["--linking-publish-burst", "21"],
        "--linking-publish-burst must be 1 to 20",
    ),
    (
        &["--linking-publish-burst", "0"],
        "--linking-publish-burst must be 1 to 20",
    ),
    (
        &["--linking-publish-per-hour", "4"],
        "--linking-publish-burst must not exceed --linking-publish-per-hour",
    ),
    // An unknown flag is the parser's refusal, naming the flag.
    (
        &["--linking-publish-per-day", "5"],
        "unexpected argument '--linking-publish-per-day'",
    ),
];

#[test]
fn a_setting_that_cannot_work_stops_the_node_at_startup_and_names_its_flag() {
    for (flags, refusal) in SETTINGS_THAT_STOP_THE_NODE {
        let stderr = refused_start_stderr(flags);
        assert!(stderr.contains(refusal), "{flags:?}: {stderr}");
    }
}

#[test]
fn a_database_that_cannot_be_opened_stops_the_node_at_startup() {
    for (file, refusal) in [
        ("directory.db", "cannot open the directory records"),
        ("intro.db", "cannot open the intro queues"),
    ] {
        let data_dir = private_tempdir().unwrap();
        // A directory where the database file belongs.
        std::fs::create_dir(data_dir.path().join(file)).unwrap();
        let stderr = refused_start_stderr_in(&[], data_dir.path());
        assert!(stderr.contains(refusal), "{file}: {stderr}");
    }
}

// The default node has no QUIC listener, an owner can still turn one on
// (spec section 4.5, "Residual, QUIC listener turned on by its owner").

/// How long after its start a node may take to report a QUIC listen address
/// the owner asked for. The default-listen test waits this long before it reads
/// what the node printed, so a QUIC line that the default node printed late
/// would still be in its output, and the owner-QUIC test shows that a QUIC
/// line comes inside it (a window shorter than the real delay would let a
/// silent QUIC listener pass).
const LISTEN_WINDOW: Duration = Duration::from_secs(5);

/// Whether `line` is `LISTEN /ip4|ip6/<address>/tcp/<port>/p2p/<peer id>` and
/// nothing else. Positive form: any other line (QUIC, a bare UDP address, an
/// extra field, other text) is not plain TCP.
fn is_plain_tcp_listen_line(line: &str) -> bool {
    let Some(address) = line.strip_prefix("LISTEN ") else {
        return false;
    };
    let Ok(address) = address.parse::<Multiaddr>() else {
        return false;
    };
    matches!(
        address.iter().collect::<Vec<_>>().as_slice(),
        [
            Protocol::Ip4(_) | Protocol::Ip6(_),
            Protocol::Tcp(_),
            Protocol::P2p(_)
        ]
    )
}

#[test]
fn a_listen_line_is_plain_tcp_only_in_its_exact_form() {
    let id = libp2p::PeerId::random();
    for (line, plain) in [
        (format!("LISTEN /ip4/10.0.0.1/tcp/4001/p2p/{id}"), true),
        (format!("LISTEN /ip6/::1/tcp/4001/p2p/{id}"), true),
        (
            format!("LISTEN /ip4/10.0.0.1/udp/4001/quic-v1/p2p/{id}"),
            false,
        ),
        (
            format!("LISTEN /ip4/10.0.0.1/udp/4001/quic/p2p/{id}"),
            false,
        ),
        (format!("LISTEN /ip4/10.0.0.1/udp/4001/p2p/{id}"), false),
        ("LISTEN /ip4/10.0.0.1/tcp/4001".to_owned(), false),
        (
            format!("LISTEN /ip4/10.0.0.1/tcp/4001/p2p/{id} extra"),
            false,
        ),
        (format!("/ip4/10.0.0.1/tcp/4001/p2p/{id}"), false),
        (String::new(), false),
    ] {
        assert_eq!(is_plain_tcp_listen_line(&line), plain, "{line}");
    }
}

#[test]
fn a_node_started_without_listen_prints_only_tcp_listen_lines() {
    let dir = private_tempdir().unwrap();
    let mut node = NodeProcess::spawn(dir.path(), &[]);
    node.wait_log(&["listening", "/tcp/"]);
    // A QUIC listener reports within LISTEN_WINDOW of the start (see the test
    // of an owner's QUIC address): the same window passes before the read.
    std::thread::sleep(LISTEN_WINDOW);
    let (stdout, _stderr) = node.stop_and_collect_output();
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(
        lines.iter().any(|line| line.starts_with("LISTEN ")),
        "the node printed no LISTEN line: {stdout:?}"
    );
    for line in &lines {
        assert!(
            is_plain_tcp_listen_line(line),
            "a node with no --listen printed a line that is not plain TCP: {line:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_quic_address_is_listened_on_served_and_warned_once() {
    let dir = private_tempdir().unwrap();
    let started = Instant::now();
    let mut node = NodeProcess::spawn(
        dir.path(),
        &[
            "--listen",
            "/ip4/127.0.0.1/tcp/0",
            "--listen",
            "/ip4/127.0.0.1/udp/0/quic-v1",
        ],
    );
    let quic = node.listen_addr("/quic-v1");
    assert!(
        started.elapsed() < LISTEN_WINDOW,
        "the QUIC listen line took {:?}, more than the window the default-listen test waits",
        started.elapsed()
    );
    let mut client = TestClient::new();
    let peer = client.connect(&quic).await;
    let answer = client.request_v1(peer, probe_request()).await.unwrap();
    assert!(is_probe_answer(&answer), "{answer:?}");

    let (_stdout, stderr) = node.stop_and_collect_output();
    let warnings: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("QUIC listener on"))
        .collect();
    assert_eq!(
        warnings.len(),
        1,
        "one warning for the one non-TCP address, once at start: {stderr}"
    );
    assert!(warnings[0].contains("WARN"), "{}", warnings[0]);
    assert!(
        warnings[0].contains("/ip4/127.0.0.1/udp/0/quic-v1"),
        "{}",
        warnings[0]
    );
    assert!(
        warnings[0].contains("docs/guide/node.md"),
        "the warning names the guide section: {}",
        warnings[0]
    );
}

// The shared handshake slots under silent QUIC Initials (the 26 a second and
// the 5 s of the signed row). The sources are real libp2p QUIC dials, so the
// node pays the real server handshake before the gate sees the connection.

/// The port of the first `/udp/` protocol of `address`.
fn udp_port_of(address: &Multiaddr) -> u16 {
    address
        .iter()
        .find_map(|protocol| match protocol {
            Protocol::Udp(port) => Some(port),
            _ => None,
        })
        .expect("a UDP address")
}

/// Waits for the node to report one TCP and one QUIC listen address.
async fn listen_addresses(node: &mut Swarm<Behaviour>) -> (Multiaddr, Multiaddr) {
    let (mut tcp, mut quic) = (None, None);
    tokio::time::timeout(Duration::from_secs(20), async {
        while tcp.is_none() || quic.is_none() {
            if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await {
                if address
                    .iter()
                    .any(|protocol| matches!(protocol, Protocol::Tcp(_)))
                {
                    tcp = Some(address);
                } else {
                    quic = Some(address);
                }
            }
        }
    })
    .await
    .expect("the node reported no listen addresses");
    (tcp.unwrap(), quic.unwrap())
}

/// A relay on `127.0.0.1` that forwards every datagram it gets to `node` and
/// drops every answer of the node (they come back to the relay's own port). A
/// client that dials the relay port sends its Initial to the node from a source
/// of its own and never sees the node's handshake flight, so its handshake never
/// completes. Returns the relay port.
async fn silent_relay(node: SocketAddr) -> (u16, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let mut datagram = vec![0_u8; 65_536];
        while let Ok((length, from)) = socket.recv_from(&mut datagram).await {
            if from != node {
                let _ = socket.send_to(&datagram[..length], node).await;
            }
        }
    });
    (port, task)
}

/// Polls `node` until `until` has passed. Returns how many connections the gate
/// refused for a full handshake pool in that time.
async fn drive_until(node: &mut Swarm<Behaviour>, until: Instant) -> usize {
    let mut refused_for_pending = 0;
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        let Ok(event) = tokio::time::timeout(left, node.select_next_some()).await else {
            break;
        };
        if let SwarmEvent::IncomingConnectionError {
            error: ListenError::Denied { cause },
            ..
        } = event
            && cause.downcast_ref::<Refusal>() == Some(&Refusal::PendingIncoming)
        {
            refused_for_pending += 1;
        }
    }
    refused_for_pending
}

/// Connects over TCP from `127.0.0.2` (another source prefix than the QUIC
/// sources, so the gate refuses it for the pool and not for its prefix) and
/// reports whether the node closed the connection at once.
async fn tcp_connection_is_closed_by_the_node(node: SocketAddr) -> bool {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
    let stream = socket.connect(node).await.unwrap();
    // A connection the node keeps waits for the Noise handshake and never
    // becomes readable.
    if tokio::time::timeout(Duration::from_secs(2), stream.readable())
        .await
        .is_err()
    {
        return false;
    }
    matches!(stream.try_read(&mut [0_u8; 1]), Ok(0) | Err(_))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_handshake_timeout_ends_a_silent_tcp_connection_and_a_silent_quic_initial_alike() {
    // 2 s is the least the setting allows. Held at 1 s on both transports, and
    // both free by 4 s: with the library defaults, TCP would still hold its slot
    // for 10 s and QUIC for 5 s.
    let mut gate = Config::try_parse_from(["pigeon-node"])
        .unwrap()
        .gate_config()
        .unwrap();
    gate.limits.handshake_timeout = Duration::from_secs(2);
    let mut node = build_swarm_with_identity(
        &crate::common::test_node_keypair(),
        Duration::from_secs(30),
        Duration::from_secs(60),
        gate,
        16,
        client_read_budget(),
        client_read_budget(),
    )
    .unwrap();
    node.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    node.listen_on("/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap())
        .unwrap();
    let (tcp, quic) = listen_addresses(&mut node).await;
    let node_id = *node.local_peer_id();
    let node_udp = SocketAddr::from(([127, 0, 0, 1], udp_port_of(&quic)));
    let tcp_socket = SocketAddr::from((
        [127, 0, 0, 1],
        match tcp.iter().nth(1) {
            Some(Protocol::Tcp(port)) => port,
            other => panic!("not a TCP address: {other:?}"),
        },
    ));

    let started = Instant::now();
    let silent_tcp = TcpSocket::new_v4().unwrap();
    silent_tcp.bind("127.0.0.2:0".parse().unwrap()).unwrap();
    let _held = silent_tcp.connect(tcp_socket).await.unwrap();
    let (port, relay) = silent_relay(node_udp).await;
    let address: Multiaddr = format!("/ip4/127.0.0.1/udp/{port}/quic-v1/p2p/{node_id}")
        .parse()
        .unwrap();
    let dial = tokio::spawn(async move {
        assert!(!TestClient::new().try_connect(&address).await);
    });

    let full = Instant::now() + Duration::from_secs(1);
    while node.behaviour().gate.ledger().pending_incoming() < 2 {
        assert!(Instant::now() < full, "the two handshakes did not start");
        drive_until(&mut node, Instant::now() + Duration::from_millis(50)).await;
    }
    drive_until(&mut node, started + Duration::from_secs(1)).await;
    assert_eq!(
        node.behaviour().gate.ledger().pending_incoming(),
        2,
        "a handshake ended before the timeout of 2 s"
    );
    drive_until(&mut node, started + Duration::from_secs(4)).await;
    assert_eq!(
        node.behaviour().gate.ledger().pending_incoming(),
        0,
        "a handshake outlived the timeout of 2 s"
    );
    relay.abort();
    dial.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_quic_initials_hold_shared_handshake_slots_for_five_seconds_and_refuse_tcp() {
    const SLOTS: u32 = 16;
    let mut gate = Config::try_parse_from(["pigeon-node"])
        .unwrap()
        .gate_config()
        .unwrap();
    gate.limits.max_pending_incoming = SLOTS;
    // The pending share of one prefix is not what this test pins.
    gate.limits.max_pending_per_prefix = SLOTS;
    let mut node = build_swarm_with_identity(
        &crate::common::test_node_keypair(),
        Duration::from_secs(30),
        Duration::from_secs(60),
        gate,
        16,
        client_read_budget(),
        client_read_budget(),
    )
    .unwrap();
    node.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    node.listen_on("/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap())
        .unwrap();
    let (tcp, quic) = listen_addresses(&mut node).await;
    let node_id = *node.local_peer_id();
    let node_udp = SocketAddr::from(([127, 0, 0, 1], udp_port_of(&quic)));
    let tcp_socket = SocketAddr::from((
        [127, 0, 0, 1],
        match tcp.iter().nth(1) {
            Some(Protocol::Tcp(port)) => port,
            other => panic!("not a TCP address: {other:?}"),
        },
    ));

    // One relay per client: each Initial reaches the node from its own port.
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..SLOTS {
        let (port, relay) = silent_relay(node_udp).await;
        tasks.push(relay);
        let address: Multiaddr = format!("/ip4/127.0.0.1/udp/{port}/quic-v1/p2p/{node_id}")
            .parse()
            .unwrap();
        // The dial ends by its own handshake timeout, unanswered.
        tasks.push(tokio::spawn(async move {
            assert!(!TestClient::new().try_connect(&address).await);
        }));
    }

    // Every Initial took a slot of the pool.
    let full = Instant::now() + Duration::from_secs(3);
    while node.behaviour().gate.ledger().pending_incoming() < SLOTS as usize {
        assert!(Instant::now() < full, "the pool did not fill");
        drive_until(&mut node, Instant::now() + Duration::from_millis(50)).await;
    }
    assert_eq!(
        node.behaviour().gate.ledger().pending_incoming(),
        SLOTS as usize
    );

    // A TCP connection of another source is refused for the full pool.
    let closed = tokio::spawn(tcp_connection_is_closed_by_the_node(tcp_socket));
    let refused = drive_until(&mut node, Instant::now() + Duration::from_secs(1)).await;
    assert!(closed.await.unwrap(), "the node kept the TCP connection");
    assert!(refused >= 1, "the gate did not refuse it for the pool");
    assert_eq!(
        node.behaviour().gate.ledger().pending_incoming(),
        SLOTS as usize
    );

    // The slots are held for the handshake timeout of QUIC: still full at 4 s,
    // free by 7 s.
    drive_until(&mut node, started + Duration::from_secs(4)).await;
    assert_eq!(
        node.behaviour().gate.ledger().pending_incoming(),
        SLOTS as usize,
        "the slots were freed before the 5 s handshake timeout"
    );
    drive_until(&mut node, started + Duration::from_secs(7)).await;
    assert_eq!(
        node.behaviour().gate.ledger().pending_incoming(),
        0,
        "the slots were still held after the 5 s handshake timeout"
    );

    // And the node takes a real connection again.
    let mut client = TestClient::new();
    let address = tcp.with_p2p(node_id).unwrap();
    let (connected, _) = tokio::join!(
        client.try_connect(&address),
        drive_until(&mut node, Instant::now() + Duration::from_secs(3)),
    );
    assert!(connected, "the node refused a connection with free slots");
    for task in tasks {
        task.abort();
    }
}
