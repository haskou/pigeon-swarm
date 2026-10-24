// SPDX-License-Identifier: AGPL-3.0-only
//! PS-143 criterion 2, with the real binary: whatever `RUST_LOG` says, the node
//! never prints a payload, a mailbox id, a proof or a challenge nonce, and the
//! dependencies the audit found risky (`docs/security-logging.md`) stay
//! quiet.
//!
//! The node runs with `RUST_LOG=trace` and serves a put, a challenge request,
//! a register and a get that carry planted proofs over TCP (noise + yamux) and
//! over QUIC (quinn). The `/pigeon/mailbox/0` register and get are denied
//! since PS-498, which is the point: a refused request must not print what it
//! carried either. The test plants known values in that traffic and searches
//! the node's whole output for them in every rendering a `Debug` or `Display`
//! could use.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fmt::Write as _;

use common::{NodeProcess, TestClient, random_mailbox};
use libp2p::Multiaddr;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox::{ErrorCode, Get, MailboxId, Put, Register, Request, Response},
};

/// Printable on purpose: a blob that is logged as text is found as text.
const BLOB_MARKER: &[u8] = b"PLANTED-BLOB-MARKER-7f3a91c4e2";

/// Targets whose `trace` output the audit found unsafe (see the audit doc).
/// A line of the node's log names its target right after the level.
const CAPPED_TARGETS: [&str; 1] = ["quinn_proto"];

/// How many leading bytes of a secret must match for it to count as printed:
/// long enough that two random values never collide, short enough that a
/// value truncated by a `Debug` impl is still caught.
const MATCH_PREFIX: usize = 12;

/// A value that must not reach the output, with a label for the failure.
struct Planted {
    label: &'static str,
    bytes: Vec<u8>,
}

/// Every way a log call could render `bytes`, all derived from the leading
/// [`MATCH_PREFIX`] bytes (the whole value if shorter).
fn renderings(bytes: &[u8]) -> Vec<String> {
    let head = &bytes[..bytes.len().min(MATCH_PREFIX)];
    let hex = |upper: bool| {
        head.iter()
            .map(|byte| {
                if upper {
                    format!("{byte:02X}")
                } else {
                    format!("{byte:02x}")
                }
            })
            .collect::<String>()
    };
    let decimal = |separator: &str| {
        head.iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(separator)
    };
    let escaped = head.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "\\x{byte:02x}");
        text
    });
    let mut forms = vec![hex(false), hex(true), decimal(", "), decimal(","), escaped];
    if head.iter().all(u8::is_ascii_graphic) {
        forms.push(String::from_utf8_lossy(head).into_owned());
    }
    forms
}

/// The labels of the planted values found in `output`, in any rendering.
fn leaked(output: &str, planted: &[Planted]) -> Vec<String> {
    planted
        .iter()
        .flat_map(|value| {
            renderings(&value.bytes)
                .into_iter()
                .filter(|form| output.contains(form.as_str()))
                .map(|form| format!("{} as {form}", value.label))
        })
        .collect()
}

/// Whether `line` was logged by `target`: its target is the token that ends in
/// a colon (`quinn_proto::connection:`), which tells it from a type name that
/// merely contains the crate's name.
fn logged_by(line: &str, target: &str) -> bool {
    line.split_whitespace().any(|token| {
        token
            .strip_suffix(':')
            .is_some_and(|module| module == target || module.starts_with(&format!("{target}::")))
    })
}

/// The lines of `output` that `target` logged, at `TRACE` only when `trace_only`.
fn lines_of<'a>(output: &'a str, target: &str, trace_only: bool) -> Vec<&'a str> {
    output
        .lines()
        .filter(|line| (!trace_only || line.contains(" TRACE ")) && logged_by(line, target))
        .collect()
}

fn mailbox_bytes(mailbox: MailboxId) -> Vec<u8> {
    mailbox.as_bytes().to_vec()
}

/// A proof that is recognisable in a log in any rendering: no two bytes alike.
fn planted_proof(first: u8) -> Vec<u8> {
    (0..64)
        .map(|offset| first.wrapping_add(offset * 3))
        .collect()
}

/// Sends a put, a register and a get that carry planted values over `addr`,
/// and returns what was planted on the wire. The register and the get are
/// denied; the put is stored.
async fn serve_one_mailbox(addr: &Multiaddr) -> Vec<Planted> {
    let mut client = TestClient::new();
    let node = client.connect(addr).await;
    let mailbox = random_mailbox();
    let denied = Response::Error(ErrorCode::Denied);

    let register_nonce = ChallengeNonce::new([0x6B; 32]);
    let register_proof = planted_proof(0x81);
    let register = Request::Register(Register {
        mailbox_id: mailbox,
        public_key: [0x05; 33],
        proof: register_proof.clone(),
        challenge_nonce: register_nonce,
    });
    assert_eq!(client.request(node, register).await.unwrap(), denied);

    let put = Request::Put(Put {
        mailbox_id: mailbox,
        blob: BLOB_MARKER.to_vec(),
        replica: false,
    });
    assert_eq!(client.request(node, put).await.unwrap(), Response::Put);

    let get_nonce = ChallengeNonce::new([0xA7; 32]);
    let get_proof = planted_proof(0x13);
    let get = Request::Get(Get {
        mailbox_id: mailbox,
        auth_proof: get_proof.clone(),
        challenge_nonce: get_nonce,
    });
    assert_eq!(client.request(node, get).await.unwrap(), denied);

    let nonce_bytes = |nonce: &ChallengeNonce| nonce.as_bytes().to_vec();
    vec![
        Planted {
            label: "blob",
            bytes: BLOB_MARKER.to_vec(),
        },
        Planted {
            label: "mailbox id",
            bytes: mailbox_bytes(mailbox),
        },
        Planted {
            label: "register proof",
            bytes: register_proof,
        },
        Planted {
            label: "get proof",
            bytes: get_proof,
        },
        Planted {
            label: "register nonce",
            bytes: nonce_bytes(&register_nonce),
        },
        Planted {
            label: "get nonce",
            bytes: nonce_bytes(&get_nonce),
        },
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn rust_log_trace_never_prints_payloads_proofs_or_capped_dependency_traces() {
    let dir = tempfile::tempdir().unwrap();
    let mut node = NodeProcess::spawn_with_log(
        dir.path(),
        &[
            "--listen",
            "/ip4/127.0.0.1/tcp/0",
            "--listen",
            "/ip4/127.0.0.1/udp/0/quic-v1",
            "--allow-new-mailboxes",
            "--max-mailboxes",
            "4",
        ],
        "trace",
    );
    let tcp = node.listen_addr("/tcp/");
    let quic = node.listen_addr("/quic-v1");

    let mut planted = serve_one_mailbox(&tcp).await;
    planted.extend(serve_one_mailbox(&quic).await);

    let (stdout, stderr) = node.stop_and_collect_output();
    let output = format!("{stdout}\n{stderr}");

    // Not vacuous: `trace` is in effect for the dependencies that stay open.
    assert!(
        output.lines().any(|line| line.contains(" TRACE ")),
        "RUST_LOG=trace produced no TRACE line; the test proves nothing:\n{output}"
    );
    // Both transports were exercised and traced. Everything `quinn_proto`
    // traces is capped, so the QUIC side is shown by a TRACE line of the
    // connection span (its remote address is a `/udp/` one); the TCP side by
    // `libp2p_noise`, which only the TCP path runs.
    assert!(
        !lines_of(&output, "libp2p_noise", true).is_empty(),
        "no TRACE line from libp2p_noise: the TCP path was not traced"
    );
    assert!(
        output.lines().any(
            |line| line.contains(" TRACE ") && line.contains("remote_addr=/ip4/127.0.0.1/udp/")
        ),
        "no TRACE line for a QUIC connection: the QUIC path was not traced"
    );
    assert!(
        leaked(&output, &planted).is_empty(),
        "the node printed planted values: {:?}",
        leaked(&output, &planted)
    );
    for target in CAPPED_TARGETS {
        let lines = lines_of(&output, target, true);
        assert!(
            lines.is_empty(),
            "{target} traced despite the cap: {lines:?}"
        );
    }
    // `yamux` logs through the `log` crate, which the node does not bridge: it
    // must print nothing at any level (a bridged record would also show its
    // frame headers). The protocol name `/yamux/1.0.0` legitimately appears in
    // negotiation lines, hence the target test.
    let bridged = lines_of(&output, "yamux", false);
    assert!(
        bridged.is_empty(),
        "yamux records got through the `log` bridge: {bridged:?}"
    );
}

#[test]
fn the_detector_finds_a_value_in_every_rendering_and_ignores_others() {
    let secret: Vec<u8> = (200..232).collect();
    let planted = [Planted {
        label: "secret",
        bytes: secret.clone(),
    }];
    for form in renderings(&secret) {
        let line = format!("TRACE x: got {form} end");
        assert_eq!(leaked(&line, &planted).len(), 1, "missed rendering {form}");
    }
    // A value cut short by a `Debug` impl is still found.
    let cut_short = "200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211";
    assert_eq!(
        leaked(cut_short, &planted).len(),
        1,
        "missed a truncated print"
    );
    let clean = leaked("TRACE x: nothing to see", &planted);
    assert!(clean.is_empty(), "false positive: {clean:?}");
    let marker = [Planted {
        label: "blob",
        bytes: BLOB_MARKER.to_vec(),
    }];
    assert_eq!(leaked("blob=PLANTED-BLOB", &marker).len(), 1, "missed text");
}

#[test]
fn the_target_finder_reads_the_target_and_the_level() {
    let trace = "2026-10-22T10:00:00Z TRACE span{id=1}: quinn_proto::connection: got frame";
    assert_eq!(lines_of(trace, "quinn_proto", true).len(), 1);
    assert_eq!(lines_of(trace, "libp2p_noise", true).len(), 0);
    let debug = "2026-10-22T10:00:00Z DEBUG quinn_proto::connection: got frame";
    assert_eq!(lines_of(debug, "quinn_proto", true).len(), 0);
    assert_eq!(lines_of(debug, "quinn_proto", false).len(), 1);
    // A type name that contains the crate name is not a log target.
    assert!(!logged_by(
        "TRACE libp2p_core::choice: Map<libp2p_yamux::Config>",
        "yamux"
    ));
    assert!(!logged_by(
        "TRACE libp2p_swarm: protocol /yamux/1.0.0",
        "yamux"
    ));
    assert!(logged_by(
        "TRACE yamux::connection: new connection",
        "yamux"
    ));
}
