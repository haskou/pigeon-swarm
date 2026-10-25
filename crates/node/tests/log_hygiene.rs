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
//! carried either. Since PS-527 the same traffic also runs on
//! `/pigeon/mailbox/1`: a registered record (mailbox key, write key and
//! signature), a refused record, a read challenge and a served `Get` with its
//! proof and its blob. The test plants known values in that traffic and
//! searches the node's whole output for them in every rendering a `Debug` or
//! `Display` could use.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fmt::Write as _;

use common::{
    NodeProcess, TestClient,
    intro_node::{queue_key_of, read_challenge_request, read_request, reserve_request},
    mailbox_owner::{Owner, fresh_write_key, register_request},
    random_mailbox,
    records::{Account, Device, SERVED_NETWORK, SERVED_NETWORK_HEX},
    unix_ms,
};
use libp2p::Multiaddr;
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse, RecordKind};
use pigeon_node::store::{SqliteMailboxStore, StoreLimits};
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox::{ErrorCode, Get, MailboxId, Put, Register, Request, Response},
    mailbox_v1 as v1,
};

/// Room for the one blob that each served mailbox holds.
const LIMITS: StoreLimits = StoreLimits {
    max_total_bytes: 1 << 20,
    max_blobs_per_mailbox: 10,
};

/// Printable on purpose: a blob that is logged as text is found as text.
const BLOB_MARKER: &[u8] = b"PLANTED-BLOB-MARKER-7f3a91c4e2";

/// The blob of a `/1` `Put`, also printable and unlike [`BLOB_MARKER`] in its
/// first bytes.
const PUT_MARKER: &[u8] = b"PLANTED-PUT-BLOB-5c0e8d12a7b3";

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
/// and returns what was planted on the wire. The `/0` put, register and get are
/// all denied; the `/1` mailbox of `owner` holds [`BLOB_MARKER`] in the node's
/// database (placed before the start) and serves it.
async fn serve_one_mailbox(addr: &Multiaddr, owner: &Owner) -> Vec<Planted> {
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
    // A `/0` put carries no write proof: it is denied, and its blob still must
    // not be printed.
    assert_eq!(client.request(node, put).await.unwrap(), denied);

    let get_nonce = ChallengeNonce::new([0xA7; 32]);
    let get_proof = planted_proof(0x13);
    let get = Request::Get(Get {
        mailbox_id: mailbox,
        auth_proof: get_proof.clone(),
        challenge_nonce: get_nonce,
    });
    assert_eq!(client.request(node, get).await.unwrap(), denied);

    let mut planted = vec![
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
            bytes: register_nonce.as_bytes().to_vec(),
        },
        Planted {
            label: "get nonce",
            bytes: get_nonce.as_bytes().to_vec(),
        },
    ];
    planted.extend(serve_one_v1_mailbox(&mut client, node, owner).await);
    planted
}

/// A registered record, a refused record, a read challenge and a served `Get`
/// on `/pigeon/mailbox/1`, and the values they carried.
async fn serve_one_v1_mailbox(
    client: &mut TestClient,
    node: libp2p::PeerId,
    owner: &Owner,
) -> Vec<Planted> {
    let record = owner.record(1);
    let refused = owner.record(1);
    assert_eq!(
        client
            .request_v1(node, register_request(&record))
            .await
            .unwrap(),
        v1::Response::Register
    );
    // The same version with other bytes is refused, with the one answer.
    assert_eq!(
        client
            .request_v1(node, register_request(&refused))
            .await
            .unwrap(),
        v1::Response::Error(v1::ErrorCode::Denied)
    );
    let nonce = client.challenge_v1(node, owner.id()).await;
    // Signing is randomized: build the `Get` once and plant the proof it carries.
    let get = owner.get(&node, nonce);
    let v1::Request::Get(sent) = &get else {
        unreachable!("`Owner::get` builds a `Get`");
    };
    let proof = sent.auth_proof;
    assert_eq!(
        client.request_v1(node, get).await.unwrap(),
        v1::Response::Get {
            blobs: vec![BLOB_MARKER.to_vec()]
        }
    );
    let bytes = |label, bytes: &[u8]| Planted {
        label,
        bytes: bytes.to_vec(),
    };
    let mut planted = vec![
        bytes("v1 mailbox id", owner.id().as_bytes()),
        bytes("v1 mailbox key", &record.mailbox_public_key().serialize()),
        bytes("v1 write key", &record.write_public_key().serialize()),
        bytes("v1 record signature", record.signature().as_bytes()),
        bytes("v1 refused signature", refused.signature().as_bytes()),
        bytes("v1 read nonce", nonce.as_bytes()),
        bytes("v1 read proof", &proof),
    ];
    planted.extend(serve_v1_puts(client, node, owner).await);
    planted
}

/// An accepted `Put` and every kind of refused one on `/pigeon/mailbox/1`, and
/// the values they carried: the blob, the signatures and the id of a mailbox
/// that does not exist (ADR 0021 section 2.1: no mailbox id, key or proof in a
/// log line).
async fn serve_v1_puts(
    client: &mut TestClient,
    node: libp2p::PeerId,
    owner: &Owner,
) -> Vec<Planted> {
    let now = unix_ms();
    let unknown = Owner::new();
    let accepted = owner.put(PUT_MARKER, now);
    let stale = owner.put(PUT_MARKER, now - 3_600_000);
    let forged = owner.put_signed_by(&fresh_write_key(), PUT_MARKER, now);
    let flagged = v1::Put {
        replica: true,
        ..owner.put(PUT_MARKER, now)
    };
    let for_unknown = unknown.put(PUT_MARKER, now);
    let answers = [
        (accepted.clone(), v1::Response::Put),
        (
            stale.clone(),
            v1::Response::TimestampRefused { node_time_ms: 0 },
        ),
        (forged.clone(), v1::Response::Error(v1::ErrorCode::Denied)),
        (flagged.clone(), v1::Response::Error(v1::ErrorCode::Invalid)),
        (
            for_unknown.clone(),
            v1::Response::Error(v1::ErrorCode::Denied),
        ),
    ];
    for (put, expected) in answers {
        let answer = client
            .request_v1(node, v1::Request::Put(put))
            .await
            .unwrap();
        // The refusal for a stale timestamp names the node's time, which the
        // test does not know: only its kind is compared.
        let as_expected = match (&answer, &expected) {
            (v1::Response::TimestampRefused { .. }, v1::Response::TimestampRefused { .. }) => true,
            (answer, expected) => answer == expected,
        };
        assert!(as_expected, "{answer:?}");
    }
    let bytes = |label, bytes: &[u8]| Planted {
        label,
        bytes: bytes.to_vec(),
    };
    vec![
        bytes("v1 put blob", PUT_MARKER),
        bytes("v1 put proof", &accepted.proof.signature),
        bytes("v1 stale put proof", &stale.proof.signature),
        bytes("v1 forged put proof", &forged.proof.signature),
        bytes("v1 flagged put proof", &flagged.proof.signature),
        bytes("v1 unknown put mailbox id", unknown.id().as_bytes()),
        bytes("v1 unknown put proof", &for_unknown.proof.signature),
    ]
}

/// A first message, an intro read challenge and an intro read on
/// `/pigeon/mailbox/1` for a device of `account` that this node is the
/// custodian of (PS-515), and the values they carried: the account id, the
/// queue key, the ticket, the read nonce, the read proof and the blob.
async fn serve_one_intro(addr: &Multiaddr, account: &Account) -> Vec<Planted> {
    let mut client = TestClient::new();
    let node = client.connect(addr).await;
    let device = Device::new(1);
    let requests = [
        DirectoryRequest::PublishRecord {
            kind: RecordKind::IdentityDoc,
            record: account.doc(1, &[SERVED_NETWORK]),
        },
        DirectoryRequest::PublishRecord {
            kind: RecordKind::DeviceList,
            record: account.list_of(1, &[&device]),
        },
        DirectoryRequest::PublishBundle(Box::new(account.bundle(&device, 1))),
        DirectoryRequest::PublishPrekeys(Box::new(account.batch(&node, &device, 1, 5))),
    ];
    for request in requests {
        let answer = client.directory_request(node, request).await.unwrap();
        assert!(
            !matches!(answer, DirectoryResponse::Error { .. }),
            "{answer:?}"
        );
    }
    let v1::Response::ReserveIntro { ticket } = client
        .request_v1(node, reserve_request(account, 1))
        .await
        .unwrap()
    else {
        panic!("no ticket");
    };
    // A printable blob over the 4 KiB bucket: a blob logged as text is found.
    let blob: Vec<u8> = BLOB_MARKER.iter().copied().cycle().take(5000).collect();
    let put = v1::Request::PutIntro(v1::PutIntro {
        account_id: account.id(),
        device_id: 1,
        ticket,
        blob: blob.clone(),
    });
    assert_eq!(
        client.request_v1(node, put).await.unwrap(),
        v1::Response::PutIntro
    );
    let v1::Response::Challenge { nonce } = client
        .request_v1(node, read_challenge_request(account, &device))
        .await
        .unwrap()
    else {
        panic!("no intro read challenge");
    };
    let node = client.authenticated_peer(node);
    let proof = account.intro_read_proof(&device, 1, &node, &nonce);
    assert_eq!(
        client
            .request_v1(node, read_request(account, 1, proof, nonce))
            .await
            .unwrap(),
        v1::Response::ReadIntro { blobs: vec![blob] }
    );
    // A refused ticket and a refused proof are not printed either.
    let refused_proof = planted_proof(0x29);
    let refused_nonce = ChallengeNonce::new([0x3D; 32]);
    let refused = client
        .request_v1(
            node,
            read_request(
                account,
                1,
                refused_proof.clone().try_into().unwrap(),
                refused_nonce,
            ),
        )
        .await
        .unwrap();
    assert_eq!(refused, v1::Response::Error(v1::ErrorCode::Denied));
    let bytes = |label, bytes: &[u8]| Planted {
        label,
        bytes: bytes.to_vec(),
    };
    vec![
        bytes("intro account id", &account.id()),
        bytes("intro queue key", queue_key_of(account, &device).as_bytes()),
        bytes("intro ticket", ticket.as_bytes()),
        bytes("intro read nonce", nonce.as_bytes()),
        bytes("intro read proof", &proof),
        bytes("intro refused proof", &refused_proof),
        bytes("intro refused nonce", refused_nonce.as_bytes()),
        bytes("intro blob", BLOB_MARKER),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn rust_log_trace_never_prints_payloads_proofs_or_capped_dependency_traces() {
    let dir = tempfile::tempdir().unwrap();
    // A `/0` `Put` is denied, so the blob that the `Get` serves goes into the
    // database file before the node starts.
    let (tcp_owner, quic_owner) = (Owner::new(), Owner::new());
    {
        let store = SqliteMailboxStore::open(&dir.path().join("mailboxes.db"), LIMITS).unwrap();
        for owner in [&tcp_owner, &quic_owner] {
            owner.seed(&store, BLOB_MARKER);
        }
    }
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
            "--allow-new-identities",
            "--max-identities",
            "10",
            "--served-network",
            SERVED_NETWORK_HEX,
            // The runs share one source prefix (loopback), and the request
            // rate of a prefix is inherited by its next connection: the traffic
            // of the whole test must not be dropped by it.
            "--requests-per-second",
            "1000",
            "--request-burst",
            "1000",
        ],
        "trace",
    );
    let tcp = node.listen_addr("/tcp/");
    let quic = node.listen_addr("/quic-v1");

    let mut planted = serve_one_mailbox(&tcp, &tcp_owner).await;
    planted.extend(serve_one_mailbox(&quic, &quic_owner).await);
    planted.extend(serve_one_intro(&tcp, &Account::alice()).await);
    planted.extend(serve_one_intro(&quic, &Account::bob()).await);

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
