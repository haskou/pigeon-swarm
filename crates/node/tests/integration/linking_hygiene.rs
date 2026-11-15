// SPDX-License-Identifier: AGPL-3.0-only
//! The full-size provisioning in the temporary queue and the hygiene of the
//! linking node, tests first (card PS-617, ADR 0021 §2.7, ADR 0025 §2.6.7; SL-T610
//! A36, planted bug D19).
//!
//! - A provisioning is one 256 KiB blob (ADR 0025 §2.8.1, LV8). It goes through
//!   `ReserveIntro` and `PutIntro`, draws on the linking reserve and on the
//!   writing prefix's share, and `ReadIntro` returns it only under the
//!   temporary device key. The node sees opaque bytes of that size: the
//!   `SecretPayload` and its encryption are the existing device's (PS-024).
//! - **A36**: logs at `info` and above carry no account id, queue key, source
//!   prefix or bundle byte, and the data directory holds no bundle byte and no
//!   source prefix. The log half runs under every linking test: the `IntroNode`
//!   helper watches the process log (`common::log_watch`) and fails the test at
//!   its end. The tests here add a strict one-scenario capture down to `trace`.
//! - The last test pins where each node test of ADR 0025 §6 item 12 lives.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::{fs, path::Path};

use common::{
    intro_node::{IntroNode, denied},
    linking::{
        Invitation, LIFETIME_MS, ROOMY_RATE, advance_ms, blobs_of, close, deliver_from, fetch,
        free_slots, publish_as, publish_from, published_from, read, read_challenge, read_with,
    },
    log_watch,
};
use pigeon_node::{connection_gate::SourcePrefix, intro::QueueKind};
use pigeon_proto::mailbox_v1::{ErrorCode, Response};

/// One provisioning: a message padded to the 256 KiB bucket (LV8).
const PROVISIONING_BYTES: usize = 256 * 1024;

/// A recognisable, non-repeating blob of exactly `PROVISIONING_BYTES`, so a read
/// that returns a truncated or reordered blob differs.
fn provisioning() -> Vec<u8> {
    (0..PROVISIONING_BYTES)
        .map(|index| u8::try_from((index * 31 + index / 251) % 251).unwrap())
        .collect()
}

fn quota() -> Response {
    Response::Error(ErrorCode::QuotaExceeded)
}

fn blobs(response: Response) -> Vec<Vec<u8>> {
    match response {
        Response::ReadIntro { blobs, .. } => blobs,
        other => panic!("not a read: {other:?}"),
    }
}

#[test]
fn a_full_size_provisioning_lands_in_the_temporary_queue_and_only_its_key_reads_it() {
    let node = IntroNode::new(&ROOMY_RATE);
    let invitation = published_from(&node, 20);
    let account = invitation.temporary_id();

    assert_eq!(
        deliver_from(&node, &account, 21, provisioning()),
        Response::PutIntro
    );

    // It draws on the linking reserve and on the writing prefix, and on nothing
    // else.
    let bytes = PROVISIONING_BYTES as u64;
    assert_eq!(node.intro.slice_bytes(QueueKind::Linking), bytes);
    assert_eq!(node.intro.slice_bytes(QueueKind::Stranger), 0);
    assert_eq!(node.intro.prefix_bytes(SourcePrefix::V4(21)), bytes);
    // The temporary key reads it whole.
    let read_back = blobs(read(&node, &invitation));
    assert_eq!(read_back, [provisioning()]);
    // Another temporary key, with a valid proof of its own, does not.
    let stranger = Invitation::now(&node);
    let reader = libp2p::PeerId::random();
    let nonce = read_challenge(&node, &reader, &account);
    let proof = stranger
        .temporary
        .sign_intro_read(&node.peer.to_bytes(), &nonce)
        .unwrap();
    assert_eq!(
        read_with(&node, &reader, &account, *proof.as_bytes(), nonce),
        denied()
    );
}

#[test]
fn the_reserve_floor_holds_four_provisionings_and_a_close_gives_a_place_back() {
    // B3, reserve half (ADR 0021 §2.7): 1 MiB is four provisionings, written by
    // four prefixes into the four live queues the same reserve admits; a fifth
    // blob is `QUOTA_EXCEEDED` although the stranger budget is empty, and a
    // close gives the room back.
    let node = IntroNode::new(&[
        "--intro-linking-reserve-bytes",
        "1048576",
        "--linking-publish-per-hour",
        "60",
        "--linking-publish-burst",
        "20",
    ]);
    let invitations: Vec<Invitation> = (0..4)
        .map(|index| published_from_distinct(&node, index))
        .collect();
    for (index, invitation) in invitations.iter().enumerate() {
        let writer = 40 + u32::try_from(index).unwrap();
        assert_eq!(
            deliver_from(&node, &invitation.temporary_id(), writer, provisioning()),
            Response::PutIntro,
            "provisioning {}",
            index + 1
        );
    }
    let fifth =
        |node: &IntroNode| deliver_from(node, &invitations[1].temporary_id(), 44, provisioning());
    assert_eq!(fifth(&node), quota(), "the reserve is full");
    assert_eq!(node.intro.slice_bytes(QueueKind::Stranger), 0);

    assert_eq!(close(&node, &invitations[0]), Response::CloseLinking);
    assert_eq!(fifth(&node), Response::PutIntro);
    assert_eq!(
        node.intro.slice_bytes(QueueKind::Linking),
        4 * PROVISIONING_BYTES as u64
    );
}

/// Bundles from distinct publishing prefixes, so the global cap is the only cap
/// that could refuse them.
fn published_from_distinct(node: &IntroNode, index: u32) -> Invitation {
    published_from(node, 60 + index)
}

// --- A36: disk -------------------------------------------------------------

/// A source prefix whose every rendering is distinctive: `10.20.30.40`, and an
/// IPv6 prefix with eight different groups.
const V4_PREFIX: u32 = 0x0A14_1E28;
const V6_PREFIX: u128 = 0x2a01_0b3c_0d4e_0f50_1a2b_3c4d_5e6f_7081;

fn prefix_needles() -> Vec<Vec<u8>> {
    vec![
        V4_PREFIX.to_be_bytes().to_vec(),
        V4_PREFIX.to_le_bytes().to_vec(),
        V6_PREFIX.to_be_bytes().to_vec(),
        V6_PREFIX.to_le_bytes().to_vec(),
        b"10.20.30.40".to_vec(),
        V4_PREFIX.to_string().into_bytes(),
        format!("{V6_PREFIX:x}").into_bytes(),
    ]
}

fn bundle_needles(invitation: &Invitation) -> Vec<Vec<u8>> {
    use common::linking::{DEVICE_AT, IDENTITY_AT, REGISTRATION_ID_AT};
    let bytes = invitation.bytes();
    vec![
        bytes.to_vec(),
        bytes[IDENTITY_AT..DEVICE_AT].to_vec(),
        bytes[DEVICE_AT..REGISTRATION_ID_AT].to_vec(),
        bytes[common::linking::BUNDLE_SIGNATURE_AT..].to_vec(),
    ]
}

/// Every file of the data directory and what it holds.
fn files_of(directory: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = fs::read_dir(directory)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, fs::read(&path).unwrap())
        })
        .collect();
    files.sort();
    files
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Asserts that none of `needles` is in any file of the data directory.
fn assert_absent_from_disk(node: &IntroNode, needles: &[Vec<u8>], what: &str) {
    for (name, bytes) in files_of(node.data_dir()) {
        for needle in needles {
            assert!(!contains(&bytes, needle), "{what} is in {name}");
        }
    }
}

#[test]
fn the_data_directory_holds_no_bundle_byte_and_no_source_prefix_while_the_queue_lives() {
    let node = IntroNode::new(&ROOMY_RATE);
    let invitation = Invitation::now(&node);
    assert_eq!(
        publish_from(&node, Some(SourcePrefix::V4(V4_PREFIX)), invitation.bytes()),
        Response::PublishLinkingBundle
    );
    let account = invitation.temporary_id();
    for writer in [SourcePrefix::V4(V4_PREFIX), SourcePrefix::V6(V6_PREFIX)] {
        let source = Some(writer);
        let peer = libp2p::PeerId::random();
        let reserve = pigeon_proto::mailbox_v1::Request::ReserveIntro(
            pigeon_proto::mailbox_v1::ReserveIntro {
                account_id: account,
                device_id: 1,
            },
        );
        let Response::ReserveIntro { ticket } = node.handle_from(&peer, source, &reserve) else {
            panic!("no ticket");
        };
        let put = pigeon_proto::mailbox_v1::Request::PutIntro(pigeon_proto::mailbox_v1::PutIntro {
            account_id: account,
            device_id: 1,
            ticket,
            blob: vec![0x5A; common::intro_node::INTRO_BLOB_BYTES],
        });
        assert_eq!(node.handle_from(&peer, source, &put), Response::PutIntro);
    }
    // Positive control: the scan reads what is on disk. The row of the queue
    // names the queue key, so the key must be found while the queue lives.
    let key = invitation.queue_key();
    let on_disk = files_of(node.data_dir())
        .iter()
        .any(|(_, bytes)| contains(bytes, key.as_bytes()));
    assert!(
        on_disk,
        "the scan did not find the queue key it knows is stored"
    );

    assert_absent_from_disk(&node, &bundle_needles(&invitation), "a bundle byte");
    assert_absent_from_disk(&node, &prefix_needles(), "a source prefix");

    // And nothing appears once the queue is gone.
    advance_ms(&node, LIFETIME_MS);
    node.intro.expire().unwrap();
    assert_absent_from_disk(&node, &bundle_needles(&invitation), "a bundle byte");
    assert_absent_from_disk(&node, &prefix_needles(), "a source prefix");
}

// --- A36: logs -------------------------------------------------------------

#[test]
fn a_whole_linking_life_logs_no_account_queue_key_prefix_or_bundle_at_any_level() {
    let node = IntroNode::new(&ROOMY_RATE);
    log_watch::plant_forms(
        "source prefix",
        vec![
            "10.20.30.40".to_owned(),
            V4_PREFIX.to_string(),
            format!("{V4_PREFIX:x}"),
            format!("{V4_PREFIX:X}"),
            format!("V4({V4_PREFIX})"),
        ],
    );
    let ((), output) = log_watch::capture_everything(|| {
        let honest = Invitation::now(&node);
        let source = Some(SourcePrefix::V4(V4_PREFIX));
        assert_eq!(
            publish_from(&node, source, honest.bytes()),
            Response::PublishLinkingBundle
        );
        // The refusals: a retry, another bundle, a forged one, no prefix.
        let _ = publish_from(&node, source, honest.bytes());
        let other = honest.resigned_at(common::linking::now_ms(&node) + 1);
        let _ = publish_from(&node, source, &other);
        let forged = Invitation::now(&node);
        let spliced = common::linking::splice(
            honest.bytes(),
            forged.bytes(),
            common::linking::BUNDLE_SIGNATURE_AT,
        );
        let _ = publish_from(&node, source, &spliced);
        let _ = publish_from(&node, None, honest.bytes());
        // The queue: a fetch, a write, a read, a close.
        let _ = fetch(&node, &honest.temporary_id());
        assert_eq!(
            deliver_from(&node, &honest.temporary_id(), 33, vec![0x5A; 5000]),
            Response::PutIntro
        );
        let _ = blobs_of(&read(&node, &honest));
        assert_eq!(close(&node, &honest), Response::CloseLinking);
        // The end of a grace by the sweep and by a request.
        let swept = Invitation::now(&node);
        let _ = publish_as(&node, 61, swept.bytes());
        let _ = deliver_from(&node, &swept.temporary_id(), 34, vec![0x5A; 5000]);
        advance_ms(&node, LIFETIME_MS);
        node.intro.expire().unwrap();
        let _ = fetch(&node, &swept.temporary_id());
        let _ = free_slots(&node, 62, 3);
    });
    assert!(
        !output.contains("panicked"),
        "the capture is not a test failure"
    );
    let found = log_watch::leaks_in(&output);
    assert!(found.is_empty(), "logged: {found:?}");
}

#[test]
fn the_capture_reads_what_the_node_logs_and_the_detector_finds_every_rendering() {
    // Positive controls of the two halves: a probe event is in the capture, and a
    // planted value is found in each rendering a log call could use.
    let ((), output) = log_watch::capture_everything(|| tracing::info!("hygiene probe"));
    assert!(output.contains("hygiene probe"), "{output:?}");

    let secret: Vec<u8> = (200..232).collect();
    let planted = [log_watch::Planted {
        label: "secret".to_owned(),
        forms: log_watch::renderings(&secret),
    }];
    for form in log_watch::renderings(&secret) {
        let line = format!("INFO x: got {form} end");
        assert_eq!(log_watch::leaked(&line, &planted).len(), 1, "missed {form}");
    }
    let clean = log_watch::leaked("INFO x: nothing", &planted);
    assert!(clean.is_empty(), "false positive: {clean:?}");
}

#[test]
fn the_detector_finds_a_value_printed_from_its_end_only() {
    // A log that prints only the last bytes of a value (a truncated tail) is
    // found as well as one that prints the head.
    let secret: Vec<u8> = (100..164).collect();
    let planted = [log_watch::Planted {
        label: "secret".to_owned(),
        forms: log_watch::forms_of(&secret),
    }];
    let tail = &secret[secret.len() - 12..];
    for form in log_watch::renderings(tail) {
        let line = format!("INFO x: got {form} end");
        assert_eq!(log_watch::leaked(&line, &planted).len(), 1, "missed {form}");
    }
    let middle = log_watch::renderings(&secret[20..40]);
    let found = log_watch::leaked(&middle[0], &planted);
    assert!(found.is_empty(), "false positive: {found:?}");
}

// --- ADR 0025 section 6 item 12: where each node test lives ---------------

/// Each node test of ADR 0025 §6 item 12, as (what it proves, the source of its
/// module in `tests/integration`, the module, the test function). The
/// crypto-side items (the witness, the frozen vectors, the compile-fail test of
/// the session target, the zeroize test) are PS-594 tests in `crates/crypto`.
const ITEM_12_NODE_TESTS: [(&str, &str, &str, &str); 24] = [
    (
        "foreign bundle signature",
        include_str!("linking_publish.rs"),
        "linking_publish",
        "a_bundle_with_a_bundle_signature_of_another_identity_is_denied_and_binds_nothing",
    ),
    (
        "foreign signed-prekey signature",
        include_str!("linking_publish.rs"),
        "linking_publish",
        "a_bundle_with_a_signed_prekey_signature_of_another_identity_is_denied_and_binds_nothing",
    ),
    (
        "foreign Kyber signature",
        include_str!("linking_publish.rs"),
        "linking_publish",
        "a_bundle_with_a_kyber_prekey_signature_of_another_identity_is_denied_and_binds_nothing",
    ),
    (
        "hash mismatch of the temporary id",
        include_str!("linking_publish.rs"),
        "linking_publish",
        "a_bundle_signed_for_another_account_than_the_derived_one_binds_neither_account",
    ),
    (
        "hash mismatch against the temporary id of a stored account's key (oracle vectors)",
        include_str!("linking_a4.rs"),
        "linking_a4",
        "a_bundle_signed_for_the_temporary_id_of_a_stored_accounts_key_is_denied_and_binds_nothing",
    ),
    (
        "non-canonical or torsion key",
        include_str!("linking_publish.rs"),
        "linking_publish",
        "a_non_canonical_or_torsion_curve_key_is_invalid_and_binds_nothing",
    ),
    (
        "non-canonical scalar in each signature",
        include_str!("linking_publish.rs"),
        "linking_publish",
        "a_scalar_shifted_by_the_group_order_in_any_signature_is_denied_and_binds_nothing",
    ),
    (
        "unknown version and key type bytes",
        include_str!("linking_publish.rs"),
        "linking_publish",
        "a_version_or_a_key_type_byte_the_format_does_not_know_is_invalid",
    ),
    (
        "registration id out of range",
        include_str!("linking_publish.rs"),
        "linking_publish",
        "a_registration_id_outside_one_to_three_f_f_c_is_invalid",
    ),
    (
        "byte-identical retry does not extend the expiry",
        include_str!("linking_lifecycle.rs"),
        "linking_lifecycle",
        "a_byte_identical_retry_is_applied_and_changes_neither_the_lifetime_nor_the_count",
    ),
    (
        "a different bundle for a live id is DENIED",
        include_str!("linking_publish.rs"),
        "linking_publish",
        "other_bytes_for_a_live_account_are_denied_and_the_original_is_still_fetched",
    ),
    (
        "a bundle for a stored account is DENIED",
        include_str!("linking_limits.rs"),
        "linking_limits",
        "a_bundle_whose_account_has_a_stored_identity_doc_is_denied_and_binds_nothing",
    ),
    (
        "third bundle of a prefix, no signature verified",
        include_str!("linking_publish.rs"),
        "linking_publish",
        "a_third_bundle_with_a_bad_signature_is_quota_exceeded_not_denied",
    ),
    (
        "bundle past the global cap, no signature verified",
        include_str!("linking_limits.rs"),
        "linking_limits",
        "the_default_reserve_admits_sixteen_live_bundles_and_refuses_the_seventeenth",
    ),
    (
        "created_at past W is refused with the node's time",
        include_str!("linking_publish.rs"),
        "linking_publish",
        "a_created_at_one_millisecond_past_the_window_is_timestamp_refused_with_the_node_time",
    ),
    (
        "fetch works until 120 s and not after",
        include_str!("linking_lifecycle.rs"),
        "linking_lifecycle",
        "the_fetch_window_closes_at_one_hundred_twenty_seconds_and_the_grace_keeps_the_queue",
    ),
    (
        "the queue works until the end of the grace (lazy)",
        include_str!("linking_lifecycle.rs"),
        "linking_lifecycle",
        "every_request_on_the_queue_works_one_millisecond_before_the_grace_ends_and_none_at_its_end",
    ),
    (
        "the queue is gone after the grace (sweep), blobs deleted, shares released",
        include_str!("linking_housekeeping.rs"),
        "linking_housekeeping",
        "the_sweep_deletes_the_queue_its_blobs_and_every_share_at_the_end_of_the_grace_with_no_request",
    ),
    (
        "a close with a proof for another node or account",
        include_str!("linking_lifecycle.rs"),
        "linking_lifecycle",
        "a_close_proof_for_another_node_or_another_key_is_denied_and_the_bundle_stays",
    ),
    (
        "a close with an INTRO_READ nonce",
        include_str!("linking_lifecycle.rs"),
        "linking_lifecycle",
        "a_close_nonce_of_another_purpose_peer_subject_or_age_is_denied",
    ),
    (
        "a restart leaves no linking row",
        include_str!("linking_housekeeping.rs"),
        "linking_housekeeping",
        "a_restart_leaves_no_bundle_binding_row_count_or_bucket",
    ),
    (
        "the temporary queue does not survive a restart",
        include_str!("intro_node.rs"),
        "intro_node",
        "the_intro_blobs_survive_a_restart_and_the_temporary_queues_do_not",
    ),
    (
        "no binding after a refused publish (assert_nothing_bound)",
        include_str!("linking_publish.rs"),
        "linking_publish",
        "a_bundle_with_a_bundle_signature_of_another_identity_is_denied_and_binds_nothing",
    ),
    (
        "a full-size provisioning lands and is read under the temporary key",
        include_str!("linking_hygiene.rs"),
        "linking_hygiene",
        "a_full_size_provisioning_lands_in_the_temporary_queue_and_only_its_key_reads_it",
    ),
];

#[test]
fn every_node_test_of_adr_0025_item_12_named_here_exists() {
    for (what, source, module, function) in ITEM_12_NODE_TESTS {
        assert!(
            source.contains(&format!("fn {function}(")),
            "{what}: `{module}::{function}` does not exist"
        );
    }
}
