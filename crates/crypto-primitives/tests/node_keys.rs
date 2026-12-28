// SPDX-License-Identifier: AGPL-3.0-only
//! The node key blocks of the primitive layer (ADR 0031 sections 5.1, 5.2 and
//! 6.2; ADR 0013 rows 11, 12, 37 to 40 and 45), through their public functions only:
//! the operator key refuses an all-zero block, every node row matches its
//! OpenSSL known answer (`crates/crypto/tests/vectors/hedge_kat.txt`), a wrong
//! shape is refused before `R` is drawn, a failed open leaves no plaintext,
//! and under a constant `R` the rows still differ by their inputs.
//!
//! `open_block_into` takes the AAD as given and does not know a
//! kind (the slot and its AAD are built in `pigeon-crypto`), so these tests read
//! the plaintext of any body through it.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_crypto_primitives::node_keys::{
    AllZeroKey, NodeHedgeKey, NodeSecret, OpenError, OperatorKey,
};
use pigeon_crypto_primitives::random::hedge::{ShapeError, with_planted_r};

/// The `R` of the known answers: a0 a1 .. bf.
const R: [u8; 32] = counting(0xa0);
/// The operator key of the known answers: 40 41 .. 5f.
const OPERATOR_KEY: [u8; 32] = counting(0x40);
/// The network id of the known answers: 10 11 .. 1f.
const NETWORK_ID: [u8; 16] = counting(0x10);
/// The AAD label of a sealed node key file (ADR 0031 section 5.2).
const AAD_LABEL: &[u8] = b"pigeon.node.sealed-key.v1";
/// Kind byte of the identity seed file.
const KIND_IDENTITY: u8 = 0x01;
/// Kind byte of the node secret file.
const KIND_NODE_SECRET: u8 = 0x02;
/// Kind byte of the `pnet` key file.
const KIND_PNET: u8 = 0x03;
/// A `pnet` key of the tests: 60 61 .. 7f.
const PNET_KEY: [u8; 32] = counting(0x60);
/// The longest AAD the seal takes: label (25) + version, kind, n (3) + 255.
const LONGEST_AAD: usize = 283;
/// The longest network id.
const LONGEST_NETWORK_ID: usize = 255;
/// Nonce (12) + ciphertext (32) + tag (16).
const BODY_LEN: usize = 60;

/// Bytes `start, start + 1, ..`.
const fn counting<const N: usize>(start: u8) -> [u8; N] {
    let mut bytes = [0_u8; N];
    let mut index = 0;
    while index < N {
        #[allow(clippy::cast_possible_truncation)]
        let offset = index as u8;
        bytes[index] = start.wrapping_add(offset);
        index += 1;
    }
    bytes
}

/// A row of `hedge_kat.txt`, computed by OpenSSL outside the `hkdf` crate.
fn kat<const N: usize>(key: &str) -> [u8; N] {
    let text = include_str!("../../crypto/tests/vectors/hedge_kat.txt");
    let prefix = format!("{key} = ");
    let mut rows = text.lines().filter_map(|line| line.strip_prefix(&prefix));
    let value = rows.next().unwrap_or_else(|| panic!("no row {key}"));
    assert!(rows.next().is_none(), "row {key} twice");
    let bytes: Vec<u8> = (0..value.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&value[at..at + 2], 16).expect("hex"))
        .collect();
    bytes.try_into().expect("length")
}

/// The process context of rows 39 and 40: u64 BE start time ‖ u64 BE counter.
fn context(start_millis: u64, counter: u64) -> [u8; 16] {
    let mut bytes = [0_u8; 16];
    bytes[..8].copy_from_slice(&start_millis.to_be_bytes());
    bytes[8..].copy_from_slice(&counter.to_be_bytes());
    bytes
}

/// The context of the known answers: start 1792800000123 ms, counter 5.
fn kat_context() -> [u8; 16] {
    context(1_792_800_000_123, 5)
}

/// `"pigeon.node.sealed-key.v1" ‖ 0x01 ‖ kind ‖ n ‖ network id`.
fn aad(kind: u8, network_id: &[u8]) -> Vec<u8> {
    let mut aad = AAD_LABEL.to_vec();
    aad.extend_from_slice(&[
        0x01,
        kind,
        u8::try_from(network_id.len()).expect("short id"),
    ]);
    aad.extend_from_slice(network_id);
    aad
}

fn operator_key(bytes: [u8; 32]) -> OperatorKey {
    OperatorKey::from_file_bytes(&bytes).expect("a non-zero operator key")
}

/// Runs `body` with every hedged draw of this process using `r`.
fn planted<T>(r: [u8; 32], body: impl FnOnce() -> T) -> T {
    let mut body = Some(body);
    let mut result = None;
    with_planted_r(r, &mut || result = body.take().map(|run| run()));
    result.expect("the body ran once")
}

/// The plaintext of a sealed body: `open_block_into` takes any
/// AAD and kind, so it reads the node secret of a node secret body too.
fn plaintext(key: &OperatorKey, aad: &[u8], body: &[u8; BODY_LEN]) -> [u8; 32] {
    let mut out = [0_u8; 32];
    key.open_block_into(aad, body, &mut out)
        .expect("the body opens under its key and AAD");
    out
}

fn seal_node_secret(key: &OperatorKey, context: &[u8; 16], network_id: &[u8]) -> [u8; BODY_LEN] {
    key.seal_new_node_secret(&aad(KIND_NODE_SECRET, network_id), context, network_id)
        .expect("the shape of a node secret seal")
}

fn seal_identity_seed(
    key: &OperatorKey,
    node_secret: &NodeSecret,
    context: &[u8; 16],
    network_id: &[u8],
) -> [u8; BODY_LEN] {
    key.seal_new_identity_seed(
        node_secret,
        &aad(KIND_IDENTITY, network_id),
        context,
        network_id,
    )
    .expect("the shape of an identity seed seal")
}

/// A node secret of the network, sealed and opened again (its only producer).
fn node_secret_of(key: &OperatorKey, r: [u8; 32], counter: u64, network_id: &[u8]) -> NodeSecret {
    let body = planted(r, || {
        seal_node_secret(key, &context(7, counter), network_id)
    });
    key.open_node_secret(&aad(KIND_NODE_SECRET, network_id), &body)
        .expect("the node secret opens")
}

/// ADR 0031 section 5.1 rule 1: an all-zero operator key is refused; a block
/// with a single non-zero byte at either end is a key (the check reads every
/// byte, not the first or the last).
#[test]
fn operator_key_refuses_all_zero_and_takes_every_other_block() {
    assert!(matches!(
        OperatorKey::from_file_bytes(&[0; 32]),
        Err(AllZeroKey)
    ));
    let mut last = [0_u8; 32];
    last[31] = 1;
    assert!(OperatorKey::from_file_bytes(&last).is_ok(), "last byte set");
    let mut first = [0_u8; 32];
    first[0] = 1;
    assert!(
        OperatorKey::from_file_bytes(&first).is_ok(),
        "first byte set"
    );
}

/// ADR 0013 rows 37, 38 and 39: the node secret is hedged with `OHK` (plain
/// HKDF of the operator key) over the process context ‖ u8 len(network id) ‖
/// network id, and the nonce of its file with `OHK` over that secret and the
/// u16 BE length-prefixed AAD (`node-secret`, `node-file-nonce`; the
/// `operator-hedge-key` row is their `S`).
#[test]
fn the_node_secret_and_its_nonce_match_their_openssl_known_answers() {
    let key = operator_key(OPERATOR_KEY);
    let body = planted(R, || seal_node_secret(&key, &kat_context(), &NETWORK_ID));
    assert_eq!(
        plaintext(&key, &aad(KIND_NODE_SECRET, &NETWORK_ID), &body),
        kat::<32>("node-secret")
    );
    assert_eq!(body[..12], kat::<12>("node-file-nonce"));
}

/// ADR 0013 rows 11, 40 and 38: the identity seed is hedged with `NHK` (plain
/// HKDF of the node secret, derived inside the seal) over the context of row
/// 39, and the nonce of its file with `OHK` over that seed and its AAD
/// (`node-identity-key`, `node-identity-file-nonce`; `node-hedge-key` is the
/// `S` of the first).
#[test]
fn the_identity_seed_and_its_nonce_match_their_openssl_known_answers() {
    let key = operator_key(OPERATOR_KEY);
    let node_secret_body = planted(R, || seal_node_secret(&key, &kat_context(), &NETWORK_ID));
    let node_secret = key
        .open_node_secret(&aad(KIND_NODE_SECRET, &NETWORK_ID), &node_secret_body)
        .expect("the node secret opens");
    let body = planted(R, || {
        seal_identity_seed(&key, &node_secret, &kat_context(), &NETWORK_ID)
    });
    assert_eq!(
        plaintext(&key, &aad(KIND_IDENTITY, &NETWORK_ID), &body),
        kat::<32>("node-identity-key")
    );
    assert_eq!(body[..12], kat::<12>("node-identity-file-nonce"));
}

/// A sealed body opens under its key and AAD, and under no other AAD or key.
#[test]
fn a_sealed_body_opens_only_under_its_key_and_aad() {
    let key = operator_key(OPERATOR_KEY);
    let body = seal_node_secret(&key, &context(1, 0), &NETWORK_ID);
    let own_aad = aad(KIND_NODE_SECRET, &NETWORK_ID);
    assert!(key.open_node_secret(&own_aad, &body).is_ok());
    assert!(
        key.open_node_secret(&aad(KIND_IDENTITY, &NETWORK_ID), &body)
            .is_err(),
        "another AAD"
    );
    let other = operator_key(counting(0x41));
    assert!(
        other.open_node_secret(&own_aad, &body).is_err(),
        "another key"
    );
}

/// The body of a sealed `pnet` key opens to the key, and every changed byte of
/// its AAD (label, version, kind, `n` and network id) fails the open.
#[test]
fn a_sealed_pnet_key_opens_to_itself_and_under_no_other_aad() {
    let key = operator_key(OPERATOR_KEY);
    let own_aad = aad(KIND_PNET, &NETWORK_ID);
    let body = key
        .seal_network_key_for_tests(&own_aad, &PNET_KEY)
        .expect("the shape of a pnet key seal");
    assert_eq!(plaintext(&key, &own_aad, &body), PNET_KEY);
    for index in 0..own_aad.len() {
        let mut other_aad = own_aad.clone();
        other_aad[index] ^= 0x01;
        let mut out = [0_u8; 32];
        assert_eq!(
            key.open_block_into(&other_aad, &body, &mut out),
            Err(OpenError::TagMismatch),
            "AAD byte {index}"
        );
    }
}

/// ADR 0031 section 5.2: a tag failure builds no key value and leaves the
/// target block zeroed (the AEAD writes the unauthenticated plaintext first),
/// for a changed tag, a changed ciphertext, another AAD and another key.
#[test]
fn a_failed_open_leaves_no_plaintext() {
    let key = operator_key(OPERATOR_KEY);
    let own_aad = aad(KIND_IDENTITY, &NETWORK_ID);
    let node_secret = node_secret_of(&key, [3; 32], 0, &NETWORK_ID);
    let body = seal_identity_seed(&key, &node_secret, &context(1, 0), &NETWORK_ID);
    let other = operator_key(counting(0x41));
    let mut changed_tag = body;
    changed_tag[BODY_LEN - 1] ^= 1;
    let mut changed_ciphertext = body;
    changed_ciphertext[12] ^= 1;
    let cases: [(&str, &OperatorKey, &[u8], [u8; BODY_LEN]); 4] = [
        ("tag", &key, &own_aad, changed_tag),
        ("ciphertext", &key, &own_aad, changed_ciphertext),
        ("aad", &key, &aad(KIND_NODE_SECRET, &NETWORK_ID), body),
        ("key", &other, &own_aad, body),
    ];
    for (case, opener, case_aad, case_body) in cases {
        let mut out = [0xaa_u8; 32];
        assert!(
            opener
                .open_block_into(case_aad, &case_body, &mut out)
                .is_err(),
            "{case}: opened"
        );
        assert_eq!(out, [0; 32], "{case}: the target block is not zeroed");
        assert!(
            opener.open_node_secret(case_aad, &case_body).is_err(),
            "{case}: a node secret was built"
        );
    }
}

/// The longest AAD (283 bytes) and the longest network id (255 bytes) are
/// sealed; the refusals one above are in
/// [`a_wrong_shape_is_refused_before_r_is_drawn`].
#[test]
fn the_longest_aad_and_network_id_are_sealed() {
    let key = operator_key(OPERATOR_KEY);
    let longest_aad = vec![1_u8; LONGEST_AAD];
    let longest_id = vec![2_u8; LONGEST_NETWORK_ID];
    let node_secret_body = key
        .seal_new_node_secret(&longest_aad, &context(1, 0), &longest_id)
        .expect("the longest shape is sealed");
    assert!(
        key.open_node_secret(&longest_aad, &node_secret_body)
            .is_ok()
    );
    let node_secret = key
        .open_node_secret(&longest_aad, &node_secret_body)
        .expect("opens");
    assert!(
        key.seal_new_identity_seed(&node_secret, &longest_aad, &context(1, 0), &longest_id)
            .is_ok()
    );
    assert!(
        key.seal_network_key_for_tests(&longest_aad, &PNET_KEY)
            .is_ok()
    );
    assert!(
        key.seal_new_node_secret(&[], &context(1, 0), &[]).is_ok(),
        "the public instance: an empty network id"
    );
}

/// The child side of the shape test: does nothing unless the parent test set
/// the variable.
const CHILD_VARIABLE: &str = "PIGEON_NODE_KEYS_SHAPE_CHILD";

#[test]
fn shape_child() {
    if std::env::var(CHILD_VARIABLE).as_deref() != Ok("shape-before-draw") {
        return;
    }
    let key = operator_key(OPERATOR_KEY);
    let node_secret = node_secret_of(&key, [3; 32], 0, &NETWORK_ID);
    let long_aad = vec![1_u8; LONGEST_AAD + 1];
    let long_id = vec![2_u8; LONGEST_NETWORK_ID + 1];
    // Each call is refused for its shape; reaching the draw with the planted
    // all-zero `R` would abort the process instead.
    planted([0; 32], || {
        assert_eq!(
            key.seal_new_node_secret(&long_aad, &context(1, 0), &NETWORK_ID)
                .err(),
            Some(ShapeError),
            "node secret, AAD of 284 bytes"
        );
        assert_eq!(
            key.seal_new_node_secret(&aad(KIND_NODE_SECRET, &[]), &context(1, 0), &long_id)
                .err(),
            Some(ShapeError),
            "node secret, network id of 256 bytes"
        );
        assert_eq!(
            key.seal_new_identity_seed(&node_secret, &long_aad, &context(1, 0), &NETWORK_ID)
                .err(),
            Some(ShapeError),
            "identity seed, AAD of 284 bytes"
        );
        assert_eq!(
            key.seal_new_identity_seed(
                &node_secret,
                &aad(KIND_IDENTITY, &[]),
                &context(1, 0),
                &long_id
            )
            .err(),
            Some(ShapeError),
            "identity seed, network id of 256 bytes"
        );
        assert_eq!(
            key.seal_network_key_for_tests(&long_aad, &PNET_KEY).err(),
            Some(ShapeError),
            "pnet key, AAD of 284 bytes"
        );
    });
    // Reaching this line means the process was not stopped.
    std::process::exit(0);
}

/// ADR 0013 section 3.2 (refused before `R` is drawn): the child makes five
/// calls of a wrong shape under a planted all-zero `R`, which would abort it at
/// the draw, and ends normally with no line on its error stream.
#[test]
fn a_wrong_shape_is_refused_before_r_is_drawn() {
    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args(["shape_child", "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD_VARIABLE, "shape-before-draw")
        .output()
        .expect("the test binary runs");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{}: {stderr}", output.status);
    assert!(
        !stderr.contains("the operating-system random generator failed"),
        "{stderr}"
    );
}

/// The control of the constant-`R` tests: under one `R` the same inputs give
/// the same body, so a difference below comes from an input and not from a
/// draw that escaped the planted `R`.
#[test]
fn a_constant_r_gives_one_body_for_one_input() {
    let key = operator_key(OPERATOR_KEY);
    let make = || {
        planted([5; 32], || {
            seal_node_secret(&key, &context(9, 1), &NETWORK_ID)
        })
    };
    assert_eq!(make(), make());
    let node_secret = node_secret_of(&key, [3; 32], 0, &NETWORK_ID);
    let make_seed = || {
        planted([5; 32], || {
            seal_identity_seed(&key, &node_secret, &context(9, 1), &NETWORK_ID)
        })
    };
    assert_eq!(make_seed(), make_seed());
}

/// ADR 0013 row 38 under a constant `R`: the nonce is bound to the plaintext
/// and to the AAD. One plaintext under two AADs, and two plaintexts under one
/// AAD, give distinct nonces.
#[test]
fn a_constant_r_gives_distinct_node_file_nonces_for_distinct_plaintext_and_aad() {
    let key = operator_key(OPERATOR_KEY);
    let r = [5_u8; 32];
    let aad_a = aad(KIND_NODE_SECRET, &NETWORK_ID);
    let mut aad_b = aad_a.clone();
    aad_b.push(0);
    let under_a = planted(r, || {
        key.seal_new_node_secret(&aad_a, &context(9, 1), &NETWORK_ID)
            .expect("shape")
    });
    let under_b = planted(r, || {
        key.seal_new_node_secret(&aad_b, &context(9, 1), &NETWORK_ID)
            .expect("shape")
    });
    assert_eq!(
        plaintext(&key, &aad_a, &under_a),
        plaintext(&key, &aad_b, &under_b),
        "one plaintext"
    );
    assert_ne!(under_a[..12], under_b[..12], "two AADs, one nonce");
    let other_plaintext = planted(r, || {
        key.seal_new_node_secret(&aad_a, &context(9, 2), &NETWORK_ID)
            .expect("shape")
    });
    assert_ne!(
        plaintext(&key, &aad_a, &under_a),
        plaintext(&key, &aad_a, &other_plaintext),
        "two plaintexts"
    );
    assert_ne!(
        under_a[..12],
        other_plaintext[..12],
        "two plaintexts, one nonce"
    );
}

/// ADR 0013 row 39 under a constant `R`: two networks (and the public
/// instance), two counters and two start times give distinct node secrets.
#[test]
fn a_constant_r_gives_distinct_node_secrets_for_two_networks_two_counters_two_start_times() {
    let key = operator_key(OPERATOR_KEY);
    let other_network = counting::<16>(0x11);
    let cases: [(&str, [u8; 16], &[u8]); 5] = [
        ("base", context(9, 1), &NETWORK_ID),
        ("other network", context(9, 1), &other_network),
        ("public instance", context(9, 1), &[]),
        ("other counter", context(9, 2), &NETWORK_ID),
        ("other start time", context(10, 1), &NETWORK_ID),
    ];
    let secrets: Vec<(&str, [u8; 32])> = cases
        .iter()
        .map(|(name, case_context, network_id)| {
            let body = planted([5; 32], || seal_node_secret(&key, case_context, network_id));
            (
                *name,
                plaintext(&key, &aad(KIND_NODE_SECRET, network_id), &body),
            )
        })
        .collect();
    assert_all_distinct(&secrets);
}

/// ADR 0013 row 40 under a constant `R`: two networks, two counters, two start
/// times and two node secrets give distinct identity seeds.
#[test]
fn a_constant_r_gives_distinct_identity_seeds_for_two_networks_two_counters_two_start_times() {
    let key = operator_key(OPERATOR_KEY);
    let other_network = counting::<16>(0x11);
    let node_secret = node_secret_of(&key, [3; 32], 0, &NETWORK_ID);
    let other_node_secret = node_secret_of(&key, [3; 32], 1, &NETWORK_ID);
    let cases: [(&str, &NodeSecret, [u8; 16], &[u8]); 6] = [
        ("base", &node_secret, context(9, 1), &NETWORK_ID),
        ("other network", &node_secret, context(9, 1), &other_network),
        ("public instance", &node_secret, context(9, 1), &[]),
        ("other counter", &node_secret, context(9, 2), &NETWORK_ID),
        (
            "other start time",
            &node_secret,
            context(10, 1),
            &NETWORK_ID,
        ),
        (
            "other node secret",
            &other_node_secret,
            context(9, 1),
            &NETWORK_ID,
        ),
    ];
    let seeds: Vec<(&str, [u8; 32])> = cases
        .iter()
        .map(|(name, secret, case_context, network_id)| {
            let body = planted([5; 32], || {
                seal_identity_seed(&key, secret, case_context, network_id)
            });
            (
                *name,
                plaintext(&key, &aad(KIND_IDENTITY, network_id), &body),
            )
        })
        .collect();
    assert_all_distinct(&seeds);
}

fn assert_all_distinct(values: &[(&str, [u8; 32])]) {
    for (index, (name, value)) in values.iter().enumerate() {
        for (other_name, other_value) in &values[index + 1..] {
            assert_ne!(value, other_value, "{name} and {other_name} gave one value");
        }
    }
}

/// With the real generator two seals of the same inputs differ: the secret and
/// the nonce take a fresh `R` (ADR 0013 section 3.2).
#[test]
fn a_fresh_r_gives_a_new_node_secret_and_seed_at_every_seal() {
    let key = operator_key(OPERATOR_KEY);
    let first = seal_node_secret(&key, &context(9, 1), &NETWORK_ID);
    let second = seal_node_secret(&key, &context(9, 1), &NETWORK_ID);
    assert_ne!(first, second);
    let node_secret = key
        .open_node_secret(&aad(KIND_NODE_SECRET, &NETWORK_ID), &first)
        .expect("opens");
    assert_ne!(
        seal_identity_seed(&key, &node_secret, &context(9, 1), &NETWORK_ID),
        seal_identity_seed(&key, &node_secret, &context(9, 1), &NETWORK_ID)
    );
}

/// ADR 0013 row 11: the node hedge key is derived from a node secret, its only
/// input (a compile check of the one constructor; its value is the `S` of row
/// 40, checked by the known answer above).
#[test]
fn the_node_hedge_key_is_derived_from_a_node_secret() {
    let key = operator_key(OPERATOR_KEY);
    let node_secret = node_secret_of(&key, [3; 32], 0, &NETWORK_ID);
    let _hedge_key: NodeHedgeKey = NodeHedgeKey::derive(&node_secret);
}

/// The node hedge key of the known answers: the node secret of
/// [`the_node_secret_and_its_nonce_match_their_openssl_known_answers`] under `R`.
fn kat_hedge_key() -> NodeHedgeKey {
    let key = operator_key(OPERATOR_KEY);
    let body = planted(R, || seal_node_secret(&key, &kat_context(), &NETWORK_ID));
    let node_secret = key
        .open_node_secret(&aad(KIND_NODE_SECRET, &NETWORK_ID), &body)
        .expect("the node secret opens");
    NodeHedgeKey::derive(&node_secret)
}

/// The test exits read the values of the known answers: the node secret of
/// row 39 and the node hedge key of row 11 (the canary scans search for these
/// bytes, so a reader of another value would search for nothing).
#[test]
fn the_test_exits_hold_the_node_secret_and_the_node_hedge_key_of_the_known_answers() {
    let key = operator_key(OPERATOR_KEY);
    let node_secret_body = planted(R, || seal_node_secret(&key, &kat_context(), &NETWORK_ID));
    let node_secret = key
        .open_node_secret(&aad(KIND_NODE_SECRET, &NETWORK_ID), &node_secret_body)
        .expect("the node secret opens");
    assert_eq!(node_secret.test_bytes(), &kat::<32>("node-secret"));
    assert_eq!(
        NodeHedgeKey::derive(&node_secret).test_bytes(),
        &kat::<32>("node-hedge-key")
    );
}

/// ADR 0013 rows 12 and 45: both are hedged with `NHK` over the process
/// context and nothing else (`challenge-nonce`, `admission-token`).
#[test]
fn the_challenge_nonce_and_the_admission_token_match_their_openssl_known_answers() {
    let hedge_key = kat_hedge_key();
    assert_eq!(
        planted(R, || hedge_key.challenge_nonce(&kat_context())),
        kat::<32>("challenge-nonce")
    );
    let mut token = [0_u8; 32];
    planted(R, || {
        hedge_key.admission_token_into(&kat_context(), &mut token);
    });
    assert_eq!(token, kat::<32>("admission-token"));
}

/// ADR 0013 rule 3.8.2 for rows 12 and 45: under one constant `R` the value
/// follows the context (start time and counter), the node hedge key and the
/// row, and the same inputs give the same value (the control: a difference
/// below is not a fresh draw that escaped the planted `R`).
#[test]
fn a_constant_r_gives_distinct_nonces_and_tokens_for_two_counters_two_start_times_and_two_keys() {
    let key = operator_key(OPERATOR_KEY);
    let hedge_key = NodeHedgeKey::derive(&node_secret_of(&key, [3; 32], 0, &NETWORK_ID));
    let other_key = NodeHedgeKey::derive(&node_secret_of(&key, [3; 32], 1, &NETWORK_ID));
    let nonce = |hedge_key: &NodeHedgeKey, context: [u8; 16]| {
        planted([5; 32], || hedge_key.challenge_nonce(&context))
    };
    let token = |hedge_key: &NodeHedgeKey, context: [u8; 16]| {
        let mut out = [0_u8; 32];
        planted([5; 32], || {
            hedge_key.admission_token_into(&context, &mut out);
        });
        out
    };
    assert_eq!(
        nonce(&hedge_key, context(9, 1)),
        nonce(&hedge_key, context(9, 1))
    );
    assert_eq!(
        token(&hedge_key, context(9, 1)),
        token(&hedge_key, context(9, 1))
    );
    let nonces = [
        ("base", nonce(&hedge_key, context(9, 1))),
        ("other counter", nonce(&hedge_key, context(9, 2))),
        ("other start time", nonce(&hedge_key, context(10, 1))),
        ("other key", nonce(&other_key, context(9, 1))),
    ];
    assert_all_distinct(&nonces);
    let tokens = [
        ("base", token(&hedge_key, context(9, 1))),
        ("other counter", token(&hedge_key, context(9, 2))),
        ("other start time", token(&hedge_key, context(10, 1))),
        ("other key", token(&other_key, context(9, 1))),
    ];
    assert_all_distinct(&tokens);
    assert_ne!(
        nonce(&hedge_key, context(9, 1)),
        token(&hedge_key, context(9, 1)),
        "the two rows share a key and a context, and differ by their domain"
    );
}

/// With the real generator two draws of the same inputs differ: the nonce and
/// the token take a fresh `R` (ADR 0013 section 3.2).
#[test]
fn a_fresh_r_gives_a_new_nonce_and_token_at_every_call() {
    let hedge_key = kat_hedge_key();
    assert_ne!(
        hedge_key.challenge_nonce(&context(9, 1)),
        hedge_key.challenge_nonce(&context(9, 1))
    );
    let (mut first, mut second) = ([0_u8; 32], [0_u8; 32]);
    hedge_key.admission_token_into(&context(9, 1), &mut first);
    hedge_key.admission_token_into(&context(9, 1), &mut second);
    assert_ne!(first, second);
}
