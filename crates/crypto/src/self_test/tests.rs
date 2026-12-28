// SPDX-License-Identifier: AGPL-3.0-only
//! The self-test passes here, each check refuses a wrong expected value, and a
//! wrong answer of the real code is refused at every call.

use pigeon_test_support::child_test::run_child_test;

use super::*;

const CHILD_MARKER: &str = "PIGEON_SELF_TEST_CHILD";
const CHILD_TEST: &str = "self_test::tests::child_runs_the_self_test_twice";

/// `bytes` with one byte changed at `at`.
fn with_a_wrong_byte<const LEN: usize>(bytes: &[u8; LEN], at: usize) -> [u8; LEN] {
    let mut wrong = *bytes;
    wrong[at] ^= 0x10;
    wrong
}

#[test]
fn the_self_test_passes_at_every_call() {
    assert_eq!(run(), Ok(()));
    assert_eq!(run(), Ok(()));
}

#[test]
fn the_table_holds_the_seven_checks_of_the_closed_list() {
    assert_eq!(
        CHECKS.map(|(name, _)| name),
        [
            "history object",
            "classical signature",
            "key agreement",
            "post-quantum decapsulation",
            "post-quantum signature",
            "password key",
            "block tree",
        ]
    );
}

#[test]
fn every_row_of_the_table_holds() {
    for (name, holds) in CHECKS {
        assert!(holds(), "{name}");
    }
}

#[test]
fn one_failing_row_at_any_position_fails_the_self_test() {
    for failing in 0..CHECKS.len() {
        let mut checks: [Check; 7] = [("passes", || true); 7];
        assert_eq!(verdict(&checks), Ok(()));
        checks[failing] = ("fails", || false);
        assert_eq!(verdict(&checks), Err(SelfTestFailed), "row {failing}");
    }
}

#[test]
fn a_wrong_tag_fails_the_history_object_check() {
    assert!(history_object(&HISTORY_TAG));
    assert!(!history_object(&with_a_wrong_byte(&HISTORY_TAG, 7)));
}

#[test]
fn a_wrong_signature_fails_the_classical_signature_check() {
    assert!(classical_signature(&XEDDSA_SIGNATURE));
    let wrong = with_a_wrong_byte(&XEDDSA_SIGNATURE, 40);
    assert!(!classical_signature(&wrong));
}

#[test]
fn a_wrong_public_key_or_shared_secret_fails_the_key_agreement_check() {
    let (public_key, shared_secret) = AGREEMENT_KEYS;
    assert!(key_agreement(&AGREEMENT_KEYS));
    assert!(!key_agreement(&(
        with_a_wrong_byte(&public_key, 9),
        shared_secret
    )));
    assert!(!key_agreement(&(
        public_key,
        with_a_wrong_byte(&shared_secret, 9)
    )));
}

#[test]
fn a_wrong_shared_secret_fails_the_decapsulation_check() {
    let secrets = pigeon_keys::self_test::decapsulation();
    assert!(decapsulation(secrets, &ML_KEM_SECRET));
    assert!(!decapsulation(
        secrets,
        &with_a_wrong_byte(&ML_KEM_SECRET, 3)
    ));
}

/// A decapsulation that skips the re-encryption check gives the same secret for
/// both ciphertexts; one that gives no secret at all fails too.
#[test]
fn a_changed_ciphertext_that_gives_the_secret_fails_the_decapsulation_check() {
    assert!(!decapsulation(
        Some([ML_KEM_SECRET, ML_KEM_SECRET]),
        &ML_KEM_SECRET
    ));
    assert!(!decapsulation(None, &ML_KEM_SECRET));
}

#[test]
fn a_wrong_signature_fails_the_post_quantum_signature_check() {
    assert!(post_quantum_signature(ML_DSA_SIGNATURE));
    let wrong = with_a_wrong_byte(ML_DSA_SIGNATURE, 2_000);
    assert!(!post_quantum_signature(&wrong));
}

#[test]
fn a_wrong_output_fails_the_password_key_check() {
    assert!(password_key(&ARGON2ID_OUTPUT));
    assert!(!password_key(&with_a_wrong_byte(&ARGON2ID_OUTPUT, 31)));
}

/// Each of the three answers counts alone: the whole input, the block at its offset, the join.
#[test]
fn a_wrong_blake3_answer_fails_the_start() {
    assert!(block_tree(&BLOCK_TREE_HASHES));
    for at in 0..BLOCK_TREE_HASHES.len() {
        let mut wrong = BLOCK_TREE_HASHES;
        wrong[at] = with_a_wrong_byte(&wrong[at], 17);
        assert!(!block_tree(&wrong), "answer {at}");
    }
}

/// The answers come from the official vectors and from the oracle of the block proofs, which
/// are outside this program.
#[test]
fn the_block_tree_answers_are_rows_of_the_vector_files() {
    let [whole, block, joined] = BLOCK_TREE_HASHES.map(|hash| crate::hex::encode(&hash));
    let official = include_str!("../../tests/vectors/blake3_official.txt");
    assert!(official.contains(&format!("\n102400 {whole}\n")));
    let frozen = include_str!("../../tests/vectors/object_manifest_v1.txt");
    let (_, object) = frozen
        .split_once("\nobject 16 327697 ")
        .expect("the object");
    let proof = |index: usize| object.lines().nth(index + 1).expect("a proof");
    assert!(proof(0).starts_with(&format!("proof 0 {block}")));
    assert_eq!(
        proof(2)
            .get("proof 2 ".len() + 64..)
            .and_then(|rest| rest.get(..64)),
        Some(&joined[..])
    );
}

/// A verifier that accepts everything, or nothing, is a fault.
#[test]
fn a_verifier_must_accept_the_signature_and_refuse_the_changed_one() {
    let signature = [0x5a_u8; 4];
    assert!(accepts_only(&signature, |given| *given == signature));
    assert!(!accepts_only(&signature, |_| true));
    assert!(!accepts_only(&signature, |_| false));
}

#[test]
fn the_changed_copy_differs_in_the_lowest_bit_of_the_first_byte() {
    assert_eq!(with_one_bit_changed(&[0x02, 0x07]), [0x03, 0x07]);
    assert_eq!(with_one_bit_changed(&[0x03, 0x07]), [0x02, 0x07]);
}

#[test]
fn the_embedded_signature_is_the_row_of_the_openssl_file() {
    let file = include_str!("../../tests/vectors/ml_dsa_87/openssl_frozen.txt");
    let row = file
        .lines()
        .find_map(|line| line.strip_prefix("sig.pigeon.identity-doc.v2 = "))
        .expect("the row is in the file");
    assert_eq!(crate::hex::encode(ML_DSA_SIGNATURE), row.trim());
}

/// Runs only inside the child started by the tests below.
#[test]
fn child_runs_the_self_test_twice() {
    if std::env::var_os(CHILD_MARKER).is_none() {
        return;
    }
    let checks = CHECKS.map(|(_, holds)| holds());
    println!("CHILD {:?} {:?} {checks:?}", run(), run());
}

/// A refused 1 MiB block makes the real Argon2id check fail and no other, and
/// the verdict stays the same at the second call.
#[test]
fn a_fault_in_the_real_code_fails_the_self_test_at_every_call() {
    let directory = tempfile::tempdir().expect("a temporary directory");
    let Some(library) = pigeon_test_support::argon2_fault::build(directory.path()) else {
        return;
    };
    let output = run_child_test(
        CHILD_TEST,
        &[
            (CHILD_MARKER, "1".as_ref()),
            ("LD_PRELOAD", library.as_os_str()),
        ],
        &[],
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(
            "CHILD Err(SelfTestFailed) Err(SelfTestFailed) \
             [true, true, true, true, true, false, true]"
        ),
        "{stdout}"
    );
}

/// The control of the test above: the same child without the plant.
#[test]
fn the_same_child_without_the_fault_passes() {
    let output = run_child_test(CHILD_TEST, &[(CHILD_MARKER, "1")], &["LD_PRELOAD"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("CHILD Ok(()) Ok(()) [true, true, true, true, true, true, true]"),
        "{stdout}"
    );
}
