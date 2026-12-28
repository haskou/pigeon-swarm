// SPDX-License-Identifier: AGPL-3.0-only
//! The cost window, the refusals and the RFC 9106 vector of the password key
//! (ADR 0002 sections 2.3 and 2.4). The known-answer rows through the wrap
//! keys are in `unlock::tests`.

use zeroize::Zeroize;

use super::*;
use crate::test_support::{assert_zeroize_on_drop, unhex};

/// The hand-written `ZeroizeOnDrop` marker is bound to the field type: if the
/// field stops being the locked `Secret` block this does not compile.
#[test]
fn a_pw_key_is_held_in_zeroize_on_drop_storage() {
    const _: fn(PwKey) -> Secret<[u8; PW_KEY_LEN]> = |PwKey(secret)| secret;
    assert_zeroize_on_drop::<Secret<[u8; PW_KEY_LEN]>>();
    assert_zeroize_on_drop::<PwKey>();
}

/// ADR 0002 section 2.3: every `m` of the window is a product cost with
/// `t` = 3, and the neighbours of each bound and every off-step value are not.
#[test]
fn the_product_cost_is_the_window_and_nothing_else() {
    for memory_kib in (MEMORY_FLOOR_KIB..=MEMORY_CAP_KIB).step_by(MEMORY_STEP_KIB as usize) {
        assert_eq!(
            Cost::product(memory_kib),
            Ok(Cost {
                memory_kib,
                passes: PASSES
            })
        );
    }
    assert_eq!(Cost::product(0), Err(CostError::BelowFloor));
    assert_eq!(
        Cost::product(MEMORY_FLOOR_KIB - 1),
        Err(CostError::BelowFloor)
    );
    assert_eq!(Cost::product(16_384), Err(CostError::BelowFloor));
    assert_eq!(Cost::product(MEMORY_CAP_KIB + 1), Err(CostError::AboveCap));
    assert_eq!(Cost::product(u32::MAX), Err(CostError::AboveCap));
    assert_eq!(Cost::product(MEMORY_FLOOR_KIB + 1), Err(CostError::NotStep));
    assert_eq!(
        Cost::product(MEMORY_CAP_KIB - 1024),
        Err(CostError::NotStep)
    );
}

/// The test tuple is the one other cost (ADR 0002 section 2.3).
#[test]
fn the_test_cost_is_the_test_tuple() {
    assert_eq!(
        Cost::test(),
        Cost {
            memory_kib: 16_384,
            passes: 1
        }
    );
    assert_ne!(Some(Cost::test()), Cost::product(16_384).ok());
}

/// The planted test outside the group: this module is in no nextest group
/// (`.config/nextest.toml`), so under nextest the Argon2id entry must refuse
/// it with a message that names `argon2-heavy`; under plain `cargo test` (no
/// `NEXTEST`) the same small derivation runs.
#[test]
fn the_argon2_entry_refuses_a_nextest_test_outside_the_argon2_group() {
    let outcome = std::panic::catch_unwind(|| argon2id(b"planted", &[7_u8; 16], 64).map(|_| ()));
    if std::env::var_os("NEXTEST").is_none() {
        assert_eq!(outcome.ok(), Some(Ok(())), "plain cargo test derives");
        return;
    }
    assert_eq!(
        std::env::var("NEXTEST_TEST_GROUP").as_deref(),
        Ok("@global"),
        "precondition: this planted test stays outside every nextest group"
    );
    let payload = outcome.expect_err("the Argon2id entry refuses a test outside its group");
    let message = payload
        .downcast_ref::<String>()
        .expect("the refusal is a formatted message");
    assert!(message.contains("`argon2-heavy`"), "{message}");
    assert!(message.contains("`@global`"), "{message}");
}

/// The test cost derives outside the group: it never asks the group check.
#[test]
fn the_test_cost_derives_outside_the_argon2_group() {
    let first = pw_key(b"correct horse", &[1_u8; SALT_LEN], Cost::test()).expect("derives");
    let second = pw_key(b"correct horse", &[1_u8; SALT_LEN], Cost::test()).expect("derives");
    let other = pw_key(b"correct horse", &[2_u8; SALT_LEN], Cost::test()).expect("derives");
    assert_eq!(first.read(), second.read());
    assert_ne!(first.read(), other.read());
}

/// The test derivation is Argon2id at `m` = 16384 KiB, `t` = 1, `p` = 4. The
/// expected values were computed outside this code base with the Argon2id KDF
/// of OpenSSL 4.1.0 (`openssl kdf -keylen 32 -kdfopt pass:'correct horse
/// battery staple' -kdfopt hexsalt:000102030405060708090a0b0c0d0e0f -kdfopt
/// iter:<t> -kdfopt memcost:16384 -kdfopt lanes:4 ARGON2ID`), the same tool
/// that gives vector A of `unlock::tests` at 1 MiB and at the floor, and
/// re-derived by the reference `argon2-cffi` 25.1.0 (`hash_secret_raw`,
/// `Type.ID`, version 0x13) in the `python:3-slim` container of ADR 0002
/// section 2.9.
#[test]
fn the_test_cost_derivation_is_argon2id_at_the_test_tuple() {
    const AT_T1: &str = "7f6ebd729be1b3c8fbc53b71f0532441a513b155b4b81586c9f9b6db8f0d99a1";
    const AT_T3: &str = "28d9162a39d692c560de0b08d6e4cf0e77022f6c80c67885dc7c7a2db098602d";
    let salt: [u8; SALT_LEN] = std::array::from_fn(|index| u8::try_from(index).expect("small"));
    let password = b"correct horse battery staple";
    let derived = pw_key(password, &salt, Cost::test()).expect("the test tuple derives");
    assert_eq!(derived.read(), &unhex::<32>(AT_T1));
    let at_three_passes = argon2id_core(password, &salt, 16_384, PASSES).expect("derives");
    assert_eq!(at_three_passes.expose(), &unhex::<32>(AT_T3));
}

/// The self-test output is vector A of ADR 0002 section 2.9.1 at 1 MiB, made
/// with `argon2-cffi` and OpenSSL. This module is in no nextest group, so the
/// test also shows that the small derivation does not ask the group check.
#[test]
fn the_known_answer_is_vector_a_at_one_mebibyte() {
    assert_eq!(
        known_answer(),
        Some(unhex::<32>(
            "00a25649dddfe222ccc5e274c6e01824376754449f71182d45084a020f3b5e19"
        ))
    );
}

/// A refused reservation is an error, not an abort (section 2.4 step 3,
/// `try_reserve_exact`).
#[test]
fn an_impossible_matrix_is_alloc_failed_not_an_abort() {
    assert_eq!(
        allocate_matrix(usize::MAX).map(|_| ()),
        Err(PasswordKeyError::AllocFailed)
    );
}

/// Section 2.4 step 5, the safe part of `own_buffer_matches_one_shot_and_is_wiped`:
/// the matrix has no spare capacity, its type is `Zeroizing<Vec<Block>>`, and
/// zeroizing a used block leaves only zero words. (Reading freed memory would
/// need `unsafe`, which this crate forbids; the one-shot comparison is
/// replaced by the external vectors of section 2.9 and RFC 9106 below.)
#[test]
fn the_matrix_is_exactly_sized_and_its_blocks_wipe_to_zero() {
    let matrix: Zeroizing<Vec<Block>> = allocate_matrix(64).expect("64 KiB");
    assert_eq!(matrix.len(), 64);
    assert_eq!(
        matrix.capacity(),
        64,
        "no spare region outside the elements"
    );

    let mut used = Block::default();
    used.as_mut().iter_mut().for_each(|word| *word = u64::MAX);
    assert!(used.as_ref().iter().all(|word| *word == u64::MAX));
    used.zeroize();
    assert!(used.as_ref().iter().all(|word| *word == 0));
}

/// RFC 9106 section 5.3 (Argon2id with secret and associated data, m = 32 KiB,
/// t = 3, p = 4), through the own fallible allocation of section 2.4 step 3:
/// the matrix this module allocates gives the standard's tag.
#[test]
fn rfc9106_argon2id_vector_with_own_buffer() {
    let associated_data = argon2::AssociatedData::new(&[4_u8; 12]).expect("ad");
    let params = argon2::ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .output_len(32)
        .data(associated_data)
        .build()
        .expect("params");
    let mut matrix = allocate_matrix(params.block_count()).expect("32 KiB");
    let hasher = argon2::Argon2::new_with_secret(
        &[3_u8; 8],
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        params,
    )
    .expect("secret");
    let mut tag = [0_u8; 32];
    hasher
        .hash_password_into_with_memory(&[1_u8; 32], &[2_u8; 16], &mut tag, &mut matrix[..])
        .expect("argon2");
    assert_eq!(
        tag,
        unhex::<32>("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
    );
}

/// Each error says its own reason in words, so a caller that prints one never
/// prints an empty line and never a byte of a password or a key.
#[test]
fn the_password_errors_say_their_reason() {
    assert_eq!(
        CostError::BelowFloor.to_string(),
        "the KDF memory is below the floor"
    );
    assert_eq!(
        CostError::AboveCap.to_string(),
        "the KDF memory is above the cap"
    );
    assert_eq!(
        CostError::NotStep.to_string(),
        "the KDF memory is not a 64 MiB step"
    );
    assert_eq!(
        PasswordKeyError::AllocFailed.to_string(),
        "the password key memory could not be allocated"
    );
    assert_eq!(
        PasswordKeyError::Argon2.to_string(),
        "the password key derivation failed"
    );
}
