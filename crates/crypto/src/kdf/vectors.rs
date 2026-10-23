// SPDX-License-Identifier: AGPL-3.0-only
//! The known-answer vectors of ADR 0002 section 2.9 (A, B, C, D, D2) and the
//! password-only and chain rows of ADR 0008 section 2.11, through this
//! crate's own path: `Password::for_unlock` (NFKC), `pw_key` (own wiped matrix)
//! and the unlock labels. The values were computed outside this code base
//! (`argon2-cffi` over the reference C implementation, Python HKDF, OpenSSL
//! 3.6.3; `RustCrypto` `p256` and `@noble/curves` for the factor rows), so a
//! library bump that changes Argon2, NFKC or HKDF fails here. Plus RFC 9106
//! section 5.3 through the own-buffer allocation.
//!
//! The 256 MiB and 512 MiB rows hold `exclusive_memory_lock`.

use super::RamPolicy;
use super::combine::{self, FACTOR_LEN};
use super::derivation::{allocate_matrix, argon2id, pw_key};
use super::header::{KdfHeader, SALT_LEN};
use crate::password::Password;
use crate::test_support::exclusive_memory_lock;

/// ADR 0002 section 2.9: `salt = 00 01 .. 0f`.
const SALT: [u8; SALT_LEN] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

/// ADR 0002 section 2.9: `factor = 20 21 .. 3f`.
fn factor() -> [u8; FACTOR_LEN] {
    std::array::from_fn(|index| 0x20 + u8::try_from(index).expect("small"))
}

const VECTOR_A: &str = "correct horse battery staple";
const VECTOR_B: &str = "P\u{FF41}ss\u{2460} \u{FB01} e\u{301} \u{212B} \u{1112}\u{1161}\u{11AB}";
const VECTOR_C: &str = "  lead and trail  ";

fn unhex<const N: usize>(text: &str) -> [u8; N] {
    let bytes: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect();
    bytes.try_into().expect("length")
}

/// `pw_key` at the 1 MiB test parameters (below the header floor, so through
/// the inner function), and the `pigeon.unlock.v1` wrap key with the factor.
fn at_one_mib(typed: &str) -> ([u8; 32], [u8; 32]) {
    let password = Password::for_unlock(typed).expect("valid");
    let pw_key = argon2id(password.as_bytes(), &SALT, 1024).expect("argon2");
    let wrap_key = combine::password_and_factor(&pw_key, &factor()).expect("hkdf");
    (*pw_key, *wrap_key)
}

/// `pw_key` through `kdf::pw_key` with a real header, and the wrap key.
fn through_pw_key(typed: &str, memory_kib: u32) -> ([u8; 32], [u8; 32]) {
    let password = Password::for_unlock(typed).expect("valid");
    let header = KdfHeader::with_memory(memory_kib, SALT).expect("inside the window");
    let pw_key = pw_key(&password, &header, None, RamPolicy::Checked).expect("argon2");
    let wrap_key = combine::password_and_factor(&pw_key, &factor()).expect("hkdf");
    (*pw_key, *wrap_key)
}

/// Section 2.9, `kat_small_params_and_wrap_key` (A, B, C at 1 MiB).
#[test]
fn kat_small_params_and_wrap_key() {
    for (typed, pw_key, wrap_key) in [
        (
            VECTOR_A,
            "00a25649dddfe222ccc5e274c6e01824376754449f71182d45084a020f3b5e19",
            "04476a4003f0608ccc2f9bbb129bbcb346590c9bc02a2c8568f1d7b0e75f48ea",
        ),
        (
            VECTOR_B,
            "df5ae356d4ac1b56031791ade8a881c8003479687b74409b197219d4abe20cc6",
            "8b9235b73343700fa54f4873ad8964c0bb05b58f42579c16bf813a2b1773135a",
        ),
        (
            VECTOR_C,
            "229adb21300ba3afa0c24d00f310ff9394524ff4fd45769bb666ab721d3e89b9",
            "a562357b75e2912afa61a4d8fd41b3bbeca14574c11096783e67d98b8e4fcb86",
        ),
    ] {
        assert_eq!(
            at_one_mib(typed),
            (unhex(pw_key), unhex(wrap_key)),
            "{typed:?}"
        );
    }
}

/// Section 2.9, `kat_floor_256mib_t3_p4_through_derive_pw_key` (A, B, C at the
/// floor) and the 512 MiB row of A (a raised header).
#[test]
fn kat_floor_256mib_t3_p4_through_pw_key() {
    let _lock = exclusive_memory_lock();
    for (typed, memory_kib, pw_key, wrap_key) in [
        (
            VECTOR_A,
            262_144,
            "446539bd5c5b1ecce56f2120d87c64925395b4bb2016d9369e17e67a0a2cd8db",
            "c850f3f8b5aad196e2d5fdebd1f05b4b7631e6d40591478013670bb134b08a9c",
        ),
        (
            VECTOR_B,
            262_144,
            "964675743135cbb31628477380e6eae108829306f280bac911df2fa8db3666d4",
            "20890d0f45c5eb000c45aefe3ca2a5108a5a5cd7e3b2fe032a9585f7421db520",
        ),
        (
            VECTOR_C,
            262_144,
            "e5610ce1be58e969a0ea54ac1dcb9f71c04b65faa097e6eeb0d5ee84ae6cd579",
            "935e28c40a10903808002073ce7f3694fd051075029c7030eed1ed0dfda79ddf",
        ),
        (
            VECTOR_A,
            524_288,
            "d66c294b52a80eb1e501c6639a45d012cdfa843dda98d9e97173868cef8876b4",
            "c43a96a78304f40ae2a953920ea0ff65c86bf33cf0240ec98044dcb11aee7c1a",
        ),
    ] {
        assert_eq!(
            through_pw_key(typed, memory_kib),
            (unhex(pw_key), unhex(wrap_key)),
            "{typed:?} at {memory_kib} KiB"
        );
    }
}

/// Section 2.9 vectors D and D2, `nopw_label_vector_salt_and_label_separation`.
#[test]
fn nopw_label_vector_salt_and_label_separation() {
    let d = combine::factor_only(&factor(), &SALT).expect("hkdf");
    assert_eq!(
        *d,
        unhex::<32>("427ff5899be51eb82770897e250ba2eaf63882e768d30996e9b96fed964659a0")
    );
    let d2 = combine::factor_only(&factor(), &[0xa5; SALT_LEN]).expect("hkdf");
    assert_eq!(
        *d2,
        unhex::<32>("41043c4e1c5fb7de7267f0151433bac165a1833d01353e6f16e87fcd625e0d5d")
    );
}

/// A row of `tests/vectors/factor_kat.txt` (ADR 0008 section 2.11), the one
/// normative copy.
fn factor_kat(key: &str) -> [u8; 32] {
    let text = include_str!("../../tests/vectors/factor_kat.txt");
    let prefix = format!("{key} = ");
    let mut rows = text.lines().filter_map(|line| line.strip_prefix(&prefix));
    let value = rows.next().unwrap_or_else(|| panic!("no row {key}"));
    assert!(rows.next().is_none(), "row {key} twice");
    unhex(value)
}

/// ADR 0008 section 2.11 rows `pwonly.*` and `chain.*`, from the password
/// through Argon2id to the wrap key.
#[test]
fn password_only_and_chain_rows_through_the_own_path() {
    let (pw_key_one_mib, _) = at_one_mib(VECTOR_A);
    let password_only = combine::password_only(&pw_key_one_mib).expect("hkdf");
    assert_eq!(*password_only, factor_kat("pwonly.A_1MiB.wrap_key"));
    let chain = combine::password_and_factor(&pw_key_one_mib, &factor_kat("macos-se.factor"))
        .expect("hkdf");
    assert_eq!(
        *chain,
        factor_kat("chain.A_1MiB.macos-se.unlock_v1.wrap_key")
    );

    let _lock = exclusive_memory_lock();
    let (pw_key_floor, _) = through_pw_key(VECTOR_A, 262_144);
    let password_only = combine::password_only(&pw_key_floor).expect("hkdf");
    assert_eq!(*password_only, factor_kat("pwonly.A_256MiB.wrap_key"));
}

/// RFC 9106 section 5.3 (Argon2id with secret and associated data, m = 32 KiB,
/// t = 3, p = 4), through the own fallible allocation of section 2.4 step 3:
/// the matrix this module allocates gives the standard's tag.
#[test]
#[expect(
    clippy::disallowed_types,
    reason = "test inside the kdf module: builds Argon2 with the RFC's secret and data"
)]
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
