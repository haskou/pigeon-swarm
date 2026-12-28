// SPDX-License-Identifier: AGPL-3.0-only
//! The known-answer vectors of ADR 0002 section 2.9 (A, B, C, D, D2) and the
//! password-only and chain rows of ADR 0008 section 2.11, from the NFKC bytes
//! of the password through Argon2id to the wrap key. The wrap key blocks are
//! read before the handoff to the key adapter, so the wrap key itself has no
//! byte exit. The values were computed outside this code base (`argon2-cffi`
//! over the reference C implementation, Python HKDF, OpenSSL 3.6.3;
//! `RustCrypto` `p256` and `@noble/curves` for the factor rows), so a library
//! bump that changes Argon2 or HKDF fails here. `pigeon-crypto` holds the
//! NFKC of the typed text (`kdf::vectors`).
//!
//! The 256 MiB and 512 MiB rows hold `exclusive_memory_lock`.

use super::*;
use crate::password::{Cost, argon2id};
use crate::test_support::{assert_zeroize_on_drop, exclusive_memory_lock, unhex};

/// ADR 0002 section 2.9: `salt = 00 01 .. 0f`.
const SALT: [u8; SALT_LEN] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

/// ADR 0002 section 2.9: `factor = 20 21 .. 3f`.
fn factor() -> Factor {
    Factor::from_test_bytes(std::array::from_fn(|index| {
        0x20 + u8::try_from(index).expect("small")
    }))
}

/// The NFKC bytes of the three typed passwords of section 2.9: `correct horse
/// battery staple`, `P\u{FF41}ss\u{2460} \u{FB01} e\u{301} \u{212B}
/// \u{1112}\u{1161}\u{11AB}` (compatibility forms) and `  lead and trail  `
/// (never trimmed).
const PASSWORD_A: &[u8] = b"correct horse battery staple";
const PASSWORD_B: &[u8] = "Pass1 fi \u{e9} \u{c5} \u{d55c}".as_bytes();
const PASSWORD_C: &[u8] = b"  lead and trail  ";

/// `pw_key` and the `pigeon.unlock.v1` wrap key block with the vector factor.
fn through(password: &[u8], memory_kib: u32) -> ([u8; 32], [u8; 32]) {
    let pw_key = PwKey::from_block(argon2id(password, &SALT, memory_kib).expect("argon2"));
    let wrap_key = password_and_factor_block(&pw_key, &factor()).expect("hkdf");
    (*pw_key.read(), *wrap_key.expose())
}

/// The hand-written `ZeroizeOnDrop` of the wrap key is the key adapter's; the
/// block this module derives into wipes on drop.
#[test]
fn a_wrap_key_is_held_in_zeroize_on_drop_storage() {
    assert_zeroize_on_drop::<Secret<[u8; WRAP_KEY_LEN]>>();
    assert_zeroize_on_drop::<WrapKey>();
}

/// ADR 0008 section 2.3 rule 6, test
/// `password_only_wrap_key_has_its_own_label_and_is_not_unlock_v1_with_a_zero_factor`.
#[test]
fn password_only_wrap_key_has_its_own_label_and_is_not_unlock_v1_with_a_zero_factor() {
    let pw_key = PwKey::from_block({
        let mut block = Secret::zeroed();
        block
            .fill_in_place()
            .copy_from_slice(&[0x5a_u8; PW_KEY_LEN]);
        block
    });
    let password_only = password_only_block(&pw_key).expect("hkdf");
    let zero_factor =
        password_and_factor_block(&pw_key, &Factor::from_test_bytes([0_u8; FACTOR_LEN]))
            .expect("hkdf");
    assert_ne!(password_only.expose(), zero_factor.expose());
    let same_bytes_as_factor = Factor::from_test_bytes([0x5a_u8; FACTOR_LEN]);
    let factor_only = factor_only_block(&same_bytes_as_factor, &[0_u8; SALT_LEN]).expect("hkdf");
    assert_ne!(password_only.expose(), factor_only.expose());
}

/// The three modes hand over a key adapter wrap key that seals and opens, so
/// the handoff keeps the block: a key made by the same inputs opens it, one
/// made by other inputs does not.
#[test]
fn the_handoff_keeps_the_block_in_the_key_adapters_wrap_key() {
    use pigeon_keys::aead::{open_wrap, seal_wrap};
    let pw_key = PwKey::from_block(argon2id(PASSWORD_A, &SALT, 1024).expect("argon2"));
    let nonce = [9_u8; 12];
    let mut body = *b"sixteen byte msg";
    let tag = seal_wrap(
        &password_and_factor(&pw_key, &factor()).expect("hkdf"),
        &nonce,
        b"aad",
        &mut body,
    )
    .expect("seals");
    assert_ne!(&body, b"sixteen byte msg");
    let mut opened = body;
    open_wrap(
        &password_and_factor(&pw_key, &factor()).expect("hkdf"),
        &nonce,
        b"aad",
        &mut opened,
        &tag,
    )
    .expect("the same inputs open it");
    assert_eq!(&opened, b"sixteen byte msg");
    let mut other = body;
    assert!(
        open_wrap(
            &password_only(&pw_key).expect("hkdf"),
            &nonce,
            b"aad",
            &mut other,
            &tag
        )
        .is_err()
    );
}

/// Section 2.9, `kat_small_params_and_wrap_key` (A, B, C at 1 MiB).
#[test]
fn kat_small_params_and_wrap_key() {
    for (password, pw_key, wrap_key) in [
        (
            PASSWORD_A,
            "00a25649dddfe222ccc5e274c6e01824376754449f71182d45084a020f3b5e19",
            "04476a4003f0608ccc2f9bbb129bbcb346590c9bc02a2c8568f1d7b0e75f48ea",
        ),
        (
            PASSWORD_B,
            "df5ae356d4ac1b56031791ade8a881c8003479687b74409b197219d4abe20cc6",
            "8b9235b73343700fa54f4873ad8964c0bb05b58f42579c16bf813a2b1773135a",
        ),
        (
            PASSWORD_C,
            "229adb21300ba3afa0c24d00f310ff9394524ff4fd45769bb666ab721d3e89b9",
            "a562357b75e2912afa61a4d8fd41b3bbeca14574c11096783e67d98b8e4fcb86",
        ),
    ] {
        assert_eq!(
            through(password, 1024),
            (unhex(pw_key), unhex(wrap_key)),
            "{password:?}"
        );
    }
}

/// Section 2.9, `kat_floor_256mib_t3_p4_through_derive_pw_key` (A, B, C at the
/// floor) and the 512 MiB row of A (a raised header), through the product
/// cost.
#[test]
fn kat_floor_256mib_t3_p4_through_pw_key() {
    let _lock = exclusive_memory_lock();
    for (password, memory_kib, pw_key, wrap_key) in [
        (
            PASSWORD_A,
            262_144,
            "446539bd5c5b1ecce56f2120d87c64925395b4bb2016d9369e17e67a0a2cd8db",
            "c850f3f8b5aad196e2d5fdebd1f05b4b7631e6d40591478013670bb134b08a9c",
        ),
        (
            PASSWORD_B,
            262_144,
            "964675743135cbb31628477380e6eae108829306f280bac911df2fa8db3666d4",
            "20890d0f45c5eb000c45aefe3ca2a5108a5a5cd7e3b2fe032a9585f7421db520",
        ),
        (
            PASSWORD_C,
            262_144,
            "e5610ce1be58e969a0ea54ac1dcb9f71c04b65faa097e6eeb0d5ee84ae6cd579",
            "935e28c40a10903808002073ce7f3694fd051075029c7030eed1ed0dfda79ddf",
        ),
        (
            PASSWORD_A,
            524_288,
            "d66c294b52a80eb1e501c6639a45d012cdfa843dda98d9e97173868cef8876b4",
            "c43a96a78304f40ae2a953920ea0ff65c86bf33cf0240ec98044dcb11aee7c1a",
        ),
    ] {
        let cost = Cost::product(memory_kib).expect("inside the window");
        let pw_key_of = pw_key_of(password, cost);
        let wrap_key_of = password_and_factor_block(&pw_key_of, &factor()).expect("hkdf");
        assert_eq!(
            (*pw_key_of.read(), *wrap_key_of.expose()),
            (unhex(pw_key), unhex(wrap_key)),
            "{password:?} at {memory_kib} KiB"
        );
    }
}

fn pw_key_of(password: &[u8], cost: Cost) -> PwKey {
    crate::password::pw_key(password, &SALT, cost).expect("argon2")
}

/// Section 2.9 vectors D and D2, `nopw_label_vector_salt_and_label_separation`.
#[test]
fn nopw_label_vector_salt_and_label_separation() {
    let d = factor_only_block(&factor(), &SALT).expect("hkdf");
    assert_eq!(
        *d.expose(),
        unhex::<32>("427ff5899be51eb82770897e250ba2eaf63882e768d30996e9b96fed964659a0")
    );
    let d2 = factor_only_block(&factor(), &[0xa5; SALT_LEN]).expect("hkdf");
    assert_eq!(
        *d2.expose(),
        unhex::<32>("41043c4e1c5fb7de7267f0151433bac165a1833d01353e6f16e87fcd625e0d5d")
    );
}

/// A row of `crates/crypto/tests/vectors/factor_kat.txt` (ADR 0008 section
/// 2.11), the one normative copy, read at run time.
fn factor_kat(key: &str) -> [u8; 32] {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../crypto/tests/vectors/factor_kat.txt"
    );
    let text = std::fs::read_to_string(path).expect("the vector file is readable");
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
    let pw_key_one_mib = PwKey::from_block(argon2id(PASSWORD_A, &SALT, 1024).expect("argon2"));
    let password_only = password_only_block(&pw_key_one_mib).expect("hkdf");
    assert_eq!(
        *password_only.expose(),
        factor_kat("pwonly.A_1MiB.wrap_key")
    );
    let chain = password_and_factor_block(
        &pw_key_one_mib,
        &Factor::from_test_bytes(factor_kat("windows-tpm.factor")),
    )
    .expect("hkdf");
    assert_eq!(
        *chain.expose(),
        factor_kat("chain.A_1MiB.windows-tpm.unlock_v1.wrap_key")
    );

    let _lock = exclusive_memory_lock();
    let cost = Cost::product(262_144).expect("the floor");
    let password_only = password_only_block(&pw_key_of(PASSWORD_A, cost)).expect("hkdf");
    assert_eq!(
        *password_only.expose(),
        factor_kat("pwonly.A_256MiB.wrap_key")
    );
}

/// The one error says its reason in words.
#[test]
fn the_unlock_error_says_its_reason() {
    assert_eq!(
        UnlockError.to_string(),
        "the wrap key derive refused its output length"
    );
}
