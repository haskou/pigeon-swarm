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
use super::combine;
use super::derivation::{PwKey, allocate_matrix, argon2id, pw_key};
use super::header::{KdfHeader, SALT_LEN};
use crate::factor::Factor;
use crate::password::Password;
use crate::test_support::exclusive_memory_lock;

/// ADR 0002 section 2.9: `salt = 00 01 .. 0f`.
const SALT: [u8; SALT_LEN] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

/// ADR 0002 section 2.9: `factor = 20 21 .. 3f`.
fn factor() -> Factor {
    Factor::from_test_bytes(std::array::from_fn(|index| {
        0x20 + u8::try_from(index).expect("small")
    }))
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
    let pw_key = argon2id(password.test_bytes(), &SALT, 1024).expect("argon2");
    let pw_key = PwKey::from_test_bytes(*pw_key);
    let wrap_key = combine::password_and_factor(&pw_key, &factor()).expect("hkdf");
    (*pw_key.test_bytes(), *wrap_key.test_bytes())
}

/// `pw_key` through `kdf::pw_key` with a real header, and the wrap key.
fn through_pw_key(typed: &str, memory_kib: u32) -> ([u8; 32], [u8; 32]) {
    let password = Password::for_unlock(typed).expect("valid");
    let header = KdfHeader::with_memory(memory_kib, SALT).expect("inside the window");
    let pw_key = pw_key(&password, &header, None, RamPolicy::Checked).expect("argon2");
    let wrap_key = combine::password_and_factor(&pw_key, &factor()).expect("hkdf");
    (*pw_key.test_bytes(), *wrap_key.test_bytes())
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
        *d.test_bytes(),
        unhex::<32>("427ff5899be51eb82770897e250ba2eaf63882e768d30996e9b96fed964659a0")
    );
    let d2 = combine::factor_only(&factor(), &[0xa5; SALT_LEN]).expect("hkdf");
    assert_eq!(
        *d2.test_bytes(),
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
    let pw_key_one_mib = PwKey::from_test_bytes(pw_key_one_mib);
    let password_only = combine::password_only(&pw_key_one_mib).expect("hkdf");
    assert_eq!(
        *password_only.test_bytes(),
        factor_kat("pwonly.A_1MiB.wrap_key")
    );
    let chain = combine::password_and_factor(
        &pw_key_one_mib,
        &Factor::from_test_bytes(factor_kat("macos-se.factor")),
    )
    .expect("hkdf");
    assert_eq!(
        *chain.test_bytes(),
        factor_kat("chain.A_1MiB.macos-se.unlock_v1.wrap_key")
    );

    let _lock = exclusive_memory_lock();
    let (pw_key_floor, _) = through_pw_key(VECTOR_A, 262_144);
    let password_only =
        combine::password_only(&PwKey::from_test_bytes(pw_key_floor)).expect("hkdf");
    assert_eq!(
        *password_only.test_bytes(),
        factor_kat("pwonly.A_256MiB.wrap_key")
    );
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

/// ADR 0008 section 2.11 through the factor module (card PS-210): every
/// kind's factor from its adapter's raw output, the hardware input each kind
/// receives, the recomputed peer points and the label separation. The
/// adapter is the counting `TestSource` (a software P-256 key of the device
/// scalar, the HMAC key, stored bytes); `hash_to_curve`, HKDF and HMAC are
/// real. No Argon2 runs here.
mod factor_rows {
    use pigeon_platform::capability::Presence;
    use pigeon_platform::keystore::{FactorKind, FactorSource as _, KeyLocator};

    use crate::factor::test_source::{Behaviour, TestSource};
    use crate::factor::{
        self, LINUX_TPM_INPUT, MACOS_SE_PEER_DST, WINDOWS_TPM_PEER_DST, WINDOWS_TPM_RSA_INPUT,
        peer_point,
    };

    const VECTOR_FILE: &str = include_str!("../../tests/vectors/factor_kat.txt");

    /// The text of `key` in `factor_kat.txt`, exactly once.
    fn row(key: &str) -> &'static str {
        let prefix = format!("{key} = ");
        let mut rows = VECTOR_FILE
            .lines()
            .filter_map(|line| line.strip_prefix(&prefix));
        let value = rows.next().unwrap_or_else(|| panic!("no row {key}"));
        assert!(rows.next().is_none(), "row {key} twice");
        value
    }

    /// The hex value of `key` in `factor_kat.txt`.
    fn vector(key: &str) -> Vec<u8> {
        let value = row(key);
        (0..value.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&value[index..index + 2], 16).expect("hex"))
            .collect()
    }

    fn vector_32(key: &str) -> [u8; 32] {
        vector(key).try_into().expect("32 bytes")
    }

    /// The adapter of each kind with the inputs of ADR 0008 section 2.11.
    fn vector_source(kind: FactorKind) -> TestSource {
        let behaviour = match kind {
            FactorKind::MacosSe | FactorKind::WindowsTpm => {
                Behaviour::SoftwareEcdh(vector_32("device_scalar"))
            }
            FactorKind::LinuxTpm => Behaviour::SoftwareHmac(vector_32("linux-tpm.hmac_key")),
            FactorKind::WindowsTpmRsa => Behaviour::Fixed(vector("windows-tpm-rsa.raw")),
            FactorKind::OsKeychain => Behaviour::Fixed(vector("os-keychain.raw")),
            _ => panic!("no vector source for this kind"),
        };
        TestSource::new(kind, Presence::NotEnforced, behaviour)
    }

    const KINDS: [(FactorKind, &str); 5] = [
        (FactorKind::MacosSe, "macos-se"),
        (FactorKind::WindowsTpm, "windows-tpm"),
        (FactorKind::WindowsTpmRsa, "windows-tpm-rsa"),
        (FactorKind::LinuxTpm, "linux-tpm"),
        (FactorKind::OsKeychain, "os-keychain"),
    ];

    fn locator() -> KeyLocator {
        KeyLocator::new(b"test locator".to_vec())
    }

    fn source_with(kind: FactorKind, behaviour: Behaviour) -> TestSource {
        TestSource::new(kind, Presence::NotEnforced, behaviour)
    }

    /// Criterion 1: for every kind, the adapter's raw output and `crypto`'s HKDF
    /// give the `<kind>.factor` row, and the adapter received the `<kind>.raw`
    /// input path of 2.11 (peer point, HMAC message, RSA digest, nothing).
    #[test]
    fn derive_factor_matches_the_vector_of_every_kind() {
        for (kind, name) in KINDS {
            let source = vector_source(kind);
            let factor = factor::derive_factor(&source, &locator()).expect(name);
            assert_eq!(
                factor.test_bytes(),
                &vector_32(&format!("{name}.factor")),
                "{name}"
            );
            assert_eq!(source.raw_calls(), 1, "{name}");
        }
    }

    /// The hardware input each kind receives is the 2.11 constant of the kind.
    #[test]
    fn every_kind_receives_the_hardware_input_of_the_vectors() {
        let expected: [(FactorKind, Vec<u8>); 5] = [
            (FactorKind::MacosSe, vector("macos-se.peer_pub")),
            (FactorKind::WindowsTpm, vector("windows-tpm.peer_pub")),
            (FactorKind::WindowsTpmRsa, vector("windows-tpm-rsa.digest")),
            (FactorKind::LinuxTpm, vector("linux-tpm.input")),
            (FactorKind::OsKeychain, Vec::new()),
        ];
        for (kind, input) in expected {
            let source = vector_source(kind);
            factor::derive_factor(&source, &locator()).expect("derives");
            assert_eq!(source.last_input(), Some(input), "{kind:?}");
        }
        assert_eq!(vector("linux-tpm.input"), LINUX_TPM_INPUT);
        assert_eq!(vector("windows-tpm-rsa.input"), WINDOWS_TPM_RSA_INPUT);
    }

    /// The ECDH chain end to end: the software key of the device scalar over the
    /// recomputed peer point gives the `<kind>.raw` row.
    #[test]
    fn the_software_ecdh_of_the_device_scalar_gives_the_raw_rows() {
        for name in ["macos-se", "windows-tpm"] {
            let peer: [u8; 65] = vector(&format!("{name}.peer_pub")).try_into().expect("65");
            let source = source_with(
                FactorKind::MacosSe,
                Behaviour::SoftwareEcdh(vector_32("device_scalar")),
            );
            let mut raw = pigeon_platform::keystore::RawOutput::with_length(32).expect("length");
            #[expect(
                clippy::disallowed_methods,
                reason = "test: compares the raw output with the rows of the vector file"
            )]
            let written = source
                .raw_output(
                    &locator(),
                    pigeon_platform::keystore::HardwareInput::EcdhPeer(&peer),
                    &mut raw,
                )
                .expect("software ECDH");
            assert_eq!(written, 32);
            #[expect(
                clippy::disallowed_methods,
                reason = "test: compares the raw output with the rows of the vector file"
            )]
            let raw_bytes = raw.bytes();
            assert_eq!(raw_bytes, vector(&format!("{name}.raw")), "{name}");
        }
    }

    /// ADR 0008 section 2.8 rule 3, criterion 2: the peer point is computed from
    /// its DST by RFC 9380 `hash_to_curve` and equals the 2.11 vector.
    #[test]
    fn peer_point_is_recomputed_from_the_dst_and_matches_the_vector() {
        assert_eq!(
            peer_point(MACOS_SE_PEER_DST)
                .expect("hash_to_curve")
                .to_vec(),
            vector("macos-se.peer_pub")
        );
        assert_eq!(
            peer_point(WINDOWS_TPM_PEER_DST)
                .expect("hash_to_curve")
                .to_vec(),
            vector("windows-tpm.peer_pub")
        );
        assert_eq!(row("macos-se.peer_dst").as_bytes(), MACOS_SE_PEER_DST);
        assert_eq!(row("windows-tpm.peer_dst").as_bytes(), WINDOWS_TPM_PEER_DST);
    }

    /// Criterion 2: the peer point never comes from disk. A locator that holds
    /// the bytes of another valid point (what a tampered locator file could
    /// carry) changes nothing: the adapter still receives the point of the DST,
    /// and the factor is still the vector.
    #[test]
    fn the_peer_point_is_not_read_from_the_locator() {
        let planted = KeyLocator::new(vector("windows-tpm.peer_pub"));
        let source = vector_source(FactorKind::MacosSe);
        let factor = factor::derive_factor(&source, &planted).expect("derives");
        assert_eq!(source.last_input(), Some(vector("macos-se.peer_pub")));
        assert_eq!(factor.test_bytes(), &vector_32("macos-se.factor"));
    }

    /// The same raw output under each kind's label gives the `common.*` rows: one
    /// label per kind, no two kinds share a factor (ADR 0008 section 2.8 rule 4).
    #[test]
    fn each_kind_derives_under_its_own_label() {
        let common = vector("common.macos-se.factor");
        assert_eq!(common.len(), 32);
        let raw_32: Vec<u8> = (0x20..0x40).collect();
        for (kind, name) in KINDS {
            if kind == FactorKind::WindowsTpmRsa {
                continue;
            }
            let source = source_with(kind, Behaviour::Fixed(raw_32.clone()));
            let factor = factor::derive_factor(&source, &locator()).expect(name);
            assert_eq!(
                factor.test_bytes(),
                &vector_32(&format!("common.{name}.factor")),
                "{name}"
            );
        }
    }

    /// Control: a deterministic adapter passes the creation check, asked twice,
    /// and gives the same factor as a single derivation.
    #[test]
    fn creation_asks_a_deterministic_adapter_twice_and_keeps_its_factor() {
        let source = vector_source(FactorKind::LinuxTpm);
        let factor = factor::derive_factor_for_creation(&source, &locator(), FactorKind::LinuxTpm)
            .expect("same twice");
        assert_eq!(source.raw_calls(), 2);
        assert_eq!(factor.test_bytes(), &vector_32("linux-tpm.factor"));
    }
}
