// SPDX-License-Identifier: AGPL-3.0-only
//! The known-answer vectors that need this crate's own pieces: the NFKC of
//! the typed password of ADR 0002 section 2.9 (`Password::for_unlock`) and the
//! factor rows of ADR 0008 section 2.11 through `derive_factor`. The rows from
//! the NFKC bytes through Argon2id and HKDF to the wrap key, and RFC 9106
//! section 5.3, are in `pigeon-crypto-primitives` (`unlock::tests`,
//! `password::tests`); the wrap key of the NFKC password at the floor is
//! checked against the same vector through the sealer in
//! `local_protection::seal::tests`. The values were computed outside this code
//! base (`argon2-cffi` over the reference C implementation, Python HKDF,
//! OpenSSL 3.6.3; `RustCrypto` `p256` and `@noble/curves` for the factor
//! rows), so a library bump that changes NFKC, P-256 or HKDF fails here.

use crate::password::Password;

/// The three typed passwords of ADR 0002 section 2.9 and their NFKC bytes
/// (compatibility forms folded, nothing trimmed).
#[test]
fn the_typed_vector_passwords_normalize_to_the_nfkc_bytes_of_the_vectors() {
    for (typed, normalized) in [
        (
            "correct horse battery staple",
            "correct horse battery staple",
        ),
        (
            "P\u{FF41}ss\u{2460} \u{FB01} e\u{301} \u{212B} \u{1112}\u{1161}\u{11AB}",
            "Pass1 fi \u{e9} \u{c5} \u{d55c}",
        ),
        ("  lead and trail  ", "  lead and trail  "),
    ] {
        let password = Password::for_unlock(typed).expect("valid");
        assert_eq!(password.test_bytes(), normalized.as_bytes(), "{typed:?}");
    }
}

/// ADR 0008 section 2.11 through the factor module: every
/// kind's factor from its adapter's raw output, the hardware input each kind
/// receives, the recomputed peer points and the label separation. The
/// adapter is the counting `TestSource` (a software P-256 key of the device
/// scalar, the HMAC key, stored bytes); `hash_to_curve`, HKDF and HMAC are
/// real. No Argon2 runs here.
mod factor_rows {
    use pigeon_platform::capability::Presence;
    use pigeon_platform::keystore::{FactorKind, KeyLocator};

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
            FactorKind::LinuxTpm => Behaviour::Fixed(vector("linux-tpm.raw")),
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

    /// For every kind, the adapter's raw output and `crypto`'s HKDF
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
    /// recomputed peer point gives the raw row of the kind, so the factor is the
    /// `<kind>.factor` row.
    #[test]
    fn the_software_ecdh_of_the_device_scalar_gives_the_raw_rows() {
        for (kind, name) in [
            (FactorKind::MacosSe, "macos-se"),
            (FactorKind::WindowsTpm, "windows-tpm"),
        ] {
            let source = source_with(kind, Behaviour::SoftwareEcdh(vector_32("device_scalar")));
            let factor = factor::derive_factor(&source, &locator()).expect(name);
            assert_eq!(
                factor.test_bytes(),
                &vector_32(&format!("{name}.factor")),
                "{name}"
            );
            assert_eq!(source.raw_calls(), 1, "{name}");
        }
    }

    /// ADR 0008 section 2.8 rule 3: the peer point is computed from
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

    /// The peer point never comes from disk. A locator that holds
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
