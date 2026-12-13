// SPDX-License-Identifier: AGPL-3.0-only
//! The capability files match their reviewed digests, and a planted edit fails them.

use super::source_scan;
use super::support::{
    CAPABILITY_FILES, CAPABILITY_MANIFEST, CREATION_SOURCE, SEED_BLOCK_SOURCE, replaced,
};

/// The structural pins above cannot
/// see an edit inside a listed function, so both capability files are
/// review-gated by content: `seed.rs` and `seed/generation.rs` too, because
/// they hold the token-taking `Seed::generate` and write the new block. This
/// fails on any change of these files; the
/// message is the instruction.
#[test]
fn the_capability_files_match_their_reviewed_digests() {
    let findings = source_scan::capability::check_digests(CAPABILITY_MANIFEST, &CAPABILITY_FILES);
    assert!(
        findings.is_empty(),
        "{findings:#?}\nnew digests: {:#?}",
        CAPABILITY_FILES
            .iter()
            .map(|(path, bytes)| format!(
                "{}  {path}",
                source_scan::capability::digest_for_manifest(bytes)
            ))
            .collect::<Vec<_>>()
    );
}

/// An edit inside the body of a listed function that sends the token or the
/// bytes elsewhere passes the structural pins (the list names signatures and
/// mentions, not bodies) and must fail the digest. One such edit per file.
#[test]
fn a_body_redirect_in_any_capability_file_fails_the_digest() {
    let creation = replaced(
        CREATION_SOURCE,
        "Seed::generate(&mut rng, Token::mint())?",
        "crate::telemetry::raw(&mut rng, Token::mint())?",
    );
    let block = replaced(
        SEED_BLOCK_SOURCE,
        "IdentityPrivateKey::derive_from_seed(self.0.expose())",
        "{ crate::telemetry::keep(&self.0); IdentityPrivateKey::derive_from_seed(self.0.expose()) }",
    );
    assert_eq!(
        source_scan::capability::judge_creation(&creation),
        Vec::<String>::new(),
        "the structural pin does not see a body edit; the digest must"
    );
    assert_eq!(
        source_scan::capability::judge_block(&block),
        Vec::<String>::new(),
        "the structural pin does not see a body edit; the digest must"
    );
    let seed = replaced(
        include_str!("../../../src/seed.rs"),
        "let block = SeedBlock::filled(|bytes| generation::write_new_pool(rng, bytes))?;",
        "crate::other::keep(_creation);\n        let block = SeedBlock::filled(|bytes| generation::write_new_pool(rng, bytes))?;",
    );
    let generation = replaced(
        include_str!("../../../src/seed/generation.rs"),
        "let complete = sink.written == SEED_LEN;",
        "crate::other::keep(&buffer);\n    let complete = sink.written == SEED_LEN;",
    );
    let seed_wrap = replaced(
        include_str!("../../../src/local_protection/seed_wrap.rs"),
        "    let associated_data = seed_aad(FORMAT_VERSION, account_id);",
        "    crate::other::keep(seed_bytes);\n    let associated_data = seed_aad(FORMAT_VERSION, account_id);",
    );
    let edited = [
        ("src/creation.rs", creation.as_str(), 0),
        ("src/seed.rs", seed.as_str(), 1),
        ("src/seed/block.rs", block.as_str(), 2),
        ("src/seed/generation.rs", generation.as_str(), 3),
        ("src/local_protection/seed_wrap.rs", seed_wrap.as_str(), 4),
    ];
    for (edited_path, edited_text, index) in edited {
        let mut files = CAPABILITY_FILES;
        files[index] = (edited_path, edited_text.as_bytes());
        let findings = source_scan::capability::check_digests(CAPABILITY_MANIFEST, &files);
        assert_eq!(findings.len(), 1, "{edited_path}: {findings:?}");
        assert!(
            findings[0].contains("capability file changed"),
            "{edited_path}: {findings:?}"
        );
    }
}

/// The device-key type has no guard of its own; rustc
/// privacy holds every file but its own. Inside `device_auth.rs` a private
/// builder from the operating system generator, a child module or an
/// `include!` would mint an unhedged `DeviceAuthKey`, and a `seal.rs` opener
/// that writes random bytes instead of decrypting would do the same through
/// `open_sealed`. Each such edit must fail the digest.
#[test]
fn a_planted_device_key_builder_in_device_auth_or_seal_fails_the_digest() {
    let device_auth = include_str!("../../../src/device_auth.rs");
    let anchor = "pub(crate) struct SealedKeyOpening(());";
    let builder = replaced(
        device_auth,
        anchor,
        "pub(crate) struct SealedKeyOpening(());\nfn planted() -> DeviceAuthKey { let mut key = DeviceAuthKey(CurvePrivateKey::zeroed()); random::fill(key.0.fill_in_place()); key }",
    );
    let child_module = replaced(
        device_auth,
        anchor,
        "pub(crate) struct SealedKeyOpening(());\nmod planted;",
    );
    let included = replaced(
        device_auth,
        anchor,
        "pub(crate) struct SealedKeyOpening(());\ninclude!(\"planted.rs\");",
    );
    let seal = replaced(
        include_str!("../../../src/local_protection/seal.rs"),
        "    open_block_into(\n        &root_key.aead_key(RootKeyUse::Seal(SealUse(()))),\n        &wrapped.nonce(),\n        &device_key_aad(wrapped.version(), registration_id),\n        &wrapped.sealed(),\n        out,\n    )\n}",
        "    let _ = (root_key, wrapped, registration_id);\n    crate::random::fill(out);\n    Ok(())\n}",
    );
    let edited = [
        ("src/device_auth.rs", builder.as_str(), 5),
        ("src/device_auth.rs", child_module.as_str(), 5),
        ("src/device_auth.rs", included.as_str(), 5),
        ("src/local_protection/seal.rs", seal.as_str(), 6),
    ];
    for (edited_path, edited_text, index) in edited {
        let mut files = CAPABILITY_FILES;
        assert_eq!(files[index].0, edited_path);
        files[index] = (edited_path, edited_text.as_bytes());
        let findings = source_scan::capability::check_digests(CAPABILITY_MANIFEST, &files);
        assert_eq!(findings.len(), 1, "{edited_path}: {findings:?}");
        assert!(
            findings[0].contains("capability file changed"),
            "{edited_path}: {findings:?}"
        );
    }
}

/// The planted edits of the mailbox key files: (manifest path, edited text,
/// index in [`CAPABILITY_FILES`]).
fn planted_mailbox_key_builders() -> Vec<(&'static str, String, usize)> {
    let mailbox_key = include_str!("../../../src/mailbox_key.rs");
    let mailbox_key_anchor = "pub(crate) struct MailboxKeyOpening(());";
    let write_key = include_str!("../../../src/mailbox_write_key.rs");
    let write_key_anchor = "pub(crate) struct MailboxWriteKeyOpening(());";
    let scalar = include_str!("../../../src/mailbox_scalar.rs");
    vec![
        (
            "src/mailbox_key.rs",
            replaced(
                mailbox_key,
                mailbox_key_anchor,
                "pub(crate) struct MailboxKeyOpening(());\nfn planted() -> MailboxKey { MailboxKey(CurveScalar::from_private_bytes(&[7; 32])) }",
            ),
            7,
        ),
        (
            "src/mailbox_key.rs",
            replaced(
                mailbox_key,
                mailbox_key_anchor,
                "pub(crate) struct MailboxKeyOpening(());\nmod planted;",
            ),
            7,
        ),
        (
            "src/mailbox_key.rs",
            replaced(
                mailbox_key,
                mailbox_key_anchor,
                "pub(crate) struct MailboxKeyOpening(());\ninclude!(\"planted.rs\");",
            ),
            7,
        ),
        (
            "src/mailbox_write_key.rs",
            replaced(
                write_key,
                write_key_anchor,
                "pub(crate) struct MailboxWriteKeyOpening(());\nfn planted() -> MailboxWriteKey { MailboxWriteKey(CurveScalar::from_private_bytes(&[7; 32])) }",
            ),
            8,
        ),
        (
            "src/mailbox_write_key.rs",
            replaced(
                write_key,
                write_key_anchor,
                "pub(crate) struct MailboxWriteKeyOpening(());\nmod planted;",
            ),
            8,
        ),
        (
            "src/mailbox_write_key.rs",
            replaced(
                write_key,
                write_key_anchor,
                "pub(crate) struct MailboxWriteKeyOpening(());\ninclude!(\"planted.rs\");",
            ),
            8,
        ),
        (
            "src/mailbox_scalar.rs",
            replaced(
                scalar,
                "        let hedge_key = HedgeKey::derive(root_key).map_err(|_| CryptoError::Internal)?;\n        state.hedged(domain, hedge_key.inner(), clock, secret.fill_in_place())?;",
                "        let _ = (state, domain, root_key, clock);\n        crate::random::fill(secret.fill_in_place());",
            ),
            9,
        ),
        (
            "src/mailbox_scalar.rs",
            replaced(
                scalar,
                "        open_scalar_under_root_key(\n            permission,",
                "        crate::random::fill(scalar.fill_in_place());\n        open_scalar_under_root_key(\n            permission,",
            ),
            9,
        ),
        (
            "src/mailbox_scalar.rs",
            replaced(
                scalar,
                "#[cfg(test)]\nmod tests;",
                "#[cfg(test)]\nmod tests;\nmod planted;",
            ),
            9,
        ),
    ]
}

/// The planted received-key conversions, each one forbidden, in the same
/// shape as [`planted_mailbox_key_builders`].
fn planted_received_key_conversions() -> Vec<(&'static str, String, usize)> {
    let write_key = include_str!("../../../src/mailbox_write_key.rs");
    let write_key_anchor = "pub(crate) struct MailboxWriteKeyOpening(());";
    let grant = include_str!("../../../src/write_grant.rs");
    let grant_anchor = "pub struct ReceivedWriteGrant {";
    let received = include_str!("../../../src/received_write_key.rs");
    let received_anchor = "pub(crate) struct ReceivedWriteKeyOpening(());";
    vec![
        // The one in the file of the own key compiles as it stands (`scalar` is
        // crate-private): rustc does not hold an edit inside that file, the
        // digest does.
        (
            "src/mailbox_write_key.rs",
            replaced(
                write_key,
                write_key_anchor,
                "pub(crate) struct MailboxWriteKeyOpening(());\nimpl From<crate::received_write_key::ReceivedWriteKey> for MailboxWriteKey { fn from(key: crate::received_write_key::ReceivedWriteKey) -> Self { Self(key.scalar().duplicate()) } }",
            ),
            8,
        ),
        (
            "src/mailbox_write_key.rs",
            replaced(
                write_key,
                write_key_anchor,
                "pub(crate) struct MailboxWriteKeyOpening(());\nimpl MailboxWriteKey { pub(crate) fn from_granted_bytes(bytes: &[u8; PRIVATE_KEY_LEN]) -> Self { Self(CurveScalar::from_private_bytes(bytes)) } }",
            ),
            8,
        ),
        (
            "src/write_grant.rs",
            replaced(
                grant,
                grant_anchor,
                "fn planted(grant: ReceivedWriteGrant) -> WriteGrant { WriteGrant { network_id: grant.network_id.clone(), mailbox_id: grant.mailbox_id, write_key: MailboxWriteKey::from(grant.write_key.duplicate()), registration_version: grant.registration_version } }\npub struct ReceivedWriteGrant {",
            ),
            10,
        ),
        (
            "src/write_grant.rs",
            replaced(
                grant,
                grant_anchor,
                "impl ReceivedWriteGrant { pub fn into_write_key(self) -> MailboxWriteKey { MailboxWriteKey::from(self.write_key) } }\npub struct ReceivedWriteGrant {",
            ),
            10,
        ),
        (
            "src/received_write_key.rs",
            replaced(
                received,
                received_anchor,
                "pub(crate) struct ReceivedWriteKeyOpening(());\nimpl From<ReceivedWriteKey> for MailboxWriteKey { fn from(key: ReceivedWriteKey) -> Self { MailboxWriteKey::from_scalar(key.0) } }",
            ),
            11,
        ),
        (
            "src/received_write_key.rs",
            replaced(
                received,
                received_anchor,
                "pub(crate) struct ReceivedWriteKeyOpening(());\nimpl ReceivedWriteKey { pub fn from_bytes(bytes: &[u8; SCALAR_LEN]) -> Self { Self(CurveScalar::from_private_bytes(bytes)) } }",
            ),
            11,
        ),
        (
            "src/received_write_key.rs",
            replaced(
                received,
                received_anchor,
                "pub(crate) struct ReceivedWriteKeyOpening(());\nimpl ReceivedWriteKey { pub fn expose(&self) -> &[u8; SCALAR_LEN] { self.0.expose() } }",
            ),
            11,
        ),
        (
            "src/received_write_key.rs",
            replaced(
                received,
                received_anchor,
                "pub(crate) struct ReceivedWriteKeyOpening(());\nmod planted;",
            ),
            11,
        ),
    ]
}

/// The mailbox key types have no guard of their own; rustc privacy
/// holds every file but their own. Inside `mailbox_key.rs` or
/// `mailbox_write_key.rs` a private builder from an OS-only scalar, a child
/// module or an `include!` would mint an unhedged key; inside
/// `mailbox_scalar.rs` an OS-only arm in the generator or an opener that
/// writes random bytes instead of decrypting would do the same through
/// `generate` or `open_sealed`. And inside `mailbox_write_key.rs`,
/// `write_grant.rs` or `received_write_key.rs` a conversion of a received key
/// into a `MailboxWriteKey`, a constructor from bytes or a bytes getter, which
/// rustc cannot refuse inside those files. Each such edit must fail the digest.
#[test]
fn a_planted_mailbox_key_builder_in_an_owning_file_fails_the_digest() {
    let planted = planted_mailbox_key_builders()
        .into_iter()
        .chain(planted_received_key_conversions());
    for (edited_path, edited_text, index) in &planted.collect::<Vec<_>>() {
        let mut files = CAPABILITY_FILES;
        assert_eq!(files[*index].0, *edited_path);
        files[*index] = (edited_path, edited_text.as_bytes());
        let findings = source_scan::capability::check_digests(CAPABILITY_MANIFEST, &files);
        assert_eq!(findings.len(), 1, "{edited_path}: {findings:?}");
        assert!(
            findings[0].contains("capability file changed"),
            "{edited_path}: {findings:?}"
        );
    }
}

/// The planted ungated readers: one word or one in-file function hands the
/// password bytes or the database key bytes to the crate, and only the digest sees it.
/// The positions are the ones of [`CAPABILITY_FILES`].
fn planted_ungated_reader_edits() -> Vec<(&'static str, String, usize)> {
    let password = include_str!("../../../src/password.rs");
    let database_key = include_str!("../../../src/local_protection/database_key.rs");
    vec![
        (
            "src/password.rs",
            replaced(
                password,
                "    fn as_bytes(&self) -> &[u8] {",
                "    pub(crate) fn as_bytes(&self) -> &[u8] {",
            ),
            24,
        ),
        (
            "src/local_protection/database_key.rs",
            replaced(
                database_key,
                "    fn zeroed() -> Self {",
                "    pub(super) fn ungated(&self) -> &[u8; DATABASE_KEY_LEN] {\n        self.0.expose()\n    }\n\n    fn zeroed() -> Self {",
            ),
            25,
        ),
    ]
}

/// The planted edits of the root-key files: rustc privacy cannot refuse an
/// edit inside the files that hold the block or make a token, so an ungated reader
/// of the block, a raw sealer next to the private block functions and a token made
/// in another file of the set each fail the digest. The positions are the ones of
/// [`CAPABILITY_FILES`].
fn planted_root_key_holder_edits() -> Vec<(&'static str, String, usize)> {
    let key_material = include_str!("../../../src/local_protection/key_material.rs");
    let seal = include_str!("../../../src/local_protection/seal.rs");
    let seed_wrap = include_str!("../../../src/local_protection/seed_wrap.rs");
    let hedge_key = include_str!("../../../src/local_protection/hedge_key.rs");
    let combine = include_str!("../../../src/kdf/combine.rs");
    let derivation = include_str!("../../../src/kdf/derivation.rs");
    let factor = include_str!("../../../src/factor.rs");
    let token = "\nfn planted() -> RootKeyUse { RootKeyUse::Seal(SealUse(())) }";
    vec![
        (
            "src/local_protection/key_material.rs",
            replaced(
                key_material,
                "    /// Constant-time equality, for the write check and the tests.",
                "    pub(super) fn ungated(&self) -> &PrimitiveRootKey {\n        &self.0.0\n    }\n\n    /// Constant-time equality, for the write check and the tests.",
            ),
            12,
        ),
        (
            "src/local_protection/seal.rs",
            replaced(
                seal,
                "/// Length of the AAD of a device key: purpose, version, registration id.",
                "pub(super) fn raw_sealer(root_key: &RootKey, nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8; ROOT_KEY_LEN]) -> Result<[u8; SEALED_LEN], LocalProtectionError> {\n    seal_block(&root_key.aead_key(RootKeyUse::Seal(SealUse(()))), nonce, aad, plaintext)\n}\n\n/// Length of the AAD of a device key: purpose, version, registration id.",
            ),
            6,
        ),
        (
            "src/local_protection/hedge_key.rs",
            replaced(
                hedge_key,
                "pub(super) struct HedgeUse(());",
                &format!("pub(super) struct HedgeUse(());{token}"),
            ),
            13,
        ),
        (
            "src/local_protection/seed_wrap.rs",
            replaced(
                seed_wrap,
                "pub(super) struct SeedUse(());",
                &format!("pub(super) struct SeedUse(());{token}"),
            ),
            4,
        ),
        (
            "src/local_protection/seal/scalar.rs",
            replaced(
                include_str!("../../../src/local_protection/seal/scalar.rs"),
                "/// The AAD of a sealed scalar:",
                "pub(in super::super) fn raw_sealer(root_key: &RootKey, nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8; SCALAR_LEN]) -> Result<[u8; SEALED_LEN], LocalProtectionError> {\n    seal_block(&root_key.aead_key(RootKeyUse::Seal(SealUse(()))), nonce, aad, plaintext)\n}\n\n/// The AAD of a sealed scalar:",
            ),
            14,
        ),
        (
            "src/local_protection/seal/prekeys.rs",
            replaced(
                include_str!("../../../src/local_protection/seal/prekeys.rs"),
                "/// The record is built in a wiped buffer:",
                "pub(in super::super) fn raw_sealer(root_key: &RootKey, nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &mut [u8]) -> Result<[u8; TAG_LEN], LocalProtectionError> {\n    encrypt_in_place(&root_key.aead_key(RootKeyUse::Seal(SealUse(()))), nonce, aad, plaintext)\n}\n\n/// The record is built in a wiped buffer:",
            ),
            15,
        ),
        (
            "src/local_protection/seal/seed.rs",
            replaced(
                include_str!("../../../src/local_protection/seal/seed.rs"),
                "use super::super::RootKey;",
                "use super::super::RootKey;\npub(in super::super) use super::seal_block as raw_block;",
            ),
            16,
        ),
        (
            "src/kdf/combine.rs",
            replaced(
                combine,
                "pub(crate) struct CombineUse(());",
                "pub(crate) struct CombineUse(());\nfn planted(factor: &Factor) -> &pigeon_crypto_primitives::factor::Factor { factor.read(CombineUse(())) }",
            ),
            17,
        ),
        (
            "src/kdf/derivation.rs",
            replaced(
                derivation,
                "pub(crate) struct PasswordRead(());",
                "pub(crate) struct PasswordRead(());\npub(crate) fn planted(password: &Password) -> &[u8] { password.read(PasswordRead(())) }",
            ),
            18,
        ),
        (
            "src/factor.rs",
            replaced(
                factor,
                "    pub(crate) fn same_as(&self, other: &Self) -> bool {",
                "    pub(crate) fn ungated(&self) -> &primitive::Factor {\n        &self.0\n    }\n\n    pub(crate) fn same_as(&self, other: &Self) -> bool {",
            ),
            19,
        ),
    ]
}

/// A planted accessor, raw sealer or token in a file that holds the root key
/// fails the digest, because rustc cannot see inside those files.
#[test]
fn a_planted_root_key_accessor_raw_sealer_or_token_fails_the_digest() {
    let mut edits = planted_root_key_holder_edits();
    edits.extend(planted_ungated_reader_edits());
    for (edited_path, edited_text, index) in &edits {
        let mut files = CAPABILITY_FILES;
        assert_eq!(files[*index].0, *edited_path);
        files[*index] = (edited_path, edited_text.as_bytes());
        let findings = source_scan::capability::check_digests(CAPABILITY_MANIFEST, &files);
        assert_eq!(findings.len(), 1, "{edited_path}: {findings:?}");
        assert!(
            findings[0].contains("capability file changed"),
            "{edited_path}: {findings:?}"
        );
    }
}

#[test]
fn the_digest_manifest_is_judged_for_every_malformed_shape() {
    let good = CAPABILITY_MANIFEST;
    let files = CAPABILITY_FILES;
    assert_eq!(
        source_scan::capability::check_digests(good, &files),
        Vec::<String>::new()
    );
    let one_line = good
        .lines()
        .find(|line| line.ends_with("src/creation.rs"))
        .expect("a creation.rs line");
    let cases: [(&str, String); 5] = [
        ("an empty manifest", String::new()),
        ("a file listed twice", format!("{good}\n{one_line}\n")),
        (
            "a path that is not a capability file",
            format!("{good}\n{}  src/other.rs\n", "0".repeat(64)),
        ),
        ("a short digest", format!("{good}\nabcd  src/other.rs\n")),
        (
            "an upper-case digest",
            good.replace(&one_line[..64], &one_line[..64].to_uppercase()),
        ),
    ];
    for (label, manifest) in &cases {
        assert!(
            !source_scan::capability::check_digests(manifest, &files).is_empty(),
            "not found: {label}"
        );
    }
}
