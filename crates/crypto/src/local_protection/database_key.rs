// SPDX-License-Identifier: AGPL-3.0-only
//! The `SQLCipher` database key, wrapped under the root key (spec §3.3: the
//! root key "wraps the key of the `SQLCipher` database").
//!
//! ```text
//! database key    = 32 bytes from the OS CSPRNG, made once per profile
//! wrapped form    = version (1) ‖ nonce (12) ‖ sealed key (32) ‖ GCM tag (16)   61 bytes
//! AES-256-GCM key = the root key
//! AAD             = "pigeon.store.sqlcipher.v1" ‖ version
//! ```
//!
//! The database key is independent of how the root key is protected: a
//! password change, a raise or a new factor re-wraps the root key only, and
//! the wrapped database key and the database file stay as they are. The AAD
//! names the purpose (registered in ADR 0001 section 2.3, amendment A9), so this
//! ciphertext cannot be taken for any other wrap under the same root key.
//!
//! [`DatabaseKey`] is a secret type: zeroized on drop, no `Debug`,
//! `Display`, `Clone`, `Serialize` or bytes getter. It leaves only as the
//! `SQLCipher` `PRAGMA key` statement, built in a zeroizing buffer and lent to
//! the caller's closure ([`DatabaseKey::with_sqlcipher_key_statement`]).
//! `SQLCipher` copies the statement into its own memory (SQLite's parser and
//! the codec's key context); it wipes those copies only when its process-wide
//! `cipher_memory_security` is on, so `pigeon-store` switches that on, and
//! checks it, before it runs this statement on any connection.

use sha2::Sha256;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::RootKey;
use super::format::{NONCE_LEN, ROOT_KEY_LEN, SEALED_LEN};
use super::hedge_key::HedgeKey;
use super::record_tag::{RECORD_SET_INFO, RECORD_TAG_INFO, RecordKeys};
use super::seal::{self, DatabaseKeyRead, database_key_aad};
use crate::error::LocalProtectionError;
use crate::random;
use crate::secret::Secret;

/// The newest format version of the wrapped database key: the one the writer
/// writes and the highest the reader accepts (ADR 0012 AG4).
pub(super) const FORMAT_VERSION: u8 = 1;
/// The floor of the reader: the lowest format version it accepts. It only goes
/// up, by a decision-log row and a release note (ADR 0012 AG3). The
/// coexistence window of v1 is `[1, 1]`.
const MIN_FORMAT_VERSION: u8 = 1;
const _: () = assert!(MIN_FORMAT_VERSION <= FORMAT_VERSION);
/// Length of the database key (an AES-256 key for `SQLCipher`'s raw-key mode).
const DATABASE_KEY_LEN: usize = ROOT_KEY_LEN;
/// `PRAGMA key = "x'` before the 64 hex digits.
const STATEMENT_PREFIX: &[u8] = b"PRAGMA key = \"x'";
/// `'";` after them.
const STATEMENT_SUFFIX: &[u8] = b"'\";";
/// Length of the whole statement.
const STATEMENT_LEN: usize = STATEMENT_PREFIX.len() + 2 * DATABASE_KEY_LEN + STATEMENT_SUFFIX.len();

/// The permission of [`open_database_key`] to open a database key under the root
/// key (`seal::open_database_key_into`). Its field is private to this file, so
/// no other module of the crate opens one (the pattern of
/// `device_auth::SealedKeyOpening`).
pub(super) struct DatabaseKeyOpening(());

/// The key of the `SQLCipher` database. A secret type (see the module docs).
pub struct DatabaseKey(Secret<[u8; DATABASE_KEY_LEN]>);

impl ZeroizeOnDrop for DatabaseKey {}

/// A wrapped database key: the stored form, 61 bytes. Not secret.
#[derive(Clone, PartialEq, Eq)]
pub struct WrappedDatabaseKey([u8; WrappedDatabaseKey::LEN]);

impl WrappedDatabaseKey {
    /// The exact length of the stored form.
    pub const LEN: usize = 1 + NONCE_LEN + SEALED_LEN;

    /// Reads a stored wrapped key: a version inside the reader's window, then
    /// the exact length. The version byte is read first, so a wrap of another
    /// version gets the version error whatever its length, and reaches no
    /// parser and no AEAD (ADR 0012 AG3 and AG4).
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::FormatVersionBelowFloor`] or
    /// [`LocalProtectionError::FormatVersionUnknown`] (checked first), and
    /// [`LocalProtectionError::Malformed`] for an empty input or a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LocalProtectionError> {
        let Some(&version) = bytes.first() else {
            return Err(LocalProtectionError::Malformed);
        };
        check_version(version)?;
        let bytes: [u8; Self::LEN] = bytes
            .try_into()
            .map_err(|_| LocalProtectionError::Malformed)?;
        Ok(Self(bytes))
    }

    /// The bytes to store.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        self.0
    }

    /// The format version byte of the record, the one its AAD was built with:
    /// the opener reads it, so a later v2 reader still opens a v1 record.
    pub(super) const fn version(&self) -> u8 {
        self.0[0]
    }

    /// The nonce of the record, for the opener. Public data, stored in clear.
    pub(super) fn nonce(&self) -> [u8; NONCE_LEN] {
        let mut nonce = [0_u8; NONCE_LEN];
        nonce.copy_from_slice(&self.0[1..=NONCE_LEN]);
        nonce
    }

    /// The sealed key and its tag, for the opener. Ciphertext, not secret.
    pub(super) fn sealed(&self) -> [u8; SEALED_LEN] {
        let mut sealed = [0_u8; SEALED_LEN];
        sealed.copy_from_slice(&self.0[1 + NONCE_LEN..]);
        sealed
    }

    /// A record of any version, past the reader's window, for the test that an
    /// opener takes the version from the record. Compiled for the tests only.
    #[cfg(test)]
    pub(super) const fn from_test_record(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }
}

impl DatabaseKey {
    /// Builds `PRAGMA key = "x'<64 hex digits>'";` (`SQLCipher`'s raw-key form:
    /// the key is used as is, no PBKDF2) in a zeroizing buffer and lends it to
    /// `apply`, which runs it on the connection. The buffer is wiped when
    /// `apply` returns.
    ///
    /// # Errors
    ///
    /// Whatever `apply` returns, and [`LocalProtectionError::Internal`]
    /// (converted into `E`) if the statement were not valid text, in which
    /// case `apply` is never called: an empty or partial statement would open
    /// the database unkeyed (code review CR-PS021).
    pub fn with_sqlcipher_key_statement<E: From<LocalProtectionError>>(
        &self,
        apply: impl FnOnce(&str) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut statement = Zeroizing::new([0_u8; STATEMENT_LEN]);
        let (prefix, rest) = statement.split_at_mut(STATEMENT_PREFIX.len());
        prefix.copy_from_slice(STATEMENT_PREFIX);
        let (digits, suffix) = rest.split_at_mut(2 * DATABASE_KEY_LEN);
        suffix.copy_from_slice(STATEMENT_SUFFIX);
        let (pairs, _) = digits.as_chunks_mut::<2>();
        for (pair, byte) in pairs.iter_mut().zip(self.0.expose()) {
            pair[0] = hex_digit(byte >> 4);
            pair[1] = hex_digit(byte & 0x0f);
        }
        let text =
            core::str::from_utf8(&statement[..]).map_err(|_| LocalProtectionError::Internal)?;
        apply(text)
    }

    /// The two keys of the record layer of the store (ADR 0002 section 2.12):
    /// one HKDF-SHA256 extract of this key with no salt, then two expands,
    /// `pigeon.store.record-tag.v1` for the tag key and
    /// `pigeon.store.record-set.v1` for the record-set key, 32 bytes each,
    /// written in place. The database key itself stays `SQLCipher`'s raw key;
    /// the two labels keep the derived keys apart from it and from each other.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::Internal`] never in practice (32 bytes is a
    /// valid HKDF length); typed so that nothing panics.
    #[expect(
        clippy::disallowed_types,
        reason = "this file alone reads the database key bytes; the record keys of ADR 0002 section 2.12 derive from them here"
    )]
    pub fn record_keys(&self) -> Result<RecordKeys, LocalProtectionError> {
        let mut keys = RecordKeys::zeroed();
        let derivation = hkdf::Hkdf::<Sha256>::new(None, self.0.expose());
        let (tag_key, set_key) = keys.fill_in_place();
        derivation
            .expand(RECORD_TAG_INFO, tag_key)
            .and_then(|()| derivation.expand(RECORD_SET_INFO, set_key))
            .map_err(|_| LocalProtectionError::Internal)?;
        Ok(keys)
    }

    /// The bytes, for the sealer alone: only `seal.rs` can make the permission.
    pub(super) fn read(&self, _permission: DatabaseKeyRead) -> &[u8; DATABASE_KEY_LEN] {
        self.0.expose()
    }

    fn zeroed() -> Self {
        Self(Secret::zeroed())
    }

    /// A database key of known bytes, for the known-answer tests of the
    /// record keys. Compiled for the tests only.
    #[cfg(test)]
    pub(super) fn from_test_bytes(bytes: [u8; DATABASE_KEY_LEN]) -> Self {
        let mut key = Self::zeroed();
        key.0.fill_in_place().copy_from_slice(&bytes);
        key
    }
}

/// An upper-case hex digit of `nibble` (0 to 15), without a branch or a
/// table lookup on the secret value: `9 - nibble`
/// wraps for 10 to 15, so its top bit adds the 7 between `'9' + 1` and `'A'`.
const fn hex_digit(nibble: u8) -> u8 {
    let letter = (9_u8.wrapping_sub(nibble) >> 7) & 1;
    b'0' + nibble + letter * 7
}

/// Makes the database key of a new profile and wraps it under `root_key`.
///
/// # Errors
///
/// [`LocalProtectionError::Internal`] (unreachable in practice). A generator
/// failure aborts the process instead (ADR 0013 section 3.6).
pub fn create_database_key(
    root_key: &RootKey,
) -> Result<(DatabaseKey, WrappedDatabaseKey), LocalProtectionError> {
    // ADR 0013 rows 7 and 8: the key and its nonce are hedged with `HK`; the
    // nonce is bound to the key it seals and to the full AAD.
    let hedge_key = HedgeKey::derive(root_key)?;
    let mut database_key = DatabaseKey::zeroed();
    random::hedged(
        random::DATABASE_KEY_DOMAIN,
        hedge_key.expose(),
        &[],
        &[&[FORMAT_VERSION]],
        database_key.0.fill_in_place(),
    );
    let mut nonce = [0_u8; NONCE_LEN];
    let associated_data = database_key_aad(FORMAT_VERSION);
    let prefix =
        random::length_prefix(&associated_data).map_err(|_| LocalProtectionError::Internal)?;
    random::hedged(
        random::DATABASE_KEY_NONCE_DOMAIN,
        hedge_key.expose(),
        database_key.0.expose(),
        &[&prefix, &associated_data],
        &mut nonce,
    );
    drop(hedge_key);
    let sealed = seal::seal_database_key(root_key, &database_key, &nonce)?;
    let mut bytes = [0_u8; WrappedDatabaseKey::LEN];
    bytes[0] = FORMAT_VERSION;
    bytes[1..=NONCE_LEN].copy_from_slice(&nonce);
    bytes[1 + NONCE_LEN..].copy_from_slice(&sealed);
    let wrapped = WrappedDatabaseKey(bytes);
    // The same write check as the root-key wrap (ADR 0002 section 2.5 step 5).
    open_database_key(root_key, &wrapped)?;
    Ok((database_key, wrapped))
}

/// Opens the wrapped database key with the root key just unlocked.
///
/// # Errors
///
/// [`LocalProtectionError::WrongPasswordOrFactor`] when the tag does not
/// verify (another profile's root key, or an edited file).
pub fn open_database_key(
    root_key: &RootKey,
    wrapped: &WrappedDatabaseKey,
) -> Result<DatabaseKey, LocalProtectionError> {
    let mut database_key = DatabaseKey::zeroed();
    seal::open_database_key_into(
        DatabaseKeyOpening(()),
        root_key,
        wrapped,
        database_key.0.fill_in_place(),
    )?;
    Ok(database_key)
}

/// The format version must lie in `[MIN_FORMAT_VERSION, FORMAT_VERSION]`
/// (ADR 0012 AG3 and AG4). Checked first, on the one cleartext byte.
const fn check_version(version: u8) -> Result<(), LocalProtectionError> {
    if version < MIN_FORMAT_VERSION {
        Err(LocalProtectionError::FormatVersionBelowFloor)
    } else if version > FORMAT_VERSION {
        Err(LocalProtectionError::FormatVersionUnknown)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn statement(key: &DatabaseKey) -> String {
        let mut captured = String::new();
        key.with_sqlcipher_key_statement(|text| {
            captured.push_str(text);
            Ok::<(), LocalProtectionError>(())
        })
        .expect("the closure succeeds");
        captured
    }

    #[test]
    fn the_database_key_opens_with_its_root_key_only() {
        let root_key = RootKey::generate(None);
        let (key, wrapped) = create_database_key(&root_key).expect("create");
        let reread = WrappedDatabaseKey::from_bytes(&wrapped.to_bytes()).expect("round trip");
        let opened = open_database_key(&root_key, &reread).expect("open");
        assert_eq!(statement(&opened), statement(&key));

        let other_root = RootKey::generate(None);
        assert_eq!(
            open_database_key(&other_root, &wrapped).err(),
            Some(LocalProtectionError::WrongPasswordOrFactor)
        );
        for index in [0, 1, 13, WrappedDatabaseKey::LEN - 1] {
            let mut edited = wrapped.to_bytes();
            edited[index] ^= 0x01;
            let result = WrappedDatabaseKey::from_bytes(&edited)
                .and_then(|w| open_database_key(&root_key, &w));
            assert!(result.is_err(), "edit at {index}");
        }
    }

    #[test]
    fn two_profiles_get_different_database_keys() {
        let root_key = RootKey::generate(None);
        let (first, _) = create_database_key(&root_key).expect("create");
        let (second, _) = create_database_key(&root_key).expect("create");
        assert_ne!(statement(&first), statement(&second));
    }

    #[test]
    fn the_statement_is_sqlciphers_raw_key_form() {
        let root_key = RootKey::generate(None);
        let (key, _) = create_database_key(&root_key).expect("create");
        let text = statement(&key);
        assert_eq!(text.len(), 83);
        assert!(text.starts_with("PRAGMA key = \"x'"));
        assert!(text.ends_with("'\";"));
        assert!(
            text[16..80]
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(&c))
        );
    }

    #[test]
    fn malformed_wrapped_keys_are_refused() {
        assert!(WrappedDatabaseKey::from_bytes(&[]).is_err());
        assert!(WrappedDatabaseKey::from_bytes(&[1; 60]).is_err());
        assert!(WrappedDatabaseKey::from_bytes(&[1; 62]).is_err());
    }

    fn version_error(bytes: &[u8]) -> Option<LocalProtectionError> {
        WrappedDatabaseKey::from_bytes(bytes).err()
    }

    /// ADR 0012 AG3: a version below the floor is its own error, and the
    /// version is checked before the length.
    #[test]
    fn a_version_below_the_floor_is_refused_with_its_own_error() {
        let root_key = RootKey::generate(None);
        let (_, wrapped) = create_database_key(&root_key).expect("create");
        let mut below = wrapped.to_bytes();
        below[0] = 0;
        assert_eq!(
            version_error(&below),
            Some(LocalProtectionError::FormatVersionBelowFloor)
        );
        assert_eq!(
            version_error(&[0]),
            Some(LocalProtectionError::FormatVersionBelowFloor)
        );
        assert_eq!(
            version_error(&[0; 4096]),
            Some(LocalProtectionError::FormatVersionBelowFloor)
        );
    }

    /// ADR 0012 AG4: a newer version is its own error, distinct from the floor
    /// one, for every value above the newest, whatever the length.
    #[test]
    fn an_unknown_newer_version_is_refused_with_its_own_error() {
        let root_key = RootKey::generate(None);
        let (_, wrapped) = create_database_key(&root_key).expect("create");
        for version in [FORMAT_VERSION + 1, 2, 0x80, 0xff] {
            let mut newer = wrapped.to_bytes();
            newer[0] = version;
            assert_eq!(
                version_error(&newer),
                Some(LocalProtectionError::FormatVersionUnknown),
                "version {version}"
            );
            assert_eq!(
                version_error(&[version]),
                Some(LocalProtectionError::FormatVersionUnknown)
            );
            assert_eq!(
                version_error(&vec![version; 4096]),
                Some(LocalProtectionError::FormatVersionUnknown)
            );
        }
    }

    /// The wrapped database key carries the version the writer writes, which is
    /// inside the window, and an empty input is malformed (nothing to read).
    #[test]
    fn the_writer_writes_the_newest_version_and_empty_input_is_malformed() {
        let root_key = RootKey::generate(None);
        let (_, wrapped) = create_database_key(&root_key).expect("create");
        assert_eq!(wrapped.to_bytes()[0], FORMAT_VERSION);
        assert!(WrappedDatabaseKey::from_bytes(&wrapped.to_bytes()).is_ok());
        assert_eq!(version_error(&[]), Some(LocalProtectionError::Malformed));
    }

    /// Review SL-R-PS021 finding 2: the marker is bound to the field type.
    #[test]
    fn database_key_is_zeroize_on_drop_heap_storage() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        const _: fn(DatabaseKey) -> Secret<[u8; DATABASE_KEY_LEN]> = |DatabaseKey(secret)| secret;
        assert_zeroize_on_drop::<Secret<[u8; DATABASE_KEY_LEN]>>();
        assert_zeroize_on_drop::<DatabaseKey>();
        assert_eq!(DATABASE_KEY_LEN, 32);
        assert_eq!(size_of::<DatabaseKey>(), size_of::<usize>());
        assert_eq!(DatabaseKey::zeroed().0.expose().len(), DATABASE_KEY_LEN);
    }

    #[test]
    fn every_nibble_has_its_upper_case_hex_digit() {
        for nibble in 0..16_u8 {
            assert_eq!(
                char::from(hex_digit(nibble)),
                char::from_digit(u32::from(nibble), 16)
                    .expect("digit")
                    .to_ascii_uppercase()
            );
        }
    }
}
