// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox key `MK` and the mailbox write key `WK`, sealed under the root
//! key for the `SQLCipher` store (ADR 0021 section 2.2: "inside `SQLCipher`";
//! spec §3.3: everything local is encrypted under the root key). Card PS-510.
//!
//! ```text
//! wrapped form    = version (1) ‖ nonce (12) ‖ sealed scalar (32) ‖ GCM tag (16)   61 bytes
//! AES-256-GCM key = the root key
//! AAD             = label ‖ version ‖ mailbox_id (32) ‖ public key (33)
//! label           = "pigeon.store.mailbox-key.v1"        for MK
//!                   "pigeon.store.mailbox-write-key.v1"  for WK
//! ```
//!
//! The only way the store gets the bytes of a [`MailboxKey`] or a
//! [`MailboxWriteKey`] is sealed: `wrap` for the store to write, `open` to read
//! them back. There is no accessor for the scalar in clear. The layout
//! is the one of the sealed device key ([`super::device_key_wrap`]), with the
//! purpose string, the mailbox id and the public half of the key in the AAD.
//! The seal and the open are libsignal's AES-256-GCM through `signal_crypto`,
//! as in the sealed root key, database key, device key and private prekeys.
//!
//! **Kind.** Each kind has its own label, so a sealed `MK` does not open as a
//! `WK` (or as a device key, database key or set of prekeys) even under the
//! same root key, mailbox id and public key. The two public types differ as
//! well, so the store cannot mix them up by accident.
//!
//! **Mailbox and key are one unit.** The mailbox id and the public half are
//! stored next to the sealed record in clear, so nothing else would notice an
//! edit of one of them, or a record moved to another mailbox's row (or, for a
//! `WK`, to another registration version's row, whose public half differs).
//! Both are in the AAD, and `open` takes the pair the store holds: the tag
//! verifies only for the pair the key was sealed for. After the tag verified,
//! `open` derives the public half of the opened scalar and requires it to be
//! the one given, so the bytes the store holds are a key that signs for it.
//!
//! **Canonical form.** The record is exactly 61 bytes with a version inside
//! the reader's window ([`WrappedMailboxKey::from_bytes`]); the public half
//! and the mailbox id are validated types (33 bytes, type byte `0x05`,
//! canonical `u` coordinate; 32 bytes). The scalar is any 32 bytes (libsignal
//! clamps it when it reads it) and has no second form to refuse: it is the
//! secret the key was made from, authenticated by the tag.
//!
//! **Nonce.** 12 bytes, hedged like the nonce of the wrapped database key (ADR
//! 0013 section 3.2 rule D3, row 28): `HKDF(salt = R, IKM = HK ‖ scalar, info =
//! domain ‖ 0x00 ‖ u16 BE len(AAD) ‖ AAD)`, with `HK` derived from the root key
//! and `R` from the aborting draw path (section 3.6). A generator that repeats
//! `R` (a cloned VM, a fork) still gives a different nonce to a different key
//! or AAD, so two seals under one root key do not share a nonce, which would
//! leak the XOR of two scalars and the GHASH key. The domain is one per kind
//! (`pigeon.random.mailbox-key-nonce.v1`,
//! `pigeon.random.mailbox-write-key-nonce.v1`, ADR 0001 \[A23\]).
//!
//! Residual risk, as for every secret in this crate: the AES key schedule and
//! the GHASH state inside `signal_crypto` have no `Drop` (ADR 0002 section 2.10
//! R1). The opened scalar is decrypted straight into its zeroizing heap block.

use pigeon_proto::mailbox::MailboxId;
use subtle::ConstantTimeEq as _;

use super::RootKey;
use super::format::{NONCE_LEN, SEALED_LEN};
use super::hedge_key::HedgeKey;
use super::seal::{open_block_into, seal_block};
use crate::error::LocalProtectionError;
use crate::keys::PUBLIC_KEY_LEN;
use crate::mailbox_key::{MailboxKey, MailboxPublicKey};
use crate::mailbox_scalar::CurveScalar;
use crate::mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey};
use crate::random;

/// The purpose string at the start of the AAD of a sealed `MK` (registered in
/// ADR 0001 section 2.3 \[A4\], amendment \[A23\]).
const MAILBOX_KEY_AAD: &[u8] = b"pigeon.store.mailbox-key.v1";
/// The purpose string at the start of the AAD of a sealed `WK` (ADR 0001
/// section 2.3 \[A4\], amendment \[A23\]).
const MAILBOX_WRITE_KEY_AAD: &[u8] = b"pigeon.store.mailbox-write-key.v1";
/// The labels of one kind of record: the purpose string of its AAD and the
/// domain of its hedged nonce (ADR 0013 row 28).
struct Kind {
    /// The start of the AAD.
    label: &'static [u8],
    /// The registered `pigeon.random.*` domain of the nonce.
    nonce_domain: &'static [u8],
}

/// The record of a sealed `MK`.
const MAILBOX_KEY: Kind = Kind {
    label: MAILBOX_KEY_AAD,
    nonce_domain: random::MAILBOX_KEY_NONCE_DOMAIN,
};
/// The record of a sealed `WK`.
const MAILBOX_WRITE_KEY: Kind = Kind {
    label: MAILBOX_WRITE_KEY_AAD,
    nonce_domain: random::MAILBOX_WRITE_KEY_NONCE_DOMAIN,
};

/// The newest format version: the one the writer writes and the highest the
/// reader accepts (ADR 0012 AG4).
const FORMAT_VERSION: u8 = 1;
/// The floor of the reader (ADR 0012 AG3). The coexistence window of v1 is
/// `[1, 1]`.
const MIN_FORMAT_VERSION: u8 = 1;
const _: () = assert!(MIN_FORMAT_VERSION <= FORMAT_VERSION);

/// Length of the stored form: version, nonce, sealed scalar and tag.
const RECORD_LEN: usize = 1 + NONCE_LEN + SEALED_LEN;

/// A sealed mailbox key: the stored form, 61 bytes. Not secret.
#[derive(Clone, PartialEq, Eq)]
pub struct WrappedMailboxKey(Record);

/// A sealed mailbox write key: the stored form, 61 bytes. Not secret.
#[derive(Clone, PartialEq, Eq)]
pub struct WrappedMailboxWriteKey(Record);

impl WrappedMailboxKey {
    /// The exact length of the stored form.
    pub const LEN: usize = RECORD_LEN;

    /// Reads a stored sealed key: a version inside the reader's window first,
    /// then the exact length, so a record of another version gets the version
    /// error whatever its length and reaches no AEAD (ADR 0012 AG3 and AG4).
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::FormatVersionBelowFloor`] or
    /// [`LocalProtectionError::FormatVersionUnknown`] (checked first), and
    /// [`LocalProtectionError::Malformed`] for an empty input or a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LocalProtectionError> {
        Record::parse(bytes).map(Self)
    }

    /// The bytes to store.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        self.0.0
    }
}

impl WrappedMailboxWriteKey {
    /// The exact length of the stored form.
    pub const LEN: usize = RECORD_LEN;

    /// Reads a stored sealed key; the checks and errors are those of
    /// [`WrappedMailboxKey::from_bytes`].
    ///
    /// # Errors
    ///
    /// As [`WrappedMailboxKey::from_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LocalProtectionError> {
        Record::parse(bytes).map(Self)
    }

    /// The bytes to store.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        self.0.0
    }
}

impl MailboxKey {
    /// Seals this key under `root_key` for the store, bound to its own mailbox
    /// id and public half, and checks that the result opens again to the same
    /// key (the write check of ADR 0002 section 2.5 step 5).
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::Internal`] (unreachable in practice). A
    /// generator failure aborts the process instead (ADR 0013 section 3.6).
    pub fn wrap(&self, root_key: &RootKey) -> Result<WrappedMailboxKey, LocalProtectionError> {
        let public = self
            .public_key()
            .map_err(|_| LocalProtectionError::Internal)?;
        let wrapped = WrappedMailboxKey(Record::seal(
            root_key,
            &MAILBOX_KEY,
            &public.mailbox_id(),
            &public.serialize(),
            self.scalar(),
        )?);
        confirm_written(Self::open(root_key, &wrapped, &public))?;
        Ok(wrapped)
    }

    /// Opens a sealed mailbox key with the root key just unlocked, for the
    /// mailbox whose public half the store holds.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::WrongPasswordOrFactor`] when the tag does not
    /// verify (another profile's root key, an edited record, a sealed write key
    /// or any other kind of record, or another public half than the one the
    /// key was sealed for); [`LocalProtectionError::Malformed`] when the tag
    /// verified but the opened scalar is not the key of `public_key`.
    pub fn open(
        root_key: &RootKey,
        wrapped: &WrappedMailboxKey,
        public_key: &MailboxPublicKey,
    ) -> Result<Self, LocalProtectionError> {
        wrapped
            .0
            .open(
                root_key,
                MAILBOX_KEY_AAD,
                &public_key.mailbox_id(),
                &public_key.serialize(),
            )
            .map(Self::from_scalar)
    }
}

impl MailboxWriteKey {
    /// Seals this key under `root_key` for the store, bound to `mailbox_id`
    /// (the mailbox it writes to) and its own public half, and checks that the
    /// result opens again to the same key (ADR 0002 section 2.5 step 5).
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::Internal`] (unreachable in practice). A
    /// generator failure aborts the process instead (ADR 0013 section 3.6).
    pub fn wrap(
        &self,
        root_key: &RootKey,
        mailbox_id: &MailboxId,
    ) -> Result<WrappedMailboxWriteKey, LocalProtectionError> {
        let public = self
            .public_key()
            .map_err(|_| LocalProtectionError::Internal)?;
        let wrapped = WrappedMailboxWriteKey(Record::seal(
            root_key,
            &MAILBOX_WRITE_KEY,
            mailbox_id,
            &public.serialize(),
            self.scalar(),
        )?);
        confirm_written(Self::open(root_key, &wrapped, mailbox_id, &public))?;
        Ok(wrapped)
    }

    /// Opens a sealed write key with the root key just unlocked, for the
    /// mailbox and the registration version (public half) the store holds.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::WrongPasswordOrFactor`] when the tag does not
    /// verify (another profile's root key, an edited record, a sealed mailbox
    /// key or any other kind of record, or another mailbox id or public half
    /// than the ones the key was sealed for);
    /// [`LocalProtectionError::Malformed`] when the tag verified but the opened
    /// scalar is not the key of `public_key`.
    pub fn open(
        root_key: &RootKey,
        wrapped: &WrappedMailboxWriteKey,
        mailbox_id: &MailboxId,
        public_key: &MailboxWritePublicKey,
    ) -> Result<Self, LocalProtectionError> {
        wrapped
            .0
            .open(
                root_key,
                MAILBOX_WRITE_KEY_AAD,
                mailbox_id,
                &public_key.serialize(),
            )
            .map(Self::from_scalar)
    }
}

/// The 61 stored bytes, common to both kinds; the kind is the label the caller
/// passes, so the two public types cannot disagree with their label.
#[derive(Clone, PartialEq, Eq)]
struct Record([u8; RECORD_LEN]);

impl Record {
    /// Version window first, then the exact length.
    fn parse(bytes: &[u8]) -> Result<Self, LocalProtectionError> {
        let Some(&version) = bytes.first() else {
            return Err(LocalProtectionError::Malformed);
        };
        check_version(version)?;
        bytes
            .try_into()
            .map(Self)
            .map_err(|_| LocalProtectionError::Malformed)
    }

    /// Encrypts `scalar` under `root_key` with a hedged nonce bound to the
    /// scalar and to the whole AAD (ADR 0013 row 28).
    fn seal(
        root_key: &RootKey,
        kind: &Kind,
        mailbox_id: &MailboxId,
        public_key: &[u8; PUBLIC_KEY_LEN],
        scalar: &CurveScalar,
    ) -> Result<Self, LocalProtectionError> {
        let associated_data = aad(kind.label, FORMAT_VERSION, mailbox_id, public_key);
        let prefix =
            random::length_prefix(&associated_data).map_err(|_| LocalProtectionError::Internal)?;
        let hedge_key = HedgeKey::derive(root_key)?;
        let mut nonce = [0_u8; NONCE_LEN];
        random::hedged(
            kind.nonce_domain,
            hedge_key.expose(),
            scalar.expose(),
            &[&prefix, &associated_data],
            &mut nonce,
        );
        drop(hedge_key);
        let sealed = seal_block(root_key.expose(), &nonce, &associated_data, scalar.expose())?;
        let mut bytes = [0_u8; RECORD_LEN];
        bytes[0] = FORMAT_VERSION;
        bytes[1..=NONCE_LEN].copy_from_slice(&nonce);
        bytes[1 + NONCE_LEN..].copy_from_slice(&sealed);
        Ok(Self(bytes))
    }

    /// Decrypts into a zeroizing scalar block, and returns it only when the
    /// tag verified and it is the key of `public_key`.
    fn open(
        &self,
        root_key: &RootKey,
        label: &[u8],
        mailbox_id: &MailboxId,
        public_key: &[u8; PUBLIC_KEY_LEN],
    ) -> Result<CurveScalar, LocalProtectionError> {
        let mut nonce = [0_u8; NONCE_LEN];
        nonce.copy_from_slice(&self.0[1..=NONCE_LEN]);
        let mut sealed = [0_u8; SEALED_LEN];
        sealed.copy_from_slice(&self.0[1 + NONCE_LEN..]);
        let mut scalar = CurveScalar::zeroed();
        open_block_into(
            root_key.expose(),
            &nonce,
            &aad(label, self.0[0], mailbox_id, public_key),
            &sealed,
            scalar.fill_in_place(),
        )?;
        let derived = scalar
            .public_key()
            .map_err(|_| LocalProtectionError::Malformed)?;
        if bool::from(derived.as_bytes().ct_eq(public_key)) {
            Ok(scalar)
        } else {
            Err(LocalProtectionError::Malformed)
        }
    }
}

/// The write check of ADR 0002 section 2.5 step 5: the record just sealed must
/// open again. Whatever the reopening says, a failure here is a fault of the
/// seal itself, never a wrong password or a malformed input of the caller, so
/// it is [`LocalProtectionError::Internal`] (as in the sealed device key).
fn confirm_written<Key>(
    reopened: Result<Key, LocalProtectionError>,
) -> Result<(), LocalProtectionError> {
    reopened
        .map(|_| ())
        .map_err(|_| LocalProtectionError::Internal)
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

/// The AAD: purpose string, the format `version` of the record (read from the
/// record when opening, so a later v2 reader still opens a v1 record), the
/// mailbox id, then the public half of the key. Every part after the label has
/// a fixed length, so the concatenation has one reading.
fn aad(
    label: &[u8],
    version: u8,
    mailbox_id: &MailboxId,
    public_key: &[u8; PUBLIC_KEY_LEN],
) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(label.len() + 1 + mailbox_id.as_bytes().len() + PUBLIC_KEY_LEN);
    aad.extend_from_slice(label);
    aad.push(version);
    aad.extend_from_slice(mailbox_id.as_bytes());
    aad.extend_from_slice(public_key);
    aad
}

#[cfg(test)]
mod tests;
