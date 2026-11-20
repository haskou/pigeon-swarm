// SPDX-License-Identifier: AGPL-3.0-only
//! The sealed curve scalars: `MK`, `WK` and a received write key (part of
//! [`super`]; ADR 0021 section 2.2, card PS-510).

use pigeon_proto::mailbox_id::MailboxId;

use super::super::RootKey;
use super::super::format::{NONCE_LEN, SEALED_LEN};
use super::super::key_material::RootKeyUse;
use super::super::mailbox_key_wrap;
use super::{SealUse, open_block_into, seal_block};
use crate::error::LocalProtectionError;
use crate::keys::PUBLIC_KEY_LEN;
use crate::mailbox_key::MailboxKey;
use crate::mailbox_scalar::{CurveScalar, SCALAR_LEN, ScalarOpening};
use crate::mailbox_write_key::MailboxWriteKey;
use crate::received_write_key::ReceivedWriteKey;

/// The kind of a sealed curve scalar: its label in the AAD. Every record of a
/// kind is sealed by the function of its key type, and opened through the
/// [`ScalarOpening`] variant of that type.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super) enum ScalarKind {
    /// `MK` (ADR 0001 section 2.3 \[A4\], \[A23\]).
    Mailbox,
    /// `WK` (ADR 0001 section 2.3 \[A4\], \[A23\]).
    MailboxWrite,
    /// A write key read from a grant (ADR 0001 section 2.3 \[A4\], \[A30\]).
    ReceivedWrite,
}

impl ScalarKind {
    /// The purpose string at the start of the AAD.
    pub(in super::super) const fn label(self) -> &'static [u8] {
        match self {
            Self::Mailbox => b"pigeon.store.mailbox-key.v1",
            Self::MailboxWrite => b"pigeon.store.mailbox-write-key.v1",
            Self::ReceivedWrite => b"pigeon.store.received-write-key.v1",
        }
    }
}

/// The AAD of a sealed scalar: the label of `kind`, the format `version` of the
/// record, the mailbox id, then the public half of the key. Every part after
/// the label has a fixed length, so the concatenation has one reading.
pub(in super::super) fn scalar_aad(
    kind: ScalarKind,
    version: u8,
    mailbox_id: &MailboxId,
    public_key: &[u8; PUBLIC_KEY_LEN],
) -> Vec<u8> {
    let label = kind.label();
    let mut aad =
        Vec::with_capacity(label.len() + 1 + mailbox_id.as_bytes().len() + PUBLIC_KEY_LEN);
    aad.extend_from_slice(label);
    aad.push(version);
    aad.extend_from_slice(mailbox_id.as_bytes());
    aad.extend_from_slice(public_key);
    aad
}

/// Seals a mailbox key, bound to its own mailbox id and public half.
///
/// # Errors
///
/// [`LocalProtectionError::Internal`] (unreachable in practice).
pub(in super::super) fn seal_mailbox_key(
    root_key: &RootKey,
    key: &MailboxKey,
    nonce: &[u8; NONCE_LEN],
) -> Result<[u8; SEALED_LEN], LocalProtectionError> {
    let public = key
        .public_key()
        .map_err(|_| LocalProtectionError::Internal)?;
    seal_scalar(
        root_key,
        ScalarKind::Mailbox,
        mailbox_key_wrap::FORMAT_VERSION,
        &public.mailbox_id(),
        &public.serialize(),
        key.scalar(),
        nonce,
    )
}

/// Seals a write key of this device, bound to the mailbox it writes to and its
/// own public half.
///
/// # Errors
///
/// [`LocalProtectionError::Internal`] (unreachable in practice).
pub(in super::super) fn seal_mailbox_write_key(
    root_key: &RootKey,
    key: &MailboxWriteKey,
    mailbox_id: &MailboxId,
    nonce: &[u8; NONCE_LEN],
) -> Result<[u8; SEALED_LEN], LocalProtectionError> {
    let public = key
        .public_key()
        .map_err(|_| LocalProtectionError::Internal)?;
    seal_scalar(
        root_key,
        ScalarKind::MailboxWrite,
        mailbox_key_wrap::FORMAT_VERSION,
        mailbox_id,
        &public.serialize(),
        key.scalar(),
        nonce,
    )
}

/// Seals a write key read from a grant, bound to the mailbox it writes to and
/// its own public half.
///
/// # Errors
///
/// [`LocalProtectionError::Internal`] (unreachable in practice).
pub(in super::super) fn seal_received_write_key(
    root_key: &RootKey,
    key: &ReceivedWriteKey,
    mailbox_id: &MailboxId,
    nonce: &[u8; NONCE_LEN],
) -> Result<[u8; SEALED_LEN], LocalProtectionError> {
    let public = key
        .public_key()
        .map_err(|_| LocalProtectionError::Internal)?;
    seal_scalar(
        root_key,
        ScalarKind::ReceivedWrite,
        mailbox_key_wrap::FORMAT_VERSION,
        mailbox_id,
        &public.serialize(),
        key.scalar(),
        nonce,
    )
}

pub(super) fn seal_scalar(
    root_key: &RootKey,
    kind: ScalarKind,
    version: u8,
    mailbox_id: &MailboxId,
    public_key: &[u8; PUBLIC_KEY_LEN],
    scalar: &CurveScalar,
    nonce: &[u8; NONCE_LEN],
) -> Result<[u8; SEALED_LEN], LocalProtectionError> {
    seal_block(
        root_key.read(RootKeyUse::Seal(SealUse(()))),
        nonce,
        &scalar_aad(kind, version, mailbox_id, public_key),
        scalar.expose(),
    )
}

/// A scalar of any kind sealed for any pair, for the tests of what the opener
/// does with a record a writer with a bug could have stored. Compiled for the
/// tests only; the label is still chosen here, and the plaintext is a scalar.
#[cfg(test)]
pub(in super::super) fn seal_scalar_for_tests(
    root_key: &RootKey,
    kind: ScalarKind,
    mailbox_id: &MailboxId,
    public_key: &[u8; PUBLIC_KEY_LEN],
    scalar: &CurveScalar,
    nonce: &[u8; NONCE_LEN],
) -> Result<[u8; SEALED_LEN], LocalProtectionError> {
    seal_scalar(
        root_key,
        kind,
        mailbox_key_wrap::FORMAT_VERSION,
        mailbox_id,
        public_key,
        scalar,
        nonce,
    )
}

/// Opens a scalar into the zeroizing block `out` of `mailbox_scalar.rs`, the file
/// that owns it (card PS-741, security-lead finding R1 on PS-743). The label
/// comes from the [`ScalarOpening`] variant, which holds the token of the key
/// file that asks and that kind's record, so no other module opens a record
/// under the root key through this function and a record of one kind is never
/// read under the label of another. On an error `out` holds unauthenticated
/// bytes and the caller drops (and so wipes) its block without using it.
///
/// # Errors
///
/// [`LocalProtectionError::WrongPasswordOrFactor`] when the tag does not verify.
pub(crate) fn open_scalar_under_root_key(
    permission: ScalarOpening<'_>,
    root_key: &RootKey,
    mailbox_id: &MailboxId,
    public_key: &[u8; PUBLIC_KEY_LEN],
    out: &mut [u8; SCALAR_LEN],
) -> Result<(), LocalProtectionError> {
    let (kind, version, nonce, sealed) = match permission {
        ScalarOpening::MailboxKey(_token, wrapped) => (
            ScalarKind::Mailbox,
            wrapped.version(),
            wrapped.nonce(),
            wrapped.sealed(),
        ),
        ScalarOpening::MailboxWriteKey(_token, wrapped) => (
            ScalarKind::MailboxWrite,
            wrapped.version(),
            wrapped.nonce(),
            wrapped.sealed(),
        ),
        ScalarOpening::ReceivedWriteKey(_token, wrapped) => (
            ScalarKind::ReceivedWrite,
            wrapped.version(),
            wrapped.nonce(),
            wrapped.sealed(),
        ),
    };
    open_block_into(
        root_key.read(RootKeyUse::Seal(SealUse(()))),
        &nonce,
        &scalar_aad(kind, version, mailbox_id, public_key),
        &sealed,
        out,
    )
}
