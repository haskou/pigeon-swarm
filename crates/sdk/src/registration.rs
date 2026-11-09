// SPDX-License-Identifier: AGPL-3.0-only
//! Registering an own mailbox on its class U node, and rotating past a refusal
//! (ADR 0021 sections 2.3 and 2.13).
//!
//! The node answers `DENIED` to every refusal of a record: a version at or
//! below its floor, a removed registration (it keeps a tombstone with the
//! highest version), the held version with other bytes, a bad signature. The
//! owner cannot tell them apart and does not need to: after a `DENIED` it
//! signs the next version with a **new write key** and sends that. This is the
//! `VersionNotAboveFloor` rotation of ADR 0021 section 2.3, and it happens
//! only here, on the class U connection the registration travels on, so a
//! rotated version is never shown to a node the owner does not read from.
//!
//! A rotation replaces the write key, so every grant held for the old one stops
//! working (ADR 0021 section 2.6). It therefore happens only when the node
//! refuses the record, never on a restart that finds the mailbox registered:
//! the device records the version the node accepted, and a start that finds the
//! current version recorded sends nothing.

use pigeon_crypto::{
    clock::Clock, mailbox_registration::MailboxRegistration, mailbox_write_key::MailboxWriteKey,
};
use pigeon_proto::mailbox_v1::ErrorCode;
use pigeon_store::own_mailboxes::OwnMailbox;

use crate::{
    error::{SdkError, TransportError},
    mailbox_vault::MailboxVault,
    port::OwnMailboxNode,
};

/// Makes sure the node holds the registration of `mailbox` and returns the
/// mailbox as it stands after that (rotated, if the node refused its record).
///
/// A mailbox whose current version the device already recorded as accepted by
/// this node (`MailboxVault::registered_version`) is left alone: a fresh signature over
/// the same version is other bytes, which the node refuses, and the answer to
/// that would be a pointless rotation at every start. After a crash between
/// the node's answer and that record, the next start sends the version again,
/// is refused, and rotates once.
///
/// `vault` is generic so that a caller with a `Sync` vault (the shared vault of a
/// new device's draft) gets a `Send` future, which `&dyn MailboxVault` would not
/// give (PS-711); a `&dyn MailboxVault` still works (`?Sized`).
///
/// # Errors
/// [`SdkError::RegistrationRefused`] when the node refuses the record also
/// after one rotation; [`SdkError::Transport`] for any other failure, including
/// the distinct codes `REGISTRATION_CLOSED` and `QUOTA_EXCEEDED`.
pub(crate) async fn ensure_registered<N: OwnMailboxNode, V: MailboxVault + ?Sized>(
    node: &mut N,
    node_address: &str,
    vault: &V,
    clock: &dyn Clock,
    mailbox: OwnMailbox,
) -> Result<OwnMailbox, SdkError> {
    let recorded = vault.registered_version(&mailbox, node_address)?;
    if recorded == Some(mailbox.registration_version()) {
        return Ok(mailbox);
    }
    let registered = register(node, vault, clock, mailbox).await?;
    vault.mark_registered(&registered, node_address)?;
    Ok(registered)
}

/// Sends the record of the current version; after a refusal, rotates once and
/// sends the next version.
async fn register<N: OwnMailboxNode, V: MailboxVault + ?Sized>(
    node: &mut N,
    vault: &V,
    clock: &dyn Clock,
    mailbox: OwnMailbox,
) -> Result<OwnMailbox, SdkError> {
    if submit(node, vault, &mailbox).await? {
        return Ok(mailbox);
    }
    let rotated = vault.rotate(&mailbox, clock)?;
    if submit(node, vault, &rotated).await? {
        return Ok(rotated);
    }
    Err(SdkError::RegistrationRefused)
}

/// Signs and sends the record of the mailbox at its stored version. `Ok(true)`
/// when the node accepted it, `Ok(false)` when it answered `DENIED`. A removed
/// device sends nothing (ADR 0027 section 2.4): `vault` refuses first.
async fn submit<N: OwnMailboxNode, V: MailboxVault + ?Sized>(
    node: &mut N,
    vault: &V,
    mailbox: &OwnMailbox,
) -> Result<bool, SdkError> {
    let permit = vault.refuse_when_removed()?;
    let write_public_key = MailboxWriteKey::public_key(mailbox.write_key())?;
    let record = MailboxRegistration::sign(
        mailbox.mailbox_key(),
        mailbox.registration_version(),
        &write_public_key,
    )?;
    match node.register(&record, permit).await {
        Ok(()) => Ok(true),
        Err(TransportError::Rejected(ErrorCode::Denied)) => Ok(false),
        Err(error) => Err(error.into()),
    }
}
