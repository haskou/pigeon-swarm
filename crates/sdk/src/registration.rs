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
//!
//! A record is signed once for each version it is sent for, and every send of
//! that version carries the same bytes: the node answers an identical record
//! `Ok` and never charges it to the commit bucket of its mailbox (the per-prefix
//! rate counts it like every `Register`), while a fresh signature is other
//! bytes, which it refuses and which would rotate the write key for nothing
//! (ADR 0021 section 2.3). What happens between two sends of the one record is the
//! [`Resend`] of the caller: the inbox (`RotationRegisterRetry::ensure_registered`)
//! gives up at the first failure, the linking reply retries a record that got
//! no answer (`pigeon_new_device::machine::register_reply_mailboxes`), and the
//! rotation retries one that got no answer or a `QUOTA_EXCEEDED` over many
//! calls ([`RotationRegisterRetry`]).

pub(crate) mod retry;
mod rotation_retry;

pub use rotation_retry::{PendingRotation, RotationRetryCause};
pub(crate) use rotation_retry::{RegisterKind, RotationRegisterOutcome, RotationRegisterRetry};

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

/// What the caller does around the sends of one signed record: whether to send
/// at all, which record, and what to do after a send failed. The record is
/// obtained once for each version in `submit` (from [`Resend::signed`]) and
/// every send of it carries those bytes.
pub(crate) trait Resend<N: OwnMailboxNode> {
    /// Why the registration may end before the node answered, with nothing
    /// registered and nothing lost: the mailbox stays as it was.
    type Stop;

    /// Asked before every send, the first included. `Some` ends the
    /// registration without a send.
    fn stop_before_send(&mut self) -> Option<Self::Stop>;

    /// The record to send for the stored version of `mailbox`: asked once for
    /// each version that is submitted. The default signs it. A caller whose
    /// sends of one version span several calls (the rotation retry) returns the
    /// record it kept for that version instead: a fresh signature is other
    /// bytes, which a node that kept the first one refuses and which would
    /// rotate the write key for nothing (ADR 0021 section 2.3).
    ///
    /// # Errors
    /// [`SdkError::Crypto`] or [`SdkError::Registration`] when the record
    /// cannot be signed.
    fn signed(&mut self, mailbox: &OwnMailbox) -> Result<MailboxRegistration, SdkError> {
        sign_record(mailbox)
    }

    /// Asked after a send failed with `error` (never `DENIED`: that is the
    /// node's answer and rotates). `Ok(None)` sends the same record again,
    /// `Ok(Some(_))` ends the registration, `Err` fails it. `node` may be
    /// replaced by a new connection.
    ///
    /// # Errors
    /// What the registration fails with, usually `error` itself.
    async fn after_failure(
        &mut self,
        node: &mut N,
        error: SdkError,
    ) -> Result<Option<Self::Stop>, SdkError>;
}

/// How [`ensure_registered_with`] ended.
pub(crate) enum Ensured<S> {
    /// The node holds the registration; the mailbox as it stands after that.
    Registered(OwnMailbox),
    /// The caller's [`Resend`] ended it first.
    Stopped(S),
}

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
/// `resend` decides what happens around the sends. The rotation after a `DENIED`
/// stays here, the one place that makes a new write key.
///
/// # Errors
/// [`SdkError::RegistrationRefused`] when the node refuses the record also
/// after one rotation; [`SdkError::Transport`] for any other failure, including
/// the distinct codes `REGISTRATION_CLOSED` and `QUOTA_EXCEEDED`.
pub(crate) async fn ensure_registered_with<
    N: OwnMailboxNode,
    V: MailboxVault + ?Sized,
    R: Resend<N>,
>(
    resend: &mut R,
    node: &mut N,
    node_address: &str,
    vault: &V,
    clock: &dyn Clock,
    mailbox: OwnMailbox,
) -> Result<Ensured<R::Stop>, SdkError> {
    let recorded = vault.registered_version(&mailbox, node_address)?;
    if recorded == Some(mailbox.registration_version()) {
        return Ok(Ensured::Registered(mailbox));
    }
    match register(resend, node, vault, clock, mailbox).await? {
        Ensured::Registered(registered) => {
            vault.mark_registered(&registered, node_address)?;
            Ok(Ensured::Registered(registered))
        }
        stopped @ Ensured::Stopped(_) => Ok(stopped),
    }
}

/// Sends the record of the current version; after a refusal, rotates once and
/// sends the next version.
async fn register<N: OwnMailboxNode, V: MailboxVault + ?Sized, R: Resend<N>>(
    resend: &mut R,
    node: &mut N,
    vault: &V,
    clock: &dyn Clock,
    mailbox: OwnMailbox,
) -> Result<Ensured<R::Stop>, SdkError> {
    match submit(resend, node, vault, &mailbox).await? {
        Submitted::Accepted => return Ok(Ensured::Registered(mailbox)),
        Submitted::Stopped(stop) => return Ok(Ensured::Stopped(stop)),
        Submitted::Denied => {}
    }
    let rotated = vault.rotate(&mailbox, clock)?;
    match submit(resend, node, vault, &rotated).await? {
        Submitted::Accepted => Ok(Ensured::Registered(rotated)),
        Submitted::Stopped(stop) => Ok(Ensured::Stopped(stop)),
        Submitted::Denied => Err(SdkError::RegistrationRefused),
    }
}

/// How the sends of one record ended.
enum Submitted<S> {
    /// The node accepted it.
    Accepted,
    /// The node answered `DENIED`.
    Denied,
    /// The caller's [`Resend`] ended it.
    Stopped(S),
}

/// Signs the record of the mailbox at its stored version, once, and sends it
/// until the node answers or `resend` ends it. Every send carries the same
/// signed bytes.
async fn submit<N: OwnMailboxNode, V: MailboxVault + ?Sized, R: Resend<N>>(
    resend: &mut R,
    node: &mut N,
    vault: &V,
    mailbox: &OwnMailbox,
) -> Result<Submitted<R::Stop>, SdkError> {
    let record = resend.signed(mailbox)?;
    loop {
        if let Some(stop) = resend.stop_before_send() {
            return Ok(Submitted::Stopped(stop));
        }
        match send_once(node, vault, &record).await {
            Ok(()) => return Ok(Submitted::Accepted),
            Err(SdkError::Transport(TransportError::Rejected(ErrorCode::Denied))) => {
                return Ok(Submitted::Denied);
            }
            Err(error) => {
                if let Some(stop) = resend.after_failure(node, error).await? {
                    return Ok(Submitted::Stopped(stop));
                }
            }
        }
    }
}

/// Signs the record of `mailbox` at its stored version: its mailbox key over
/// the version and the public half of its write key. Every call is a fresh
/// signature, so a caller signs once for a version and keeps the record.
///
/// # Errors
/// [`SdkError::Crypto`] when the public half of the write key cannot be made,
/// [`SdkError::Registration`] when the record cannot be signed.
pub(crate) fn sign_record(mailbox: &OwnMailbox) -> Result<MailboxRegistration, SdkError> {
    let write_public_key = MailboxWriteKey::public_key(mailbox.write_key())?;
    Ok(MailboxRegistration::sign(
        mailbox.mailbox_key(),
        mailbox.registration_version(),
        &write_public_key,
    )?)
}

/// Whether `error` is what a `Register` ends with when the node dropped it
/// without an answer: the node ends the stream (`OutboundFailure`, a
/// [`TransportError::Request`]) or the request timed out. Every other failure
/// is an answer or a fault that waiting does not mend: a refusal of the node
/// (`QUOTA_EXCEEDED` included: a caller that retries that has a rule of its
/// own, ADR 0021 section 2.3), a connection that cannot be opened, a proof that
/// cannot be built. The match has no `_` arm, so a new variant must be decided
/// here.
pub(crate) const fn is_no_answer(error: &TransportError) -> bool {
    match error {
        TransportError::TimedOut | TransportError::Request(_) => true,
        TransportError::InvalidAddress
        | TransportError::Build(_)
        | TransportError::Connect(_)
        | TransportError::Proof(_)
        | TransportError::Rejected(_)
        | TransportError::TimestampRefused { .. }
        | TransportError::UnexpectedResponse
        | TransportError::DirectoryRefused { .. } => false,
    }
}

/// Sends `record` once. A removed device sends nothing (ADR 0027 section 2.4):
/// `vault` refuses first, and is asked again for every send, so a device
/// removed while a retry waits sends no more.
async fn send_once<N: OwnMailboxNode, V: MailboxVault + ?Sized>(
    node: &mut N,
    vault: &V,
    record: &MailboxRegistration,
) -> Result<(), SdkError> {
    let permit = vault.refuse_when_removed()?;
    Ok(node.register(record, permit).await?)
}
