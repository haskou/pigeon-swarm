// SPDX-License-Identifier: AGPL-3.0-only
//! Registering an own mailbox on its class U node, and rotating past a refusal (ADR 0021 sections
//! 2.3 and 2.13).
//!
//! The node answers `DENIED` to every refusal of a record; the owner cannot tell them apart and
//! does not need to: it signs the next version with a new write key (the `VersionNotAboveFloor`
//! rotation of section 2.3), only here, on the class U connection the registration travels on, so a
//! rotated version is never shown to a node the owner does not read from. A rotation makes every
//! grant held for the old key stop working (section 2.6), so it happens only when the node refuses
//! the record, never on a restart that finds the mailbox registered.
//!
//! A record is signed once per version and every send of that version carries the same bytes: the
//! node answers an identical record `Ok` and never charges it to the commit bucket, while a fresh
//! signature is other bytes, which it refuses and which would rotate the key for nothing. Further
//! reasoning: ADR 0021 section 2.15.

mod admission;
pub(crate) mod retry;
mod rotation_retry;

pub use rotation_retry::{PendingRotation, RotationRetryCause};
pub(crate) use rotation_retry::{RegisterKind, RotationRegisterOutcome, RotationRegisterRetry};

use pigeon_crypto::{
    clock::Clock, mailbox_registration::MailboxRegistration, mailbox_write_key::MailboxWriteKey,
};
use pigeon_proto::{directory::ErrorCode as DirectoryErrorCode, mailbox_v1::ErrorCode};
use pigeon_store::own_mailboxes::OwnMailbox;

use crate::{
    error::{SdkError, TransportError},
    mailbox_vault::{ProvenNode, RegisteringVault},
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

    /// Whether a send of this caller may carry the admission token of an
    /// invitation, when the rule of [`admission`] allows it. The provided answer
    /// is yes; the rotation run says no, because it sends to nodes that already
    /// accepted the mailbox (ADR 0021 section 2.3.1).
    fn may_carry_admission(&self) -> bool {
        true
    }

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
/// this node (`MailboxVault::registered_version`, by the peer id that `node` proved) is
/// left alone: a fresh signature over the same version is other bytes, which the
/// node refuses, and the answer to that would be a pointless rotation at every
/// start. At another address of that node only the recorded address changes.
/// After a crash between the node's answer and that record, the next start sends
/// the version again, is refused, and rotates once.
///
/// `vault` is generic so that a caller with a `Sync` vault (the shared vault of a
/// new device's draft) gets a `Send` future, which `&dyn RegisteringVault` would not
/// give; a `&dyn RegisteringVault` still works (`?Sized`).
///
/// `resend` decides what happens around the sends. The rotation after a `DENIED`
/// stays here, the one place that makes a new write key.
///
/// # Errors
/// Before any send, the errors of `ProvenNode::of`: a connection that names no
/// node is an error, never "no record".
/// [`SdkError::RegistrationRefused`] when the node refuses the record also
/// after one rotation; [`SdkError::RegistrationClosed`] when the node answers `REGISTRATION_CLOSED`
/// to the first registration at it (a join attempt); [`SdkError::Transport`] for any other
/// failure, including `QUOTA_EXCEEDED`, and `REGISTRATION_CLOSED` for a mailbox that the node
/// accepted before.
pub(crate) async fn ensure_registered_with<
    N: OwnMailboxNode,
    V: RegisteringVault + ?Sized,
    R: Resend<N>,
>(
    resend: &mut R,
    node: &mut N,
    node_address: &str,
    vault: &V,
    clock: &dyn Clock,
    mailbox: OwnMailbox,
) -> Result<Ensured<R::Stop>, SdkError> {
    let reached = ProvenNode::of(node, node_address)?;
    let recorded = vault.registered_version(&mailbox, reached.peer_id())?;
    if let Some(accepted) = &recorded
        && accepted.version() == mailbox.registration_version()
    {
        if accepted.address() != reached.address() {
            vault.move_registered(&mailbox, &reached)?;
        }
        return Ok(Ensured::Registered(mailbox));
    }
    // A node that accepted no version of the mailbox yet is the only one a token can admit.
    let first_at_node = recorded.is_none() && resend.may_carry_admission();
    let ensured = register(resend, node, vault, clock, mailbox, first_at_node)
        .await
        .map_err(|error| closed_at_join(error, first_at_node))?;
    match ensured {
        Ensured::Registered(registered) => {
            // `resend` may have opened a new connection: the one that got the answer is named.
            vault.mark_registered(&registered, &ProvenNode::of(node, node_address)?)?;
            Ok(Ensured::Registered(registered))
        }
        stopped @ Ensured::Stopped(_) => Ok(stopped),
    }
}

/// `error`, except that the answer `REGISTRATION_CLOSED` to the first registration at a node is
/// its own state: only then does it say that the node takes no new mailbox. A mailbox that the
/// node accepted before is not a join, and its refusals stay transport answers.
fn closed_at_join(error: SdkError, first_at_node: bool) -> SdkError {
    match error {
        SdkError::Transport(transport) if first_at_node && is_registration_closed(&transport) => {
            SdkError::RegistrationClosed
        }
        other => other,
    }
}

/// Whether `error` is the answer `REGISTRATION_CLOSED` of a node, in either of the two forms it
/// comes in: a mailbox answer ([`TransportError::Rejected`]) or a directory answer
/// ([`TransportError::DirectoryRefused`]). The one test of the closed state, for the first
/// registration of a mailbox and for the first publication of an account.
pub(crate) const fn is_registration_closed(error: &TransportError) -> bool {
    matches!(
        error,
        TransportError::Rejected(ErrorCode::RegistrationClosed)
            | TransportError::DirectoryRefused {
                code: DirectoryErrorCode::RegistrationClosed,
                ..
            }
    )
}

/// `error` of a send of the first publication, as the error of the caller: the answer
/// `REGISTRATION_CLOSED` is [`SdkError::RegistrationClosed`] (the node takes no new account), every
/// other failure is the transport error it was. Nothing is signed or kept by this mapping: the
/// state of the profile stays what it was.
pub(crate) fn first_publication_failure(error: TransportError) -> SdkError {
    if is_registration_closed(&error) {
        SdkError::RegistrationClosed
    } else {
        SdkError::Transport(error)
    }
}

/// `error` of the send of the first `IdentityDoc`, as the error of the caller: the answer
/// `QUOTA_EXCEEDED` of the directory is [`SdkError::AccountLimitReached`], every other failure is
/// [`first_publication_failure`]. Only this send has the first meaning: a node counts accounts
/// (`max_identities`) for a first document alone, so the same code to another record, or in a
/// mailbox answer, says nothing about accounts (ADR 0014 section 2.4.1).
pub(crate) fn first_identity_doc_failure(error: TransportError) -> SdkError {
    match error {
        TransportError::DirectoryRefused {
            code: DirectoryErrorCode::QuotaExceeded,
            ..
        } => SdkError::AccountLimitReached,
        other => first_publication_failure(other),
    }
}

/// Sends the record of the current version; after a refusal, rotates once and
/// sends the next version. `first_at_node` says whether the sends may carry the
/// admission token.
async fn register<N: OwnMailboxNode, V: RegisteringVault + ?Sized, R: Resend<N>>(
    resend: &mut R,
    node: &mut N,
    vault: &V,
    clock: &dyn Clock,
    mailbox: OwnMailbox,
    first_at_node: bool,
) -> Result<Ensured<R::Stop>, SdkError> {
    let sending = Sending {
        vault,
        clock,
        first_at_node,
    };
    match submit(resend, node, &sending, &mailbox).await? {
        Submitted::Accepted => return Ok(Ensured::Registered(mailbox)),
        Submitted::Stopped(stop) => return Ok(Ensured::Stopped(stop)),
        Submitted::Denied => {}
    }
    let rotated = vault.rotate(&mailbox, clock)?;
    match submit(resend, node, &sending, &rotated).await? {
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
async fn submit<N: OwnMailboxNode, V: RegisteringVault + ?Sized, R: Resend<N>>(
    resend: &mut R,
    node: &mut N,
    sending: &Sending<'_, V>,
    mailbox: &OwnMailbox,
) -> Result<Submitted<R::Stop>, SdkError> {
    let record = resend.signed(mailbox)?;
    loop {
        if let Some(stop) = resend.stop_before_send() {
            return Ok(Submitted::Stopped(stop));
        }
        match send_once(node, sending, mailbox, &record).await {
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

/// What every send of one registration shares: where the keys and tokens live, the clock, and
/// whether the sends may carry the admission token.
struct Sending<'a, V: ?Sized> {
    vault: &'a V,
    clock: &'a dyn Clock,
    /// No version of the mailbox was accepted at the node yet (and the caller may send a token).
    first_at_node: bool,
}

/// Sends `record` once. A removed device sends nothing (ADR 0027 section 2.4):
/// the vault refuses first, and is asked again for every send, so a device
/// removed while a retry waits sends no more.
async fn send_once<N: OwnMailboxNode, V: RegisteringVault + ?Sized>(
    node: &mut N,
    sending: &Sending<'_, V>,
    mailbox: &OwnMailbox,
    record: &MailboxRegistration,
) -> Result<(), SdkError> {
    let permit = sending.vault.refuse_when_removed()?;
    if sending.first_at_node {
        return admission::register_with_held_token(
            node,
            sending.vault,
            sending.clock,
            mailbox,
            record,
            permit,
        )
        .await;
    }
    Ok(node.register(record, permit).await?)
}
