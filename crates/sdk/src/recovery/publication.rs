// SPDX-License-Identifier: AGPL-3.0-only
//! The tail of every recovery path: the bundle and the one-time prekeys of the
//! device (spec section 3.2; ADR 0014 sections 2.6 and
//! 2.9; ADR 0025 section 2.8.4, the recovery paragraph, point 2 case 4).
//!
//! `activate`, the finishing and the resume all end here. The signed bundle and
//! batch are written to the profile's record `publication.pending.v1` and the
//! private prekeys are sealed **before** the first request leaves
//! ([`Profile::keep_publication`]), so a stop at any point is finished by
//! sending the **same bytes** again: `XEdDSA` signatures are randomized, a bundle
//! signed again at version 1 would be answered `STALE`, and only the identical
//! bytes are answered as applied (ADR 0014 section 2.9). The state table is in
//! `profile::pending_publication`.
//!
//! - [`ToPublish::Fresh`]: nothing was sent. The bundle and the batch are
//!   signed, kept, then sent.
//! - [`ToPublish::Again`]: a request may have left. **Nothing is signed**, no
//!   prekey id is drawn and `one_time_prekeys` is ignored; the kept bytes go to
//!   the node they are signed for. Another node refuses them, with no request,
//!   until 24 hours after the first such refusal ([`RecoveryError::PublicationForAnotherNode`]
//!   names that node and the time from which this one is served); from then on that node gets a
//!   fresh batch and the kept bundle bytes (exit O1 of `profile::pending_publication::exits`). The
//!   private halves a resend returns are the ones the kept batch names.
//! - A profile that published already (private prekeys held, no record) is
//!   refused before any request, as the second set of private prekeys always was.
//!
//! A refusal of a resend (`DEVICE_NOT_ACTIVE`, any other) signs nothing and
//! keeps the record and the profile. A `STALE` after a purge is the one answer
//! that is signed again: the bundle and a new batch above the floor the node
//! reports, once per message and only inside the window of
//! `profile::pending_publication::exits` (ADR 0014 section 2.6 rule (b)); beyond
//! it the answer is `ProfileError::PublicationNodeFault`, with its cause. A
//! floor beyond the window (a restored copy of a key that went on, or a node that reports a floor
//! it does not hold) is the exit of a stuck publication (`finish::stuck`, ADR 0014 section 2.9):
//! the user confirms what it removes and the key is given up under the recovery gate.

use pigeon_core::{
    account::Account,
    recovery::recovery_bundle,
    registration::{FIRST_VERSION, one_time_prekey_batch},
};
use pigeon_crypto::{clock::Clock, identity_records::AccountKeys, prekeys::PrivatePrekeys};
use pigeon_store::error::{PrekeyError, StoreError};

use super::error::RecoveryError;
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    identity::Published,
    port::DirectoryNode,
    profile::{
        Profile,
        pending_publication::{
            PendingPublication, PublicationState, Reached, kept_for_this_node, send_publication,
        },
    },
};

/// What a profile still has to send of its bundle and keys.
pub(super) enum ToPublish {
    /// Nothing was sent: sign, keep, then send.
    Fresh,
    /// A request may have left: send these exact bytes again. Boxed: the two
    /// signed messages are over 500 bytes.
    Again(Box<PendingPublication>),
}

/// Reads what `profile` still has to send, before any request.
///
/// # Errors
/// [`RecoveryError::Sdk`] with `PrivatePrekeysAlreadyHeld` for a profile that
/// published already; [`RecoveryError::Profile`] with
/// `PendingPublicationMalformed` for a record that is not exactly what the
/// profile writes (it is never read as "no record"), and the errors of reading
/// the record and the held prekeys.
pub(super) fn to_publish(profile: &Profile) -> Result<ToPublish, RecoveryError> {
    match profile.publication_state()? {
        PublicationState::Fresh => Ok(ToPublish::Fresh),
        PublicationState::Interrupted(pending) => Ok(ToPublish::Again(pending)),
        PublicationState::Published => {
            Err(SdkError::Store(StoreError::Prekey(PrekeyError::PrivatePrekeysAlreadyHeld)).into())
        }
    }
}

/// What the publication of the keys needs besides the profile and the node.
pub(super) struct KeysRequest<'a> {
    /// The account of the device, built from the seed.
    pub(super) account: &'a Account,
    /// The keys of the account (from its verified `IdentityDoc`): they verify the
    /// kept bundle and the list when a `STALE` answer to a resend is signed
    /// again (`profile::pending_publication::exits`).
    pub(super) keys: &'a AccountKeys,
    /// The address of the node the connection reached: kept in the record, so
    /// that a resume at another node learns where the batch must go.
    pub(super) node_address: &'a str,
    /// How many one-time prekeys a **fresh** batch holds; ignored by a resend.
    pub(super) one_time_prekeys: usize,
    /// The clock the bundle's prekeys are stamped with, and the clock of the
    /// first refusal at another node and its 24 hours.
    pub(super) clock: &'a dyn Clock,
}

/// Publishes the bundle and the one-time prekeys of the device. The node takes
/// the bundle only after a list that names the device is stored (ADR 0014
/// section 2.4), so this goes after the list.
///
/// # Errors
/// [`RecoveryError::PublicationForAnotherNode`] for a kept publication signed
/// for another node than `directory`, inside the 24 hours after the first
/// refusal (at or after them the publication moves to `directory`);
/// [`SdkError::OwnDeviceRemoved`] (as
/// `RecoveryError::Sdk`) for a removed device; the errors of signing, keeping
/// and sending. A failure before the first request keeps whatever was kept; a
/// failure after it keeps the record, and the next call sends the same bytes.
pub(super) async fn publish_device_keys<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    profile: &Profile,
    what: ToPublish,
    request: &KeysRequest<'_>,
) -> Result<Published, RecoveryError> {
    let (pending, private_prekeys) = match what {
        ToPublish::Again(pending) => {
            let reached = Reached {
                node_address: request.node_address,
                clock: request.clock,
            };
            let pending = kept_for_this_node::<_, RecoveryError>(
                directory,
                profile,
                request.keys,
                *pending,
                reached,
            )
            .await?;
            reload(profile, pending)?
        }
        ToPublish::Fresh => start(directory, profile, request)?,
    };
    let sent = send_publication::<_, RecoveryError>(
        directory,
        profile,
        (request.keys, request.clock),
        pending,
    )
    .await?;
    // A message signed again added private keys to the sealed set after the set
    // above was read: the ones returned are the ones the sent batch names.
    let private_prekeys = if sent.signed_again {
        profile
            .load_held_private_prekeys()
            .map_err(SdkError::from)?
    } else {
        private_prekeys
    };
    Ok(Published {
        account_id: *request
            .account
            .account_id()
            .map_err(SdkError::from)?
            .as_bytes(),
        one_time_prekeys_stored: sent.receipt.stored,
        one_time_prekeys_rejected: sent.receipt.rejected,
        private_prekeys,
    })
}

/// A kept publication for this node (`kept_for_this_node` decided it), to be
/// sent again: the device must not be removed, and the private halves are
/// loaded **before** the first request, so a set that does not open sends
/// nothing.
fn reload(
    profile: &Profile,
    pending: PendingPublication,
) -> Result<(PendingPublication, PrivatePrekeys), RecoveryError> {
    let _ = profile.refuse_sending_when_removed()?;
    let held = profile
        .load_held_private_prekeys()
        .map_err(SdkError::from)?;
    Ok((pending, held))
}

/// Nothing was sent: sign the bundle and the batch, write the record, then keep
/// the private prekeys (the record first, the keys second, the request third).
fn start<N: DirectoryNode>(
    directory: &DirectoryClient<N>,
    profile: &Profile,
    request: &KeysRequest<'_>,
) -> Result<(PendingPublication, PrivatePrekeys), RecoveryError> {
    // A removed device publishes no bundle (ADR 0027 section 2.4).
    let _ = profile.refuse_sending_when_removed()?;
    // Before an id is drawn, so a refused publication burns none.
    profile
        .check_room_for_publication(request.one_time_prekeys)
        .map_err(SdkError::from)?;
    let (pending, private_prekeys) = sign_publication(directory, profile, request)?;
    profile.keep_publication::<RecoveryError>(&pending, &private_prekeys)?;
    Ok((pending, private_prekeys))
}

/// Signs the bundle and the batch for the node of `directory`, and makes the
/// private halves that go with them. Writes nothing: the caller keeps both
/// before anything is sent.
pub(super) fn sign_publication<N: DirectoryNode>(
    directory: &DirectoryClient<N>,
    profile: &Profile,
    request: &KeysRequest<'_>,
) -> Result<(PendingPublication, PrivatePrekeys), RecoveryError> {
    let device_key = profile.device().auth_key();
    let mut bundle =
        recovery_bundle(request.account, device_key, request.clock).map_err(SdkError::from)?;
    let claims = profile.prekey_id_claims().map_err(SdkError::from)?;
    let node_peer_id = directory.node_peer_id();
    let batch = one_time_prekey_batch(
        request.account,
        device_key,
        &mut bundle.private_prekeys,
        &node_peer_id,
        FIRST_VERSION,
        request.one_time_prekeys,
        &|id| claims.is_used(id),
    );
    claims.finish().map_err(SdkError::from)?;
    let batch = batch.map_err(SdkError::from)?;
    let pending = PendingPublication::new(
        node_peer_id,
        request.node_address.to_owned(),
        bundle.device_bundle,
        batch,
    );
    Ok((pending, bundle.private_prekeys))
}
