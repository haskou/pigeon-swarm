// SPDX-License-Identifier: AGPL-3.0-only
//! The tail of every recovery path: the bundle and the one-time prekeys of the device (spec section
//! 3.2; ADR 0014 sections 2.6 and 2.9; ADR 0025 section 2.8.4, the recovery paragraph, point 2 case
//! 4).
//!
//! The signed bundle and batch are written to the record `publication.pending.v1` and the private
//! prekeys are sealed before the first request leaves, so a stop is finished by sending the same
//! bytes again: signatures are randomized, a bundle signed again at version 1 is answered `STALE`,
//! and only identical bytes are answered as applied (ADR 0014 section 2.9).
//!
//! [`ToPublish::Fresh`] signs, keeps and sends, and holds the proof that its batch fits under the
//! cap of held keys (`PublicationRoom`): [`to_publish`] makes it, once, before the path sends
//! anything, and no batch is signed without it. [`ToPublish::Again`] signs nothing and draws no
//! prekey id: the kept bytes go to the node they are signed for, and another node refuses them
//! without a request until 24 hours after the first such refusal. A refused resend signs nothing
//! and keeps the record; a `STALE` after a purge is the one answer signed again, inside the window
//! (ADR 0014 section 2.6 rule (b)); beyond it `finish::stuck` applies. Further reasoning: ADR 0014
//! section 2.13.

use pigeon_core::{
    account::Account,
    recovery::recovery_bundle,
    registration::{FIRST_VERSION, PublicationRoom},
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
    /// Nothing was sent: sign, keep, then send a batch of the size `PublicationRoom`
    /// proved to fit.
    Fresh(PublicationRoom),
    /// A request may have left: send these exact bytes again. Boxed: the two
    /// signed messages are over 500 bytes.
    Again(Box<PendingPublication>),
}

impl ToPublish {
    /// A fresh publication of `one_time_prekeys` keys: the one pre-flight of the cap.
    ///
    /// # Errors
    /// [`RecoveryError::Sdk`] with `HeldPrekeysOverCap` or `PrivatePrekeysAlreadyHeld`, and the
    /// errors of opening the held set.
    pub(super) fn fresh(profile: &Profile, one_time_prekeys: usize) -> Result<Self, RecoveryError> {
        let room = profile
            .check_room_for_publication(one_time_prekeys)
            .map_err(SdkError::from)?;
        Ok(Self::Fresh(room))
    }
}

/// Reads what `profile` still has to send, before any request, and for a fresh
/// publication checks that `one_time_prekeys` fit under the cap. A resend
/// ignores the count.
///
/// # Errors
/// [`RecoveryError::Sdk`] with `PrivatePrekeysAlreadyHeld` for a profile that
/// published already and with `HeldPrekeysOverCap` for a batch above the cap;
/// [`RecoveryError::Profile`] with
/// `StoredRecordMalformed` (`PendingPublication`) for a record that is not
/// exactly what the profile writes (it is never read as "no record"), and the
/// errors of reading the record and the held prekeys.
pub(super) fn to_publish(
    profile: &Profile,
    one_time_prekeys: usize,
) -> Result<ToPublish, RecoveryError> {
    match profile.publication_state()? {
        PublicationState::Fresh => ToPublish::fresh(profile, one_time_prekeys),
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
        ToPublish::Fresh(room) => start(directory, profile, request, room)?,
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
    room: PublicationRoom,
) -> Result<(PendingPublication, PrivatePrekeys), RecoveryError> {
    // A removed device publishes no bundle (ADR 0027 section 2.4).
    let _ = profile.refuse_sending_when_removed()?;
    let (pending, private_prekeys) = sign_publication(directory, profile, request, room)?;
    profile.keep_publication::<RecoveryError>(&pending, &private_prekeys)?;
    Ok((pending, private_prekeys))
}

/// Signs the bundle and the batch `room` allows for the node of `directory`, and
/// makes the private halves that go with them. Writes nothing: the caller keeps
/// both before anything is sent.
pub(super) fn sign_publication<N: DirectoryNode>(
    directory: &DirectoryClient<N>,
    profile: &Profile,
    request: &KeysRequest<'_>,
    room: PublicationRoom,
) -> Result<(PendingPublication, PrivatePrekeys), RecoveryError> {
    let device_key = profile.device().auth_key();
    let mut bundle = recovery_bundle(
        &request
            .account
            .signing_device(device_key)
            .map_err(SdkError::from)?,
        FIRST_VERSION,
        request.clock,
    )
    .map_err(SdkError::from)?;
    let node_peer_id = directory.node_peer_id();
    let signer = request
        .account
        .batch_signer(device_key)
        .map_err(SdkError::from)?;
    let batch = profile.signed_first_batch(
        room,
        &signer,
        &mut bundle.private_prekeys,
        (&node_peer_id, FIRST_VERSION),
    )?;
    let pending = PendingPublication::new(
        node_peer_id,
        request.node_address.to_owned(),
        bundle.device_bundle,
        batch,
    );
    Ok((pending, bundle.private_prekeys))
}
