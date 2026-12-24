// SPDX-License-Identifier: AGPL-3.0-only
//! Why a recovery from the seed stopped. No variant carries the seed, the
//! password, a key or a record.
//!
//! **What happens to the profile** is not told by the variant. One fact
//! decides (ADR 0025 2.8.4, the recovery paragraph, point 1): whether the
//! profile kept a `DeviceList` of its own, which it does before the first
//! request that carries one leaves. Before it nothing left the device and the
//! profile is removed; from it on every failure keeps the profile, marked
//! unconfirmed, to be finished or given up.

use pigeon_crypto::error::SeedError;

use pigeon_store::error::StoreError;
use pigeon_store::own_records::malformed;

use crate::{
    error::{RecordCause, SdkError, SeedCause, StoreCause, TransportError, from_lower},
    identity::ReconcileError,
    new_device_draft::PublishKeysError,
    profile::{
        ProfileError,
        pending_publication::{DeviceNotListed, ForAnotherNode},
    },
};

/// Why a recovery from the seed stopped.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RecoveryError {
    /// The typed seed is not 64 characters of the seed alphabet (ADR 0001
    /// section 2.2). The error names the position of the first refused
    /// character, never the character.
    #[error(transparent)]
    Seed(SeedCause),
    /// The node holds no `IdentityDoc` for the account this seed derives: the
    /// seed has a typo, or the account lives on other nodes. Nothing was
    /// created on disk (spec section 3.5).
    #[error("the node holds no identity for this seed; nothing was created")]
    NoIdentity,
    /// The node holds the `IdentityDoc` of the account but not its
    /// `DeviceList`: it is behind or withholds the list. Without the list the
    /// lowest free device id cannot be chosen, so nothing was created and
    /// nothing was published; try another node.
    #[error("this node holds the identity but not its device list; try another node")]
    DeviceListMissing,
    /// The `IdentityDoc` the node served does not verify for the account of the
    /// seed, or carries a post-quantum key other than the one the seed derives.
    #[error("the identity record the node served does not verify")]
    IdentityDoc(#[source] RecordCause),
    /// The `DeviceList` the node served does not verify under the keys of the
    /// `IdentityDoc`.
    #[error("the device list the node served does not verify")]
    DeviceList(#[source] RecordCause),
    /// Another device took the device id this one had chosen while the
    /// recovery ran (ADR 0025 A9), or the key was revoked: the list the node
    /// served after `STALE` holds the id, or the merge after `CONFLICT` found
    /// another active key under the id (it signs the join with this key
    /// revoked, ADR 0025 2.8.4 point 2, case 3) or a served list that already
    /// revokes it. The profile stays when a list of the recovery was kept
    /// before this, marked unconfirmed: finish it or give it up, and the next
    /// recovery chooses the lowest free id anew.
    #[error("another device took the device id this device chose; recover again")]
    DeviceIdTaken,
    /// The node refused the new `DeviceList` as a conflict: it holds a
    /// revocation this device has not seen (ADR 0014 section 2.4), and the
    /// merge did not settle it. The recovery merges after a `CONFLICT` (the
    /// rounds of the finishing, with the reconcile rules of `DeviceIdentity`:
    /// the join of the served list and the kept one, published one
    /// version above), so this error means the node answered `CONFLICT` again
    /// and serves no newer list that explains it: the revocation sits in a list
    /// no device has published yet. The refusal came after the list was kept,
    /// and a node may keep validly signed bytes it refuses, so the profile
    /// stays, marked unconfirmed: finish it or give it up, once a device has
    /// published the merged list.
    #[error("the node refused the device list as a conflict with a revocation it holds")]
    DeviceListConflict,
    /// The node refused each of the [`MAX_LISTING_ATTEMPTS`] `DeviceList`
    /// versions this device signed (`STALE` and `CONFLICT` rounds count
    /// together, ADR 0025 LV15), so other devices publish faster than this one
    /// can follow, or the bound was spent when a `CONFLICT` still asked for a
    /// merge. The recovery raises its floor to the version of the verified list
    /// the node serves after each refusal, signs above it, and stops after the
    /// bound.
    /// The profile stays, marked unconfirmed: finish it or give it up.
    ///
    /// [`MAX_LISTING_ATTEMPTS`]: super::MAX_LISTING_ATTEMPTS
    #[error("the node kept reporting a newer device list; try again")]
    VersionFloorNotReached,
    /// The node refused the new `DeviceList` as `STALE`, but the list it serves
    /// does not confirm it: the version it reported is above the verified
    /// served list, the served list is no newer than the floor already known,
    /// or the node serves no list at all. The reported version is not signed,
    /// so nothing was signed, kept or sent above the served list (ADR 0011
    /// section 2.6: `u64::MAX` has no successor). The
    /// list of the round before was kept, so the profile stays, marked
    /// unconfirmed: finish it or give it up.
    #[error("the node refused the device list as stale without a newer list to show")]
    StaleNotConfirmed,
    /// The profile could not be made or used. Before a list of the recovery was
    /// kept, nothing was published.
    #[error(transparent)]
    Profile(#[from] ProfileError),
    /// The gate in front of the signature of a `DeviceList` was not passed
    /// ([`GateResult::Refused`](super::GateResult::Refused)): nothing was
    /// signed or sent.
    #[error("the password or presence check was not passed; nothing was signed")]
    GateRefused,
    /// The profile kept no `DeviceList` of its own and no recovery made it (the
    /// record that says so is missing): it is the profile of another device,
    /// for example a linked new device whose key may be listed already. It is
    /// not removed and nothing is signed.
    #[error("this profile was not made by a recovery; it is not removed")]
    NotARecoveryLeftover,
    /// The profile kept no `DeviceList` of its own, but the list a node serves
    /// lists its key. Nothing it kept explains that, so it is not removed. A
    /// copy of the files made before the first list was kept can cause it. The
    /// way out is a recovery on another path, which revokes the listed key;
    /// `delete_removed_device_profile` then removes this copy.
    #[error("the node lists the key of a profile that kept no list; it is not removed")]
    LeftoverIsListed,
    /// The profile's listing is not unconfirmed: the node already showed the
    /// device listed (or the profile kept no recovery list to finish). Finishing
    /// or giving up does not apply; use [`resume`](super::RecoveryCandidate::resume)
    /// when the bundle or the one-time prekeys are missing.
    #[error("the listing of this profile is confirmed already")]
    ListingAlreadyConfirmed,
    /// A resume found that the `DeviceList` the node serves does not list the
    /// key of the profile as the only non-revoked holder of its device id: the
    /// recovery that made the profile never got its list taken (it stopped
    /// before the first request, or the node holds none of its lists), or
    /// another list since revoked the key, gave the id to a larger key, or
    /// lists a smaller key beside it under the same id (ADR 0025 2.8.4
    /// point 2, cases 1 and 3). The
    /// resume signs and publishes nothing; finishing or giving up such a
    /// profile is the gated operation of ADR 0025.
    #[error("the node's device list does not list this device under its id; nothing was sent")]
    ListingNotConfirmed,
    /// A resume found that the `DeviceList` the node serves revokes the key of
    /// the profile, by its tombstone or by its floor: the device was removed from
    /// the account. Only a resume gives it.
    /// [`delete_removed_device_profile`](super::RecoveryCandidate::delete_removed_device_profile)
    /// is the way out.
    #[error(
        "this device was removed from the account, so this recovery cannot be finished; nothing \
         was sent and the profile is kept until you delete it"
    )]
    DeviceRemoved,
    /// The deletion of the profile of a removed device, or its preview, found
    /// that the `DeviceList` of the candidate does not revoke the key of the
    /// profile. It is no proof that the device is still in the account: the node
    /// can serve an older list. Nothing was removed.
    #[error(
        "the device list this node serves does not show that this device was removed; the \
         profile is kept: try another node of the account"
    )]
    RemovalNotShown,
    /// A publication of the bundle and the one-time prekeys was started for
    /// another node than the one the resume reached: its batch is signed for
    /// that node only (ADR 0014 section 2.6 rules 1 and 3). Nothing was signed
    /// or sent and the publication is kept; resume against the node
    /// `node_address` names (the address the first attempt connected to) and
    /// `node_peer_id` identifies, or against this node at or after
    /// `may_move_after` (Unix seconds, 24 hours after the first refusal by
    /// another node), when the device signs a fresh batch for it (ADR 0014
    /// section 2.9, exit O1). All public data; the message names the address and
    /// the time, so a client that shows only the message (the CLI) still tells
    /// the user where and when to resume.
    #[error(
        "the publication in progress was signed for another node, at {node_address}; nothing \
         was sent: resume against that node, or against this one at or after {may_move_after} \
         (Unix seconds), when this device signs a fresh batch for it"
    )]
    PublicationForAnotherNode {
        /// The address of the node the publication was signed for.
        node_address: String,
        /// The peer id of that node.
        node_peer_id: Vec<u8>,
        /// From this Unix second on, a resume at another node moves the
        /// publication there.
        may_move_after: u64,
    },
    /// The exit of a stuck publication
    /// ([`give_up_stuck_publication`](super::RecoveryCandidate::give_up_stuck_publication))
    /// found a profile that has no publication in progress, or whose listing is
    /// unconfirmed: it is not stuck beyond the window, so nothing was signed or
    /// sent and the profile is kept. A published profile is a working device (use
    /// the revocation of its own key), a profile with nothing sent resumes, and
    /// an unconfirmed one is settled by [`give_up`](super::RecoveryCandidate::give_up).
    #[error("this profile has no publication stuck beyond the re-sign window; nothing was changed")]
    PublicationNotStuck,
    /// The [`RemovalPreview`](super::RemovalPreview) given to the exit was read
    /// from another profile (another account, device key or device id). Nothing
    /// was signed or sent.
    #[error("the preview was made for another profile; nothing was signed")]
    PreviewForAnotherProfile,
    /// The profile holds more data, in some family, than the preview the user
    /// confirmed showed: it arrived after the preview. Nothing was signed or
    /// sent; read a new preview and confirm it again.
    #[error("the profile holds more data than the preview showed; nothing was signed")]
    PreviewOlderThanTheData,
    /// A profile whose own key is revoked in what it kept (an earlier exit
    /// signed the revocation and lost the answer) is removed only after a
    /// verified list that a node serves shows the key revoked, and the node
    /// serves none that does. The profile is kept and nothing more is signed:
    /// the device is removed already, so the engine signs no list for it. The way
    /// out is another device of the account: it revokes this key (or the user
    /// recovers on another path and revokes it there), and the same call then
    /// removes the profile.
    #[error(
        "the node does not serve a list that revokes this device's key, and the revocation \
         this profile kept never reached a node; the profile is kept: revoke this device's \
         key from another device of the account (or recover on another path and revoke it \
         there), then run the same command again"
    )]
    RevocationNotServed,
    /// The linked profile's own publication could not be resent: a refusal that
    /// is not one of the profile's or the transport's.
    #[error(transparent)]
    LinkedPublication(PublishKeysError),
    /// The node connection failed or a record could not be built or kept; the
    /// node did not serve back a list it took (`SdkError::NotServedBack`).
    ///
    /// Whether the profile is still on disk depends on how far the recovery
    /// got, never on the variant. Before a list of the recovery was kept (the
    /// connection, no room for the publication, a list that could not be signed
    /// or kept) nothing left the device, the profile was removed and the same
    /// path can be used again. From the first keep on **the profile stays**,
    /// whatever ended the recovery (a refusal, an answer lost on the wire, a
    /// list the node does not serve back, then the bundle and the prekeys): a
    /// node may hold a list that lists its key, and removing the profile would
    /// leave that key without a holder. A new recovery on that path fails with
    /// `ProfileError::AlreadyExists`; the next start uses
    /// [`RecoveryCandidate::finish`](super::RecoveryCandidate::finish) while the
    /// listing is unconfirmed, and
    /// [`RecoveryCandidate::resume`](super::RecoveryCandidate::resume) once it
    /// is confirmed and the bundle is missing.
    #[error(transparent)]
    Sdk(#[from] SdkError),
}

from_lower!(RecoveryError {
    SeedError => Seed(SeedCause),
});

impl From<ReconcileError> for RecoveryError {
    /// The rule that believes a refusal only as far as a newer verified served
    /// list shows (`Refusal::confirmed_by`), used by the rounds of the
    /// finishing and of the merge after `CONFLICT`, ends with the recovery's
    /// own variants: an unexplained `CONFLICT` is
    /// [`RecoveryError::DeviceListConflict`].
    fn from(error: ReconcileError) -> Self {
        match error {
            ReconcileError::StaleNotConfirmed => Self::StaleNotConfirmed,
            ReconcileError::ConflictNotResolved => Self::DeviceListConflict,
            ReconcileError::VersionFloorNotReached => Self::VersionFloorNotReached,
            // The recovery keeps its list before any request, so a profile
            // with none to merge is a damaged record.
            ReconcileError::NoPublishedRecords => {
                Self::Sdk(SdkError::Store(StoreCause(malformed())))
            }
            ReconcileError::Sdk(error) | ReconcileError::Kept(error) => Self::Sdk(error),
            ReconcileError::Profile(error) => Self::Profile(error),
            // The recovery never calls the gated reconcile, so no authorization
            // is spent here; a wrong witness is the same invalid state that
            // `OwnListError::WrongWitness` maps to.
            ReconcileError::Authorization(_) => Self::Sdk(SdkError::OwnRecordInvalid(RecordCause(
                pigeon_crypto::error::RecordError::InvalidJoinState,
            ))),
        }
    }
}

impl From<PublishKeysError> for RecoveryError {
    /// The publication of a linked profile, read as the recovery's own errors
    /// where they have one, so a node fault is one value on both paths.
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`PublishKeysError` is an error enum, not a state: the named variants map and every other one is passed on as it is"
    )]
    fn from(error: PublishKeysError) -> Self {
        match error {
            PublishKeysError::Profile(profile) => Self::Profile(profile),
            PublishKeysError::Sdk(sdk) => Self::Sdk(sdk),
            other => Self::LinkedPublication(other),
        }
    }
}

impl From<DeviceNotListed> for RecoveryError {
    /// A list the node serves that does not list the key of the profile as the
    /// active holder of its id, found when a `STALE` answer to a resend would be
    /// signed again, is a listing that is not confirmed: nothing was signed.
    fn from(_: DeviceNotListed) -> Self {
        Self::ListingNotConfirmed
    }
}

impl From<ForAnotherNode> for RecoveryError {
    fn from(refusal: ForAnotherNode) -> Self {
        Self::PublicationForAnotherNode {
            node_address: refusal.node_address,
            node_peer_id: refusal.node_peer_id,
            may_move_after: refusal.may_move_after,
        }
    }
}

impl From<StoreError> for RecoveryError {
    fn from(error: StoreError) -> Self {
        Self::Sdk(error.into())
    }
}

impl From<TransportError> for RecoveryError {
    fn from(error: TransportError) -> Self {
        Self::Sdk(error.into())
    }
}
