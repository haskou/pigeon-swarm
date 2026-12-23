// SPDX-License-Identifier: AGPL-3.0-only
//! The open of a profile that tells a confirmed account from an unfinished one by type (ADR 0014
//! section 2.13, ADR 0028 section 2.9).
//!
//! [`OpenedAccount::open_in`] opens the profile with the password alone and reads, in one place,
//! how far its account came. A profile whose first records no node confirmed (never signed, or
//! signed and kept) opens as an [`UnfinishedProfile`], which can only be read for its state, sent
//! again or, when it was never signed, removed; a restore whose keys were not published opens as
//! [`OpenedAccount::RestoreKeysNotPublished`], with no profile in it. Only a [`ConfirmedProfile`]
//! starts a session ([`Handle::spawn_confirmed`](crate::Handle::spawn_confirmed)), so a front end
//! that treats an unfinished account as a normal one does not compile.
//!
//! None of the types lends a [`Profile`], is built by hand, cloned or printed: the one maker of a
//! [`ConfirmedProfile`] is the read of the state, for the open and for the resend.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use std::path::Path;

use pigeon_crypto::clock::Clock;

use crate::{
    DeviceAccount,
    error::SdkError,
    port::DirectoryConnector,
    profile::{
        Profile, ProfileError, ProfileRemoved, Protection, RestoreStanding, TryAnyway,
        environment::ProfileEnvironment,
        pending_publication::{FirstPublication, kept_publication_failure},
    },
};

/// A profile opened with the password, told by its type how far its account came.
///
/// There is no wildcard arm to write: a new answer stops every match from compiling.
#[must_use]
#[expect(
    clippy::exhaustive_enums,
    reason = "how far an account came decides what a front end does with the open profile; it must see a new answer at compile time"
)]
pub enum OpenedAccount {
    /// The first publication of the account is confirmed (or another way made the profile: a
    /// recovery whose keys are published, a linking). It starts a session.
    Confirmed(ConfirmedProfile),
    /// The first records were never signed, or were signed and kept and no node confirmed them.
    Unfinished(UnfinishedProfile),
    /// A restore from the seed listed this device, but its bundle and its one-time prekeys are
    /// not known to be published. The profile is closed: the resume opens it again with the
    /// password ([`RecoveryCandidate::resume`](crate::recovery::RecoveryCandidate::resume)).
    RestoreKeysNotPublished,
}

impl OpenedAccount {
    /// Opens the profile at `database_path` with the password alone, in `environment`, and reads
    /// how far its account came: [`Profile::open_existing_in`] when `try_anyway` is `None`,
    /// [`Profile::open_existing_anyway_in`] (which spends the token) when it is `Some`, then the
    /// state of the profile. Blocking: Argon2id takes about a second and 256 MiB.
    ///
    /// No clock is taken: the open needs none, and the environment carries the wall clock.
    ///
    /// # Errors
    /// The refusals of the open ([`ProfileError::unlock_refusal`] and [`ProfileError::try_anyway`]
    /// work on them as on [`Profile::open_existing_in`]) and [`ProfileError::StoredRecordMalformed`]
    /// or [`ProfileError::Store`] for a state that cannot be read, never read as confirmed. On any
    /// error the profile is closed and its lock is free.
    pub fn open_in(
        database_path: &Path,
        password: &[u8],
        environment: &ProfileEnvironment,
        try_anyway: Option<TryAnyway>,
    ) -> Result<Self, ProfileError> {
        let profile = match try_anyway {
            None => Profile::open_existing_in(database_path, password, environment)?,
            Some(token) => {
                Profile::open_existing_anyway_in(database_path, password, environment, token)?
            }
        };
        match profile.restore_standing()? {
            RestoreStanding::KeysNotPublished => return Ok(Self::RestoreKeysNotPublished),
            RestoreStanding::NotARestore | RestoreStanding::Complete => {}
        }
        Ok(match state_of(&profile)? {
            None => Self::Confirmed(ConfirmedProfile { profile }),
            Some(state) => Self::Unfinished(UnfinishedProfile { profile, state }),
        })
    }
}

/// A profile whose first publication is confirmed: the only profile that starts a session
/// ([`Handle::spawn_confirmed`](crate::Handle::spawn_confirmed)).
///
/// "Confirmed" speaks of the first publication only. It says nothing about the standing of the
/// device: a removed device opens as confirmed too, and a front end reads that from the own
/// devices of the started handle.
///
/// It lends no [`Profile`] and cannot be built, cloned, copied or printed; the open and a
/// finished resend make it.
#[must_use]
pub struct ConfirmedProfile {
    profile: Profile,
}

impl ConfirmedProfile {
    /// The account of this device, as [`Profile::device_account`] reads it.
    ///
    /// # Errors
    /// As [`Profile::device_account`].
    pub fn device_account(&self) -> Result<DeviceAccount, ProfileError> {
        self.profile.device_account()
    }

    /// How the root key of this profile is protected, as [`Profile::protection`] tells it.
    pub const fn protection(&self) -> Protection {
        self.profile.protection()
    }

    /// The profile, for the owner thread of the handle that starts over it.
    pub(crate) fn into_profile(self) -> Profile {
        self.profile
    }
}

/// Where the first publication of an unfinished profile stands. It has no `Confirmed` arm: a
/// confirmed profile is a [`ConfirmedProfile`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the two states of the unfinished table: a front end lists both and takes no wildcard"
)]
pub enum UnfinishedState {
    /// This device created the account and never signed its first records, and the witness of
    /// the creation is gone: they can never be signed, and as far as this profile knows no node
    /// holds this account. Nothing can be sent.
    NotSigned,
    /// The first records are signed and kept and no node confirmed them. They can be sent
    /// again, unchanged, to the node `node_address` names.
    Unconfirmed {
        /// The address the kept publication was last sent to.
        node_address: String,
    },
}

/// A profile whose first records no node confirmed. It gives its state and sends the kept first
/// records again, or removes a profile that was never signed; it starts no session, opens no
/// mailbox and links no device.
///
/// The lock of the profile is held from the open until this value, or the future of
/// [`UnfinishedProfile::resend`], is dropped. A dropped future closes the profile: the password
/// opens it again, the kept records are still there, and sending them again is safe (the same
/// bytes). It lends no [`Profile`] and cannot be built, cloned or printed.
#[must_use]
pub struct UnfinishedProfile {
    profile: Profile,
    state: UnfinishedState,
}

impl UnfinishedProfile {
    /// Where the first publication of this profile stands.
    pub const fn state(&self) -> &UnfinishedState {
        &self.state
    }

    /// How the root key of this profile is protected, as [`Profile::protection`] tells it; read
    /// only, as [`ConfirmedProfile::protection`] is.
    pub const fn protection(&self) -> Protection {
        self.profile.protection()
    }

    /// Sends the kept first records again, unchanged, to the node at `node_address` (see
    /// [`Profile::resend_first_publication`]; nothing is signed and the answer of the node never
    /// makes anything signed), then reads the state of the profile again, after every answer.
    /// The profile is confirmed when the state says so, also after an error of the send; it is
    /// never confirmed because the send said `Ok`.
    pub async fn resend<C: DirectoryConnector>(
        self,
        connector: &C,
        node_address: &str,
        clock: &dyn Clock,
    ) -> ResendOutcome {
        let sent = self
            .profile
            .resend_first_publication(connector, node_address, clock)
            .await;
        let Self { profile, state } = self;
        let (state, error) = match (state_of(&profile), sent) {
            (Ok(None), _) => return ResendOutcome::Confirmed(ConfirmedProfile { profile }),
            // The send said `Ok` and the profile still is not confirmed: no way was found.
            (Ok(Some(read)), Ok(_)) => (read, SdkError::FirstRecordsNotKept),
            (Ok(Some(read)), Err(error)) => (read, error),
            (Err(unread), Ok(_)) => (state, kept_publication_failure(unread)),
            (Err(_), Err(error)) => (state, error),
        };
        ResendOutcome::StillUnfinished {
            profile: Self { profile, state },
            error,
        }
    }

    /// Removes this profile from the disk: the database, its side files, the key file, the
    /// locators and its item in the key store. Only for a profile whose first records were never
    /// signed ([`UnfinishedState::NotSigned`]) and that holds nothing but what the creation of an
    /// account writes. Both are read again from the profile here. Nothing can be undone: the
    /// caller asks the user first. No password is asked, this value was opened with it.
    ///
    /// "Never signed" is what this profile knows. An older copy of the folder that was put back,
    /// and a profile made again from the seed of an account that exists, read the same: the
    /// account is then restored from its seed, so tell the user to keep the seed (ADR 0014
    /// section 2.9.1).
    ///
    /// A copy of the folder names the same item of the key store, and another copy of the folder
    /// may be a published account. When that item was the second factor of the profile, the copy
    /// does not open after this call, even with the right password.
    ///
    /// The lock is held from the open to the last removal. The profile is closed after the call,
    /// whatever the answer.
    ///
    /// # Errors
    /// With no file changed: [`ProfileError::NotNeverSigned`] for another state,
    /// [`ProfileError::NotOnlyACreation`] for a profile that holds more or less than a creation
    /// writes or is not the first device, [`ProfileError::StoredRecordMalformed`] or
    /// [`ProfileError::Store`] for a record that cannot be read, and [`ProfileError::Store`] with
    /// `KeyStoreNotReady` while the key store cannot answer. [`ProfileError::Store`] with `Io`
    /// when a file cannot go: the key file is then kept, and the profile opens again or
    /// [`Profile::remove_in`] finishes the removal.
    pub fn remove_never_signed(self) -> Result<ProfileRemoved, ProfileError> {
        self.profile.remove_never_signed()
    }
}

/// What a resend of the kept first records came to.
#[must_use]
#[expect(
    clippy::exhaustive_enums,
    reason = "a resend ends confirmed or unfinished; a front end lists both and takes no wildcard"
)]
pub enum ResendOutcome {
    /// The state of the profile reads confirmed: the node took the records and served them
    /// back (also when the answer of the send was lost after that).
    Confirmed(ConfirmedProfile),
    /// The profile is not confirmed. It comes back with its state as read after the send, and
    /// the error of the send.
    StillUnfinished {
        /// The profile, still holding its lock.
        profile: UnfinishedProfile,
        /// Why the send did not confirm the records.
        error: SdkError,
    },
}

/// How far the first publication of `profile` came: `None` when it is confirmed. The one read of
/// the state, for the open and for the resend, and with it the only maker of a
/// [`ConfirmedProfile`]. [`OpenedAccount::open_in`] tells a restore apart before it; an unfinished
/// profile is never a restore.
fn state_of(profile: &Profile) -> Result<Option<UnfinishedState>, ProfileError> {
    Ok(match profile.first_publication()? {
        FirstPublication::NotSigned => Some(UnfinishedState::NotSigned),
        FirstPublication::Unconfirmed { node_address } => {
            Some(UnfinishedState::Unconfirmed { node_address })
        }
        FirstPublication::Confirmed => None,
    })
}
