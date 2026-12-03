// SPDX-License-Identifier: AGPL-3.0-only
//! Finishing or giving up a recovery whose listing is unconfirmed: the gated operations of ADR 0025
//! section 2.8.4, the recovery paragraph, points 2 and 3.
//!
//! A recovery that ended after a `DeviceList` of its own may have reached a node left a profile
//! with the unconfirmed mark (`profile::own_records::listing`). The next start runs
//! [`RecoveryCandidate::finish`], or the user gives the device up with
//! [`RecoveryCandidate::give_up`]. Both sign a `DeviceList`, so both take the result of the gate
//! and refuse without it, before they open anything. Both fetch and verify the served list, join it
//! to the kept list and decide in the order of the ADR (`decide`); every list they sign is the join
//! signed again above `max(kept, fetched)`, through the shared
//! [`publish_own_device_list`](crate::own_list::publish_own_device_list), with the `STALE` rounds
//! of LV15, and every `STALE` round decides again on the new join. A profile is removed only after
//! a verified served list shows its key revoked, or when it never kept a list (nothing ever left
//! the device).

use std::path::Path;

use pigeon_crypto::{clock::Clock, error::RecordError};

use self::rounds::{Unfinished, ensure_leftover_unlisted};
use super::{
    TypedSeedProof,
    activate::Recovered,
    candidate::RecoveryCandidate,
    discard::discard_new_profile,
    error::RecoveryError,
    gate::GateResult,
    publication::{KeysRequest, publish_device_keys, to_publish},
};
use crate::{
    directory::DirectoryClient,
    error::{RecordCause, SdkError},
    identity::DeviceIdentity,
    port::DirectoryConnector,
    profile::Profile,
};

mod rounds;
mod stuck;

pub use self::stuck::StuckExit;

// The recovery that meets `CONFLICT` settles with the same rounds.
pub(super) use self::rounds::{Intent, Settled, settle};

/// Why a profile of a recovery was removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "how a recovery was removed (nothing sent, key revoked): the two causes a caller words differently"
)]
pub enum Removal {
    /// The profile never kept a `DeviceList`: nothing of it ever left the
    /// device (the leftover of a stop between the creation of the profile and
    /// its first keep). Recover again.
    NothingWasSent,
    /// A verified list that a node serves shows the key of the profile revoked
    /// (ADR 0011 section 2.6, merge list, point 1: a revoked key is never valid again).
    /// Recover again, on the same path, with a fresh key and the lowest free
    /// id.
    KeyRevoked,
}

/// What [`RecoveryCandidate::finish`] ended with. No `Debug`, `Clone` or
/// `Serialize`.
#[expect(
    clippy::exhaustive_enums,
    reason = "a recovery finishes recovered or removed: the two ends of the command, which a caller must each handle"
)]
pub enum Finish {
    /// The node shows the device listed, the mark is cleared and the bundle and
    /// the one-time prekeys are published: the recovery is complete.
    Recovered(Box<Recovered>),
    /// The device could not keep its key and the profile was removed.
    Removed(Removal),
}

impl RecoveryCandidate {
    /// Finishes a recovery whose listing is unconfirmed, behind the gate
    /// (ADR 0025 2.8.4, point 2). `gate` is the result of the password check
    /// or the presence confirmation; without it nothing is opened, signed or
    /// sent ([`RecoveryError::GateRefused`]).
    ///
    /// It opens the profile at `database_path` (the only call that opens it
    /// besides [`resume`](Self::resume) and [`give_up`](Self::give_up)), fetches
    /// and verifies the list a node serves (a node that serves none, or a list
    /// that does not verify, fails the operation and keeps the profile), joins
    /// it to the kept list and decides, in this order:
    ///
    /// 1. the served list revokes the key: the profile is removed;
    /// 2. only the kept list revokes it: the join is signed above
    ///    `max(kept, fetched)` and published, and the profile is removed once a
    ///    verified served list shows the key revoked;
    /// 3. another key that is not revoked carries its id: the join is signed
    ///    with the key revoked, published, and the profile removed as in 2;
    /// 4. the served list lists the key alone under its id: the mark is
    ///    cleared (the kept version is not lowered) and the bundle and the
    ///    `one_time_prekeys` one-time prekeys are published (the signed bytes of
    ///    an earlier attempt, when the profile kept them, are sent again and the
    ///    number is ignored);
    /// 5. otherwise the join, which lists the key again, is signed above
    ///    `max(kept, fetched)` and published, and the listing is confirmed on
    ///    the list the node then serves.
    ///
    /// Every round after `STALE` decides again on the new join. A profile that
    /// never kept a list is removed ([`Removal::NothingWasSent`]).
    ///
    /// A profile that has not made its bundle and batch yet checks, before any
    /// round signs or sends a list, that `one_time_prekeys` fit under the cap
    /// of a batch (spec section 4.5): a batch above it is refused with nothing
    /// sent, and the profile and the mark are kept.
    ///
    /// # Errors
    /// [`RecoveryError::GateRefused`]; [`RecoveryError::ListingAlreadyConfirmed`]
    /// when the profile is not unconfirmed; [`RecoveryError::Profile`] for the
    /// profile; [`RecoveryError::DeviceListMissing`] when the node serves no
    /// list; [`RecoveryError::DeviceList`] for a served list that does not
    /// verify; [`RecoveryError::DeviceListConflict`],
    /// [`RecoveryError::VersionFloorNotReached`] and
    /// [`RecoveryError::StaleNotConfirmed`] as in
    /// [`activate`](Self::activate); [`RecoveryError::Sdk`] for the transport
    /// and the bundle; [`RecoveryError::Sdk`] with the store error
    /// `HeldPrekeysOverCap` for a batch above the cap. **Every error keeps the
    /// profile and the mark**; the next start runs the operation again, nothing
    /// retries in the background.
    pub async fn finish<C: DirectoryConnector>(
        self,
        connector: &C,
        database_path: &Path,
        password: &[u8],
        gate: GateResult,
        one_time_prekeys: usize,
        clock: &dyn Clock,
    ) -> Result<Finish, RecoveryError> {
        gate.require()?;
        let proof = TypedSeedProof(self.account_id);
        let Some((profile, unfinished, mut directory)) = self
            .open_for_settling(connector, database_path, password)
            .await?
        else {
            return Ok(Finish::Removed(Removal::NothingWasSent));
        };
        // Before `settle` signs a list: a batch that cannot be published is
        // refused while nothing has left the device. A resend ignores the count.
        let what = to_publish(&profile, one_time_prekeys)?;
        let settled = settle(
            &mut directory,
            &unfinished.context(&profile)?,
            proof,
            Intent::Finish,
        )
        .await?;
        match settled {
            Settled::KeyRevoked => {
                discard_new_profile(profile);
                Ok(Finish::Removed(Removal::KeyRevoked))
            }
            Settled::Confirmed { list_version } => {
                let published = publish_device_keys(
                    &mut directory,
                    &profile,
                    what,
                    &KeysRequest {
                        account: &unfinished.account,
                        keys: unfinished.identity_doc.keys(),
                        node_address: &unfinished.node_address,
                        clock,
                    },
                )
                .await?;
                Ok(Finish::Recovered(Box::new(Recovered {
                    identity: DeviceIdentity::from_parts(unfinished.account, profile)?,
                    published,
                    device_list_version: list_version,
                })))
            }
        }
    }

    /// Gives up a recovery whose listing is unconfirmed, behind the gate (ADR
    /// 0025 2.8.4, point 3). The profile is removed in no other way than
    /// through a list that revokes its key: the join is signed with the key
    /// revoked above `max(kept, fetched)`, published with the `STALE` rounds,
    /// and the profile is removed only after a verified served list shows the
    /// key revoked. A failure keeps the profile, and the next start is
    /// [`finish`](Self::finish) (case 2).
    ///
    /// # Errors
    /// As [`finish`](Self::finish), without the bundle.
    pub async fn give_up<C: DirectoryConnector>(
        self,
        connector: &C,
        database_path: &Path,
        password: &[u8],
        gate: GateResult,
    ) -> Result<Removal, RecoveryError> {
        gate.require()?;
        let proof = TypedSeedProof(self.account_id);
        let Some((profile, unfinished, mut directory)) = self
            .open_for_settling(connector, database_path, password)
            .await?
        else {
            return Ok(Removal::NothingWasSent);
        };
        match settle(
            &mut directory,
            &unfinished.context(&profile)?,
            proof,
            Intent::GiveUp,
        )
        .await?
        {
            Settled::KeyRevoked => {
                discard_new_profile(profile);
                Ok(Removal::KeyRevoked)
            }
            // `decide` never confirms when giving up; if it did, the profile
            // stays and the caller is told the state is not one it can act on.
            Settled::Confirmed { .. } => {
                Err(SdkError::OwnRecordInvalid(RecordCause(RecordError::InvalidJoinState)).into())
            }
        }
    }

    /// Opens the profile of an unfinished recovery and a connection to the
    /// node. `None` when the profile never kept a list and was removed: nothing
    /// of it ever left the device.
    ///
    /// That removal needs two facts. The profile carries the record that a
    /// recovery made it (`Profile::made_by_recovery`): the profile of a linked
    /// new device or of a first device also keeps no records of its own for a
    /// while, and its key may be listed already. And a list the node serves
    /// does not list the key. Either fact missing keeps the profile.
    async fn open_for_settling<C: DirectoryConnector>(
        self,
        connector: &C,
        database_path: &Path,
        password: &[u8],
    ) -> Result<Option<Opened<C::Node>>, RecoveryError> {
        let profile = Profile::open_unconfirmed_with_seed(
            database_path,
            password,
            &self.seed,
            &self.environment,
        )?;
        self.settle_opened(profile, connector, Settling::Unconfirmed)
            .await
    }

    /// The rest of [`open_for_settling`](Self::open_for_settling), for the
    /// profile it opened, or that the exit of a stuck publication opened
    /// (`stuck`): the refusals of `mode`, the candidate made ready to settle,
    /// the connection and, for an unconfirmed profile that kept no list, its
    /// removal.
    async fn settle_opened<C: DirectoryConnector>(
        self,
        profile: Profile,
        connector: &C,
        mode: Settling,
    ) -> Result<Option<Opened<C::Node>>, RecoveryError> {
        let kept_a_list = profile.has_kept_records()?;
        if mode == Settling::Unconfirmed {
            if !kept_a_list && !profile.made_by_recovery()? {
                return Err(RecoveryError::NotARecoveryLeftover);
            }
            if kept_a_list && !profile.listing_unconfirmed()? {
                return Err(RecoveryError::ListingAlreadyConfirmed);
            }
        }
        let unfinished = Unfinished::of(self, &profile);
        let mut directory = unfinished.connect(connector).await?;
        // A stuck profile keeps no list when it is a linked device's, and its
        // key is listed: it is never the leftover of a recovery that sent
        // nothing, whatever it kept.
        if kept_a_list || mode == Settling::Stuck {
            return Ok(Some((profile, unfinished, directory)));
        }
        ensure_leftover_unlisted(&mut directory, &unfinished.context(&profile)?).await?;
        discard_new_profile(profile);
        Ok(None)
    }
}

/// What a profile is opened for when it is settled.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Settling {
    /// The finishing or the giving up of an unconfirmed recovery (ADR 0025
    /// 2.8.4): the profile must be a recovery's leftover, and unconfirmed when
    /// it kept a list.
    Unconfirmed,
    /// The exit of a publication stuck beyond the window (`stuck`): the profile
    /// is a recovery's or a linked device's, its listing is confirmed or its
    /// key is listed, and it is never removed as one that sent nothing.
    Stuck,
}

/// An unfinished recovery ready to be settled: its profile, what the rounds
/// need of the candidate, and the connection to the node.
type Opened<N> = (Profile, Unfinished, DirectoryClient<N>);
