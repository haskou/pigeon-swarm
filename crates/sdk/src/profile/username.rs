// SPDX-License-Identifier: AGPL-3.0-only
//! The username a profile publishes in one network (spec 3.6.4 and 3.6.5): the
//! verdicts are `pigeon_core::handle_publication` (pure), this module runs them
//! over the clock and the store and sends each step.
//!
//! One call, [`Profile::publish_username`], is the whole path: the interrupted
//! step of an earlier call is sent first (its signed bytes are kept, so a retry
//! never signs a version twice); then [`plan`] decides from the last name the
//! store holds, the clock and the reserved names; then each step is signed with
//! the next version of the network, **kept before anything is sent**, and sent
//! under every key of the step, the store noting each answer.
//!
//! A step goes only after the one before it is held: in a rename the withdrawals
//! of the old name come first, and the new entry is sent only once every
//! withdrawal is `Stored` or `AlreadyHeld`, so an old entry is never live next to
//! the new name. A request that fails leaves the signed step kept and the next
//! call sends the same bytes. A refused new entry ends the rename as
//! [`UsernameError::RenameIncomplete`] and gives the rename time back; a lost
//! answer does not.
//!
//! [`Profile::renew_username_if_due`] is the same path for the expiry of spec 3.6.5: the
//! interrupted step first, then, when the oldest entry a node holds is `renew_after_days`
//! old, one entry under every key the name holds, signed and kept like any step.
//!
//! The node is reached through [`UsernameNode`]. Nothing here checks a signature of
//! another account except what [`verify_served`] reads back.

mod config;
mod outcome;
mod read;
mod renewal;
mod served;
mod steps;

use std::future::Future;

use pigeon_core::account::Account;
use pigeon_core::error::CoreError;
use pigeon_core::handle_publication::{
    HandleStep, IndexKeys, Plan, Published, RENAME_INTERVAL_SECONDS, plan,
};
use pigeon_crypto::clock::MaybeSend;
use pigeon_crypto::handle::index_key::{HandleIndexKey, IndexKind};
use pigeon_proto::directory::HandlePublishOutcome;
use pigeon_proto::directory::handle_limits::{HANDLE_INDEX_KEY_BYTES, MAX_ACCOUNTS_PER_NAME_KEY};
use pigeon_proto::handle_entry::HandleKind;
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, NetworkId};
use pigeon_store::error::StoreError;
use pigeon_store::own_handles::{self, OwnHandle};

pub use self::config::{UsernameConfig, UsernameConfigError};
pub use self::outcome::{KeyOutcome, UsernameError, UsernameOutcome};
use self::outcome::{held_keys, refused_of};
use self::read::read_name_key;
pub use self::read::{AccountHandle, HandleLookup, HandlesPage, LookedUp, WithdrawnHandle};
pub use self::served::verify_served;
use self::steps::UsableTimes;
use super::{Profile, wall_clock::unix_seconds};
use crate::error::TransportError;

/// The way to a node's handle store.
pub trait UsernameNode: Send {
    /// Publishes the signed `record` under `index_key` of `kind` in `network`;
    /// returns what the node did with it.
    fn publish_handle(
        &mut self,
        kind: IndexKind,
        network: &NetworkId,
        index_key: [u8; HANDLE_INDEX_KEY_BYTES],
        record: &[u8],
    ) -> impl Future<Output = Result<HandlePublishOutcome, TransportError>> + MaybeSend;

    /// The records under a full-handle key: at most one page.
    fn lookup_handle(
        &mut self,
        network: &NetworkId,
        index_key: [u8; HANDLE_INDEX_KEY_BYTES],
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + MaybeSend;

    /// One page of the records under a name key, after the account `after`.
    fn search_handles(
        &mut self,
        network: &NetworkId,
        name_key: [u8; HANDLE_INDEX_KEY_BYTES],
        after: Option<[u8; ACCOUNT_ID_BYTES]>,
    ) -> impl Future<Output = Result<HandlesPage, TransportError>> + MaybeSend;
}

impl Profile {
    /// Makes the network hold `wanted`: signs and sends the steps from what the
    /// store says this device last published to there (see the module
    /// documentation). `account` is the account of this device; `config` the
    /// reserved names of the client.
    ///
    /// # Errors
    /// [`UsernameError`]. A step whose request failed stays kept as signed and a
    /// new call sends it again before anything else.
    pub async fn publish_username<N: UsernameNode>(
        &self,
        account: &Account,
        network: &NetworkId,
        wanted: &Published,
        config: &UsernameConfig,
        node: &mut N,
    ) -> Result<UsernameOutcome, UsernameError> {
        let now = unix_seconds(&*self.wall_clock).map_err(UsernameError::Clock)?;
        let (mut own, mut results) = self.resume_interrupted(account, network, node).await?;
        let rules = config.rules();
        let usable = UsableTimes::of(own.as_ref(), now, &rules);
        let steps = match plan(
            own.as_ref().and_then(OwnHandle::current),
            usable.name_published_at,
            wanted,
            config.reserved(),
            now,
        )? {
            Plan::Unchanged if results.is_empty() => return Ok(UsernameOutcome::Unchanged),
            Plan::Unchanged => return Ok(UsernameOutcome::Published { results }),
            Plan::Steps(steps) => steps,
        };
        let renamed_to = renamed_to(own.as_ref(), &steps);
        if let Some(step) = renamed_to.and_then(|at| steps.get(at)) {
            self.check_room(account, network, step, config, node)
                .await?;
        }
        for (at, step) in steps.iter().enumerate() {
            let kept = self.keep_step(account, network, own.as_ref(), step, now, &rules)?;
            let sent = self.send_pending(account, network, kept, node).await?;
            own = Some(sent.own);
            ensure_held(&sent.results, renamed_to == Some(at))?;
            results.extend(sent.results);
        }
        Ok(UsernameOutcome::Published { results })
    }

    /// Sends the step an earlier call left kept, with its signed bytes, before anything else is
    /// planned. Returns the record as it stands and the answers of that send.
    ///
    /// # Errors
    /// [`UsernameError`] when the store fails, a request fails or a key refuses the step.
    async fn resume_interrupted<N: UsernameNode>(
        &self,
        account: &Account,
        network: &NetworkId,
        node: &mut N,
    ) -> Result<(Option<OwnHandle>, Vec<KeyOutcome>), UsernameError> {
        let mut own = own_handles::load(&self.database, network)?;
        let mut results = Vec::new();
        if own.as_ref().is_some_and(|held| held.pending().is_some())
            && let Some(interrupted) = own.take()
        {
            let ends_a_rename = steps::is_rename_entry(&interrupted);
            let sent = self
                .send_pending(account, network, interrupted, node)
                .await?;
            own = Some(sent.own);
            ensure_held(&sent.results, ends_a_rename)?;
            results.extend(sent.results);
        }
        Ok((own, results))
    }

    /// Before the first withdrawal of a rename: reads the new name key and stops
    /// when it is full (by the capacity the node reports, at most
    /// `MAX_ACCOUNTS_PER_NAME_KEY` accounts besides this one), so the old name
    /// is not given up for nothing. Two publishers can still race, which ends
    /// as `RenameIncomplete`.
    async fn check_room<N: UsernameNode>(
        &self,
        account: &Account,
        network: &NetworkId,
        entry: &HandleStep,
        config: &UsernameConfig,
        node: &mut N,
    ) -> Result<(), UsernameError> {
        if !entry.keys.name {
            return Ok(());
        }
        let key = *HandleIndexKey::name(&entry.name).as_bytes();
        let read = read_name_key(node, network, key).await?;
        let served = read.records;
        let own_id = account.account_id().map_err(CoreError::from)?;
        let own_held = verify_served(
            &served,
            network,
            IndexKind::Name,
            key,
            config,
            unix_seconds(&*self.wall_clock).map_err(UsernameError::Clock)?,
        )
        .iter()
        .any(|record| *record.account_id() == own_id);
        let others = served.len() - usize::from(own_held);
        // The node says how many accounts it holds under the key; its own setting
        // can be below the protocol maximum, and a rename must stop before it
        // withdraws the old name when the node would refuse the new one.
        let capacity = usize::try_from(read.key_capacity)
            .unwrap_or(MAX_ACCOUNTS_PER_NAME_KEY)
            .min(MAX_ACCOUNTS_PER_NAME_KEY);
        if others >= capacity {
            return Err(UsernameError::NodeRefused {
                held: IndexKeys::NONE,
                refused: vec![KeyOutcome {
                    kind: IndexKind::Name,
                    outcome: HandlePublishOutcome::KeyFull,
                }],
            });
        }
        Ok(())
    }
}

/// The index of the step that puts the new name of a rename, when the steps are
/// one: an entry under a name other than the last one the account used.
fn renamed_to(own: Option<&OwnHandle>, steps: &[HandleStep]) -> Option<usize> {
    let last = own.and_then(OwnHandle::current)?;
    steps
        .iter()
        .position(|step| step.kind == HandleKind::Entry && step.name != last.name)
}

/// Stops at an answer that is no hold: the step ended as a rename, or as a plain
/// refusal.
fn ensure_held(results: &[KeyOutcome], is_rename_entry: bool) -> Result<(), UsernameError> {
    let refused = refused_of(results);
    if refused.is_empty() {
        return Ok(());
    }
    let held = held_keys(results);
    Err(if is_rename_entry {
        UsernameError::RenameIncomplete { held, refused }
    } else {
        UsernameError::NodeRefused { held, refused }
    })
}

impl Profile {
    /// What this device last published in `network` (the name, its state, the time of the entry
    /// that introduced it and a step still to send), or `None` before the first publication.
    /// Reads the store only; no node is asked.
    ///
    /// # Errors
    /// [`StoreError`] when the store cannot be read or holds a damaged record.
    pub fn own_username(&self, network: &NetworkId) -> Result<Option<OwnHandle>, StoreError> {
        own_handles::load(&self.database, network)
    }

    /// The time, in Unix seconds, from which a rename of the name of `own` is allowed: the
    /// `published_at` of the entry that introduced the name plus 24 hours, read the way
    /// [`Profile::publish_username`] reads it, so a stored time later than the clock plus the
    /// skew of `config` counts as 0 and the rename is open at once. `None` when no entry of the
    /// name was confirmed.
    ///
    /// # Errors
    /// [`UsernameError::Clock`] when the clock is before 1970.
    pub(crate) fn rename_available_at(
        &self,
        own: &OwnHandle,
        config: &UsernameConfig,
    ) -> Result<Option<u64>, UsernameError> {
        let now = unix_seconds(&*self.wall_clock).map_err(UsernameError::Clock)?;
        let usable = UsableTimes::of(Some(own), now, &config.rules());
        Ok(usable
            .name_published_at
            .map(|at| at.saturating_add(RENAME_INTERVAL_SECONDS)))
    }
}

#[cfg(test)]
mod tests;
