// SPDX-License-Identifier: AGPL-3.0-only
//! The username a profile publishes in one network (spec 3.6.4 and 3.6.5): the
//! verdicts are `pigeon_core::handle_publication` (pure), this module runs them
//! over the clock and the store and sends each step.
//!
//! One call, [`Profile::publish_username`], is the whole path: what the person
//! takes back is signed and kept as a withdrawal, in the place of a kept entry;
//! the kept step is sent (as signed, so a retry never signs a version twice);
//! then [`plan`] decides, and each step is signed with the next version of the
//! network, one record for each of its keys, **kept before anything is sent**,
//! and each key is sent its own record.
//!
//! A step goes only after the one before it: the new entry of a rename is sent
//! once every withdrawal of the old name is settled (module `withdrawal`). A
//! refused new entry ends the rename as [`UsernameError::RenameIncomplete`] and
//! gives the rename time back; a lost answer does not.
//! [`Profile::renew_username_if_due`] is the same path for the expiry of spec
//! 3.6.5. The node is reached through [`UsernameNode`].

mod config;
mod outcome;
mod read;
mod renewal;
mod served;
mod steps;
mod withdrawal;

use std::future::Future;

use pigeon_core::account::Account;
use pigeon_core::error::CoreError;
use pigeon_core::handle_publication::{
    HandleStep, HeldName, IndexKeys, Plan, Published, RENAME_INTERVAL_SECONDS, plan,
};
use pigeon_crypto::clock::MaybeSend;
use pigeon_crypto::handle::index_key::{HandleIndexKey, IndexKind};
use pigeon_crypto::identity_records::handle_entry::HandleEntryRules;
use pigeon_proto::directory::HandlePublishOutcome;
use pigeon_proto::directory::handle_limits::{HANDLE_INDEX_KEY_BYTES, MAX_ACCOUNTS_PER_NAME_KEY};
use pigeon_proto::handle_entry::HandleKind;
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, NetworkId};
use pigeon_store::error::StoreError;
use pigeon_store::own_handles::{self, OwnHandle};
use pigeon_store::own_records::malformed;

pub use self::config::{UsernameConfig, UsernameConfigError};
pub use self::outcome::{KeyOutcome, UsernameError, UsernameOutcome};
use self::outcome::{held_keys, refused_of};
use self::read::read_name_key;
pub use self::read::{AccountHandle, HandleLookup, HandlesPage, LookedUp, WithdrawnHandle};
pub use self::served::verify_served;
use self::steps::{Sent, UsableTimes};
use super::{Profile, wall_clock::unix_seconds};
use crate::error::TransportError;
use crate::port::SendPermit;

/// The way to a node's handle store.
pub trait UsernameNode: Send {
    /// Publishes the signed `record` under `index_key` of `kind` in `network`;
    /// returns what the node did with it. `permit` is the witness that this
    /// device was not removed, asked for this one record.
    fn publish_handle(
        &mut self,
        kind: IndexKind,
        network: &NetworkId,
        index_key: [u8; HANDLE_INDEX_KEY_BYTES],
        record: &[u8],
        permit: SendPermit<'_>,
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
    /// Makes the network hold `wanted`: signs and sends the steps that lead there
    /// from what the store says a node may hold (see the module documentation).
    /// `account` is the account of this device; `config` holds the reserved
    /// names of the client.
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
        self.keep_withdrawal(account, network, wanted, config)?;
        let now = unix_seconds(&*self.wall_clock).map_err(UsernameError::Clock)?;
        let rules = config.rules();
        let resumed = self
            .resume_interrupted(account, network, now, &rules, node)
            .await?;
        let mut own = resumed.own;
        let usable = UsableTimes::of(own.as_ref(), now, &rules);
        let steps = match plan(
            own.as_ref().and_then(OwnHandle::current),
            usable.name_published_at,
            wanted,
            config.reserved(),
            now,
        )? {
            Plan::Unchanged => return Ok(UsernameOutcome::of_resumed(resumed.results)),
            Plan::Steps(steps) => steps,
        };
        let mut results = resumed.results.unwrap_or_default();
        let renamed_to = renamed_to(own.as_ref(), &steps);
        if let Some(step) = renamed_to.and_then(|at| steps.get(at)) {
            self.check_room(account, network, step, config, node)
                .await?;
        }
        for (at, step) in steps.iter().enumerate() {
            let kept = self.keep_step(account, network, own.as_ref(), step, now, &rules)?;
            let sent = self.send_pending(account, network, kept, node).await?;
            ensure_held(&sent, renamed_to == Some(at))?;
            own = Some(sent.own);
            results.extend(sent.results);
        }
        Ok(UsernameOutcome::Published { results })
    }

    /// Sends the step that is kept, with its signed bytes, before anything else is planned, and
    /// one new withdrawal in its place when a kept one can no longer pass
    /// ([`Profile::renewed_withdrawal`]).
    ///
    /// # Errors
    /// [`UsernameError`] when the store fails, a request fails or a key refuses the step.
    async fn resume_interrupted<N: UsernameNode>(
        &self,
        account: &Account,
        network: &NetworkId,
        now: u64,
        rules: &HandleEntryRules,
        node: &mut N,
    ) -> Result<Resumed, UsernameError> {
        let own = own_handles::load(&self.database, network)?;
        let Some(interrupted) = own.clone().filter(|held| held.pending().is_some()) else {
            return Ok(Resumed { own, results: None });
        };
        let ends_a_rename = steps::is_rename_entry(&interrupted);
        let mut sent = self
            .send_pending(account, network, interrupted, node)
            .await?;
        if let Some(kept) = self.renewed_withdrawal(account, network, &sent, now, rules)? {
            // The answer to the old record says nothing of the new one.
            sent.results.pop();
            let again = self.send_pending(account, network, kept, node).await?;
            sent.own = again.own;
            sent.results.extend(again.results);
        }
        ensure_held(&sent, ends_a_rename)?;
        Ok(Resumed {
            own: Some(sent.own),
            results: Some(sent.results),
        })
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
                name: entry.name.clone(),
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

/// What [`Profile::publish_username`] and [`Profile::renew_username_if_due`] go on from.
struct Resumed {
    /// The own record as it stands.
    own: Option<OwnHandle>,
    /// The answers to the step that was kept, `None` when there was none.
    results: Option<Vec<KeyOutcome>>,
}

/// The index of the step that puts the new name of a rename, when the steps are
/// one: an entry under a name other than the last one the account used.
fn renamed_to(own: Option<&OwnHandle>, steps: &[HandleStep]) -> Option<usize> {
    let last: &HeldName = own.and_then(OwnHandle::current)?;
    steps
        .iter()
        .position(|step| step.kind == HandleKind::Entry && step.name != *last.name())
}

/// Stops at an answer that is no hold: the step ended as a rename, or as a plain
/// refusal of the name of the step (the current one from the moment it is kept).
fn ensure_held(sent: &Sent, is_rename_entry: bool) -> Result<(), UsernameError> {
    let refused = refused_of(&sent.results);
    if refused.is_empty() {
        return Ok(());
    }
    let held = held_keys(&sent.results);
    let name = sent.own.current().map(HeldName::name).cloned();
    Err(if is_rename_entry {
        UsernameError::RenameIncomplete { held, refused }
    } else {
        UsernameError::NodeRefused {
            name: name.ok_or_else(malformed)?,
            held,
            refused,
        }
    })
}

impl Profile {
    /// What this device last published in `network` (the name, the choice of the person, the
    /// keys a node may hold, the time of the entry that introduced it and a step still to
    /// send), or `None` before the first publication.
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
