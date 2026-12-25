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
//! refused new entry ends the rename as [`UsernameError::RenameIncomplete`]: a
//! refusal under every key leaves no time, and a lost answer starts the 24 hours.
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
use pigeon_core::handle_publication::{HandleStep, IndexKeys, Plan, Published, next_rename, plan};
use pigeon_crypto::clock::MaybeSend;
use pigeon_crypto::handle::index_key::{HandleIndexKey, IndexKind};
use pigeon_crypto::identity_records::handle_entry::HandleEntryRules;
use pigeon_proto::directory::HandlePublishOutcome;
use pigeon_proto::directory::handle_limits::{HANDLE_INDEX_KEY_BYTES, MAX_ACCOUNTS_PER_NAME_KEY};
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, NetworkId};
use pigeon_store::error::StoreError;
use pigeon_store::own_handles::{self, OwnHandle, StepRole};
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
///
/// The connection names the network, not the request (ADR 0038 section 2.1), and no client opens
/// a private network yet: every call reaches the public store. For another `network` a read returns
/// the records of the public network under that key, none of them signed for `network`: the caller
/// must check each one ([`verify_served`]). A publish is refused.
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
        let new_name = own
            .as_ref()
            .and_then(OwnHandle::current)
            .and_then(|last| steps.iter().find(|step| step.introduces_name(Some(last))));
        if let Some(entry) = new_name {
            self.check_room(account, network, entry, config, node)
                .await?;
        }
        for step in &steps {
            let kept = self.keep_step(account, network, own.as_ref(), step, now, &rules)?;
            let sent = self.send_pending(account, network, kept, node).await?;
            ensure_held(&sent)?;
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
        ensure_held(&sent)?;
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

/// Stops at an answer that is no hold: the entry of a rename ends it half way, and
/// every other step is a plain refusal of its name (the current one from the moment
/// it is kept). The keys a rename names come from the own record, so one that an
/// earlier call stored is among them.
#[deny(clippy::wildcard_enum_match_arm)]
fn ensure_held(sent: &Sent) -> Result<(), UsernameError> {
    let refused = refused_of(&sent.results);
    if refused.is_empty() {
        return Ok(());
    }
    let current = sent.own.current().ok_or_else(malformed)?;
    Err(match sent.role {
        StepRole::Rename => UsernameError::RenameIncomplete {
            held: current.held(),
            refused,
        },
        StepRole::Plain | StepRole::Renewal | StepRole::FirstName => UsernameError::NodeRefused {
            name: current.name().clone(),
            held: held_keys(&sent.results),
            refused,
        },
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
    /// skew of `config` counts as 0 and the rename is open at once. `None` when no time of the
    /// name is kept: every key refused the entry that introduced it. An entry whose answer was
    /// lost has a time.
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
        Ok(next_rename(usable.name_published_at))
    }
}

#[cfg(test)]
mod tests;
