// SPDX-License-Identifier: AGPL-3.0-only
//! How a name is taken back (ADR 0030 section 3). A withdrawal is signed and kept before a node is
//! dialled, in the place of a kept entry, and it stays kept until it is settled: the node holds
//! it, or serves no entry of the account under the key. No answer makes the name wanted again.
//! `Stale` over a served entry of the same or a higher version ends it: another device signed that
//! entry, and signing over it by itself would climb over what a person published on purpose.

use pigeon_core::account::Account;
use pigeon_core::error::CoreError;
use pigeon_core::handle_publication::{
    HandleStep, HeldName, Published, plan_withdrawal, refuse_reserved,
};
use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_crypto::identity_records::handle_entry::HandleEntryRules;
use pigeon_proto::directory::handle_limits::HANDLE_INDEX_KEY_BYTES;
use pigeon_proto::directory::{HandlePublishOutcome, HandleRefusedStep};
use pigeon_proto::handle_entry::{HANDLE_ENTRY_LIFETIME_SECONDS, HandleKind};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::own_handles::{self, OwnHandle};

use super::read::read_name_key;
use super::served::{ServedEntry, served_entry_of};
use super::steps::{Sent, UsableTimes};
use super::{UsernameConfig, UsernameError, UsernameNode};
use crate::profile::{Profile, wall_clock::unix_seconds};

impl Profile {
    /// Signs and keeps the withdrawal of what `wanted` takes back of the name a node may hold
    /// ([`plan_withdrawal`]), and sends nothing. It replaces a kept entry, so an entry that waited
    /// is not sent after the person said no. A kept withdrawal that covers it stays as signed.
    /// A caller runs it before it dials a node; [`Profile::publish_username`] runs it too.
    ///
    /// # Errors
    /// [`UsernameError::Refused`] for a reserved name, with nothing signed; the errors of the
    /// clock, the store and the signature.
    pub(crate) fn keep_withdrawal(
        &self,
        account: &Account,
        network: &NetworkId,
        wanted: &Published,
        config: &UsernameConfig,
    ) -> Result<(), UsernameError> {
        let own = own_handles::load(&self.database, network)?;
        let current = own.as_ref().and_then(OwnHandle::current);
        let Some(step) = plan_withdrawal(current, wanted) else {
            return Ok(());
        };
        let covered = own
            .as_ref()
            .and_then(OwnHandle::pending)
            .filter(|kept| kept.kind() == HandleKind::Withdrawal)
            .is_some_and(|kept| step.keys.without(kept.unsent()).is_empty());
        if covered {
            return Ok(());
        }
        refuse_reserved(wanted, config.reserved())?;
        let now = unix_seconds(&*self.wall_clock).map_err(UsernameError::Clock)?;
        self.keep_step(account, network, own.as_ref(), &step, now, &config.rules())?;
        Ok(())
    }

    /// The new withdrawal that takes the place of a kept one after `sent`, signed and kept, when
    /// a node still serves the entry and the old one can no longer pass: its time was refused and
    /// is over by the clock `now` of this device, or it is dated before the served entry and the
    /// new one is not. `None` in every other case, so no version is spent while the kept bytes
    /// can still pass, and a node with a wrong clock makes no new record.
    pub(super) fn renewed_withdrawal(
        &self,
        account: &Account,
        network: &NetworkId,
        sent: &Sent,
        now: u64,
        rules: &HandleEntryRules,
    ) -> Result<Option<OwnHandle>, UsernameError> {
        let own = &sent.own;
        let (Some(kept), Some(served_at), Some(name), Some(last)) = (
            own.pending(),
            sent.served_at,
            own.current().map(HeldName::name),
            sent.results.last(),
        ) else {
            return Ok(None);
        };
        let published_at = kept.published_at();
        let time_refused = last.outcome == HandlePublishOutcome::Refused(HandleRefusedStep::Time)
            && time_is_over(published_at, now, rules);
        let dated_too_early = matches!(last.outcome, HandlePublishOutcome::Stale { .. })
            && published_at < served_at
            && served_at <= UsableTimes::of(Some(own), now, rules).next(now);
        if !time_refused && !dated_too_early {
            return Ok(None);
        }
        let step = HandleStep {
            kind: HandleKind::Withdrawal,
            name: name.clone(),
            keys: kept.unsent(),
        };
        self.keep_step(account, network, Some(own), &step, now, rules)
            .map(Some)
    }
}

/// Whether no node with a right clock takes a record signed at `published_at` any more, when the
/// time is `now`: it is later than `now` plus the skew, or older than the lifetime of a record.
const fn time_is_over(published_at: u64, now: u64, rules: &HandleEntryRules) -> bool {
    let ahead = rules.usable_published_at(published_at, now) != published_at;
    ahead || published_at.saturating_add(HANDLE_ENTRY_LIFETIME_SECONDS) < now
}

/// The entry of the account that the node serves under `key`: an answer alone does not say what a
/// node that did not take a record still holds there.
///
/// # Errors
/// [`UsernameError::Transport`] when the read does not complete.
pub(super) async fn read_own_entry<N: UsernameNode>(
    account: &Account,
    network: &NetworkId,
    kind: IndexKind,
    key: [u8; HANDLE_INDEX_KEY_BYTES],
    node: &mut N,
) -> Result<Option<ServedEntry>, UsernameError> {
    let served = match kind {
        IndexKind::FullHandle => node.lookup_handle(network, key).await?,
        IndexKind::Name => read_name_key(node, network, key).await?.records,
    };
    let account_id = account.account_id().map_err(CoreError::from)?;
    Ok(served_entry_of(&served, kind, account_id.as_bytes()))
}
