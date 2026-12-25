// SPDX-License-Identifier: AGPL-3.0-only
//! The two halves of sending a step: sign it and keep it before anything leaves
//! the device, then send each key and fold the node's answer into what the store
//! says a node may hold. The answer alone does not say it for a withdrawal, nor for
//! an entry answered `Stale`: the key is then read ([`Answer::of_read`]).

use pigeon_core::account::Account;
use pigeon_core::error::CoreError;
use pigeon_core::handle_publication::{
    HandleStep, HeldName, IndexKeys, held_entries_from, sign_step,
};
use pigeon_crypto::handle::index_key::{HandleIndexKey, IndexKind};
use pigeon_crypto::handle::name::HandleName;
use pigeon_crypto::identity_records::handle_entry::HandleEntryRules;
use pigeon_proto::directory::HandlePublishOutcome;
use pigeon_proto::directory::handle_limits::HANDLE_INDEX_KEY_BYTES;
use pigeon_proto::handle_entry::HandleKind;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::own_handles::{self, OwnHandle, PendingStep, StepRole};
use pigeon_store::own_records::malformed;

use super::served::ServedEntry;
use super::withdrawal::read_own_entry;
use super::{KeyOutcome, UsernameError, UsernameNode};
use crate::profile::Profile;

/// The times of the own record that the next step may follow (spec 3.6.4, bound of
/// `published_at`): each is what the store holds, or 0 when it is later than the clock plus the
/// skew. The name time and the oldest entry time stay `Some` when the store has one, so a
/// rename entry still reads as one and held entries still read as held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct UsableTimes {
    /// The `published_at` of the last record a node held.
    pub(super) floor: u64,
    /// The `published_at` of the entry that introduced the current name.
    pub(super) name_published_at: Option<u64>,
    /// The oldest `published_at` among the entries a node holds.
    pub(super) entries_from: Option<u64>,
    /// The `published_at` of the step that is still kept: a node may hold it, its answer lost.
    kept: u64,
}

impl UsableTimes {
    /// The usable times of `own` at `now`, by the skew of `rules`.
    pub(super) fn of(own: Option<&OwnHandle>, now: u64, rules: &HandleEntryRules) -> Self {
        Self {
            floor: own.map_or(0, |held| {
                rules.usable_published_at(held.last_published_at(), now)
            }),
            name_published_at: own
                .and_then(OwnHandle::name_published_at)
                .map(|at| rules.usable_published_at(at, now)),
            entries_from: own
                .and_then(OwnHandle::entries_from)
                .map(|at| rules.usable_published_at(at, now)),
            kept: own.and_then(OwnHandle::pending).map_or(0, |kept| {
                rules.usable_published_at(kept.published_at(), now)
            }),
        }
    }

    /// The `published_at` of the record that is signed next at `now`: never before a record that
    /// a node holds or may hold.
    pub(super) fn next(&self, now: u64) -> u64 {
        now.max(self.floor).max(self.kept)
    }
}

/// What the answer of a node for one key comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Answer {
    /// The node holds the record.
    Held,
    /// An entry was not taken and the node kept an older one of the account: a renewal that was
    /// refused at a check, or an entry dated before the one it was to replace. The key stays held
    /// and wanted, and the next call renews.
    OlderEntryHeld,
    /// An entry was refused and the account holds none under the key by this device.
    NotHeld,
    /// A withdrawal was refused and the node serves no entry of the account: it is settled.
    NothingToWithdraw,
    /// `Stale`, and the node serves an entry of the same or a higher version, which another device
    /// signed: only the person acts over it. The key stays held and is not wanted.
    OtherEntryHeld,
    /// A withdrawal was refused and the node still serves an entry: it stays kept as signed.
    EntryServed {
        /// The `published_at` of that entry.
        published_at: u64,
    },
}

impl Answer {
    /// What a refused step of `kind` and `version` comes to when the node serves `served` under
    /// the key. `Stale` over an entry of a lower version says that the step is dated before it, not
    /// that another device signed later.
    fn of_read(
        kind: HandleKind,
        version: u64,
        outcome: HandlePublishOutcome,
        served: Option<ServedEntry>,
    ) -> Self {
        let stale = matches!(outcome, HandlePublishOutcome::Stale { .. });
        match (kind, served) {
            (HandleKind::Withdrawal, None) => Self::NothingToWithdraw,
            (HandleKind::Entry, None) => Self::NotHeld,
            (_, Some(entry)) if stale && entry.version >= version => Self::OtherEntryHeld,
            (HandleKind::Entry, Some(_)) => Self::OlderEntryHeld,
            (HandleKind::Withdrawal, Some(entry)) => Self::EntryServed {
                published_at: entry.published_at,
            },
        }
    }
}

/// What sending the kept step did: the store as it stands and the answers.
pub(super) struct Sent {
    pub(super) own: OwnHandle,
    /// The role of the step that was sent.
    pub(super) role: StepRole,
    pub(super) results: Vec<KeyOutcome>,
    /// The `published_at` of the entry that a node serves over the withdrawal that stays kept.
    pub(super) served_at: Option<u64>,
}

impl Profile {
    /// Signs `step` as the next version and keeps it, with the choice it makes
    /// and the keys a node may then hold, before anything is sent, in the place
    /// of a step that is still kept: one signed record for each key of the
    /// step, all of the one version. Returns the kept record. An entry that
    /// introduces a name ([`role_of`]) starts the rename clock here, so an answer
    /// lost on the wire still counts; a refusal under every key leaves no time
    /// ([`Profile::fold_answer`]).
    ///
    /// The one function that signs a username record: it asks first whether this
    /// device was removed from the account, and a removed one signs nothing.
    pub(super) fn keep_step(
        &self,
        account: &Account,
        network: &NetworkId,
        own: Option<&OwnHandle>,
        step: &HandleStep,
        now: u64,
        rules: &HandleEntryRules,
    ) -> Result<OwnHandle, UsernameError> {
        let _ = self
            .refuse_sending_when_removed()
            .map_err(UsernameError::NotPermitted)?;
        let version = own
            .map_or(0, OwnHandle::last_version)
            .checked_add(1)
            .ok_or(UsernameError::VersionExhausted)?;
        let before = own.and_then(OwnHandle::current);
        // The records carry the latest of the clock, the floor (the last time a node held) and
        // the time of a kept step that it replaces, so a clock that went back within the skew
        // cannot make it expire before the record it replaces; the node's `Stale` check keeps
        // that safety property (spec 3.6.4). A floor later than the clock plus the skew is not
        // followed and leaves the store with this version. The time of this record joins the
        // floor only when a node holds it (`fold_answer`): a record that every node refused
        // raises nothing.
        let usable = UsableTimes::of(own, now, rules);
        let signed_at = usable.next(now);
        let records = sign_step(account, step, network, version, signed_at)?;
        let role = role_of(step, before, usable.name_published_at);
        let name_published_at = if role.introduces_name() {
            Some(signed_at)
        } else {
            usable.name_published_at
        };
        let pending = PendingStep::new(records, role)?;
        let after = step.after(before);
        // An entry this step replaces never reached its keys: the ones that stay wanted are due.
        let never_sent = own
            .and_then(OwnHandle::pending)
            .filter(|replaced| replaced.kind() == HandleKind::Entry)
            .map_or(IndexKeys::NONE, PendingStep::unsent);
        let entries_from = if never_sent.common(after.wanted()).is_empty() {
            step.entries_from_after(before, usable.entries_from, signed_at)
        } else {
            Some(0)
        };
        let kept = OwnHandle::new(Some(after), name_published_at, version, Some(pending))
            .with_last_published_at(usable.floor)
            .with_entries_from(entries_from);
        own_handles::replace(&self.database, network, own, &kept)?;
        Ok(kept)
    }

    /// Sends, under each key the kept step has not reached, the record signed
    /// for that key, and writes what each answer comes to into the store at
    /// once ([`Profile::fold_answer`]). A withdrawal whose entry the node still
    /// serves stops here and stays kept, as signed; so does any step whose
    /// request fails, and any step under way when this device is removed from
    /// the account: each record takes a permit of its own right before it goes.
    pub(super) async fn send_pending<N: UsernameNode>(
        &self,
        account: &Account,
        network: &NetworkId,
        own: OwnHandle,
        node: &mut N,
    ) -> Result<Sent, UsernameError> {
        let role = own.pending().map_or(StepRole::Plain, PendingStep::role);
        let mut held = own;
        let mut results = Vec::new();
        let mut served_at = None;
        while let Some(pending) = held.pending().cloned() {
            let Some((kind, record)) = pending.next_unsent() else {
                break;
            };
            let name = held.current().map(HeldName::name).ok_or_else(malformed)?;
            let key = index_key(account, name, kind)?;
            let permit = self
                .refuse_sending_when_removed()
                .map_err(UsernameError::NotPermitted)?;
            let outcome = node
                .publish_handle(kind, network, key, record, permit)
                .await?;
            let answer = if outcome.is_held() {
                Answer::Held
            } else if pending.kind() == HandleKind::Withdrawal
                || matches!(outcome, HandlePublishOutcome::Stale { .. })
            {
                let served = read_own_entry(account, network, kind, key, node).await?;
                Answer::of_read(pending.kind(), held.last_version(), outcome, served)
            } else if keeps_older_entry(&pending, outcome) {
                Answer::OlderEntryHeld
            } else {
                Answer::NotHeld
            };
            if answer != Answer::NothingToWithdraw {
                results.push(KeyOutcome { kind, outcome });
            }
            if let Answer::EntryServed { published_at } = answer {
                served_at = Some(published_at);
                break;
            }
            held = self.fold_answer(network, &held, &pending, kind, answer)?;
        }
        Ok(Sent {
            own: held,
            role,
            results,
            served_at,
        })
    }

    /// Writes what the answer for one key came to: the key leaves the kept step,
    /// and what a node may hold follows. An entry over the one of another device
    /// ends there, with no other key sent. For an entry that introduces a name, a
    /// refusal under every key leaves no time.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn fold_answer(
        &self,
        network: &NetworkId,
        held: &OwnHandle,
        pending: &PendingStep,
        kind: IndexKind,
        answer: Answer,
    ) -> Result<OwnHandle, UsernameError> {
        let key = IndexKeys::only(kind);
        let current = held.current().ok_or_else(malformed)?;
        let mut published_at = held.name_published_at();
        let mut entries_from = held.entries_from();
        let mut floor = held.last_published_at();
        let next = match answer {
            Answer::Held => {
                // A node that holds the record raises the floor of the next `published_at` to
                // its time; a refusal leaves it where it was.
                floor = floor.max(pending.published_at());
                match pending.kind() {
                    HandleKind::Entry => current.clone(),
                    HandleKind::Withdrawal => current.without(key),
                }
            }
            Answer::OlderEntryHeld => {
                // The next call renews again (0 is never later than the oldest entry).
                entries_from = Some(0);
                current.clone()
            }
            Answer::NotHeld => {
                let left = current.without(key);
                if left.held().is_empty() && pending.role().introduces_name() {
                    published_at = None;
                }
                left
            }
            Answer::NothingToWithdraw => current.without(key),
            Answer::OtherEntryHeld => current.not_wanting(key),
            Answer::EntryServed { .. } => current.clone(),
        };
        let ends = answer == Answer::OtherEntryHeld && pending.kind() == HandleKind::Entry;
        let left = if ends { None } else { pending.without(key) };
        let entries_from = held_entries_from(&next, entries_from);
        let next = OwnHandle::new(Some(next), published_at, held.last_version(), left)
            .with_last_published_at(floor)
            .with_entries_from(entries_from);
        own_handles::replace(&self.database, network, Some(held), &next)?;
        Ok(next)
    }
}

/// What `step` does to the name after `before`, when `name_published_at` is the usable time of that
/// name. An entry introduces its name when the own record holds another one or keeps no time: a name
/// that every key refused left none, so the entry that is taken starts the 24 hours.
fn role_of(
    step: &HandleStep,
    before: Option<&HeldName>,
    name_published_at: Option<u64>,
) -> StepRole {
    match (step.kind, name_published_at) {
        (HandleKind::Entry, None) => StepRole::FirstName,
        (HandleKind::Entry, Some(_)) if step.introduces_name(before) => StepRole::Rename,
        (HandleKind::Entry, Some(_)) if step.renews(before) => StepRole::Renewal,
        (HandleKind::Withdrawal, _) | (HandleKind::Entry, Some(_)) => StepRole::Plain,
    }
}

/// Whether a refused key of `pending` leaves the older entry of the account in place: only a
/// renewal that the node refused at a check of the refusal order. A full key, account bound,
/// share or identity limit says the account holds nothing under the key, so there is nothing to
/// renew (ADR 0030 section 3, renewal).
const fn keeps_older_entry(pending: &PendingStep, outcome: HandlePublishOutcome) -> bool {
    matches!(
        (pending.role(), outcome),
        (StepRole::Renewal, HandlePublishOutcome::Refused(_))
    )
}

/// The key of `name` of `account` in `kind`'s index.
pub(super) fn index_key(
    account: &Account,
    name: &HandleName,
    kind: IndexKind,
) -> Result<[u8; HANDLE_INDEX_KEY_BYTES], CoreError> {
    let key = HandleIndexKey::of(kind, name, &account.account_id()?);
    Ok(*key.as_bytes())
}
