// SPDX-License-Identifier: AGPL-3.0-only
//! The two halves of sending a step: sign it and keep it before anything leaves
//! the device, then send each key and fold the node's answer into what the store
//! says this device published.

use pigeon_core::account::Account;
use pigeon_core::error::CoreError;
use pigeon_core::handle_publication::{
    HandleStep, IndexKeys, PublicationState, Published, held_entries_from, sign_step,
};
use pigeon_crypto::handle::index_key::{HandleIndexKey, HandleSuffix, IndexKind};
use pigeon_crypto::handle::name::HandleName;
use pigeon_crypto::identity_records::handle_entry::HandleEntryRules;
use pigeon_proto::directory::HandlePublishOutcome;
use pigeon_proto::directory::handle_limits::HANDLE_INDEX_KEY_BYTES;
use pigeon_proto::handle_entry::{HandleKind, SignedHandleEntry};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::error::{OwnRecordError, StoreError};
use pigeon_store::own_handles::{self, OwnHandle, PendingStep};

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
        }
    }
}

/// What sending the kept step did: the store as it stands and the answers.
pub(super) struct Sent {
    pub(super) own: OwnHandle,
    pub(super) results: Vec<KeyOutcome>,
}

impl Profile {
    /// Signs `step` as the next version and keeps it, with the state it leads
    /// to if every key takes it, before anything is sent. Returns the kept
    /// record. A name that is new starts the rename clock here, so a result that
    /// is lost on the wire still counts; a refusal gives the time back (see
    /// [`Profile::send_pending`]).
    pub(super) fn keep_step(
        &self,
        account: &Account,
        network: &NetworkId,
        own: Option<&OwnHandle>,
        step: &HandleStep,
        now: u64,
        rules: &HandleEntryRules,
    ) -> Result<OwnHandle, UsernameError> {
        let version = own
            .map_or(0, OwnHandle::last_version)
            .checked_add(1)
            .ok_or(UsernameError::VersionExhausted)?;
        let before = own.and_then(OwnHandle::current);
        // The record carries the later of the clock and the floor (the last time a node held),
        // so a clock that went back within the skew cannot make it expire before the record it
        // replaces; the node's `Stale` check keeps that safety property (spec 3.6.4). A floor
        // later than the clock plus the skew is not followed and leaves the store with this
        // version. The time of this record joins the floor only when a node holds it
        // (`fold_answer`): a record that every node refused raises nothing.
        let usable = UsableTimes::of(own, now, rules);
        let signed_at = now.max(usable.floor);
        let record = sign_step(account, step, network, version, signed_at)?;
        let introduces_name = step.kind == HandleKind::Entry
            && before.is_none_or(|published| published.name != step.name);
        let published_before = usable.name_published_at;
        let name_published_at = if introduces_name {
            Some(signed_at)
        } else {
            published_before
        };
        let mut pending = PendingStep::new(step.kind, step.keys, record, published_before)?;
        if step.renews(before) {
            pending = pending.renewing()?;
        }
        let kept = OwnHandle::new(
            Some(step.after(before)),
            name_published_at,
            version,
            Some(pending),
        )
        .with_last_published_at(usable.floor)
        .with_entries_from(step.entries_from_after(before, usable.entries_from, signed_at));
        own_handles::replace(&self.database, network, own, &kept)?;
        Ok(kept)
    }

    /// Sends the kept step under each key it has not reached and writes each
    /// answer into the store at once. A key the node holds stays as the kept
    /// state says; a key it refuses is taken out of that state (an entry that is
    /// not held, a withdrawal that did not stick), and an entry that no key holds
    /// gives the rename time back. A request that fails leaves the step kept, as
    /// signed, for the next call.
    pub(super) async fn send_pending<N: UsernameNode>(
        &self,
        account: &Account,
        network: &NetworkId,
        own: OwnHandle,
        node: &mut N,
    ) -> Result<Sent, UsernameError> {
        let mut held = own;
        let mut results = Vec::new();
        while let Some(pending) = held.pending().cloned() {
            let Some(kind) = pending.unsent().kinds().first().copied() else {
                break;
            };
            let name = held
                .current()
                .map(|published| &published.name)
                .ok_or_else(malformed)?;
            let key = index_key(account, name, kind)?;
            let outcome = node
                .publish_handle(kind, network, key, pending.record())
                .await?;
            let result = KeyOutcome { kind, outcome };
            results.push(result);
            let next = self.fold_answer(network, &held, &pending, result)?;
            held = next;
        }
        Ok(Sent { own: held, results })
    }

    /// Writes the answer for one key: the key leaves the pending step and, if
    /// the node does not hold it, the state follows.
    fn fold_answer(
        &self,
        network: &NetworkId,
        held: &OwnHandle,
        pending: &PendingStep,
        result: KeyOutcome,
    ) -> Result<OwnHandle, UsernameError> {
        let mut sent = IndexKeys::NONE;
        match result.kind {
            IndexKind::FullHandle => sent.full_handle = true,
            IndexKind::Name => sent.name = true,
        }
        let mut current = held.current().cloned();
        let mut published_at = held.name_published_at();
        let mut entries_from = held.entries_from();
        if !result.is_held() && keeps_older_entry(pending, result.outcome) {
            // The node checked the record and kept the older entry under this key: the state
            // stays, and the next call renews again (0 is never later than the oldest entry).
            entries_from = Some(0);
        } else if !result.is_held() {
            current = current.map(|published| repaired(published, pending.kind(), sent));
            let nothing_held = current
                .as_ref()
                .is_some_and(|published| published.state == PublicationState::NotPublished);
            if pending.kind() == HandleKind::Entry && nothing_held {
                published_at = pending.published_before();
            }
        }
        // A node that holds the record raises the floor of the next `published_at` to its time;
        // a refusal leaves it where it was.
        let floor = if result.is_held() {
            held.last_published_at().max(published_at_of(pending)?)
        } else {
            held.last_published_at()
        };
        let entries_from = current
            .as_ref()
            .and_then(|published| held_entries_from(published.state, entries_from));
        let next = OwnHandle::new(
            current,
            published_at,
            held.last_version(),
            pending.without(sent),
        )
        .with_last_published_at(floor)
        .with_entries_from(entries_from);
        own_handles::replace(&self.database, network, Some(held), &next)?;
        Ok(next)
    }
}

/// Whether a refused key of `pending` leaves the older entry of the account in place: only a
/// renewal that the node refused at a check of the refusal order. A `Stale` answer says the node
/// holds a record of this account that this device did not sign, and a full key, account bound,
/// share or identity limit says the account holds nothing under the key: signing again over
/// either would climb the version over a newer record (ADR 0030 section 3, renewal).
const fn keeps_older_entry(pending: &PendingStep, outcome: HandlePublishOutcome) -> bool {
    pending.is_renewal() && matches!(outcome, HandlePublishOutcome::Refused(_))
}

/// The `published_at` of the record that `pending` keeps, signed by this device.
fn published_at_of(pending: &PendingStep) -> Result<u64, StoreError> {
    SignedHandleEntry::decode(pending.record())
        .map(|signed| signed.fields.published_at)
        .map_err(|_| malformed())
}

/// Whether the kept step of `own` is the new entry of a rename: an entry that
/// introduced a name (the time of the name is not the one before the step) after
/// an earlier name. The withdrawals of the old name were all sent before the
/// entry was kept.
pub(super) fn is_rename_entry(own: &OwnHandle) -> bool {
    own.pending().is_some_and(|step| {
        step.kind() == HandleKind::Entry
            && step.published_before().is_some()
            && own.name_published_at() != step.published_before()
    })
}

/// The state after the node refused `keys` of a step of `kind`: an entry that is
/// not held is not in the state, a withdrawal that did not stick is.
fn repaired(published: Published, kind: HandleKind, keys: IndexKeys) -> Published {
    let held = published.state.keys();
    let kept = match kind {
        HandleKind::Entry => held.without(keys),
        HandleKind::Withdrawal => IndexKeys {
            full_handle: held.full_handle || keys.full_handle,
            name: held.name || keys.name,
        },
    };
    Published {
        name: published.name,
        state: PublicationState::of_keys(kept),
    }
}

/// The key of `name` of `account` in `kind`'s index.
pub(super) fn index_key(
    account: &Account,
    name: &HandleName,
    kind: IndexKind,
) -> Result<[u8; HANDLE_INDEX_KEY_BYTES], CoreError> {
    let key = match kind {
        IndexKind::FullHandle => {
            HandleIndexKey::full_handle(name, &HandleSuffix::of(&account.account_id()?))
        }
        IndexKind::Name => HandleIndexKey::name(name),
    };
    Ok(*key.as_bytes())
}

const fn malformed() -> StoreError {
    StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed)
}
