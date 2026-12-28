// SPDX-License-Identifier: AGPL-3.0-only
//! The range drops of the outbox: a revocation, a holder that changed, a contact that is gone, a
//! sealed account, a device of this profile that was removed, a network whose use ended on this
//! device, the age limit and a history that was deleted.
//!
//! A drop covers the three families that hold a copy that is not finished: the pending texts, the
//! queued rows and the copies awaiting their acknowledgement. It lists the names of its range,
//! deletes the range and writes one finished record per canonical name; a name that is not
//! canonical is deleted with no record. A drop removes the blob in the same transaction, so the
//! ciphertext of a revoked device is not kept at rest, and a full outbox never blocks a drop. A
//! drop ends its whole range in one state, by its reason; the drop of a removed device and the one
//! of an ended network take no reason and end each copy as what this device knows of it. The
//! network of a copy is in its value alone, so the drop of an ended network reads the values and
//! leaves a row that does not read back. A history that was deleted drops the copies that carry a
//! text of it and keeps the control copies, which hold none; it also deletes the unsent texts of
//! the account, which are no copies and leave no finished record. No other drop touches an unsent
//! text. A revocation deletes for a key only in the families that hold a copy for it.

use std::collections::BTreeSet;

use pigeon_core::outbox::{
    MessageId,
    inbox_read::{OwnMailboxes, QueuedAge, queued_age},
    settings::OutboxSettings,
    state::{DeliveryState, DropReason, Round, Trigger, transition},
};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::session::record::{SessionRecordAddress, SessionRecordKeyPrefix};
use pigeon_proto::identity_records::NetworkId;

use super::ending::{ending_of, write_terminal};
use super::names::{
    AWAITING_PREFIX, NameRange, PENDING_PREFIX, QUEUED_PREFIX, awaiting_identity,
    canonical_awaiting, canonical_pending, canonical_queued, key_hash, pending_identity,
    queued_identity,
};
use super::pruning::prune_over_cap;
use crate::database::{RawRecords, Transaction};
use crate::error::{OutboxError, StoreError};

/// The three ranges a drop covers for one address or account, or for the whole profile.
struct DropRanges {
    pending: NameRange,
    queued: NameRange,
    awaiting: NameRange,
}

impl DropRanges {
    fn of_address(address: &SessionRecordAddress) -> Self {
        Self {
            pending: NameRange::pending_address(address),
            queued: NameRange::queued_address(address),
            awaiting: NameRange::awaiting_address(address),
        }
    }

    fn of_account(account: &AccountId) -> Self {
        Self {
            pending: NameRange::pending_account(account),
            queued: NameRange::queued_account(account),
            awaiting: NameRange::awaiting_of_account(account),
        }
    }

    fn of_profile() -> Self {
        Self {
            pending: NameRange::all_pending(),
            queued: NameRange::all_queued(),
            awaiting: NameRange::all_awaiting(),
        }
    }
}

/// Which rows of its ranges a drop takes.
#[derive(Clone, Copy)]
enum Rows<'a> {
    /// Every name, one that is not canonical too.
    All,
    /// The canonical rows sent in this network. Every other row stays.
    OfNetwork(&'a NetworkId),
}

/// Drops every pending text, queued copy and copy awaiting its acknowledgement of exactly
/// `address`, for `reason`, in the caller's transaction. Returns how many rows were removed.
///
/// # Errors
/// As [`super::finish_in`], for the trigger of `reason`.
pub fn drop_address_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    address: &SessionRecordAddress,
    reason: DropReason,
    now: u64,
) -> Result<usize, StoreError> {
    drop_ranges(
        transaction,
        settings,
        &DropRanges::of_address(address),
        reason,
        now,
    )
}

/// Drops every pending text, queued copy and copy awaiting its acknowledgement of each of `keys` of
/// `account` under any device id (one key can hold rows under two ids), for `reason`, then prunes
/// the finished records once, also when no key is given. Each family is listed once over the names
/// of the account, and a key costs a deletion only in the families that hold a row for it. Returns
/// how many rows were removed for all of them.
///
/// # Errors
/// As [`drop_address_in`].
pub fn drop_keys_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    account: &AccountId,
    keys: &[DeviceAuthPublicKey],
    reason: DropReason,
    now: u64,
) -> Result<usize, StoreError> {
    let ending = ending_of(Trigger::Dropped(reason))?;
    let ending = |_held| Ok(ending);
    let held_in = |account_names: &NameRange, family| {
        held_keys_in(transaction, account, keys, account_names, family)
    };
    let mut removed = 0;
    for key in held_in(&NameRange::pending_account(account), PENDING_PREFIX)? {
        let range = NameRange::pending_key(&key);
        removed += end_pending(transaction, &range, Rows::All, now, &ending)?;
    }
    for key in held_in(&NameRange::queued_account(account), QUEUED_PREFIX)? {
        let range = NameRange::queued_key(&key);
        removed += end_queued(transaction, &range, Rows::All, now, &ending)?;
    }
    for key in held_in(&NameRange::awaiting_of_account(account), AWAITING_PREFIX)? {
        let range = NameRange::awaiting_key(&key);
        removed += end_awaiting(transaction, &range, Rows::All, now, &ending)?;
    }
    prune_over_cap(transaction, settings, now)?;
    Ok(removed)
}

/// Those of `keys` that a name in `account_names`, the range of `account` in `family`, is held for.
/// A name with a damaged end counts: the deletion of the key removes it too, so it must not hide
/// its key.
fn held_keys_in(
    transaction: &Transaction<'_>,
    account: &AccountId,
    keys: &[DeviceAuthPublicKey],
    account_names: &NameRange,
    family: &str,
) -> Result<Vec<SessionRecordKeyPrefix>, StoreError> {
    let names = RawRecords::names_with_prefix(transaction, &account_names.first)?;
    let held: BTreeSet<_> = names
        .iter()
        .filter_map(|name| key_hash(name, family))
        .collect();
    Ok(keys
        .iter()
        .filter(|key| held.contains(&key.device_address_hash()))
        .map(|key| SessionRecordKeyPrefix::of(account, key))
        .collect())
}

/// Drops every pending text, queued copy and copy awaiting its acknowledgement of every device of
/// `account`, for `reason`, in the caller's transaction, which it never opens: the store side of
/// a seal and of a contact that is gone. Returns how many rows were removed.
///
/// # Errors
/// As [`drop_address_in`].
pub fn drop_queued_for_account(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    account: &AccountId,
    reason: DropReason,
    now: u64,
) -> Result<usize, StoreError> {
    drop_ranges(
        transaction,
        settings,
        &DropRanges::of_account(account),
        reason,
        now,
    )
}

/// Drops, for `reason`, every pending text and every copy of `account` that awaits its
/// acknowledgement under an address that is not in `kept`: the device ids the stored contact
/// holds today, each with its active key. A copy under another address was kept or sent for a key
/// that no longer holds its id, and neither is ever sent to a new holder. Names are compared with
/// the text of the kept addresses, never turned into a send target. Returns how many were
/// removed.
///
/// # Errors
/// As [`drop_address_in`].
pub fn drop_outside_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    account: &AccountId,
    kept: &[SessionRecordAddress],
    reason: DropReason,
    now: u64,
) -> Result<usize, StoreError> {
    let ending = ending_of(Trigger::Dropped(reason))?;
    let mut removed = 0;
    for (range, identity_of) in [
        (
            NameRange::pending_account(account),
            (|name| {
                pending_identity(name)
                    .map(|identity| (identity.address, identity.terminal_name, identity.id))
            }) as fn(&str) -> Option<(String, String, MessageId)>,
        ),
        (NameRange::awaiting_of_account(account), |name| {
            awaiting_identity(name)
                .map(|identity| (identity.address, identity.terminal_name, identity.id))
        }),
    ] {
        for name in RawRecords::names_with_prefix(transaction, &range.first)? {
            let finished = match identity_of(&name) {
                Some((address, _, _)) if kept.iter().any(|keep| keep.as_str() == address) => {
                    continue;
                }
                Some((_, terminal_name, id)) => Some((terminal_name, id)),
                None => None,
            };
            RawRecords::delete(transaction, &name)?;
            removed += 1;
            if let Some((terminal_name, id)) = finished {
                write_terminal(transaction, &terminal_name, &id, ending, now)?;
            }
        }
    }
    prune_over_cap(transaction, settings, now)?;
    Ok(removed)
}

/// Ends every pending text, queued copy and copy awaiting its acknowledgement of the profile, in
/// the caller's transaction: the device of this profile was removed from its account, so none of
/// them can ever be sent. Each ends as what this device knows of it
/// ([`Trigger::OwnDeviceRemoved`]). Returns how many rows were removed.
///
/// # Errors
/// As [`drop_address_in`].
pub fn drop_every_copy_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    now: u64,
) -> Result<usize, StoreError> {
    let trigger = Trigger::OwnDeviceRemoved;
    end_profile(transaction, settings, Rows::All, trigger, now)
}

/// Ends every pending text, queued copy and copy awaiting its acknowledgement of the profile that
/// was sent in `network`, in the caller's transaction: the use of the network ended on this device.
/// Each ends as what this device knows of it ([`Trigger::NetworkEnded`]). It reads each family once,
/// which the caps of the outbox bound. Returns how many rows were removed.
///
/// # Errors
/// As [`drop_address_in`].
pub(crate) fn end_copies_of_network_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    network: &NetworkId,
    now: u64,
) -> Result<usize, StoreError> {
    let rows = Rows::OfNetwork(network);
    end_profile(transaction, settings, rows, Trigger::NetworkEnded, now)
}

/// Ends the `rows` of every device of every account, each in the state that the table gives for
/// `trigger`, then prunes the finished records once.
fn end_profile(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    rows: Rows<'_>,
    trigger: Trigger,
    now: u64,
) -> Result<usize, StoreError> {
    let ending = |held| {
        transition(Some(held), trigger)
            .map_err(OutboxError::from)?
            .ok_or_else(|| OutboxError::NotAnEnding.into())
    };
    let removed = end_ranges(transaction, &DropRanges::of_profile(), rows, now, ending)?;
    prune_over_cap(transaction, settings, now)?;
    Ok(removed)
}

/// What the age limit did to the queued copies of one account in the drain of one network
/// ([`expire_account_in`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExpiredCopies {
    /// The copies that ended as `Failed(Expired)`, of any network.
    pub ended: usize,
    /// The copies of the re-sealed round of the drained network, under the limit or past it, that
    /// keep their state and are not sent until the own mailboxes were read to empty.
    pub waiting_for_inbox: usize,
    /// The copies of another network that are past the limit and keep their state until an empty
    /// read of the own mailboxes is recorded.
    pub waiting_elsewhere: usize,
    /// The copies of the drained network under the limit that wait for no read: the ones a node
    /// may be asked to take.
    pub sendable: usize,
}

/// Ends as `Failed(Expired)` every queued copy of every device of `account`
/// that is past the age limit at `now`, in the caller's transaction, whatever
/// the address holds today and whatever network it was sent in. A copy of the re-sealed round ends,
/// and counts as one to send, only when `mailboxes` proves that no acknowledgement of its first
/// copy waits ([`queued_age`]); else it stays and is counted. A copy of another network than the
/// drained one is never one to send. It reads at most one account's share of the queue
/// (`per_account` rows) and needs no node. A row that is not canonical has no network and no time:
/// it is deleted with no finished record.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
#[deny(clippy::wildcard_enum_match_arm)]
pub fn expire_account_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    account: &AccountId,
    now: u64,
    mailboxes: &OwnMailboxes,
) -> Result<ExpiredCopies, StoreError> {
    let ending = ending_of(Trigger::AgeLimit)?;
    let range = NameRange::queued_account(account);
    let rows = RawRecords::read_name_range(transaction, &range.first, &range.end)?;
    let mut expired = ExpiredCopies::default();
    for (name, value) in rows.into_iter().take(settings.per_account() as usize) {
        let Some((identity, copy)) = canonical_queued(&name, &value) else {
            RawRecords::delete(transaction, &name)?;
            continue;
        };
        let (kind, since) = (copy.attempt().kind(), copy.enqueued_at());
        let network = copy.route().network();
        let drained = mailboxes.drains(network);
        match queued_age(settings, kind, network, since, now, mailboxes) {
            QueuedAge::Within => {
                expired.sendable += usize::from(drained);
                continue;
            }
            QueuedAge::WaitsForInbox => {
                expired.waiting_for_inbox += usize::from(drained);
                let past = settings.is_expired(since, now);
                expired.waiting_elsewhere += usize::from(!drained && past);
                continue;
            }
            QueuedAge::Ends => {}
        }
        RawRecords::delete(transaction, &name)?;
        write_terminal(
            transaction,
            &identity.terminal_name,
            &identity.id,
            ending,
            now,
        )?;
        expired.ended += 1;
    }
    prune_over_cap(transaction, settings, now)?;
    Ok(expired)
}

/// Drops every copy of `account` that carries a text of its history, at `now`, as
/// `Dropped(HistoryGone)`: a pending text, a queued text copy (first seal or re-seal) and every
/// copy awaiting its acknowledgement. A control copy holds no text and stays. The unsent texts of
/// the account are deleted by their range, whatever their rows hold, with no record. Run by the
/// deletion of the conversation in its own transaction, so a history index that restarts at 0 is
/// never read under a live copy of another message.
///
/// # Errors
/// [`StoreError::BackendFault`] and the authentication errors of the store.
pub fn drop_history_gone_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    account: &AccountId,
    now: u64,
) -> Result<(), StoreError> {
    let trigger = Trigger::Dropped(DropReason::HistoryGone);
    let pending = NameRange::pending_account(account);
    for (name, value) in RawRecords::read_name_range(transaction, &pending.first, &pending.end)? {
        RawRecords::delete(transaction, &name)?;
        if let Some((identity, _)) = canonical_pending(&name, &value)
            && let Ok(Some(state)) = transition(Some(DeliveryState::Pending), trigger)
        {
            write_terminal(
                transaction,
                &identity.terminal_name,
                &identity.id,
                state,
                now,
            )?;
        }
    }
    let queued = NameRange::queued_account(account);
    for (name, value) in RawRecords::read_name_range(transaction, &queued.first, &queued.end)? {
        // A row that is not canonical holds no copy any reader trusts: it goes with no record.
        let Some((identity, copy)) = canonical_queued(&name, &value) else {
            RawRecords::delete(transaction, &name)?;
            continue;
        };
        let held = DeliveryState::Queued(copy.attempt().kind());
        // The table refuses a control copy: it holds no text and stays queued.
        let Ok(Some(ended)) = transition(Some(held), trigger) else {
            continue;
        };
        RawRecords::delete(transaction, &name)?;
        write_terminal(
            transaction,
            &identity.terminal_name,
            &identity.id,
            ended,
            now,
        )?;
    }
    let awaiting = NameRange::awaiting_of_account(account);
    for (name, value) in RawRecords::read_name_range(transaction, &awaiting.first, &awaiting.end)? {
        RawRecords::delete(transaction, &name)?;
        if let Some((identity, record)) = canonical_awaiting(&name, &value)
            && let Ok(Some(state)) =
                transition(Some(DeliveryState::AwaitingAck(record.round())), trigger)
        {
            write_terminal(
                transaction,
                &identity.terminal_name,
                &identity.id,
                state,
                now,
            )?;
        }
    }
    let unsent = NameRange::unsent_account(account);
    transaction.delete_name_range(&unsent.first, &unsent.end)?;
    prune_over_cap(transaction, settings, now)?;
    Ok(())
}

/// The drop of every pending, queued and awaiting name in `ranges`, then the prune of the finished
/// records: the trigger is checked first, so a reason the table does not know for a range writes
/// nothing.
fn drop_ranges(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    ranges: &DropRanges,
    reason: DropReason,
    now: u64,
) -> Result<usize, StoreError> {
    let ending = ending_of(Trigger::Dropped(reason))?;
    let removed = end_ranges(transaction, ranges, Rows::All, now, |_held| Ok(ending))?;
    prune_over_cap(transaction, settings, now)?;
    Ok(removed)
}

/// Ends the pending, queued and awaiting `rows` in `ranges` in the state that `ending` gives for
/// the state their name says. For [`Rows::All`] it reads names only, never a blob. It leaves the
/// prune of the finished records to the caller, which prunes once for all its ranges.
fn end_ranges(
    transaction: &Transaction<'_>,
    ranges: &DropRanges,
    rows: Rows<'_>,
    now: u64,
    ending: impl Fn(DeliveryState) -> Result<DeliveryState, StoreError>,
) -> Result<usize, StoreError> {
    let pending = end_pending(transaction, &ranges.pending, rows, now, &ending)?;
    let queued = end_queued(transaction, &ranges.queued, rows, now, &ending)?;
    let awaiting = end_awaiting(transaction, &ranges.awaiting, rows, now, &ending)?;
    Ok(pending + queued + awaiting)
}

/// [`end_ranges`] for a range of pending texts.
fn end_pending(
    transaction: &Transaction<'_>,
    range: &NameRange,
    rows: Rows<'_>,
    now: u64,
    ending: &impl Fn(DeliveryState) -> Result<DeliveryState, StoreError>,
) -> Result<usize, StoreError> {
    let network_of = |name: &str, value: &[u8]| {
        canonical_pending(name, value).map(|(_, copy)| copy.network().to_vec())
    };
    let names = take_rows(transaction, range, rows, network_of)?;
    end_names(transaction, names, now, ending, |name| {
        let identity = pending_identity(name)?;
        Some((identity.terminal_name, identity.id, DeliveryState::Pending))
    })
}

/// [`end_ranges`] for a range of queued copies.
fn end_queued(
    transaction: &Transaction<'_>,
    range: &NameRange,
    rows: Rows<'_>,
    now: u64,
    ending: &impl Fn(DeliveryState) -> Result<DeliveryState, StoreError>,
) -> Result<usize, StoreError> {
    let network_of = |name: &str, value: &[u8]| {
        canonical_queued(name, value).map(|(_, copy)| copy.route().network().to_vec())
    };
    let names = take_rows(transaction, range, rows, network_of)?;
    end_names(transaction, names, now, ending, |name| {
        let identity = queued_identity(name)?;
        let held = DeliveryState::Queued(identity.kind?);
        Some((identity.terminal_name, identity.id, held))
    })
}

/// [`end_ranges`] for a range of copies awaiting their acknowledgement.
fn end_awaiting(
    transaction: &Transaction<'_>,
    range: &NameRange,
    rows: Rows<'_>,
    now: u64,
    ending: &impl Fn(DeliveryState) -> Result<DeliveryState, StoreError>,
) -> Result<usize, StoreError> {
    let network_of = |name: &str, value: &[u8]| {
        canonical_awaiting(name, value).map(|(_, copy)| copy.network().to_vec())
    };
    let names = take_rows(transaction, range, rows, network_of)?;
    end_names(transaction, names, now, ending, |name| {
        let identity = awaiting_identity(name)?;
        // The round is in the value alone, and both rounds have one end in every range drop.
        let held = DeliveryState::AwaitingAck(Round::First);
        Some((identity.terminal_name, identity.id, held))
    })
}

/// Deletes the `rows` in `range` and returns their names. `network_of` is the network of a canonical
/// row, and it is asked only for [`Rows::OfNetwork`].
fn take_rows(
    transaction: &Transaction<'_>,
    range: &NameRange,
    rows: Rows<'_>,
    network_of: impl Fn(&str, &[u8]) -> Option<Vec<u8>>,
) -> Result<Vec<String>, StoreError> {
    let Rows::OfNetwork(network) = rows else {
        let names = RawRecords::names_with_prefix(transaction, &range.first)?;
        transaction.delete_name_range(&range.first, &range.end)?;
        return Ok(names);
    };
    let mut names = Vec::new();
    for (name, value) in RawRecords::read_name_range(transaction, &range.first, &range.end)? {
        if network_of(&name, &value).as_deref() == Some(network.as_bytes()) {
            RawRecords::delete(transaction, &name)?;
            names.push(name);
        }
    }
    Ok(names)
}

/// Writes the finished record of each name that `copy_of` reads as a canonical copy, in the state
/// that `ending` gives for the one the copy was in. How many names there were.
fn end_names(
    transaction: &Transaction<'_>,
    names: Vec<String>,
    now: u64,
    ending: &impl Fn(DeliveryState) -> Result<DeliveryState, StoreError>,
    copy_of: impl Fn(&str) -> Option<(String, MessageId, DeliveryState)>,
) -> Result<usize, StoreError> {
    let removed = names.len();
    for name in names {
        if let Some((terminal_name, id, held)) = copy_of(&name) {
            write_terminal(transaction, &terminal_name, &id, ending(held)?, now)?;
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    //! The rows only a unit test can plant.

    use pigeon_core::outbox::{settings::OutboxSettings, state::DropReason};
    use pigeon_crypto::{mothers, session::record::SessionRecordKeyPrefix};

    use super::super::test_support::Profile;
    use super::{drop_every_copy_in, drop_keys_in};
    use crate::database::RawRecords;

    #[test]
    fn the_drop_of_a_key_counts_the_rows_of_every_family() {
        let profile = Profile::new();
        let account = *mothers::account_keys_a().unwrap().account_id();
        let key = mothers::device_auth_public_key();
        let address = SessionRecordKeyPrefix::of(&account, &key);
        for (family, rows) in [("p", 1), ("q", 2), ("s", 4)] {
            for row in 0..rows {
                let name = format!("outbox.{family}.v1.{}{row}", address.as_str());
                RawRecords::put(&profile.database, &name, b"a row").unwrap();
            }
        }

        let settings = OutboxSettings::default();
        let removed = profile
            .database
            .transaction(|transaction| {
                let reason = DropReason::Revoked;
                drop_keys_in(transaction, &settings, &account, &[key], reason, 1)
            })
            .unwrap();

        assert_eq!(removed, 7);
    }

    #[test]
    fn the_drop_of_a_removed_device_deletes_a_malformed_name_with_no_finished_record() {
        let profile = Profile::new();
        let malformed = ["outbox.p.v1.junk", "outbox.q.v1.junk", "outbox.s.v1.junk"];
        for name in malformed {
            RawRecords::put(&profile.database, name, b"junk").unwrap();
        }

        let removed = profile.database.transaction(|transaction| {
            drop_every_copy_in(transaction, &OutboxSettings::default(), 1)
        });

        assert_eq!(removed, Ok(3));
        let left = profile.database.names_with_prefix("outbox.").unwrap();
        assert!(left.is_empty(), "{left:?}");
    }
}
