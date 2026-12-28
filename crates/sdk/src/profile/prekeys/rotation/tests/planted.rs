// SPDX-License-Identifier: AGPL-3.0-only
//! Retired prekeys planted in a real profile, and what is left of them: for the tests of the wipe
//! of this module and of the receiver, which cannot wait for a rotation at a node. The pair is
//! rotated and stamped by the product calls, at the wall clock of the profile.

use pigeon_core::{
    base_key_list::{AccountBaseKeyCap, base_key_room},
    registration::retired::RetiredList,
};
use pigeon_crypto::{
    clock::Clock, hex, prekeys::StaticPrekeyIds, session::seen_base_key::SeenBaseKey,
};
use pigeon_store::{
    private_prekeys::HeldPrekeys,
    seen_base_keys::{self, BaseKeyEntry},
};

use crate::profile::{Profile, unix_millis};

/// The name prefix of the seen base keys in the store (`seen_base_keys`).
const SEEN_PREFIX: &str = "seen-base-key.v1.";
/// The names of the records, as literals: a renamed record is another record.
const RETIRED_LIST: &str = "publication.retired.v1";
const OBSERVED_SET: &str = "own.observed_set.v1";
const LATE_NOTE: &str = "prekeys.late-wipe.v1";
const CLOCK_AHEAD: &str = "prekeys.clock-ahead.v1";

/// Rotates the pair of `profile`, with no node asked and no stamp; returns the ids of the retired
/// pair.
pub(crate) fn plant_unstamped_pair(profile: &Profile) -> StaticPrekeyIds {
    replace_pair(profile, false)
}

/// Rotates the pair of `profile` and stamps the retired one now; returns its ids.
pub(crate) fn plant_retired_pair(profile: &Profile) -> StaticPrekeyIds {
    replace_pair(profile, true)
}

fn replace_pair(profile: &Profile, stamped: bool) -> StaticPrekeyIds {
    let clock = &*profile.wall_clock;
    let HeldPrekeys {
        sealed,
        mut prekeys,
    } = profile
        .held_static_pair()
        .unwrap()
        .expect("the profile holds its prekeys");
    let account = profile.stored_account().unwrap();
    prekeys
        .rotate_static_prekeys(&account.identity().unwrap(), clock)
        .unwrap();
    if stamped {
        assert_eq!(prekeys.stamp_retired(clock), Ok(true));
    }
    profile
        .vault
        .replace_prekeys(
            &profile.database,
            profile.signer().registration_id(),
            profile.crypto_device_id(),
            &sealed,
            &prekeys,
        )
        .unwrap();
    prekeys.retired_prekey_ids().expect("the pair was rotated")
}

/// The ids of the retired pair `profile` holds.
pub(crate) fn retired_pair(profile: &Profile) -> Option<StaticPrekeyIds> {
    profile
        .held_static_pair()
        .unwrap()
        .and_then(|held| held.prekeys.retired_prekey_ids())
}

/// The ids of the pair `profile` publishes now.
pub(crate) fn current_pair(profile: &Profile) -> StaticPrekeyIds {
    let held = profile.held_static_pair().unwrap();
    held.expect("the profile holds its prekeys")
        .prekeys
        .static_prekey_ids()
}

/// Whether the retired pair of `profile` is due at the time of `clock`: its wipe on an opened copy,
/// which is dropped.
pub(crate) fn pair_is_due(profile: &Profile, clock: &dyn Clock) -> bool {
    let held = profile.held_static_pair().unwrap();
    held.is_some_and(|mut held| held.prekeys.drop_retired(clock).is_some())
}

/// The one-time prekeys on the retired list of `profile`, each with its stamp (Unix seconds), 0 for
/// a key that waits for its publication.
pub(crate) fn retired_key_stamps(profile: &Profile) -> Vec<(u32, u64)> {
    let Some(record) = profile.database.get(RETIRED_LIST).unwrap() else {
        return Vec::new();
    };
    let list = RetiredList::decode(&record).unwrap();
    list.entries()
        .iter()
        .map(|entry| (entry.id, entry.stamp))
        .collect()
}

/// Puts the held one-time prekeys `ids` of `profile` on its retired list, stamped at the Unix
/// second `stamp`; 0 for keys that wait for their publication.
pub(crate) fn plant_retired_keys(profile: &Profile, ids: &[u32], stamp: u64) {
    let list = RetiredList::default().with_stamped(ids, stamp, ids);
    profile
        .database
        .put(RETIRED_LIST, &list.encode().unwrap())
        .unwrap();
}

/// Wipes what is due on the wall clock of `profile`, as a round does that read every queue to the
/// end now; a clock that gives no time wipes nothing.
pub(crate) fn wipe_what_is_due(profile: &Profile) {
    if let Ok(now) = unix_millis(&*profile.wall_clock) {
        profile.wipe_due_at(now);
    }
}

/// Puts a retired list in the profile that is not a record.
pub(crate) fn plant_damaged_retired_list(profile: &Profile) {
    profile.database.put(RETIRED_LIST, &[1, 0, 1]).unwrap();
}

/// Lists the key `number` of `pair` under an account of the test and stores its seen-base-key row
/// in the database of `profile`, as a first message does; returns the name of the row, in the
/// layout of the store's `seen_base_keys` module: both ids in eight hex digits, then the 33-byte
/// key.
pub(crate) fn plant_seen_row(profile: &Profile, pair: StaticPrekeyIds, number: u32) -> String {
    let key =
        SeenBaseKey::for_tests(pair.signed_prekey_id(), pair.kyber_prekey_id(), number).unwrap();
    let entry = BaseKeyEntry::of(&key);
    let (account, cap) = ([7; 32], AccountBaseKeyCap::FULL);
    profile
        .database
        .transaction(|transaction| {
            let read = seen_base_keys::read_list_in(transaction, &account, cap)?;
            let room = base_key_room(cap, read).expect("the list has room");
            seen_base_keys::insert_listed_in(transaction, room, &entry)
        })
        .unwrap();
    format!(
        "{SEEN_PREFIX}{:08x}.{:08x}.{}",
        entry.signed_prekey_id(),
        entry.kyber_prekey_id(),
        hex::encode(entry.base_key())
    )
}

/// Replaces the observed set of the own account in `profile` with bytes that are not one.
pub(crate) fn plant_damaged_observed_set(profile: &Profile) {
    profile.database.put(OBSERVED_SET, &[1, 0, 1]).unwrap();
}

/// The names of the seen-base-key rows of `profile`, sorted.
pub(crate) fn seen_rows(profile: &Profile) -> Vec<String> {
    let mut names = profile.database.names_with_prefix(SEEN_PREFIX).unwrap();
    names.sort();
    names
}

/// The stored bytes of the note of the late rule, `None` when there is none.
pub(crate) fn late_note(profile: &Profile) -> Option<Vec<u8>> {
    profile
        .database
        .get(LATE_NOTE)
        .unwrap()
        .map(|record| record.to_vec())
}

/// Stores `record` as the note of the late rule, whatever its form.
pub(crate) fn plant_late_note(profile: &Profile, record: &[u8]) {
    profile.database.put(LATE_NOTE, record).unwrap();
}

/// The stored bytes of the mark of the times that are later than the clock, `None` when there is
/// none.
pub(crate) fn clock_ahead_mark(profile: &Profile) -> Option<Vec<u8>> {
    profile
        .database
        .get(CLOCK_AHEAD)
        .unwrap()
        .map(|record| record.to_vec())
}

/// Stores `record` as that mark, whatever its form.
pub(crate) fn plant_clock_ahead_mark(profile: &Profile, record: &[u8]) {
    profile.database.put(CLOCK_AHEAD, record).unwrap();
}
