// SPDX-License-Identifier: AGPL-3.0-only
//! When the rows of the keys that contacts revoked are swept (ADR 0011 section 2.6 point 6.5).
//!
//! Every writer that stores a revocation deletes the rows of the key in its own transaction, so a
//! row under a revoked key is one that a crash or a damaged file left. The number of accepted
//! contacts has no cap, so the open does not look for them. The accounts are swept once in each
//! open instead: one account before the first use of a session, a queued copy or a received grant
//! of it ([`Profile::sweep_contact`]), every account before the first receive and before the
//! grants are listed ([`Profile::sweep_contacts`]), and the rest one account at a time while the
//! owner thread is idle ([`Profile::sweep_next_contact`]).
//!
//! A sweep that fails is the error of the use that asked for it and marks nothing as swept, so the
//! next use tries again. A sweep opens its own transaction: a caller inside one gets the typed
//! error of the store and never a nested write.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Mutex, MutexGuard, PoisonError},
};

use pigeon_crypto::{
    account::AccountId,
    device_auth::DEVICE_ADDRESS_HASH_LEN,
    session::record::{SessionRecordAddress, StoredAddressKey},
};
use pigeon_store::{error::StoreError, sessions};

use super::revoked_rows::sweep_account;
use crate::profile::Profile;

/// The key hashes of the session rows of each account still to sweep, by the account part of
/// their names.
type Left = BTreeMap<String, BTreeSet<[u8; DEVICE_ADDRESS_HASH_LEN]>>;

/// Which accounts this open has swept. In memory, so every open starts from "none yet". Boxed: a
/// `Profile` is a field of large futures, and this state is only reached through a call.
#[derive(Default)]
pub(in crate::profile) struct ContactSweep {
    state: Box<Mutex<SweepState>>,
}

#[derive(Default)]
struct SweepState {
    /// Every account is swept; the two sets below are then empty.
    whole: bool,
    /// The account parts swept for a use of their own.
    swept: BTreeSet<String>,
    /// The accounts the whole sweep still has to reach, once it listed them.
    left: Option<Left>,
}

impl ContactSweep {
    fn state(&self) -> MutexGuard<'_, SweepState> {
        // A state is marked after the sweep it stands for, so a poisoned lock holds a true one.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Profile {
    /// Sweeps the rows of `account`, once in this open: before the first use of a session, a
    /// queued copy or a received grant of it. Errors: `StoreError::BackendFault`.
    pub(in crate::profile) fn sweep_contact(&self, account: &AccountId) -> Result<(), StoreError> {
        self.sweep_account_part(&StoredAddressKey::account_part_of(account))
    }

    /// [`Profile::sweep_contact`] for the account of `address`.
    pub(in crate::profile) fn sweep_contact_of(
        &self,
        address: &SessionRecordAddress,
    ) -> Result<(), StoreError> {
        match StoredAddressKey::parse(address.as_str()) {
            Some(key) => self.sweep_account_part(key.account_part()),
            None => self.sweep_contacts(),
        }
    }

    fn sweep_account_part(&self, account_hex: &str) -> Result<(), StoreError> {
        let mut state = self.contact_sweep.state();
        if state.whole || state.swept.contains(account_hex) {
            return Ok(());
        }
        let held = sessions::session_key_hashes_of(&self.database, account_hex)?;
        sweep_account(&self.database, account_hex, &held, &self.queue_drop())?;
        state.swept.insert(account_hex.to_owned());
        Ok(())
    }

    /// Sweeps the rows of every account not swept yet in this open: before the first receive and
    /// before the received grants are listed. Errors: `StoreError::BackendFault`.
    pub(in crate::profile) fn sweep_contacts(&self) -> Result<(), StoreError> {
        self.sweep_accounts(usize::MAX).map(drop)
    }

    /// Sweeps the rows of one account more and returns whether another may be left: what the owner
    /// thread does while it is idle. Errors: `StoreError::BackendFault`; the same account is then
    /// the next one again.
    pub(crate) fn sweep_next_contact(&self) -> Result<bool, StoreError> {
        self.sweep_accounts(1)
    }

    /// Sweeps the rows of at most `most` accounts more, and returns whether another may be left.
    fn sweep_accounts(&self, most: usize) -> Result<bool, StoreError> {
        let mut state = self.contact_sweep.state();
        if state.whole {
            return Ok(false);
        }
        // Taken: a failure leaves no list, and the next call lists the accounts again.
        let mut left = match state.left.take() {
            Some(left) => left,
            None => sessions::held_session_keys(&self.database)?
                .by_account()
                .map(|(account_hex, held)| (account_hex.to_owned(), held.clone()))
                .collect(),
        };
        for _ in 0..most {
            let Some((account_hex, held)) = left.pop_first() else {
                *state = SweepState {
                    whole: true,
                    ..SweepState::default()
                };
                return Ok(false);
            };
            if !state.swept.contains(&account_hex) {
                sweep_account(&self.database, &account_hex, &held, &self.queue_drop())?;
                state.swept.insert(account_hex);
            }
        }
        state.left = Some(left);
        Ok(true)
    }
}

#[cfg(test)]
impl Profile {
    /// Plants a session row of `key` of `account`, as a crash would leave it, and returns the
    /// digits its name holds and no other name does.
    pub(crate) fn plant_left_over_session_for_a_test(
        &self,
        account: &AccountId,
        key: &pigeon_crypto::device_auth::DeviceAuthPublicKey,
    ) -> String {
        let prefix = pigeon_crypto::session::record::SessionRecordKeyPrefix::of(account, key);
        let name = format!("session.v1.{}7", prefix.as_str());
        sessions::plant_row_for_a_test(&self.database, &name, b"\x02 left over").unwrap();
        prefix.as_str().to_owned()
    }
}
