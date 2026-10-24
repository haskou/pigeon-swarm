// SPDX-License-Identifier: AGPL-3.0-only
//! Accepting a first message with the prekeys the profile holds (PS-433).
//!
//! A [`ProfileInbox`] hands the held `PrivatePrekeys` to `pigeon-core`'s
//! `Inbox::with_prekeys` and opens blobs with it. When an open is a fresh
//! accept that spent a one-time prekey, the spent key is removed from the held
//! set and the store record is replaced before the plaintext is handed out, so
//! the key cannot be spent a second time, in this run or after a restart.
//!
//! **Order, and why.** For a fresh accept that spent a one-time prekey:
//!
//! 1. open the blob with the inbox (nothing is written; a blob that does not
//!    open leaves the held set whole, so garbage cannot burn a prekey);
//! 2. take the id from the open outcome, never from the wire: the id in a
//!    message-2 wrapper is not authenticated (R1, R4);
//! 3. read the record again with its exact sealed bytes, remove the id from
//!    that copy (`false` means another handle already spent it: no plaintext,
//!    R2), and replace the record with a compare-and-swap of those bytes
//!    (`private_prekeys::replace`);
//! 4. only then hand out the plaintext.
//!
//! A crash between 1 and 3 leaves the prekey held and nothing delivered: the
//! mailbox blob was never acknowledged, so it is read again and opens again.
//! Spending first would let a garbled first message burn a real prekey, and a
//! crash after it would lose the message and the prekey together.
//!
//! **A step that fails after the accept discards the whole inbox.** Its session
//! for this sender was built from a set the store no longer agrees with. The
//! next open builds a new inbox from the record as it is then (R6). A lost
//! compare-and-swap does that and retries the same blob a bounded number of
//! times; the other errors are returned. Sessions of other senders live only in
//! the inbox, so they are lost with it; nothing persists sessions yet.

use std::sync::Arc;

use pigeon_core::{account::Account, error::CoreError, inbox::Inbox};
use pigeon_crypto::{clock::Clock, identity_records::device_list::RemoteDevice};
use pigeon_store::{error::StoreError, private_prekeys};
use zeroize::Zeroizing;

use super::{Profile, held_prekeys::device_id};

/// How many times a blob is opened again after another handle or process
/// replaced the held record between the read and the write. Each round starts
/// from the record that won, so a second round loses only to yet another
/// writer; three rounds are far more than two handles of one profile need.
const OPEN_ATTEMPTS: usize = 3;

/// Why a blob could not be opened with the profile's held prekeys. No variant
/// carries a key, a plaintext or a blob.
#[derive(Debug, thiserror::Error)]
pub enum ReceiveError {
    /// The profile holds no private prekeys: nothing was published, so no
    /// first message can be accepted.
    #[error("the profile holds no private prekeys")]
    NoHeldPrekeys,
    /// The one-time prekey the first message spent was already spent (another
    /// handle or process accepted a first message with it). The plaintext is
    /// not handed out.
    #[error("the one-time prekey of this first message was already spent")]
    PrekeyAlreadySpent,
    /// Another handle or process kept replacing the held record; the blob was
    /// not accepted. It is safe to read it again.
    #[error("the held prekeys kept changing while the message was accepted")]
    Contended,
    /// The held record could not be read or replaced.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The blob did not open.
    #[error(transparent)]
    Core(#[from] CoreError),
}

/// The receiving side of a profile: the sessions of the senders that wrote to
/// this device, and the profile's held prekeys behind them.
///
/// No `Debug`, `Clone` or `Serialize`: it holds libsignal session state.
pub struct ProfileInbox<'profile> {
    profile: &'profile Profile,
    clock: Arc<dyn Clock>,
    /// `None` until the first open, and again after a step failed that left it
    /// out of step with the store (see the module documentation).
    inbox: Option<Inbox>,
}

impl Profile {
    /// A receiving side over the private prekeys this profile holds. It reads
    /// the record at the first open, so a profile that holds none is refused
    /// there ([`ReceiveError::NoHeldPrekeys`]).
    #[must_use]
    pub fn inbox(&self, clock: Arc<dyn Clock>) -> ProfileInbox<'_> {
        ProfileInbox {
            profile: self,
            clock,
            inbox: None,
        }
    }
}

impl ProfileInbox<'_> {
    /// Opens one mailbox blob from `sender`, a device of the sender's verified
    /// `DeviceList`, and returns the plaintext once the profile's record no
    /// longer holds the one-time prekey that blob spent.
    ///
    /// # Errors
    /// [`ReceiveError::Core`] when the blob does not open (the held prekeys
    /// and the sessions are untouched); [`ReceiveError::NoHeldPrekeys`];
    /// [`ReceiveError::PrekeyAlreadySpent`]; [`ReceiveError::Contended`];
    /// [`ReceiveError::Store`] when the record cannot be read, sealed or
    /// replaced (the plaintext is dropped and the blob can be read again).
    pub fn open_from_device(
        &mut self,
        account: &Account,
        blob: &[u8],
        sender: &RemoteDevice,
    ) -> Result<Zeroizing<Vec<u8>>, ReceiveError> {
        for _ in 0..OPEN_ATTEMPTS {
            match self.open_once(account, blob, sender) {
                Err(ReceiveError::Contended) => {}
                result => return result,
            }
        }
        Err(ReceiveError::Contended)
    }

    /// One round of [`ProfileInbox::open_from_device`]. A round that fails after
    /// the accept has taken the inbox out of `self`, so it is dropped.
    fn open_once(
        &mut self,
        account: &Account,
        blob: &[u8],
        sender: &RemoteDevice,
    ) -> Result<Zeroizing<Vec<u8>>, ReceiveError> {
        let mut inbox = match self.inbox.take() {
            Some(inbox) => inbox,
            None => self.build_inbox()?,
        };
        let outcome = match inbox.open_from_device(account, blob, sender) {
            Ok(outcome) => outcome,
            Err(error) => {
                // A blob that does not open changes nothing in the inbox
                // (PS-163), so the sessions of other senders are kept.
                self.inbox = Some(inbox);
                return Err(error.into());
            }
        };
        if let Some(spent) = outcome.spent_one_time_prekey {
            self.spend(&mut inbox, spent)?;
        }
        self.inbox = Some(inbox);
        Ok(outcome.plaintext)
    }

    /// Removes the spent one-time prekey `id` from the inbox, so a second
    /// sender naming it is refused in this run, and from the stored record in
    /// one compare-and-swap, so it is refused after a restart.
    fn spend(&self, inbox: &mut Inbox, id: u32) -> Result<(), ReceiveError> {
        if !inbox.remove_spent_one_time_prekey(id) {
            return Err(ReceiveError::PrekeyAlreadySpent);
        }
        let profile = self.profile;
        let registration_id = profile.device.registration_id();
        let device_id = device_id()?;
        // Read again, and changed here, so the set written is the set of the
        // bytes it is compared with: never a copy that went stale in the inbox.
        let mut held = private_prekeys::load_with_seal(
            &profile.database,
            &profile.root_key,
            registration_id,
            device_id,
        )?
        .ok_or(ReceiveError::NoHeldPrekeys)?;
        if !held.prekeys.remove_one_time_prekey(id) {
            return Err(ReceiveError::PrekeyAlreadySpent);
        }
        before_swap();
        private_prekeys::replace(
            &profile.database,
            &profile.root_key,
            registration_id,
            device_id,
            &held.sealed,
            &held.prekeys,
        )
        .map_err(|error| match error {
            StoreError::PrivatePrekeysChanged => ReceiveError::Contended,
            other => other.into(),
        })
    }

    /// An inbox over the record as it is now.
    fn build_inbox(&self) -> Result<Inbox, ReceiveError> {
        let held = private_prekeys::load(
            &self.profile.database,
            &self.profile.root_key,
            self.profile.device.registration_id(),
            device_id()?,
        )?
        .ok_or(ReceiveError::NoHeldPrekeys)?;
        Ok(Inbox::with_prekeys(held, Arc::clone(&self.clock)))
    }
}

/// Runs between reading the record and replacing it, so a test can make another
/// handle write in that gap. Nothing in a release build.
#[cfg(test)]
fn before_swap() {
    tests::run_before_swap_hook();
}

/// Nothing happens between the read and the swap outside tests.
#[cfg(not(test))]
const fn before_swap() {}

#[cfg(test)]
mod tests;
