// SPDX-License-Identifier: AGPL-3.0-only
//! Test support of the grant gate: a held own grant sent by this device, and
//! the hook that runs right before the transaction of a keep.

use pigeon_crypto::{
    identity_records::device_list::RemoteDevice, session::record::SessionRecordAddress,
    write_grant::ReceivedWriteGrant,
};
use pigeon_store::sessions;

use super::{HeldOwnGrant, IntroAnswer};
use crate::{
    hook_slot::{self, Armed, Hook, HookSlot},
    profile::{Profile, sessions::device_send::test_hook},
};

impl HeldOwnGrant {
    /// A held grant sent by this device itself, and that device, for the
    /// receiver tests, which have no sibling to open a message from: the keep
    /// reads the holder of this device from the held own list, as it does for a
    /// sibling.
    pub(crate) fn of_this_device_for_a_test(
        profile: &Profile,
        grant: ReceivedWriteGrant,
    ) -> (Self, RemoteDevice) {
        let sender = profile
            .own_holder(profile.device_id)
            .unwrap()
            .expect("this device holds its id in the held own list");
        (Self { grant, sender }, sender)
    }
}

impl IntroAnswer {
    /// The token an open of an accepted correspondent's message from the intro
    /// queue hands the receiver, made for `sender` without an open, for the
    /// tests of the receiver that script the handler.
    pub(crate) const fn for_a_test(sender: RemoteDevice) -> Self {
        Self { sender }
    }

    /// The device the message was opened on.
    pub(crate) const fn sender_for_a_test(&self) -> &RemoteDevice {
        &self.sender
    }
}

/// The session row `profile` holds for `device`, as stored.
pub(crate) fn session_row(profile: &Profile, device: &RemoteDevice) -> Option<Vec<u8>> {
    let address = SessionRecordAddress::of(device).expect("the device has a session address");
    profile
        .database
        .get(&sessions::row_name(&address))
        .expect("the row is read")
        .map(|bytes| bytes.to_vec())
}

/// Removes the session row of `device` from the table of `profile`, the way a
/// second handle of the file could between two steps of a receiver; returns
/// whether a row was there.
pub(crate) fn delete_session_row(profile: &Profile, device: &RemoteDevice) -> bool {
    let address = SessionRecordAddress::of(device).expect("the device has a session address");
    profile
        .database
        .transaction(|transaction| sessions::delete_in(transaction, &address))
        .expect("the row is deleted")
}

/// Runs `hook` between the seal and the commit of every send of this test
/// thread (the answer's too) until the returned guard is dropped.
pub(crate) fn before_seal_commit(hook: impl FnMut() + 'static) -> impl Drop {
    test_hook::set(hook)
}

thread_local! {
    /// What runs right before the transaction of a keep: a test commits a
    /// revocation there, the way another handle could between the decision and
    /// the store.
    static BEFORE_KEEP: HookSlot<Hook> = const { hook_slot::empty() };
}

/// The guard of [`set_before_own_grant_keep`]: it clears the hook when dropped.
pub(in crate::profile) type BeforeKeep = Armed<Hook>;

/// Sets the hook that runs before every keep of this test thread until the
/// returned guard is dropped.
pub(in crate::profile) fn set_before_own_grant_keep(hook: impl FnMut() + 'static) -> BeforeKeep {
    hook_slot::arm(&BEFORE_KEEP, Box::new(hook))
}

/// Runs the hook of [`set_before_own_grant_keep`], if a test set one.
pub(super) fn before_keep() {
    hook_slot::run(&BEFORE_KEEP, |hook| hook());
}
