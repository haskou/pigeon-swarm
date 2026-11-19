// SPDX-License-Identifier: AGPL-3.0-only
//! Test support of the grant gate: a held own grant sent by this device, and
//! the hook that runs right before the transaction of a keep.

use pigeon_crypto::{identity_records::device_list::RemoteDevice, write_grant::ReceivedWriteGrant};

use super::HeldOwnGrant;
use crate::profile::Profile;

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

thread_local! {
    /// What runs right before the transaction of a keep: a test commits a
    /// revocation there, the way another handle could between the decision and
    /// the store.
    static BEFORE_KEEP: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Clears the hook of [`set_before_own_grant_keep`] when dropped.
#[must_use = "the hook is cleared as soon as the guard is dropped"]
pub(in crate::profile) struct BeforeKeep;

impl Drop for BeforeKeep {
    fn drop(&mut self) {
        BEFORE_KEEP.set(None);
    }
}

/// Sets the hook that runs before every keep of this test thread until the
/// returned guard is dropped.
pub(in crate::profile) fn set_before_own_grant_keep(hook: impl FnMut() + 'static) -> BeforeKeep {
    BEFORE_KEEP.set(Some(Box::new(hook)));
    BeforeKeep
}

/// Runs the hook of [`set_before_own_grant_keep`], if a test set one.
pub(super) fn before_keep() {
    let Some(mut hook) = BEFORE_KEEP.take() else {
        return;
    };
    hook();
    BEFORE_KEEP.with_borrow_mut(|slot| {
        if slot.is_none() {
            *slot = Some(hook);
        }
    });
}
