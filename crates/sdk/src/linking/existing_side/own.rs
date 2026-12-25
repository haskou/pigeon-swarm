// SPDX-License-Identifier: AGPL-3.0-only
//! The one linking state of a device, shared by everything that reads its mailbox or links another
//! device (rule A1 of ADR 0025 section 2.8.4).
//!
//! Rule A1 sends every blob of the own mailbox to the linking handler first. That holds only when
//! the handler is the [`ExistingDevice`] that ran `offer` and `send`, the only one that knows the
//! pending identity: a fresh state would send the new device's reply to the normal handler. So no
//! caller supplies the state: [`OwnLinking`] has no public constructor; a
//! [`Profile`](crate::Profile) makes exactly one when opened, and a [`Messenger`](crate::Messenger)
//! over another vault makes one for itself.
//!
//! One per profile file: a `Profile` takes the single-open lock of its file, so a second `Profile`
//! on it, in any process, is refused
//! ([`ProfileError::AlreadyOpen`](crate::ProfileError::AlreadyOpen)), and
//! [`MailboxVault`](crate::MailboxVault) is sealed, so no vault can hide the profile it wraps.
//! Residual: the lock is advisory; a program that ignores it is out of reach.

use std::sync::Arc;

use pigeon_crypto::{clock::Clock, local_protection::MonotonicClock};
use tokio::sync::{Mutex, MutexGuard};

use super::ExistingDevice;

/// A handle on the one [`ExistingDevice`] of a device.
///
/// Cloning the handle shares the state; it never makes another one. The state
/// sits behind an async lock because `offer`, `send` and `apply_reply` await a
/// node while they hold it; a reader of the mailbox waits for them to finish
/// instead of racing them. Do not hold the guard while calling
/// [`Receiver::poll`](crate::Receiver::poll) or
/// [`ProfileInbox::open_or_link`](crate::profile::ProfileInbox::open_or_link)
/// from the same task: they take the lock themselves.
#[derive(Clone)]
pub struct OwnLinking {
    state: Arc<Mutex<ExistingDevice>>,
    /// The clock of the state, readable while another task holds the lock.
    monotonic: Arc<dyn MonotonicClock>,
}

/// The exclusive use of the linking state, until dropped. It derefs to
/// [`ExistingDevice`].
pub type LinkingGuard<'handle> = MutexGuard<'handle, ExistingDevice>;

impl OwnLinking {
    /// A new state with nothing provisioned and nothing pending, timed by
    /// `clock` and `monotonic` (see [`ExistingDevice`]'s construction).
    ///
    /// Crate-private on purpose: a second state for a device is exactly what
    /// this type exists to prevent.
    pub(crate) fn new(clock: Arc<dyn Clock>, monotonic: Arc<dyn MonotonicClock>) -> Self {
        Self::of_device(ExistingDevice::new(clock, monotonic))
    }

    /// The production state: the wait for the reply is timed on the
    /// suspend-counting clock of the platform.
    pub(crate) fn with_platform_clock(clock: Arc<dyn Clock>) -> Self {
        Self::of_device(ExistingDevice::with_platform_clock(clock))
    }

    /// A handle on `device`, for the unit tests that build a scene around a
    /// device with manual clocks.
    pub(crate) fn of_device(device: ExistingDevice) -> Self {
        Self {
            monotonic: device.monotonic_clock(),
            state: Arc::new(Mutex::new(device)),
        }
    }

    /// Takes the state for the duration of the guard. Waits while another task
    /// uses it.
    pub async fn lock(&self) -> LinkingGuard<'_> {
        self.state.lock().await
    }

    /// The suspend-counting clock the state times its waits on
    /// ([`ExistingDevice`]'s own), without a wait for the lock.
    pub(crate) fn monotonic_clock(&self) -> Arc<dyn MonotonicClock> {
        Arc::clone(&self.monotonic)
    }

    /// Whether `other` is a handle on the same state as this one.
    #[cfg(test)]
    pub(crate) fn is_the_same_state_as(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.state, &other.state)
    }
}
