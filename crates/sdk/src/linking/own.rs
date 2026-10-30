// SPDX-License-Identifier: AGPL-3.0-only
//! The one linking state of a device, shared by everything that reads its
//! mailbox or links another device (rule A1 of ADR 0025 section 2.8.4; card
//! PS-730, follow-up of review SL-PS725).
//!
//! Rule A1 says every blob of the own mailbox goes to the linking handler
//! before the normal handler. That only holds when the handler a reader asks is
//! the same [`ExistingDevice`] that ran `offer` and `send`, because only that
//! instance knows the pending temporary identity. When a reader took the state
//! as an argument, a caller could pass a fresh one: it has nothing pending, so
//! it takes no blob, and the reply of the new device would reach the normal
//! handler.
//!
//! So no caller supplies the state. [`OwnLinking`] has no public constructor:
//! a [`Profile`](crate::Profile) makes exactly one when it is opened
//! ([`Profile::linking`](crate::Profile::linking)), and a
//! [`Messenger`](crate::Messenger) over a vault that is not a profile makes
//! exactly one for itself ([`Messenger::linking`](crate::Messenger::linking)).
//! Everything that reads the mailbox
//! ([`Receiver`](crate::Receiver), `ProfileInbox`) and everything that links
//! (`offer`, `send`, `apply_reply`, `pending`, `cancel_pending`) reaches the
//! state through a clone of that handle, so there is one state per profile.
//!
//! One per profile **file**, not only per object: a `Profile` takes the
//! single-open lock of its file (`pigeon_platform::profile_lock`), so a second
//! `Profile` on the same file, in this process or in another one (the desktop
//! client and `pigeon receive`), is refused with
//! [`ProfileError::AlreadyOpen`](crate::ProfileError::AlreadyOpen) and no
//! second, empty state can sit in front of a mailbox. And
//! [`MailboxVault`](crate::MailboxVault) is sealed, so a vault a caller wrote
//! cannot hide the profile it delegates to. A residual that stays: the lock is
//! advisory, so a program that ignores it and opens the database with the key
//! itself is outside what this crate can stop.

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
pub struct OwnLinking(Arc<Mutex<ExistingDevice>>);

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
        Self(Arc::new(Mutex::new(device)))
    }

    /// Takes the state for the duration of the guard. Waits while another task
    /// uses it.
    pub async fn lock(&self) -> LinkingGuard<'_> {
        self.0.lock().await
    }

    /// Whether `other` is a handle on the same state as this one.
    #[must_use]
    pub fn is_the_same_state_as(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
