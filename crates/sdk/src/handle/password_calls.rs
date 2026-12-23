// SPDX-License-Identifier: AGPL-3.0-only
//! The change of the password of the open profile on the handle (ADR 0008 section 2.10).

use std::future::Future;

use super::{GatePassword, Handle, HandleError, NewPassword, command::Command, wire::Slot};
use crate::profile::PasswordChanged;

impl Handle {
    /// Changes the password of the open profile from `current` to `new`; the profile stays open
    /// and locked. Afterwards the password question of [`Handle::link_send`] takes `new` only.
    ///
    /// The change waits its turn behind the running command and cuts none. When this future is
    /// dropped or the handle is closed before its turn, nothing is changed; once the change
    /// started it runs to its end. It derives two keys on the owner thread, as an open does one,
    /// so the other calls of the handle wait for it.
    ///
    /// A copy of the key file made before the change still opens with the old password (ADR 0002
    /// R9).
    ///
    /// # Errors
    /// [`HandleError::PasswordUnchanged`] when the change was refused: nothing was changed and the
    /// handle goes on. [`HandleError::Busy`] as for every call. [`HandleError::Closed`] when the
    /// change never started; only after a panic of the owner thread, which [`Handle::close`] then
    /// tells, it may have started.
    pub fn change_password(
        &self,
        current: GatePassword,
        new: NewPassword,
    ) -> impl Future<Output = Result<PasswordChanged, HandleError>> + Send + use<> {
        self.call(|reply| Command::ChangePassword {
            current: Slot::new(current),
            new: Slot::new(new),
            reply,
        })
    }
}
