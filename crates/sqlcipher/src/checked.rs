// SPDX-License-Identifier: AGPL-3.0-only
//! The one authentication check of the `SQLCipher` backend: every statement on
//! the keyed connection runs through [`Checked::run`], which reads
//! `cipher_status` after it (ADR 0028 section 2.1, rule 2, layer 1).
//!
//! The connection is a private field and `run` is the only method that lends
//! it, for the length of one closure that cannot keep it, so no operation of
//! the backend reaches the file without the check.

use rusqlite::Connection;

use crate::error::{BackendError, Failure};
use crate::limited::LimitedConnection;
use crate::policy::read_pragma;

/// A keyed connection, reachable only through [`Checked::run`].
pub(crate) struct Checked {
    connection: LimitedConnection,
}

impl Checked {
    /// Takes over `connection` once it is keyed, its policy applied and its
    /// tables made or found; no other copy of it is kept.
    pub(crate) const fn new(connection: LimitedConnection) -> Self {
        Self { connection }
    }

    /// Runs `work` on the connection, then reads `cipher_status`. `SQLCipher`
    /// zeroes a page whose HMAC fails, hands it to `SQLite` as read and keeps
    /// the status at `0` on the connection from then on.
    ///
    /// # Errors
    ///
    /// [`BackendError::ContainerAuthentication`] when the status is not `1`,
    /// whatever `work` returned; the error of the status read; otherwise the
    /// result of `work`.
    pub(crate) fn run<T>(
        &self,
        work: impl for<'connection> FnOnce(&'connection Connection) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let result = work(self.connection.connection());
        if read_pragma(self.connection.connection(), "cipher_status")? == "1" {
            result
        } else {
            Err(BackendError::ContainerAuthentication.into())
        }
    }
}

/// The accessor of the tests that plant pages and rows below the backend
/// (module `test_hooks` of the crate root).
#[cfg(any(test, feature = "test-support"))]
mod test_hooks {
    use rusqlite::Connection;

    use super::Checked;

    impl Checked {
        /// The connection with no check.
        pub(crate) const fn connection(&self) -> &Connection {
            self.connection.connection()
        }
    }
}
