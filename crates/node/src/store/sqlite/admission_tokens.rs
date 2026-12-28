// SPDX-License-Identifier: AGPL-3.0-only
//! The `admission_tokens` table of the registry file (see
//! [`registry_schema`](super::registry_schema)): the statements the node runs
//! when it admits a mailbox with a token, and [`AdmissionTokenFile`], the handle
//! of the owner's `issue`, `list` and `revoke` commands.
//!
//! A row is the hash of a token and the millisecond it expires at, and nothing
//! else: no row names the mailbox that spent a token (ADR 0021 section 2.3.1).
//! A token is good while `expires_at_ms` is above the node's time; both the read
//! that admits it and the delete that spends it say so, so an expired token is
//! refused even when only one of the two is reached.

use std::{num::NonZeroU64, path::Path, time::Duration};

use pigeon_crypto::admission_token::AdmissionTokenHash;
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params};

use super::registry_schema;
use crate::{
    admission_tokens::{IssueError, RevokeOutcome, TOKEN_ID_BYTES, TokenEntry, TokenId},
    storage_policy,
    store::{Corruption, StoreError},
};

/// How long a command waits for a write of the serving node (or of another
/// command) on the registry before it answers busy. The commands `list` and
/// `revoke` run beside a serving node, whose write transactions on this file
/// last milliseconds; the bound only keeps a stuck writer from hanging a
/// command.
pub const REGISTRY_BUSY_TIMEOUT: Duration = Duration::from_secs(2);

/// A millisecond count as `SQLite` keeps it. A time above `i64::MAX` (a clock
/// that far ahead) reads as the largest, so no token is good at it.
fn sql_ms(ms: u64) -> i64 {
    i64::try_from(ms).unwrap_or(i64::MAX)
}

/// Whether the file holds `hash`, unexpired at `now_ms`. A read: it opens no
/// write transaction, so a refused token costs the node no write.
pub(super) fn is_live(
    conn: &Connection,
    hash: &AdmissionTokenHash,
    now_ms: u64,
) -> Result<bool, StoreError> {
    Ok(conn.query_row(
        "SELECT EXISTS (
             SELECT 1 FROM admission_tokens WHERE hash = ?1 AND expires_at_ms > ?2
         )",
        params![hash.as_bytes().as_slice(), sql_ms(now_ms)],
        |row| row.get(0),
    )?)
}

/// Deletes `hash` in the registration transaction, and says whether exactly one
/// unexpired row went. Any other count means the token was not there to spend:
/// the caller rolls the registration back.
pub(super) fn spend(
    tx: &Transaction<'_>,
    hash: &AdmissionTokenHash,
    now_ms: u64,
) -> Result<bool, StoreError> {
    let removed = tx.execute(
        "DELETE FROM admission_tokens WHERE hash = ?1 AND expires_at_ms > ?2",
        params![hash.as_bytes().as_slice(), sql_ms(now_ms)],
    )?;
    Ok(removed == 1)
}

/// The tokens still good at `now_ms`, soonest to expire first, each with the time it
/// expires at.
pub(super) fn live_after(
    conn: &Connection,
    now_ms: u64,
) -> Result<Vec<(AdmissionTokenHash, u64)>, StoreError> {
    let mut statement = conn.prepare(
        "SELECT hash, expires_at_ms FROM admission_tokens
         WHERE expires_at_ms > ?1 ORDER BY expires_at_ms, hash",
    )?;
    let rows = statement.query_map([sql_ms(now_ms)], |row| {
        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
    })?;
    rows.map(|row| {
        let (stored, expires) = row?;
        Ok((hash_of(&stored)?, expiry_of(expires)?))
    })
    .collect()
}

fn hash_of(stored: &[u8]) -> Result<AdmissionTokenHash, StoreError> {
    AdmissionTokenHash::from_stored(stored).map_err(|_| Corruption::TokenHashLength.into())
}

fn expiry_of(stored: i64) -> Result<u64, StoreError> {
    Ok(Corruption::NegativeTokenExpiry.unsigned(stored)?)
}

/// The registry file opened for the owner's admission-token commands.
///
/// It opens a file that exists and has the registry schema of this node, and
/// never creates one: a data directory whose node never ran has no registry,
/// and a token issued into a file made here would be a registry no node
/// created. It runs under the storage policy of the node's other handles.
#[derive(Debug)]
pub struct AdmissionTokenFile {
    conn: Connection,
}

impl AdmissionTokenFile {
    /// Opens the registry file at `path`.
    ///
    /// # Errors
    /// [`StoreError`] when the file does not exist or cannot be opened, is not
    /// of the schema this node writes, or the storage policy does not take hold.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE.union(OpenFlags::SQLITE_OPEN_NO_MUTEX),
        )?;
        conn.busy_timeout(REGISTRY_BUSY_TIMEOUT)?;
        registry_schema::require_current(&conn)?;
        storage_policy::apply_policy(&conn)?;
        storage_policy::verify_policy(&conn)?;
        Ok(Self { conn })
    }

    /// Records a token by its hash, good until `expires_at_ms`.
    ///
    /// Tokens that expired by `now_ms` are dropped first. The file then holds at
    /// most `max_unspent` tokens (the `--max-mailboxes` of the node): more
    /// tokens than mailboxes the node keeps could never all be spent.
    ///
    /// # Errors
    /// [`IssueError::TooManyTokens`] at the bound; [`IssueError::Store`] when the
    /// file fails.
    pub fn issue(
        &mut self,
        hash: &AdmissionTokenHash,
        expires_at_ms: u64,
        now_ms: u64,
        max_unspent: NonZeroU64,
    ) -> Result<(), IssueError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StoreError::from)?;
        tx.execute(
            "DELETE FROM admission_tokens WHERE expires_at_ms <= ?1",
            [sql_ms(now_ms)],
        )
        .map_err(StoreError::from)?;
        let held: i64 = tx
            .query_row("SELECT COUNT(*) FROM admission_tokens", [], |row| {
                row.get(0)
            })
            .map_err(StoreError::from)?;
        if Corruption::NegativeTokenCount
            .unsigned(held)
            .map_err(StoreError::from)?
            >= max_unspent.get()
        {
            return Err(IssueError::TooManyTokens);
        }
        tx.execute(
            "INSERT INTO admission_tokens (hash, expires_at_ms) VALUES (?1, ?2)",
            params![hash.as_bytes().as_slice(), sql_ms(expires_at_ms)],
        )
        .map_err(StoreError::from)?;
        tx.commit().map_err(StoreError::from)?;
        Ok(())
    }

    /// The tokens still good at `now_ms`, soonest to expire first.
    ///
    /// # Errors
    /// [`StoreError`] when the file fails or holds a row that is not a token.
    pub fn list(&self, now_ms: u64) -> Result<Vec<TokenEntry>, StoreError> {
        let live = live_after(&self.conn, now_ms)?;
        Ok(live
            .into_iter()
            .map(|(hash, expires_at_ms)| TokenEntry {
                id: TokenId::of(&hash),
                expires_at_ms,
            })
            .collect())
    }

    /// Removes the one token still good at `now_ms` whose id is `id`. An id that
    /// starts two tokens removes neither.
    ///
    /// # Errors
    /// [`StoreError`] when the file fails.
    pub fn revoke(&mut self, id: &TokenId, now_ms: u64) -> Result<RevokeOutcome, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let width = i64::try_from(TOKEN_ID_BYTES).unwrap_or(i64::MAX);
        let matching: Vec<Vec<u8>> = {
            let mut statement = tx.prepare(
                "SELECT hash FROM admission_tokens
                 WHERE substr(hash, 1, ?1) = ?2 AND expires_at_ms > ?3 LIMIT 2",
            )?;
            statement
                .query_map(
                    params![width, id.as_bytes().as_slice(), sql_ms(now_ms)],
                    |row| row.get(0),
                )?
                .collect::<Result<_, _>>()?
        };
        let outcome = match matching.as_slice() {
            [] => RevokeOutcome::Unknown,
            [stored] => {
                tx.execute(
                    "DELETE FROM admission_tokens WHERE hash = ?1",
                    [hash_of(stored)?.as_bytes().as_slice()],
                )?;
                RevokeOutcome::Revoked
            }
            _ => RevokeOutcome::Ambiguous,
        };
        tx.commit()?;
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests;
