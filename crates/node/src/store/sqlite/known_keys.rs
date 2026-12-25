// SPDX-License-Identifier: AGPL-3.0-only
//! What the node knows of a private network without its files: the registration of
//! each mailbox and the hash of each admission token (ADR 0038 section 2.2).
//!
//! A request that shows neither a key nor a live token of the network is refused from
//! here. It reads no file and takes no lock of the store, so a write of a member does
//! not delay the refusal. This table refuses or passes on; it never admits: the store
//! decides again on the file.
//!
//! It is made from the file when the store opens. After that it changes under the store
//! lock, and only after the transaction committed, so it is never ahead of the file.

use std::{
    collections::HashMap,
    fmt,
    num::NonZeroU64,
    sync::{Mutex, MutexGuard},
};

use pigeon_crypto::{
    admission_token::AdmissionTokenHash, mailbox_registration::MailboxRegistration,
};
use pigeon_proto::mailbox_id::MailboxId;
use rusqlite::Connection;

use super::{admission_tokens, registry};
use crate::{
    registry::{Admission, Decision, RegisterRefusal, SignedRecord},
    store::{StoreError, lock},
};

/// The table, behind a lock of its own that is held for one look-up or one change and
/// never while a file is read, a signature is checked or a hash is made. A writer holds
/// the store lock first; a reader takes this one alone.
pub(super) struct KnownKeys(Mutex<Held>);

/// The numbers only: a token hash is not for a log.
impl fmt::Debug for KnownKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let held = self.held();
        f.debug_struct("KnownKeys")
            .field("mailboxes", &held.mailboxes.len())
            .field("tokens", &held.tokens.len())
            .finish()
    }
}

struct Held {
    mailboxes: HashMap<MailboxId, MailboxRegistration>,
    /// Every token the file held when the store opened, in the order of the hashes. A
    /// node that runs gets no new one.
    tokens: Box<[KnownToken]>,
}

struct KnownToken {
    hash: AdmissionTokenHash,
    /// 0 for a token that is gone: no request is as old.
    expires_at_ms: u64,
}

impl Held {
    fn token(&mut self, hash: &AdmissionTokenHash) -> Option<&mut KnownToken> {
        let found = self
            .tokens
            .binary_search_by(|token| token.hash.as_bytes().cmp(hash.as_bytes()));
        found.ok().and_then(|at| self.tokens.get_mut(at))
    }

    fn forget_token(&mut self, hash: &AdmissionTokenHash) {
        if let Some(token) = self.token(hash) {
            token.expires_at_ms = 0;
        }
    }
}

impl KnownKeys {
    /// Every mailbox and token in the file of `conn`, with room for `slots` mailboxes,
    /// so no later registration makes the table move.
    ///
    /// # Errors
    /// [`StoreError`] when a row cannot be read or is not in canonical form.
    pub(super) fn read(conn: &Connection, slots: Option<NonZeroU64>) -> Result<Self, StoreError> {
        let records = registry::every_registration(conn)?;
        let slots = slots.map_or(0, |slots| usize::try_from(slots.get()).unwrap_or(0));
        let mut mailboxes = HashMap::with_capacity(slots.max(records.len()));
        mailboxes.extend(records);
        let mut tokens: Box<[_]> = admission_tokens::live_after(conn, 0)?
            .into_iter()
            .map(|(hash, expires_at_ms)| KnownToken {
                hash,
                expires_at_ms,
            })
            .collect();
        tokens.sort_unstable_by(|one, other| one.hash.as_bytes().cmp(other.hash.as_bytes()));
        Ok(Self(Mutex::new(Held { mailboxes, tokens })))
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        lock(&self.0)
    }

    /// The registration of `mailbox_id`, when the network has it.
    pub(super) fn registration(&self, mailbox_id: &MailboxId) -> Option<MailboxRegistration> {
        self.held().mailboxes.get(mailbox_id).copied()
    }

    /// Whether a registration of `mailbox_id` is refused with no look at the file: the
    /// network has no such mailbox, and the request brings no token that is good at its
    /// time.
    pub(super) fn refuses(&self, mailbox_id: &MailboxId, admission: &Admission) -> bool {
        let mut held = self.held();
        if held.mailboxes.contains_key(mailbox_id) {
            return false;
        }
        let token = admission.token.and_then(|hash| held.token(&hash));
        token.is_none_or(|token| token.expires_at_ms <= admission.now_ms)
    }

    /// Takes over what the store decided for `signed`, on the file and after its commit.
    ///
    /// A repeat writes the record again: the commit that stored it may have answered an
    /// error. A token the store does not take is gone from the file.
    pub(super) fn follow(&self, decision: Decision, signed: &SignedRecord, admission: &Admission) {
        let gone = match decision {
            Decision::Insert { spend } => spend,
            Decision::Refuse(RegisterRefusal::Closed) => admission.token,
            Decision::Replace | Decision::Keep | Decision::Refuse(_) => None,
        };
        let mut held = self.held();
        if let Some(token) = gone {
            held.forget_token(&token);
        }
        match decision {
            Decision::Insert { .. } | Decision::Replace | Decision::Keep => {
                held.mailboxes
                    .insert(*signed.mailbox_id(), *signed.record());
            }
            Decision::Refuse(_) => {}
        }
    }

    /// Forgets a mailbox that was removed from the file.
    pub(super) fn forget(&self, mailbox_id: &MailboxId) {
        self.held().mailboxes.remove(mailbox_id);
    }
}

#[cfg(test)]
mod tests;
