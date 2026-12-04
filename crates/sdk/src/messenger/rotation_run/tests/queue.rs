// SPDX-License-Identifier: AGPL-3.0-only
//! The queue the rotation tests hand to the run: it keeps what it was given, one
//! batch per round, and can be told to refuse. It is the double of the outbox
//! of spec section 4.5.7, which milestone M1 does not have.

use std::{
    future::Future,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};

use pigeon_crypto::account::AccountId;
use pigeon_proto::identity_records::NetworkId;

use super::mesh::{Event, Mesh};
use crate::{
    error::{SdkError, TransportError},
    messenger::{GrantQueue, RotationGrantMessage, RotationRunReport},
};

/// One grant-only message the queue took.
pub(super) struct Queued {
    pub(super) peer: AccountId,
    pub(super) device_id: u8,
    pub(super) network: NetworkId,
    pub(super) blob: Vec<u8>,
}

/// The queue of a test.
#[derive(Default)]
pub(super) struct Queue {
    batches: Mutex<Vec<Vec<Queued>>>,
    refusing: AtomicBool,
    log: Option<Mesh>,
}

impl Queue {
    /// This queue also writes `Event::Queued` into the log of `mesh` for every
    /// batch it takes.
    pub(super) fn logging_into(mut self, mesh: Mesh) -> Self {
        self.log = Some(mesh);
        self
    }

    /// A queue that refuses every batch.
    pub(super) fn refusing() -> Self {
        let queue = Self::default();
        queue.refusing.store(true, Ordering::SeqCst);
        queue
    }

    /// Every message taken so far, in the order they were handed over.
    pub(super) fn take_all(&self) -> Vec<Queued> {
        let mut batches = self.batches.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *batches)
            .into_iter()
            .flatten()
            .collect()
    }

    /// How many batches (one per round) were taken.
    pub(super) fn batches(&self) -> usize {
        self.batches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// The `(account, device id)` pairs of the messages taken, sorted.
    pub(super) fn recipients(&self) -> Vec<(AccountId, u8)> {
        let batches = self.batches.lock().unwrap_or_else(PoisonError::into_inner);
        let mut pairs: Vec<(AccountId, u8)> = batches
            .iter()
            .flatten()
            .map(|message| (message.peer, message.device_id))
            .collect();
        pairs.sort_by_key(|(account, device_id)| (*account.as_bytes(), *device_id));
        pairs
    }
}

impl Queue {
    /// What the queue does for one batch.
    fn take(&self, messages: &[RotationGrantMessage]) -> Result<(), SdkError> {
        if self.refusing.load(Ordering::SeqCst) {
            return Err(SdkError::Transport(TransportError::TimedOut));
        }
        let batch = messages
            .iter()
            .map(|message| Queued {
                peer: *message.peer_crypto(),
                device_id: message.device_id().get(),
                network: message.network().clone().as_proto().clone(),
                blob: message.blob().to_vec(),
            })
            .collect();
        self.batches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(batch);
        if let Some(mesh) = &self.log {
            mesh.log(Event::Queued);
        }
        Ok(())
    }
}

impl GrantQueue for Queue {
    fn queue(
        &self,
        messages: &[RotationGrantMessage],
    ) -> impl Future<Output = Result<(), SdkError>> + Send {
        std::future::ready(self.take(messages))
    }
}

/// What one run returned and what it queued.
pub(super) struct Run {
    pub(super) report: Result<RotationRunReport, SdkError>,
    pub(super) queue: Queue,
}
