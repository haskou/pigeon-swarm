// SPDX-License-Identifier: AGPL-3.0-only
//! The doubles of the unit tests of the new device: a node set that cannot be
//! reached, a class U node that answers `Register` from a script, and a drafter
//! that counts how often it was asked. The reply, the keys and the wait run
//! against real nodes in `tests/it/linking_new_device.rs`.

use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::SystemTime,
};

use pigeon_platform::clock::{Clock as _, SystemClock};
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse};
use pigeon_proto::mailbox_id::MailboxId;

use super::super::{DeviceDraft, DeviceDrafter, DraftError, ProvisionedSeed};
use crate::{
    error::TransportError,
    port::{DirectoryConnector, DirectoryNode, NodeConnector, OutboundNode, OwnMailboxNode},
};
use pigeon_crypto::{
    mailbox_key::MailboxKey, mailbox_registration::MailboxRegistration,
    mailbox_write_proof::PutSigner,
};

/// Node connectors that never connect and count the tries.
#[derive(Default)]
pub(super) struct NoNodes {
    connections: Arc<AtomicUsize>,
    own_connections: Arc<AtomicUsize>,
}

impl NoNodes {
    /// How many connections were tried.
    pub(super) fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// How many of them were class U connections (the device's own node).
    pub(super) fn own_connections(&self) -> usize {
        self.own_connections.load(Ordering::SeqCst)
    }

    fn refuse(&self) -> TransportError {
        self.connections.fetch_add(1, Ordering::SeqCst);
        TransportError::connect(std::io::Error::other(
            "the scripted node set cannot be reached",
        ))
    }
}

/// A class U connection that never exists.
pub(super) struct NoOwn;

impl OwnMailboxNode for NoOwn {
    async fn register(
        &mut self,
        _record: &MailboxRegistration,
        _permit: crate::port::SendPermit<'_>,
    ) -> Result<(), TransportError> {
        Err(TransportError::TimedOut)
    }

    async fn fetch(&mut self, _mailbox_key: &MailboxKey) -> Result<Vec<Vec<u8>>, TransportError> {
        Err(TransportError::TimedOut)
    }

    async fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &pigeon_proto::mailbox_v1::MailboxBlobDigests,
    ) -> Result<(), TransportError> {
        Err(TransportError::TimedOut)
    }
}

/// A class N connection that never exists.
pub(super) struct NoOutbound;

impl OutboundNode for NoOutbound {
    async fn put(
        &mut self,
        _mailbox: &MailboxId,
        _blob: Vec<u8>,
        _write_key: &dyn PutSigner,
        _timestamp_ms: u64,
        _permit: crate::port::PutPermit<'_>,
    ) -> Result<(), TransportError> {
        Err(TransportError::TimedOut)
    }
}

crate::port::impl_no_intro_queue!(NoOutbound);

/// A directory connection that never exists.
pub(super) struct NoDirectory;

impl DirectoryNode for NoDirectory {
    fn node_peer_id(&self) -> Vec<u8> {
        Vec::new()
    }

    async fn request(
        &mut self,
        _request: DirectoryRequest,
        _via: &crate::port::ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        Err(TransportError::TimedOut)
    }
}

impl NodeConnector for NoNodes {
    type Own = NoOwn;
    type Outbound = NoOutbound;

    async fn connect_own(&self, _address: &str) -> Result<NoOwn, TransportError> {
        self.own_connections.fetch_add(1, Ordering::SeqCst);
        Err(self.refuse())
    }

    async fn connect_outbound(&self, _address: &str) -> Result<NoOutbound, TransportError> {
        Err(self.refuse())
    }
}

impl DirectoryConnector for NoNodes {
    type Node = NoDirectory;

    async fn connect_directory(&self, _address: &str) -> Result<NoDirectory, TransportError> {
        Err(self.refuse())
    }
}

/// A drafter that counts how often it was asked for keys and never makes any:
/// the unit tests use it to show that a refusal happens before any key exists.
#[derive(Default)]
pub(super) struct CountingDrafter {
    drafts: AtomicUsize,
}

impl CountingDrafter {
    /// How many times keys were asked for.
    pub(super) fn drafts(&self) -> usize {
        self.drafts.load(Ordering::SeqCst)
    }
}

impl DeviceDrafter for CountingDrafter {
    fn draft(&self, _seed: &ProvisionedSeed<'_>) -> Result<Box<dyn DeviceDraft>, DraftError> {
        self.drafts.fetch_add(1, Ordering::SeqCst);
        Err(DraftError)
    }
}

/// What a scripted class U node does after it answered its first `Register`
/// (for example the cancel that arrives while the retry waits).
type AfterFirstRegister = Box<dyn Fn() + Send + Sync>;

/// One `Register` a scripted class U node received.
#[derive(Clone)]
pub(super) struct Received {
    /// The 138 bytes of record content, signature included.
    pub(super) content: Vec<u8>,
    /// The version the record is signed for.
    pub(super) version: u64,
    /// When it arrived, on the wall clock: tests compare two arrivals, which
    /// a real wait separates by at least its length.
    pub(super) at: SystemTime,
}

/// The state shared by a scripted class U connector and the connections it
/// opened: the answers, the records received, the dials counted.
struct OwnScript {
    answers: Mutex<VecDeque<Result<(), TransportError>>>,
    received: Mutex<Vec<Received>>,
    own_dials: AtomicUsize,
    outbound_dials: AtomicUsize,
    first_failing_dial: Mutex<Option<usize>>,
    after_first_register: Mutex<Option<AfterFirstRegister>>,
    /// Whether class N dials succeed and accept the one `Put`.
    accepts_puts: AtomicBool,
    /// How many `Put`s the class N connections accepted.
    puts: AtomicUsize,
}

/// A connector whose class U connection answers `Register` from a script, one
/// answer each, and `Ok` once the script is empty. It records every record and
/// counts the dials of both classes. It also serves one `DeviceList` to the
/// directory dials of R3, so a whole `send_reply` can run against it.
pub(super) struct ScriptedOwnNodes {
    script: Arc<OwnScript>,
    device_list: Vec<u8>,
}

impl ScriptedOwnNodes {
    /// A node that answers the first `Register`s with `answers`, then `Ok`.
    pub(super) fn answering(answers: Vec<Result<(), TransportError>>) -> Self {
        let script = OwnScript {
            answers: Mutex::new(answers.into()),
            received: Mutex::new(Vec::new()),
            own_dials: AtomicUsize::new(0),
            outbound_dials: AtomicUsize::new(0),
            first_failing_dial: Mutex::new(None),
            after_first_register: Mutex::new(None),
            accepts_puts: AtomicBool::new(false),
            puts: AtomicUsize::new(0),
        };
        Self {
            script: Arc::new(script),
            device_list: Vec::new(),
        }
    }

    /// Serves `device_list` to every directory dial.
    pub(super) fn serving_list(mut self, device_list: Vec<u8>) -> Self {
        self.device_list = device_list;
        self
    }

    /// Opens a class N connection that accepts the `Put` of the reply, so a
    /// whole `send_reply` can end with the reply sent. By default a class N dial
    /// fails.
    pub(super) fn accepting_puts(self) -> Self {
        self.script.accepts_puts.store(true, Ordering::SeqCst);
        self
    }

    /// Fails every class U dial from the `number`th on (the first is 1) with
    /// `TransportError::Connect`.
    pub(super) fn failing_dials_from(self, number: usize) -> Self {
        *self.script.first_failing_dial.lock().expect("lock") = Some(number);
        self
    }

    /// Runs `hook` once the first `Register` was received and answered.
    pub(super) fn after_first_register(self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        *self.script.after_first_register.lock().expect("lock") = Some(Box::new(hook));
        self
    }

    /// The records received so far, in order.
    pub(super) fn received(&self) -> Vec<Received> {
        self.script.received.lock().expect("lock").clone()
    }

    /// How many class U dials were tried, failed ones included.
    pub(super) fn own_dials(&self) -> usize {
        self.script.own_dials.load(Ordering::SeqCst)
    }

    /// How many `Put`s the class N connections accepted.
    pub(super) fn puts(&self) -> usize {
        self.script.puts.load(Ordering::SeqCst)
    }

    /// How many class N dials were tried.
    pub(super) fn outbound_dials(&self) -> usize {
        self.script.outbound_dials.load(Ordering::SeqCst)
    }
}

/// A class U connection of [`ScriptedOwnNodes`].
pub(super) struct ScriptedOwn {
    script: Arc<OwnScript>,
}

impl OwnMailboxNode for ScriptedOwn {
    async fn register(
        &mut self,
        record: &MailboxRegistration,
        _permit: crate::port::SendPermit<'_>,
    ) -> Result<(), TransportError> {
        let first = {
            let mut received = self.script.received.lock().expect("lock");
            received.push(Received {
                content: record.content_bytes().to_vec(),
                version: record.version(),
                at: SystemClock.now(),
            });
            received.len() == 1
        };
        let answer = self
            .script
            .answers
            .lock()
            .expect("lock")
            .pop_front()
            .unwrap_or(Ok(()));
        if first && let Some(hook) = &*self.script.after_first_register.lock().expect("lock") {
            hook();
        }
        answer
    }

    async fn fetch(&mut self, _mailbox_key: &MailboxKey) -> Result<Vec<Vec<u8>>, TransportError> {
        Err(TransportError::TimedOut)
    }

    async fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &pigeon_proto::mailbox_v1::MailboxBlobDigests,
    ) -> Result<(), TransportError> {
        Err(TransportError::TimedOut)
    }
}

/// A class N connection of [`ScriptedOwnNodes::accepting_puts`]: it accepts
/// every `Put`.
pub(super) struct AcceptingOutbound {
    script: Arc<OwnScript>,
}

impl OutboundNode for AcceptingOutbound {
    async fn put(
        &mut self,
        _mailbox: &MailboxId,
        _blob: Vec<u8>,
        _write_key: &dyn PutSigner,
        _timestamp_ms: u64,
        _permit: crate::port::PutPermit<'_>,
    ) -> Result<(), TransportError> {
        self.script.puts.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

crate::port::impl_no_intro_queue!(AcceptingOutbound);

impl NodeConnector for ScriptedOwnNodes {
    type Own = ScriptedOwn;
    type Outbound = AcceptingOutbound;

    async fn connect_own(&self, _address: &str) -> Result<ScriptedOwn, TransportError> {
        let number = self.script.own_dials.fetch_add(1, Ordering::SeqCst) + 1;
        let first_failing = *self.script.first_failing_dial.lock().expect("lock");
        if first_failing.is_some_and(|first| number >= first) {
            return Err(TransportError::connect(std::io::Error::other(
                "the scripted class U node cannot be dialled",
            )));
        }
        Ok(ScriptedOwn {
            script: Arc::clone(&self.script),
        })
    }

    async fn connect_outbound(&self, _address: &str) -> Result<AcceptingOutbound, TransportError> {
        self.script.outbound_dials.fetch_add(1, Ordering::SeqCst);
        if self.script.accepts_puts.load(Ordering::SeqCst) {
            return Ok(AcceptingOutbound {
                script: Arc::clone(&self.script),
            });
        }
        Err(TransportError::connect(std::io::Error::other(
            "the scripted node set has no class N node",
        )))
    }
}

/// A directory connection that serves one record to every request.
pub(super) struct ServesRecord(Vec<u8>);

impl DirectoryNode for ServesRecord {
    fn node_peer_id(&self) -> Vec<u8> {
        Vec::new()
    }

    async fn request(
        &mut self,
        _request: DirectoryRequest,
        _via: &crate::port::ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        Ok(DirectoryResponse::FetchRecord {
            record: self.0.clone(),
        })
    }
}

impl DirectoryConnector for ScriptedOwnNodes {
    type Node = ServesRecord;

    async fn connect_directory(&self, _address: &str) -> Result<ServesRecord, TransportError> {
        Ok(ServesRecord(self.device_list.clone()))
    }
}
