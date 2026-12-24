// SPDX-License-Identifier: AGPL-3.0-only
//! What a messenger remembers between its sends and runs, in memory for one
//! open of the profile: nothing is stored, so a new messenger starts with every
//! address and every round due.
//!
//! - [`OutboxPacing`]: the wait of each address of the outbox after a failed
//!   send, and the hold on the first try of an acknowledgement (ADR 0013 row 36). It also
//!   remembers the grant of each contact device that is of no use (ADR 0021 section 2.6.2, rule
//!   11).
//! - [`RotationPacing`]: when a pending rotation round is tried again (ADR 0021
//!   sections 2.3.1 and 2.6.1; ADR 0025 rows W6 and W8). No round waits for the
//!   next open and no tick asks a node while a round waits: 60 s after a failure,
//!   the wait doubling up to 16 min, with no cap. The registration waits for each
//!   mailbox, the messages for each round, so a round that waits for its messages
//!   never holds the registration of the next. It also remembers the devices whose
//!   grant-only message a node took or refused at the current version, so a retry
//!   never sends one twice. The run that tells of a change outside a round
//!   (`send/fanout.rs`) waits on the same schedule, once for each network, and
//!   leaves the next run where a silent node stopped it ([`FanOutProgress`]).

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{Mutex, MutexGuard, PoisonError},
};

use pigeon_core::rotation::rounds::DueRound;
use pigeon_crypto::{
    account::AccountId, clock::Clock, device_auth::DeviceAuthPublicKey, write_grant::GrantNode,
};
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};
use pigeon_store::received_grants::{ReceivedGrant, SenderDeviceAddress};

use crate::{
    identifiers::{DeviceId, NetworkId as SdkNetworkId},
    registration::{PendingRotation, RotationRegisterRetry, RotationRetryCause, retry::RetryWait},
};

/// The wait before the next attempt of one address: how many attempts failed in a row and when
/// the next is due, in milliseconds on the wall clock.
#[derive(Clone, Copy)]
struct Backoff {
    failures: u32,
    due_ms: u64,
}

/// Who gave a grant: the contact device, and the network of the grant.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(in crate::messenger) struct GrantGiver {
    sender: SenderDeviceAddress,
    network: NetworkId,
}

impl GrantGiver {
    pub(in crate::messenger) fn of(grant: &ReceivedGrant) -> Self {
        Self {
            sender: grant.sender().clone(),
            network: grant.network().clone(),
        }
    }
}

/// What a grant names. A giver that names another mailbox, version or node gave another grant.
#[derive(Clone, PartialEq)]
pub(in crate::messenger) struct GrantedMailbox {
    mailbox: MailboxId,
    version: u64,
    node: GrantNode,
}

impl GrantedMailbox {
    pub(in crate::messenger) fn of(grant: &ReceivedGrant) -> Self {
        Self {
            mailbox: *grant.mailbox_id(),
            version: grant.registration_version(),
            node: grant.node().clone(),
        }
    }
}

/// What the messenger remembers of the addresses it sent to in this open of the profile: the
/// backoff and the refused grants, in memory. Nothing is stored, so at every open every address
/// with a copy is due and every held grant is tried.
pub(crate) struct OutboxPacing {
    waits: Mutex<HashMap<String, Backoff>>,
    /// The last refused grant: at most one entry for each contact device and network that gave a
    /// grant in this open; the entry of a removed device stays until the close and matches no
    /// other device. The key is who gave the grant and never the mailbox id it names: all the
    /// contacts of a device hold the same id, so one of them could give it with a wrong key and
    /// make the good grant of the device count as refused.
    refused_grants: Mutex<HashMap<GrantGiver, GrantedMailbox>>,
}

impl OutboxPacing {
    pub(in crate::messenger) fn new() -> Self {
        Self {
            waits: Mutex::new(HashMap::new()),
            refused_grants: Mutex::new(HashMap::new()),
        }
    }

    fn refused_grants(&self) -> MutexGuard<'_, HashMap<GrantGiver, GrantedMailbox>> {
        self.refused_grants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Remembers that the grant of `mailbox` that `giver` gave is of no use.
    pub(in crate::messenger) fn refuse_grant(&self, giver: GrantGiver, mailbox: GrantedMailbox) {
        self.refused_grants().insert(giver, mailbox);
    }

    /// Whether the grant of `mailbox` is the last one of `giver` that was refused. A refused grant
    /// of another contact device never counts, also when it names the same mailbox.
    pub(in crate::messenger) fn is_grant_refused(
        &self,
        giver: &GrantGiver,
        mailbox: &GrantedMailbox,
    ) -> bool {
        self.refused_grants().get(giver) == Some(mailbox)
    }

    fn waits(&self) -> MutexGuard<'_, HashMap<String, Backoff>> {
        self.waits.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// When `address` may be tried, in milliseconds on the wall clock: the end of its wait, or
    /// `now_ms` when it has none, it is over, or it ends further away than `longest_ms` (a clock
    /// that moved back), so no address waits for ever.
    pub(in crate::messenger) fn due_at(&self, address: &str, now_ms: u64, longest_ms: u64) -> u64 {
        match self.waits().get(address) {
            Some(wait) if wait.due_ms.saturating_sub(now_ms) <= longest_ms => {
                wait.due_ms.max(now_ms)
            }
            _ => now_ms,
        }
    }

    /// Whether `address` may be tried at `now_ms` ([`OutboxPacing::due_at`]).
    pub(in crate::messenger) fn is_due(&self, address: &str, now_ms: u64, longest_ms: u64) -> bool {
        self.due_at(address, now_ms, longest_ms) <= now_ms
    }

    /// The number of failures in a row of `address`.
    pub(in crate::messenger) fn failures(&self, address: &str) -> u32 {
        self.waits().get(address).map_or(0, |wait| wait.failures)
    }

    pub(in crate::messenger) fn failed(&self, address: &str, failures: u32, due_ms: u64) {
        self.waits()
            .insert(address.to_owned(), Backoff { failures, due_ms });
    }

    pub(in crate::messenger) fn cleared(&self, address: &str) {
        self.waits().remove(address);
    }

    /// Holds `address` back until `due_ms` at least, with its count of
    /// failures kept: the first try of a copy that must not go at once (an
    /// acknowledgement). A later due time already set stays.
    pub(in crate::messenger) fn hold_until(&self, address: &str, due_ms: u64) {
        let mut waits = self.waits();
        let wait = waits.entry(address.to_owned()).or_insert(Backoff {
            failures: 0,
            due_ms,
        });
        wait.due_ms = wait.due_ms.max(due_ms);
    }
}

/// Which round: its network and the keys it covers, in ascending byte order.
/// A round keeps both from its first run on; the version it is linked to is
/// not part of the key, because the link is made during the first run.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::messenger) struct RoundKey {
    network: NetworkId,
    keys: Vec<[u8; 33]>,
}

impl RoundKey {
    pub(in crate::messenger) fn of(round: &DueRound) -> Self {
        Self {
            network: round.network().clone(),
            keys: round.keys().map(DeviceAuthPublicKey::serialize).collect(),
        }
    }
}

/// A device a grant-only message of a round is for. The key is part of it: a
/// new device that takes over the id of a removed one is another device.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::messenger) struct GrantRecipient {
    account: [u8; 32],
    device_id: DeviceId,
    device_key: [u8; 33],
}

impl GrantRecipient {
    pub(in crate::messenger) fn new(
        account: &AccountId,
        device_id: DeviceId,
        device_key: &DeviceAuthPublicKey,
    ) -> Self {
        Self {
            account: *account.as_bytes(),
            device_id,
            device_key: device_key.serialize(),
        }
    }
}

/// The devices whose grant-only message had its turn at one registration
/// version of a mailbox: a node took it, or refused it and the device is passed
/// over.
struct Served {
    version: u64,
    devices: BTreeSet<GrantRecipient>,
}

/// A round whose messages wait for their next attempt.
struct WaitingMessages {
    wait: RetryWait,
    cause: RotationRetryCause,
}

/// The rounds past their registration, and the fan-out of a network that left somebody to tell.
struct Messages {
    waiting: BTreeMap<RoundKey, WaitingMessages>,
    served: BTreeMap<NetworkId, Served>,
    fan_outs: BTreeMap<NetworkId, RetryWait>,
}

/// What a grant of the own mailbox says: its registration version and the node it names.
#[derive(Clone, PartialEq, Eq)]
pub(in crate::messenger) struct Told {
    pub(in crate::messenger) version: u64,
    pub(in crate::messenger) node: GrantNode,
}

/// What a fan-out of one network leaves for the next one.
#[derive(Default)]
pub(in crate::messenger) struct FanOutProgress {
    /// The nodes that did not answer: none is asked again before the wait of the network is over.
    pub(in crate::messenger) silent: BTreeSet<String>,
    /// The account at which a silent node ended the run, and the grant it told of.
    pub(in crate::messenger) stopped: Option<(Told, [u8; 32])>,
    /// The key hashes of the other devices in the own list a node served last.
    pub(in crate::messenger) siblings: Vec<[u8; 32]>,
}

/// The progress of every network, held by the fan-out in progress.
type FanOuts = tokio::sync::Mutex<BTreeMap<NetworkId, FanOutProgress>>;

/// The pacing of the rotation rounds of one messenger. While a round waits, a
/// run passes it over with no request and reports the step it waits in.
pub(in crate::messenger) struct RotationPacing {
    retry: RotationRegisterRetry,
    messages: Mutex<Messages>,
    fan_out: FanOuts,
}

impl RotationPacing {
    /// A pacing with no round waiting and no device served: a new open.
    pub(in crate::messenger) const fn new() -> Self {
        Self {
            retry: RotationRegisterRetry::new(),
            messages: Mutex::new(Messages {
                waiting: BTreeMap::new(),
                served: BTreeMap::new(),
                fan_outs: BTreeMap::new(),
            }),
            fan_out: FanOuts::const_new(BTreeMap::new()),
        }
    }

    /// The retry of the `Register`s, one wait per mailbox.
    pub(in crate::messenger) const fn retry(&self) -> &RotationRegisterRetry {
        &self.retry
    }

    /// Whether the messages of `round` wait for their next attempt at `clock`.
    pub(in crate::messenger) fn messages_wait(&self, round: &RoundKey, clock: &dyn Clock) -> bool {
        self.messages()
            .waiting
            .get_mut(round)
            .is_some_and(|messages| !messages.wait.is_over(clock.now()))
    }

    /// Records that `round` ended with `cause` after its registration: its
    /// messages take the next wait of their own schedule.
    pub(in crate::messenger) fn messages_failed(
        &self,
        round: RoundKey,
        cause: RotationRetryCause,
        clock: &dyn Clock,
    ) {
        let now = clock.now();
        let mut messages = self.messages();
        if let Some(waiting) = messages.waiting.get_mut(&round) {
            waiting.wait.failed_again(now);
            waiting.cause = cause;
        } else {
            let wait = RetryWait::after_first_failure(now);
            messages
                .waiting
                .insert(round, WaitingMessages { wait, cause });
        }
    }

    /// Ends the wait of `round`, which completed.
    pub(in crate::messenger) fn completed(&self, round: &RoundKey) {
        self.messages().waiting.remove(round);
    }

    /// Ends the waits of the rounds of `network` that are not among `due`:
    /// another handle of the profile completed them. The mailbox waits for no
    /// registration when none is left.
    pub(in crate::messenger) fn keep_due(&self, network: &NetworkId, due: &[RoundKey]) {
        self.messages()
            .waiting
            .retain(|round, _| round.network != *network || due.contains(round));
        if due.is_empty() {
            self.retry.end_wait(network);
        }
    }

    /// Ends every wait: the device was removed and tries nothing more.
    pub(in crate::messenger) fn end_every_wait(&self) {
        self.retry.end_every_wait();
        let mut messages = self.messages();
        messages.waiting.clear();
        messages.fan_outs.clear();
    }

    /// The one fan-out of this messenger at a time, or `None` while another one runs: a run of
    /// the tick beside the one of the open would send every message twice.
    pub(in crate::messenger) fn start_fan_out(
        &self,
    ) -> Option<tokio::sync::MutexGuard<'_, BTreeMap<NetworkId, FanOutProgress>>> {
        self.fan_out.try_lock().ok()
    }

    /// Whether the fan-out of `network` waits for its next attempt at `clock`.
    pub(in crate::messenger) fn fan_out_waits(
        &self,
        network: &NetworkId,
        clock: &dyn Clock,
    ) -> bool {
        self.messages()
            .fan_outs
            .get_mut(network)
            .is_some_and(|wait| !wait.is_over(clock.now()))
    }

    /// Records that a fan-out of `network` ended: with somebody `left` to tell it takes the next
    /// wait of its schedule, else its wait ends.
    pub(in crate::messenger) fn fan_out_ended(
        &self,
        network: &NetworkId,
        left: bool,
        clock: &dyn Clock,
    ) {
        let now = clock.now();
        let mut messages = self.messages();
        if !left {
            messages.fan_outs.remove(network);
        } else if let Some(wait) = messages.fan_outs.get_mut(network) {
            wait.failed_again(now);
        } else {
            let wait = RetryWait::after_first_failure(now);
            messages.fan_outs.insert(network.clone(), wait);
        }
    }

    /// Whether the message of `recipient` had its turn for `version` of the
    /// mailbox in `network`.
    pub(in crate::messenger) fn is_served(
        &self,
        network: &NetworkId,
        version: u64,
        recipient: &GrantRecipient,
    ) -> bool {
        self.messages()
            .served
            .get(network)
            .is_some_and(|served| served.version == version && served.devices.contains(recipient))
    }

    /// Records that the message of `recipient` had its turn for `version` of the
    /// mailbox in `network`. A newer version is another grant and empties the
    /// memory; an older one is out of date and is not recorded.
    pub(in crate::messenger) fn serve(
        &self,
        network: &NetworkId,
        version: u64,
        recipient: GrantRecipient,
    ) {
        let mut messages = self.messages();
        let served = messages
            .served
            .entry(network.clone())
            .or_insert_with(|| Served {
                version,
                devices: BTreeSet::new(),
            });
        if version > served.version {
            served.version = version;
            served.devices.clear();
        }
        if version == served.version {
            served.devices.insert(recipient);
        }
    }

    /// Every rotation that waits, ascending by network: of one network the
    /// registration of the mailbox first, then the rounds that wait for their
    /// messages.
    pub(in crate::messenger) fn status(&self) -> Vec<PendingRotation> {
        let mut status = self.retry.status();
        status.extend(self.messages().waiting.iter().map(|(round, messages)| {
            PendingRotation::new(
                SdkNetworkId::from_proto(round.network.clone()),
                messages.cause,
                messages.wait.failed_attempts(),
            )
        }));
        // Stable: the registration stays before the messages of its network.
        status.sort_by(|one, other| one.network().as_proto().cmp(other.network().as_proto()));
        status
    }

    /// The state, also after a call that panicked: no update leaves it half done.
    fn messages(&self) -> MutexGuard<'_, Messages> {
        self.messages.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests;
