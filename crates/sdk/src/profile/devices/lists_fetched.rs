// SPDX-License-Identifier: AGPL-3.0-only
//! The device addresses whose `DeviceList` this open of the profile fetched, and
//! the sender confirmation built on them (spec section 3.11.4, rule R4, row
//! "First send after a profile open"; ADR 0002 section 2.10, R7 receive side).
//!
//! The set lives in `devices`, the lowest domain that needs it: the grant gate
//! reads the served-this-open flag (`grants/gate.rs`), the observation of the
//! own list marks it (`own_observation/adopt.rs`), the receive path of a grant
//! reads the confirmation ([`ConfirmedSender`]), and `sessions` (the first send,
//! the receive of a message, the confirmation of a held grant) imports it from
//! here.
//!
//! - **The set.** [`ListsFetched`] holds the device addresses (account, device
//!   key and id, as the session row is named) whose list this open already
//!   fetched. It lives in memory in the [`Profile`] and nowhere else: it is empty
//!   at every open and is never written to the database, so a restart, a
//!   restore and a second open all fetch again. A device address is added only
//!   after an answer that verified (it taught something, or was the same or a
//!   lower list), never before. A poisoned lock reads as "not fetched". The
//!   first send per device fills it (`sessions/device_send/first_send.rs`).
//!   [`ListsFetched::record`] takes a proof (`VerifiedListFetch`) that only
//!   `first_send.rs` and its `contact_fetch.rs` can make, each after the answer
//!   it stands for was accepted, so no other module can add an address, and no
//!   function takes a device or a contact from its caller to add it.
//! - **The receive side.** The same set says who a received message is from: the
//!   inbox names the sender of a message only through a [`ConfirmedSender`],
//!   which [`ListsFetched::confirm`] makes only when a list a node served in this
//!   open recorded the device address of the session the message opened on. Every
//!   other message is returned with no sender, so a revoked device whose row and
//!   older list a restored copy put back is never shown as the contact before a
//!   fetch of this open taught what the node serves. The receive path never adds
//!   an address: the list a first message carries confirms nothing (it is the
//!   sender's own claim, `Source::Attached`). The one fetch that confirms a grant
//!   received on a `0x01` record (`sessions/device_send/grant_confirm.rs`) is
//!   bounded by its own set beside it and leaves the fetched one as it is, so the
//!   next send to that device still makes its first-send fetch.
//!
//! The set holds public device addresses only, at most one per active device id
//! of each accepted contact (a verified list carries at most 127 ids).

use std::{collections::HashSet, marker::PhantomData, sync::Mutex};

use pigeon_crypto::{
    identity_records::device_list::RemoteDevice, session::record::SessionRecordAddress,
};

/// The device addresses whose contact list this open of the profile already
/// fetched on a send (see the module documentation). No `Serialize`, `Clone` or
/// `Debug`: it names the contacts of the profile.
///
/// `P` is the proof that [`ListsFetched::record`] takes: a value that stands for
/// one address and that only the verified-answer paths of the first send can
/// make (`sessions/device_send/first_send.rs`). The set cannot name that type,
/// which belongs to `sessions` and so sits above this domain (`profile.rs` fixes
/// it), and keeps no value of it: `fn(P)` makes the set neither own nor
/// borrow one.
pub(in crate::profile) struct ListsFetched<P>(Mutex<Addresses>, PhantomData<fn(P)>);

/// An empty set, whatever `P` is: a derive would ask `P: Default`, and a proof
/// has no `Default` on purpose.
impl<P> Default for ListsFetched<P> {
    fn default() -> Self {
        Self(Mutex::default(), PhantomData)
    }
}

/// What [`ListsFetched`] keeps, behind one lock, in memory only.
#[derive(Default)]
struct Addresses {
    /// The addresses whose list a send of this open fetched and verified.
    fetched: HashSet<SessionRecordAddress>,
    /// The addresses whose list this open already tried to fetch to confirm a
    /// grant received on a `0x01` record, whatever the answer was
    /// (`sessions/device_send/grant_confirm.rs`). Never read by a send.
    grant_tried: HashSet<SessionRecordAddress>,
    /// Whether a learning fetch of the own list (`ServedDeviceList::observe_to_learn`)
    /// whose answer verified happened in this open: the served-this-open flag.
    served: bool,
    /// Whether this open already made the one fetch of the own list that a
    /// refused sibling message triggers, whatever the answer was.
    own_tried: bool,
}

impl<P> ListsFetched<P> {
    /// Whether the list for `address` was fetched in this open. A poisoned lock
    /// reads as not fetched: the send then asks the node again.
    pub(in crate::profile) fn holds(&self, address: &SessionRecordAddress) -> bool {
        self.0
            .lock()
            .is_ok_and(|sets| sets.fetched.contains(address))
    }

    /// Marks `address` as tried for the receive-side R3 of a grant and says
    /// whether this is the first time in this open. Marked before the request,
    /// so a fetch that fails counts. A poisoned lock says no: the grant is
    /// dropped and no node is asked (fail closed, the opposite of
    /// [`ListsFetched::holds`] on purpose: this bounds what a peer can make the
    /// device ask). The set of fetched lists is not touched.
    pub(in crate::profile) fn try_first_grant_fetch(&self, address: SessionRecordAddress) -> bool {
        self.0
            .lock()
            .is_ok_and(|mut sets| sets.grant_tried.insert(address))
    }

    /// Records that a verified answer of a learning fetch of the own list was
    /// seen in this open. A poisoned lock records nothing.
    pub(in crate::profile) fn mark_served(&self) {
        if let Ok(mut sets) = self.0.lock() {
            sets.served = true;
        }
    }

    /// Whether a verified answer of a learning fetch of the own list was seen in
    /// this open: the one fact the keep of a sibling's grant asks (spec section
    /// 4.5.5). A poisoned lock reads as not served (fail closed).
    pub(in crate::profile) fn served(&self) -> bool {
        self.0.lock().is_ok_and(|sets| sets.served)
    }

    /// Marks the one own-list fetch of this open as tried and says whether this
    /// is the first time. Marked before the request, so a fetch that fails
    /// counts. A poisoned lock says no: no node is asked (fail closed).
    pub(in crate::profile) fn try_first_own_fetch(&self) -> bool {
        self.0.lock().is_ok_and(|mut sets| {
            let first = !sets.own_tried;
            sets.own_tried = true;
            first
        })
    }

    /// The standing of a message opened on the session of `holder`, the active
    /// holder of its id in the list the profile holds: a [`ConfirmedSender`]
    /// only when a list a node served in this open recorded the address of
    /// `holder`; `None` otherwise, and for a poisoned lock (fail closed: the
    /// message is then returned with no sender).
    pub(in crate::profile) fn confirm(&self, holder: &RemoteDevice) -> Option<ConfirmedSender> {
        let address = SessionRecordAddress::of(holder).ok()?;
        self.holds(&address)
            .then_some(ConfirmedSender { holder: *holder })
    }

    /// Poisons the lock of the set, the way a thread that panicked while it
    /// held the lock leaves it: the seam of the test that a poisoned set
    /// confirms no sender and records nothing.
    #[cfg(test)]
    pub(in crate::profile) fn poison_for_a_test(&self) {
        std::thread::scope(|scope| {
            let poisoner = scope.spawn(|| {
                let _held = self.0.lock();
                panic!("a thread that panics with the lock held poisons it");
            });
            assert!(poisoner.join().is_err(), "the thread panicked");
        });
        assert!(self.0.is_poisoned());
    }
}

impl<P: Into<SessionRecordAddress>> ListsFetched<P> {
    /// Records that the list the `proof` stands for was fetched and verified in
    /// this open. The proof is spent: one proof records one address. A poisoned
    /// lock records nothing.
    pub(in crate::profile) fn record(&self, proof: P) {
        if let Ok(mut sets) = self.0.lock() {
            sets.fetched.insert(proof.into());
        }
    }
}

/// The proof that the device a message opened on was confirmed, in this open
/// of the profile, as the active holder of its id by a `DeviceList` a node
/// served (see the module documentation). Made only by
/// [`ListsFetched::confirm`]; a message names its sender only with it.
///
/// No `Clone`, `Debug`, `Serialize` or `Display`: it is not copied out of the
/// message it confirms, and it names a contact of the profile.
pub(crate) struct ConfirmedSender {
    /// The confirmed device, as the verified list the profile holds names it.
    holder: RemoteDevice,
}

impl AsRef<RemoteDevice> for ConfirmedSender {
    /// The confirmed device.
    fn as_ref(&self) -> &RemoteDevice {
        &self.holder
    }
}
