// SPDX-License-Identifier: AGPL-3.0-only
//! The device addresses whose `DeviceList` one open of the profile fetched, and the sender
//! confirmation built on them (spec section 3.11.4, rule R4, row "First send after a profile
//! open"; ADR 0002 section 2.10, R7 receive side).
//!
//! - The set: [`ListsFetched`] lives in memory only and is empty at every open. An address is
//!   added only after an answer that verified, through a proof the caller cannot build outside its
//!   verified-answer paths. A poisoned lock reads as "not fetched".
//! - The receive side: a message names its sender only through a [`ConfirmedSender`], which
//!   [`ListsFetched::confirm`] makes only when a list a node served in this open recorded the
//!   address of the session the message opened on. The list a first message carries confirms
//!   nothing: it is the sender's own claim. When no list of this open confirms the device of a
//!   held contact's message, the receiver fetches that contact's list once per contact per
//!   open ([`ListsFetched::try_first_receive_fetch`]); the try is marked before the request and
//!   is never read from the store.
//!
//! The set holds public device addresses only, at most one per active device id of each accepted
//! contact (a verified list carries at most 127 ids).

use std::{collections::HashSet, marker::PhantomData, sync::Mutex};

use pigeon_crypto::{
    account::AccountId,
    identity_records::device_list::RemoteDevice,
    session::record::{SessionRecordAddress, StoredAddressKey},
};

/// The device addresses whose contact list this open of the profile already
/// fetched on a send (see the module documentation). No `Serialize`, `Clone` or
/// `Debug`: it names the contacts of the profile.
///
/// `P` is the proof that [`ListsFetched::record`] takes: a value that stands for
/// one address and that only the verified-answer paths of the first send can
/// make. The set cannot name that type, which belongs to the caller and sits
/// above this module, and keeps no value of it: `fn(P)` makes the set neither
/// own nor borrow one.
pub struct ListsFetched<P>(Mutex<Addresses>, PhantomData<fn(P)>);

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
    /// grant received on a `0x01` record, whatever the answer was. Never read by
    /// a send.
    grant_tried: HashSet<SessionRecordAddress>,
    /// The accounts whose list this open already tried to fetch because a message of
    /// one of their devices opened with no confirmation, whatever the answer was.
    /// Never read by a send.
    receive_tried: HashSet<AccountId>,
    /// Whether a learning fetch of the own list whose answer verified happened
    /// in this open: the served-this-open flag.
    served: bool,
    /// Whether this open already made the one fetch of the own list that a
    /// refused sibling message triggers, whatever the answer was.
    own_tried: bool,
}

impl<P> ListsFetched<P> {
    /// Whether the list for `address` was fetched in this open. A poisoned lock
    /// reads as not fetched: the send then asks the node again.
    #[must_use]
    pub fn holds(&self, address: &SessionRecordAddress) -> bool {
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
    #[must_use]
    pub fn try_first_grant_fetch(&self, address: SessionRecordAddress) -> bool {
        self.0
            .lock()
            .is_ok_and(|mut sets| sets.grant_tried.insert(address))
    }

    /// Marks `account` as tried for the receive-side fetch of a contact's list and
    /// says whether this is the first time in this open. Marked before the request,
    /// so a fetch that fails counts. A poisoned lock says no: no node is asked (fail
    /// closed). The set of fetched lists is not touched.
    #[must_use]
    pub fn try_first_receive_fetch(&self, account: &AccountId) -> bool {
        self.0
            .lock()
            .is_ok_and(|mut sets| sets.receive_tried.insert(*account))
    }

    /// Whether this open already tried the receive-side fetch for `account`. A
    /// poisoned lock reads as tried (fail closed, so no caller waits for a fetch
    /// that [`ListsFetched::try_first_receive_fetch`] refuses).
    #[must_use]
    pub fn receive_fetch_tried(&self, account: &AccountId) -> bool {
        self.0
            .lock()
            .map_or(true, |sets| sets.receive_tried.contains(account))
    }

    /// Forgets every address of `account`, fetched or tried, and its receive-side try: the contact
    /// was deleted, so a later add of the account is a first sight again and a list fetched for
    /// the deleted contact confirms nobody. A poisoned lock changes nothing: it already reads as
    /// not fetched.
    pub fn forget_account(&self, account: &AccountId) {
        let account_part = StoredAddressKey::account_part_of(account);
        let of_account = |address: &SessionRecordAddress| {
            StoredAddressKey::parse(address.as_str())
                .is_some_and(|key| key.account_part() == account_part)
        };
        if let Ok(mut sets) = self.0.lock() {
            sets.fetched.retain(|address| !of_account(address));
            sets.grant_tried.retain(|address| !of_account(address));
            sets.receive_tried.remove(account);
        }
    }

    /// Records that a verified answer of a learning fetch of the own list was
    /// seen in this open. A poisoned lock records nothing.
    pub fn mark_served(&self) {
        if let Ok(mut sets) = self.0.lock() {
            sets.served = true;
        }
    }

    /// Whether a verified answer of a learning fetch of the own list was seen in
    /// this open: the one fact the keep of a sibling's grant asks (spec section
    /// 4.5.5). A poisoned lock reads as not served (fail closed).
    #[must_use]
    pub fn served(&self) -> bool {
        self.0.lock().is_ok_and(|sets| sets.served)
    }

    /// Marks the one own-list fetch of this open as tried and says whether this
    /// is the first time. Marked before the request, so a fetch that fails
    /// counts. A poisoned lock says no: no node is asked (fail closed).
    #[must_use]
    pub fn try_first_own_fetch(&self) -> bool {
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
    #[must_use]
    pub fn confirm(&self, holder: &RemoteDevice) -> Option<ConfirmedSender<P>> {
        let address = SessionRecordAddress::of(holder).ok()?;
        self.holds(&address).then_some(ConfirmedSender {
            holder: *holder,
            proof: PhantomData,
        })
    }
}

impl<P: Into<SessionRecordAddress>> ListsFetched<P> {
    /// Records that the list the `proof` stands for was fetched and verified in
    /// this open. The proof is spent: one proof records one address. A poisoned
    /// lock records nothing.
    pub fn record(&self, proof: P) {
        if let Ok(mut sets) = self.0.lock() {
            sets.fetched.insert(proof.into());
        }
    }
}

/// The proof that the device a message opened on was confirmed, in this open
/// of the profile, as the active holder of its id by a `DeviceList` a node
/// served (see the module documentation). Made only by
/// [`ListsFetched::confirm`] of a `ListsFetched<P>`; `P` ties it to the set whose
/// proofs filled it, so a set of another proof type cannot make one a caller
/// accepts. A message names its sender only with it.
///
/// No `Clone`, `Debug`, `Serialize` or `Display`: it is not copied out of the
/// message it confirms, and it names a contact of the profile.
pub struct ConfirmedSender<P> {
    /// The confirmed device, as the verified list the profile holds names it.
    holder: RemoteDevice,
    /// The proof type of the set that confirmed it; `fn(P)` keeps no value of it.
    proof: PhantomData<fn(P)>,
}

impl<P> AsRef<RemoteDevice> for ConfirmedSender<P> {
    /// The confirmed device.
    fn as_ref(&self) -> &RemoteDevice {
        &self.holder
    }
}

#[cfg(test)]
mod tests {
    //! The set and the confirmation alone, with a proof type of the test.

    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use pigeon_crypto::{
        clock::Clock,
        device_auth::DeviceAuthKey,
        identity_records::{
            device_list::{RemoteDevice, VerifiedDeviceList},
            identity_doc::VerifiedIdentityDoc,
        },
        mothers,
        registration_id::RegistrationId,
        session::record::SessionRecordAddress,
    };

    use super::ListsFetched;
    use crate::{
        account::Account,
        registration::{first_records_for_tests, network_ids},
    };

    struct TestClock;

    impl Clock for TestClock {
        fn now(&self) -> SystemTime {
            UNIX_EPOCH + Duration::from_hours(500_000)
        }
    }

    /// The proof the set takes in these tests: one address, spent by `record`.
    struct Proof(SessionRecordAddress);

    impl From<Proof> for SessionRecordAddress {
        fn from(proof: Proof) -> Self {
            proof.0
        }
    }

    /// A device of a fresh key of the account of test seed A as a verified `DeviceList` names it.
    fn device() -> RemoteDevice {
        device_of(mothers::provisioning_a())
    }

    /// A device of a fresh key of the account of `provisioning`, as a verified `DeviceList`
    /// names it.
    fn device_of(provisioning: &[u8; 64]) -> RemoteDevice {
        let account = Account::from_seed_bytes(provisioning, RegistrationId::generate()).unwrap();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let networks = network_ids(&[b"public".to_vec()]).unwrap();
        let records = first_records_for_tests(&account, &device_key, networks, &TestClock).unwrap();
        let doc = VerifiedIdentityDoc::verify(
            &records.identity_doc,
            &account.account_id().unwrap(),
            None,
            None,
        )
        .unwrap();
        VerifiedDeviceList::verify(&records.device_list, doc.keys(), None)
            .unwrap()
            .active_device(account.device_id())
            .unwrap()
    }

    fn address(device: &RemoteDevice) -> SessionRecordAddress {
        SessionRecordAddress::of(device).unwrap()
    }

    /// The lock left as a thread that panicked while it held it leaves it.
    fn poison(set: &ListsFetched<Proof>) {
        std::thread::scope(|scope| {
            let poisoner = scope.spawn(|| {
                let _held = set.0.lock();
                panic!("a thread that panics with the lock held poisons it");
            });
            assert!(poisoner.join().is_err(), "the thread panicked");
        });
        assert!(set.0.is_poisoned());
    }

    #[test]
    fn an_empty_set_holds_nothing_and_confirms_nobody() {
        let set = ListsFetched::<Proof>::default();
        let device = device();

        assert!(!set.holds(&address(&device)));
        assert!(set.confirm(&device).is_none());
        assert!(!set.served());
    }

    #[test]
    fn a_recorded_address_is_held_and_confirms_its_device() {
        let set = ListsFetched::default();
        let device = device();

        set.record(Proof(address(&device)));

        assert!(set.holds(&address(&device)));
        let confirmed = set.confirm(&device).expect("the recorded device confirms");
        assert_eq!(confirmed.as_ref(), &device);
    }

    #[test]
    fn a_recorded_address_does_not_stand_for_another_device() {
        let set = ListsFetched::default();
        let recorded = device();
        let other = device();

        set.record(Proof(address(&recorded)));

        assert!(!set.holds(&address(&other)));
        assert!(set.confirm(&other).is_none());
    }

    #[test]
    fn a_grant_fetch_is_tried_once_per_address_and_leaves_the_fetched_set_alone() {
        let set = ListsFetched::<Proof>::default();
        let device = device();

        assert!(set.try_first_grant_fetch(address(&device)));
        assert!(!set.try_first_grant_fetch(address(&device)));

        assert!(!set.holds(&address(&device)));
        assert!(set.confirm(&device).is_none());
    }

    #[test]
    fn a_receive_fetch_is_tried_once_per_account_and_leaves_the_fetched_set_alone() {
        let set = ListsFetched::<Proof>::default();
        let (first, second) = (device(), device_of(mothers::provisioning_b()));

        assert!(
            !set.receive_fetch_tried(first.account_id()),
            "not tried yet"
        );
        assert!(set.try_first_receive_fetch(first.account_id()));
        assert!(!set.try_first_receive_fetch(first.account_id()), "once");

        assert!(set.receive_fetch_tried(first.account_id()));
        assert!(
            !set.receive_fetch_tried(second.account_id()),
            "the try names one account"
        );
        assert!(set.try_first_receive_fetch(second.account_id()));
        assert!(!set.holds(&address(&first)));
        assert!(set.confirm(&first).is_none());
        assert!(
            set.try_first_grant_fetch(address(&first)),
            "a grant try is a set of its own"
        );
    }

    #[test]
    fn the_own_list_fetch_is_tried_once() {
        let set = ListsFetched::<Proof>::default();

        assert!(set.try_first_own_fetch());
        assert!(!set.try_first_own_fetch());
    }

    #[test]
    fn a_marked_own_list_is_served_and_the_mark_is_not_a_try() {
        let set = ListsFetched::<Proof>::default();

        set.mark_served();

        assert!(set.served());
        assert!(set.try_first_own_fetch());
    }

    #[test]
    fn a_poisoned_set_holds_confirms_and_serves_nothing() {
        let set = ListsFetched::default();
        let device = device();
        set.record(Proof(address(&device)));
        set.mark_served();
        poison(&set);

        assert!(!set.holds(&address(&device)), "reads as not fetched");
        assert!(set.confirm(&device).is_none(), "confirms no sender");
        assert!(!set.served(), "reads as not served");
    }

    #[test]
    fn a_poisoned_set_allows_no_first_fetch_and_records_nothing() {
        let set = ListsFetched::default();
        let device = device();
        poison(&set);

        assert!(!set.try_first_grant_fetch(address(&device)), "fail closed");
        assert!(!set.try_first_own_fetch(), "fail closed");
        assert!(
            !set.try_first_receive_fetch(device.account_id()),
            "no first receive fetch"
        );
        assert!(
            set.receive_fetch_tried(device.account_id()),
            "the read check reads tried"
        );
        set.record(Proof(address(&device)));
        set.mark_served();
        assert!(!set.holds(&address(&device)));
        assert!(!set.served());
    }

    #[test]
    fn a_forgotten_account_has_no_fetched_list_and_no_try_and_another_account_keeps_all() {
        let set = ListsFetched::default();
        let (deleted, first, second) = (
            device(),
            device_of(mothers::provisioning_a()),
            device_of(mothers::provisioning_b()),
        );
        for device in [&deleted, &first, &second] {
            set.record(Proof(address(device)));
            assert!(set.try_first_grant_fetch(address(device)));
        }
        assert!(set.try_first_receive_fetch(deleted.account_id()));
        assert!(set.try_first_receive_fetch(second.account_id()));

        set.forget_account(deleted.account_id());

        for forgotten in [&deleted, &first] {
            assert!(!set.holds(&address(forgotten)));
            assert!(set.confirm(forgotten).is_none());
            assert!(set.try_first_grant_fetch(address(forgotten)), "tried again");
            assert!(
                !set.receive_fetch_tried(forgotten.account_id()),
                "the receive try went with the account"
            );
        }
        assert!(
            set.try_first_receive_fetch(deleted.account_id()),
            "tried again"
        );
        assert!(set.holds(&address(&second)));
        assert!(set.confirm(&second).is_some());
        assert!(!set.try_first_grant_fetch(address(&second)), "still tried");
        assert!(
            !set.try_first_receive_fetch(second.account_id()),
            "still tried"
        );
    }

    #[test]
    fn forgetting_an_account_in_a_poisoned_set_changes_nothing_and_does_not_panic() {
        let set = ListsFetched::default();
        let device = device();
        set.record(Proof(address(&device)));
        poison(&set);

        set.forget_account(device.account_id());

        assert!(set.0.is_poisoned());
    }
}
