// SPDX-License-Identifier: AGPL-3.0-only
//! The operations of the Keychain adapter on a fake keychain that keeps its items in memory and
//! logs every call, with short bounds.

use std::collections::BTreeMap;
use std::sync::{Arc, Barrier, Mutex, MutexGuard};
use std::thread::sleep;
use std::time::Duration;

use super::super::classify::{
    AUTH_FAILED, INTERACTION_NOT_ALLOWED, NO_ACCESS_FOR_ITEM, REQUIREMENT_FAILED, UNSIGNED,
};
use super::*;
use crate::keystore::t1_name::is_lowercase_hex_digit;
use crate::keystore::{KeyLossReason, Removal};

const SHORT: Bounds = Bounds {
    call: Duration::from_millis(300),
    operation: Duration::from_millis(1_500),
};

/// Bounds that no wait of a test on another thread can pass.
const PATIENT: Bounds = Bounds {
    call: Duration::from_secs(30),
    operation: Duration::from_secs(60),
};

const UNCLASSIFIED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::Unclassified);
const LOCKED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::StoreLocked);

/// One call the fake saw.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    Interaction,
    Signature,
    Status,
    Accounts(Kind),
    Read,
    Create(Kind),
    Delete(Kind),
}

/// A hook run before each call: it may change the store or answer the call with a failure.
type Hook = Box<dyn FnMut(&mut Store, &Call) -> Option<CallFailure> + Send>;

struct Store {
    interaction_allowed: bool,
    /// The check of the signature of the program: a success is a build with an
    /// Apple-issued one.
    signature: Result<(), CallFailure>,
    file: KeychainFile,
    unlocked: bool,
    items: BTreeMap<(&'static str, String), Vec<u8>>,
    /// The account every search lists in place of each match, as a keychain that answers
    /// another item would.
    listed_as: Option<String>,
    log: Vec<Call>,
    hook: Option<Hook>,
}

#[derive(Clone)]
struct Fake {
    store: Arc<Mutex<Store>>,
    /// Where a search of every mark that listed none waits before it answers, outside the lock
    /// of the store: operations that meet here all listed an empty store.
    after_an_empty_listing: Option<Arc<Barrier>>,
}

impl Fake {
    fn new() -> Self {
        Self {
            store: Arc::new(Mutex::new(Store {
                interaction_allowed: false,
                signature: Ok(()),
                file: KeychainFile::Regular,
                unlocked: true,
                items: BTreeMap::new(),
                listed_as: None,
                log: Vec::new(),
                hook: None,
            })),
            after_an_empty_listing: None,
        }
    }

    fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().expect("the fake store")
    }

    /// The same store, where `count` operations wait for each other after an empty mark listing.
    fn meeting_after_an_empty_listing(&self, count: usize) -> Self {
        Self {
            store: Arc::clone(&self.store),
            after_an_empty_listing: Some(Arc::new(Barrier::new(count))),
        }
    }

    /// The accounts of the marks in the store, sorted.
    fn marks(&self) -> Vec<String> {
        self.store()
            .items
            .keys()
            .filter(|(service, _)| *service == Kind::Mark.service())
            .map(|(_, account)| account.clone())
            .collect()
    }

    fn opener(&self) -> impl FnOnce() -> Self + Send + 'static {
        let fake = self.clone();
        move || fake
    }

    fn plant(&self, hook: impl FnMut(&mut Store, &Call) -> Option<CallFailure> + Send + 'static) {
        self.store().hook = Some(Box::new(hook));
    }

    fn put(&self, kind: Kind, account: &str, value: &[u8]) {
        self.store()
            .items
            .insert((kind.service(), account.to_owned()), value.to_vec());
    }

    fn has(&self, kind: Kind, account: &str) -> bool {
        self.store()
            .items
            .contains_key(&(kind.service(), account.to_owned()))
    }

    fn log(&self) -> Vec<Call> {
        self.store().log.clone()
    }

    /// Logs `call` and runs the hook; the failure the hook plants, if any.
    fn enter(&self, call: &Call) -> Result<MutexGuard<'_, Store>, CallFailure> {
        let mut store = self.store();
        store.log.push(call.clone());
        if let Some(mut hook) = store.hook.take() {
            let planted = hook(&mut store, call);
            store.hook = Some(hook);
            if let Some(failure) = planted {
                return Err(failure);
            }
        }
        Ok(store)
    }
}

impl KeychainCalls for Fake {
    fn keychain_file(&self) -> KeychainFile {
        self.store().file
    }

    fn interaction_allowed(&self) -> Result<bool, CallFailure> {
        Ok(self.enter(&Call::Interaction)?.interaction_allowed)
    }

    fn own_signature(&self) -> Result<(), CallFailure> {
        self.enter(&Call::Signature)?.signature
    }

    fn status(&self) -> Result<super::super::seam::KeychainStatus, CallFailure> {
        let unlocked = self.enter(&Call::Status)?.unlocked;
        Ok(super::super::seam::KeychainStatus {
            unlocked,
            readable: unlocked,
            writable: unlocked,
        })
    }

    /// Lists in descending order, so the first account listed is not the smallest one.
    fn accounts(
        &self,
        kind: Kind,
        account: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, CallFailure> {
        let store = self.enter(&Call::Accounts(kind))?;
        let listed: Vec<String> = store
            .items
            .keys()
            .rev()
            .filter(|(service, name)| {
                *service == kind.service() && account.is_none_or(|wanted| wanted == name)
            })
            .map(|(_, name)| store.listed_as.clone().unwrap_or_else(|| name.clone()))
            .take(limit)
            .collect();
        drop(store);
        if listed.is_empty() {
            if let (Kind::Mark, None, Some(barrier)) = (kind, account, &self.after_an_empty_listing)
            {
                barrier.wait();
            }
            Err(CallFailure::Status(ITEM_NOT_FOUND))
        } else {
            Ok(listed)
        }
    }

    fn read_value(&self, account: &str) -> Result<StoredValue, CallFailure> {
        let store = self.enter(&Call::Read)?;
        let value = store
            .items
            .get(&(Kind::Item.service(), account.to_owned()))
            .ok_or(CallFailure::Status(ITEM_NOT_FOUND))?;
        Ok(if value.len() == T1Value::LEN {
            StoredValue::Value(Zeroizing::new(value.clone()))
        } else {
            StoredValue::WrongLength
        })
    }

    fn create(&self, kind: Kind, account: &str, value: &[u8]) -> Result<(), CallFailure> {
        let mut store = self.enter(&Call::Create(kind))?;
        let key = (kind.service(), account.to_owned());
        if store.items.contains_key(&key) {
            return Err(CallFailure::Status(super::super::classify::DUPLICATE_ITEM));
        }
        store.items.insert(key, value.to_vec());
        Ok(())
    }

    fn delete(&self, kind: Kind, account: &str) -> Result<(), CallFailure> {
        let mut store = self.enter(&Call::Delete(kind))?;
        store
            .items
            .remove(&(kind.service(), account.to_owned()))
            .map(|_| ())
            .ok_or(CallFailure::Status(ITEM_NOT_FOUND))
    }
}

fn this_boot() -> BootTag {
    BootTag::from_canonical_uuid(
        b"0123abcd-4567-89ef-0123-456789abcdef",
        is_lowercase_hex_digit,
    )
    .expect("a canonical boot id")
}

fn value() -> T1Value {
    let mut value = T1Value::zeroed();
    value.bytes_mut().fill(0x5a);
    value
}

fn prepared(fake: &Fake) -> KeyLocator {
    prepare_locator(SHORT, fake.opener(), &this_boot())
        .expect("a name is prepared")
        .into_locator()
}

/// A prepared and created name, its item, mark and witness in the fake.
fn stored(fake: &Fake) -> KeyLocator {
    let locator = prepared(fake);
    create(SHORT, fake.opener(), || Ok(this_boot()), &locator, &value()).expect("created");
    locator
}

fn read(fake: &Fake, locator: &KeyLocator) -> (Result<usize, FactorSourceError>, RawOutput) {
    let mut out = RawOutput::with_length(T1Value::LEN).expect("a T1 output");
    let answer = raw_output(
        SHORT,
        fake.opener(),
        locator,
        HardwareInput::Stored,
        &mut out,
    );
    (answer, out)
}

fn name_of(locator: &KeyLocator) -> ItemName {
    ItemName::from_locator(locator.bytes()).expect("a canonical name")
}

#[test]
fn a_prepared_name_has_the_pinned_layout_and_one_encoding() {
    let fake = Fake::new();
    let locator = prepared(&fake);
    let bytes = locator.bytes();
    assert_eq!(bytes.len(), 160);
    assert!(bytes.starts_with(b"pigeon-swarm-t1:"));
    let name = name_of(&locator);
    assert_eq!(name.to_locator(), bytes);
    assert!(name.is_from_boot(&this_boot()));
    assert!(
        fake.has(Kind::Mark, name.store_tag().as_str()),
        "the mark is created"
    );
    assert_eq!(
        fake.log(),
        [
            Call::Interaction,
            Call::Signature,
            Call::Status,
            Call::Accounts(Kind::Mark),
            Call::Create(Kind::Mark)
        ]
    );
    let again = name_of(&prepared(&fake));
    assert_eq!(again.store_tag(), name.store_tag(), "the mark is reused");
}

#[test]
fn two_prepares_never_return_the_same_name() {
    let fake = Fake::new();
    let names: std::collections::BTreeSet<Vec<u8>> =
        (0..50).map(|_| prepared(&fake).bytes().to_vec()).collect();
    assert_eq!(names.len(), 50);
}

/// A canonical mark tag that sorts as `number`.
fn numbered_tag(number: usize) -> StoreTag {
    StoreTag::from_attribute(&format!("{number:072}")).expect("a canonical tag")
}

/// Asserts that a value stored under `locator` reads back.
fn assert_stores_and_reads(fake: &Fake, locator: &KeyLocator) {
    let created = create(SHORT, fake.opener(), || Ok(this_boot()), locator, &value());
    assert_eq!(created, Ok(()));
    let (answer, out) = read(fake, locator);
    assert_eq!(answer, Ok(T1Value::LEN));
    assert_eq!(out.bytes(), &[0x5a; T1Value::LEN]);
}

/// Four set-ups that all listed an empty store each add a mark. Each name is valid under its own
/// mark, and the next set-up names under one of them and adds none.
#[test]
fn creations_that_all_listed_an_empty_store_each_store_under_a_valid_mark() {
    let fake = Fake::new();
    let meeting = fake.meeting_after_an_empty_listing(4);
    let locators: Vec<KeyLocator> = std::thread::scope(|scope| {
        let creations: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    prepare_locator(PATIENT, meeting.opener(), &this_boot())
                        .expect("a name is prepared")
                        .into_locator()
                })
            })
            .collect();
        creations
            .into_iter()
            .map(|creation| creation.join().expect("a creation does not panic"))
            .collect()
    });
    let mut tags: Vec<String> = locators
        .iter()
        .map(|locator| name_of(locator).store_tag().as_str().to_owned())
        .collect();
    tags.sort();
    assert_eq!(fake.marks().len(), 4, "every creation listed no mark");
    assert_eq!(tags, fake.marks(), "each name is under its own mark");
    for locator in &locators {
        assert_stores_and_reads(&fake, locator);
    }

    let next = prepared(&fake);

    assert_stores_and_reads(&fake, &next);
    assert!(tags.contains(&name_of(&next).store_tag().as_str().to_owned()));
    assert_eq!(fake.marks(), tags, "no mark is added or replaced");
    assert!(!fake.log().contains(&Call::Delete(Kind::Mark)));
}

/// Three marks are read, in the order listed, and the name takes the smallest of them: here the
/// smallest mark of the store is listed last and is not read. The set-up asks for one listing and
/// changes no mark.
#[test]
fn a_store_with_more_marks_than_are_read_names_under_a_listed_one_and_adds_none() {
    for count in [4, 9] {
        let fake = Fake::new();
        for number in 0..count {
            fake.put(Kind::Mark, numbered_tag(number).as_str(), &[]);
        }
        let marks = fake.marks();

        let locator = prepared(&fake);

        assert_eq!(name_of(&locator).store_tag(), numbered_tag(count - 3));
        assert_eq!(
            fake.log(),
            [
                Call::Interaction,
                Call::Signature,
                Call::Status,
                Call::Accounts(Kind::Mark)
            ]
        );
        assert_stores_and_reads(&fake, &locator);
        assert_eq!(fake.marks(), marks, "{count} marks stay as they are");
    }
}

/// Every mark of a store proves it equally, whatever their number; a tag that is no mark here is
/// the one of another store.
#[test]
fn a_lost_item_under_each_of_four_marks_is_key_loss_beside_its_witness() {
    let fake = Fake::new();
    for number in 0..4 {
        fake.put(Kind::Mark, numbered_tag(number).as_str(), &[]);
    }
    for number in 0..4 {
        let name = ItemName::prepared(&this_boot(), &numbered_tag(number));
        let locator = KeyLocator::new(name.to_locator());
        assert_stores_and_reads(&fake, &locator);
        fake.store()
            .items
            .remove(&(Kind::Item.service(), name.as_str().to_owned()));
        assert_eq!(
            read(&fake, &locator).0,
            Err(FactorSourceError::KeyLost(KeyLossReason::KeyMissing)),
            "mark {number}"
        );
    }
    let elsewhere = ItemName::prepared(&this_boot(), &numbered_tag(4));
    assert_eq!(
        read(&fake, &KeyLocator::new(elsewhere.to_locator())).0,
        Err(FactorSourceError::Temporary(TemporaryReason::AnotherStore))
    );
}

/// A mark whose create passed its bound may still land: that set-up fails for now, and the next
/// one names under the late mark.
#[test]
fn a_mark_that_lands_after_the_bound_is_used_by_the_next_creation() {
    let fake = Fake::new();
    let (creating, started) = std::sync::mpsc::channel();
    fake.plant(move |_, call| {
        if *call == Call::Create(Kind::Mark) {
            creating.send(()).expect("the test waits for the create");
            sleep(SHORT.call * 2);
        }
        None
    });
    assert_eq!(
        prepare_locator(SHORT, fake.opener(), &this_boot()).err(),
        Some(FactorSourceError::Temporary(
            TemporaryReason::ServiceInterrupted
        ))
    );
    started.recv().expect("the mark create started");
    // The create holds the lock of the store until its mark is in, so this waits for it.
    let landed = fake.marks();
    assert_eq!(landed.len(), 1, "the mark landed late");

    let locator = prepared(&fake);

    assert_eq!(name_of(&locator).store_tag().as_str(), landed[0]);
    assert_stores_and_reads(&fake, &locator);
    assert_eq!(fake.marks(), landed);
}

#[test]
fn a_store_with_a_bad_mark_is_unclassified_and_a_locked_one_is_store_locked() {
    let fake = Fake::new();
    fake.put(Kind::Mark, "not a tag", &[]);
    assert_eq!(
        prepare_locator(SHORT, fake.opener(), &this_boot()).err(),
        Some(UNCLASSIFIED)
    );
    let fake = Fake::new();
    fake.store().unlocked = false;
    assert_eq!(
        prepare_locator(SHORT, fake.opener(), &this_boot()).err(),
        Some(LOCKED)
    );
}

#[test]
fn a_non_canonical_or_empty_name_is_refused_before_any_store_call() {
    let fake = Fake::new();
    let canonical = name_of(&stored(&fake)).to_locator();
    let calls_before = fake.log().len();
    let mut upper = canonical.clone();
    *upper.last_mut().expect("a byte") = b'A';
    let refused: [Vec<u8>; 5] = [
        Vec::new(),
        upper,
        [canonical.as_slice(), b"\0"].concat(),
        [
            b"pigeon-swarm-t2:".as_slice(),
            canonical.get(16..).expect("digits"),
        ]
        .concat(),
        canonical.get(..159).expect("a prefix").to_vec(),
    ];
    for bytes in refused {
        let locator = KeyLocator::new(bytes);
        let created = create(SHORT, fake.opener(), || Ok(this_boot()), &locator, &value());
        assert_eq!(created, Err(ADAPTER_FAULT));
        assert_eq!(
            remove(SHORT, fake.opener(), || Ok(this_boot()), &locator),
            Err(ADAPTER_FAULT)
        );
        assert_eq!(
            read(&fake, &locator).0,
            Err(FactorSourceError::KeyLost(KeyLossReason::KeyRejected))
        );
    }
    let another_boot = KeyLocator::new(
        ItemName::prepared(
            &this_boot().another_boot(),
            &name_of(&KeyLocator::new(canonical)).store_tag(),
        )
        .to_locator(),
    );
    assert_eq!(
        create(
            SHORT,
            fake.opener(),
            || Ok(this_boot()),
            &another_boot,
            &value()
        ),
        Err(ADAPTER_FAULT)
    );
    assert_eq!(fake.log().len(), calls_before, "no store call");
}

#[test]
fn the_item_round_trips_and_is_removed_with_its_witness() {
    let fake = Fake::new();
    let locator = stored(&fake);
    let name = name_of(&locator);
    assert!(fake.has(Kind::Witness, name.as_str()));
    let (answer, out) = read(&fake, &locator);
    assert_eq!(answer, Ok(T1Value::LEN));
    assert_eq!(out.bytes(), &[0x5a; 32]);
    assert_eq!(
        remove(SHORT, fake.opener(), || Ok(this_boot()), &locator),
        Ok(Removal::Deleted)
    );
    assert!(!fake.has(Kind::Item, name.as_str()));
    assert!(!fake.has(Kind::Witness, name.as_str()));
    assert!(
        fake.has(Kind::Mark, name.store_tag().as_str()),
        "a mark is never deleted"
    );
}

#[test]
fn create_refuses_a_listed_name_and_a_name_without_its_mark() {
    let fake = Fake::new();
    let locator = stored(&fake);
    assert_eq!(
        create(SHORT, fake.opener(), || Ok(this_boot()), &locator, &value()),
        Err(UNCLASSIFIED)
    );
    let fake = Fake::new();
    let locator = prepared(&fake);
    fake.store().items.clear();
    assert_eq!(
        create(SHORT, fake.opener(), || Ok(this_boot()), &locator, &value()),
        Err(UNCLASSIFIED)
    );
    assert!(!fake.has(Kind::Item, name_of(&locator).as_str()));
}

#[test]
fn an_absence_with_the_mark_and_the_witness_is_key_loss_and_otherwise_temporary() {
    let fake = Fake::new();
    let locator = stored(&fake);
    let name = name_of(&locator);
    fake.store()
        .items
        .remove(&(Kind::Item.service(), name.as_str().to_owned()));
    assert_eq!(
        read(&fake, &locator).0,
        Err(FactorSourceError::KeyLost(KeyLossReason::KeyMissing))
    );
    fake.store()
        .items
        .remove(&(Kind::Witness.service(), name.as_str().to_owned()));
    assert_eq!(read(&fake, &locator).0, Err(UNCLASSIFIED));
}

#[test]
fn a_removal_of_an_absence_is_final_only_for_another_boot_beside_the_witness() {
    let fake = Fake::new();
    let locator = stored(&fake);
    let name = name_of(&locator);
    fake.store()
        .items
        .remove(&(Kind::Item.service(), name.as_str().to_owned()));
    let of_this_boot = remove(SHORT, fake.opener(), || Ok(this_boot()), &locator);
    assert_eq!(of_this_boot, Ok(Removal::AbsentPending));
    let after_a_reboot = remove(
        SHORT,
        fake.opener(),
        || Ok(this_boot().another_boot()),
        &locator,
    );
    assert_eq!(after_a_reboot, Ok(Removal::AbsentFinal));
}

#[test]
fn a_delete_of_a_gone_item_is_deleted_only_when_the_name_is_no_longer_listed() {
    let fake = Fake::new();
    let locator = stored(&fake);
    fake.plant(|_, call| {
        (*call == Call::Delete(Kind::Item)).then_some(CallFailure::Status(ITEM_NOT_FOUND))
    });
    assert_eq!(
        remove(SHORT, fake.opener(), || Ok(this_boot()), &locator),
        Err(UNCLASSIFIED),
        "still listed"
    );
    let fake = Fake::new();
    let locator = stored(&fake);
    let item = (Kind::Item.service(), name_of(&locator).as_str().to_owned());
    fake.plant(move |store, call| {
        (*call == Call::Delete(Kind::Item)).then(|| {
            store.items.remove(&item);
            CallFailure::Status(ITEM_NOT_FOUND)
        })
    });
    assert_eq!(
        remove(SHORT, fake.opener(), || Ok(this_boot()), &locator),
        Ok(Removal::Deleted)
    );
}

#[test]
fn a_stored_value_that_is_not_32_bytes_is_refused() {
    for length in [0, 31, 33, 4096] {
        let fake = Fake::new();
        let locator = stored(&fake);
        fake.put(Kind::Item, name_of(&locator).as_str(), &vec![0xa5; length]);
        let (answer, out) = read(&fake, &locator);
        assert_eq!(answer, Err(ADAPTER_FAULT), "length {length}");
        assert_eq!(out.bytes(), &[0; 32], "length {length}");
    }
}

#[test]
fn a_call_past_its_bound_is_service_interrupted_and_writes_nothing() {
    let fake = Fake::new();
    let locator = stored(&fake);
    fake.plant(|_, call| {
        if *call == Call::Read {
            sleep(SHORT.call * 2);
        }
        None
    });
    let (answer, out) = read(&fake, &locator);
    assert_eq!(
        answer,
        Err(FactorSourceError::Temporary(
            TemporaryReason::ServiceInterrupted
        ))
    );
    assert_eq!(out.bytes(), &[0; 32]);
}

#[test]
fn read_refused_while_locked_is_store_locked_and_while_unlocked_is_permission_denied() {
    for (unlocked, answer) in [
        (false, LOCKED),
        (
            true,
            FactorSourceError::Temporary(TemporaryReason::PermissionDenied),
        ),
    ] {
        let fake = Fake::new();
        let locator = stored(&fake);
        fake.store().unlocked = unlocked;
        fake.plant(|_, call| {
            (*call == Call::Read).then_some(CallFailure::Status(INTERACTION_NOT_ALLOWED))
        });
        assert_eq!(read(&fake, &locator).0, Err(answer), "unlocked {unlocked}");
        fake.plant(|_, call| {
            (*call == Call::Delete(Kind::Item))
                .then_some(CallFailure::Status(INTERACTION_NOT_ALLOWED))
        });
        assert_eq!(
            remove(SHORT, fake.opener(), || Ok(this_boot()), &locator),
            Err(answer),
            "unlocked {unlocked}"
        );
    }
}

/// The two answers of a build without an Apple-issued signature: another signature, an ad-hoc
/// one included, and no signature.
const NOT_ISSUED_BY_APPLE: [i32; 2] = [REQUIREMENT_FAILED, UNSIGNED];

/// Such a build sets up no Keychain key (ADR 0008 section 2.3 rule 3): the next build could not
/// read it. The keychain is not reached, whatever its state.
#[test]
fn a_build_without_a_signature_of_apple_has_no_store_and_prepares_no_name() {
    for status in NOT_ISSUED_BY_APPLE {
        for unlocked in [true, false] {
            let fake = Fake::new();
            fake.store().signature = Err(CallFailure::Status(status));
            fake.store().unlocked = unlocked;
            assert_eq!(
                available(SHORT, fake.opener()),
                Availability::Absent,
                "{status}"
            );
            assert_eq!(
                prepare_locator(SHORT, fake.opener(), &this_boot()).err(),
                Some(FactorSourceError::Temporary(
                    TemporaryReason::ServiceUnavailable
                )),
                "{status}"
            );
            assert_eq!(
                fake.log(),
                [
                    Call::Interaction,
                    Call::Signature,
                    Call::Interaction,
                    Call::Signature
                ]
            );
            assert!(fake.store().items.is_empty(), "nothing is stored");
        }
    }
}

/// A check of the signature without a verdict is no present and no absent store: the set-up is
/// tried again. A status that the keychain tables know has no row of its own here.
#[test]
fn a_signature_check_without_a_verdict_is_temporary_and_prepares_no_name() {
    const STATIC_CODE_CHANGED: i32 = -67034;
    let failures = [
        CallFailure::Status(STATIC_CODE_CHANGED),
        CallFailure::Status(REQUIREMENT_FAILED + 1),
        CallFailure::Status(UNSIGNED - 1),
        CallFailure::Status(INTERACTION_NOT_ALLOWED),
        CallFailure::Malformed,
    ];
    for failure in failures {
        let fake = Fake::new();
        fake.store().signature = Err(failure);
        assert_eq!(
            available(SHORT, fake.opener()),
            Availability::Temporary(TemporaryReason::Unclassified),
            "{failure:?}"
        );
        assert_eq!(
            prepare_locator(SHORT, fake.opener(), &this_boot()).err(),
            Some(UNCLASSIFIED),
            "{failure:?}"
        );
        assert!(fake.store().items.is_empty(), "nothing is stored");
    }
}

/// The read and the removal never ask for the signature, so a build that has a Keychain key
/// opens it and removes it, whatever signed the build.
#[test]
fn a_stored_key_is_read_and_removed_by_a_build_without_a_signature_of_apple() {
    for status in NOT_ISSUED_BY_APPLE {
        let fake = Fake::new();
        let locator = stored(&fake);
        fake.store().signature = Err(CallFailure::Status(status));
        fake.store().log.clear();

        let (answer, out) = read(&fake, &locator);
        assert_eq!(answer, Ok(T1Value::LEN));
        assert_eq!(out.bytes(), &[0x5a; T1Value::LEN]);
        assert_eq!(
            remove(SHORT, fake.opener(), || Ok(this_boot()), &locator),
            Ok(Removal::Deleted)
        );

        assert!(!fake.has(Kind::Item, name_of(&locator).as_str()));
        assert!(!fake.log().contains(&Call::Signature), "{:?}", fake.log());
    }
}

/// The partition check refuses the item of another build. The refusal is told apart from a
/// locked store, and the read deletes and writes nothing.
#[test]
fn a_read_that_an_unlocked_keychain_refuses_is_permission_denied_and_keeps_the_item() {
    for status in [AUTH_FAILED, NO_ACCESS_FOR_ITEM] {
        let fake = Fake::new();
        let locator = stored(&fake);
        let items = fake.store().items.clone();
        fake.plant(move |_, call| (*call == Call::Read).then_some(CallFailure::Status(status)));
        fake.store().log.clear();

        let (answer, out) = read(&fake, &locator);

        assert_eq!(
            answer,
            Err(FactorSourceError::Temporary(
                TemporaryReason::PermissionDenied
            )),
            "{status}"
        );
        assert_eq!(out.bytes(), &[0; T1Value::LEN]);
        assert_eq!(fake.store().items, items);
        assert_eq!(
            fake.log(),
            [
                Call::Interaction,
                Call::Status,
                Call::Accounts(Kind::Mark),
                Call::Accounts(Kind::Item),
                Call::Read
            ]
        );
    }
}

#[test]
fn interaction_allowed_is_an_adapter_fault_before_any_keychain_call() {
    let fake = Fake::new();
    let locator = stored(&fake);
    fake.store().interaction_allowed = true;
    fake.store().log.clear();
    assert_eq!(
        available(SHORT, fake.opener()),
        Availability::Temporary(TemporaryReason::AdapterFault)
    );
    assert_eq!(
        prepare_locator(SHORT, fake.opener(), &this_boot()).err(),
        Some(ADAPTER_FAULT)
    );
    assert_eq!(
        create(SHORT, fake.opener(), || Ok(this_boot()), &locator, &value()),
        Err(ADAPTER_FAULT)
    );
    assert_eq!(read(&fake, &locator).0, Err(ADAPTER_FAULT));
    assert_eq!(
        remove(SHORT, fake.opener(), || Ok(this_boot()), &locator),
        Err(ADAPTER_FAULT)
    );
    assert!(
        fake.log().iter().all(|call| *call == Call::Interaction),
        "{:?}",
        fake.log()
    );
    assert_eq!(fake.log().len(), 5);
}

#[test]
fn the_closing_mark_read_comes_before_the_value_reaches_out() {
    let fake = Fake::new();
    let locator = stored(&fake);
    let mark = name_of(&locator).store_tag();
    let mut mark_reads = 0;
    fake.plant(move |store, call| {
        if *call == Call::Accounts(Kind::Mark) {
            mark_reads += 1;
            if mark_reads == 2 {
                store
                    .items
                    .remove(&(Kind::Mark.service(), mark.as_str().to_owned()));
            }
        }
        None
    });
    fake.store().log.clear();
    let (answer, out) = read(&fake, &locator);
    assert_eq!(answer, Err(UNCLASSIFIED));
    assert_eq!(out.bytes(), &[0; 32], "the value never reaches out");
    assert_eq!(
        fake.log(),
        [
            Call::Interaction,
            Call::Status,
            Call::Accounts(Kind::Mark),
            Call::Accounts(Kind::Item),
            Call::Read,
            Call::Accounts(Kind::Mark)
        ]
    );
}

#[test]
fn a_signed_build_is_absent_only_without_the_keychain_file() {
    let rows = [
        (KeychainFile::Missing, true, Availability::Absent),
        (KeychainFile::Regular, true, Availability::Present),
        (
            KeychainFile::Regular,
            false,
            Availability::Temporary(TemporaryReason::StoreLocked),
        ),
        (
            KeychainFile::NoHome,
            true,
            Availability::Temporary(TemporaryReason::Unclassified),
        ),
        (
            KeychainFile::NotARegularFile,
            true,
            Availability::Temporary(TemporaryReason::Unclassified),
        ),
        (
            KeychainFile::Unreadable,
            true,
            Availability::Temporary(TemporaryReason::Unclassified),
        ),
    ];
    for (file, unlocked, answer) in rows {
        let fake = Fake::new();
        fake.store().file = file;
        fake.store().unlocked = unlocked;
        assert_eq!(available(SHORT, fake.opener()), answer, "{file:?}");
    }
}

#[test]
fn a_read_with_another_input_or_another_output_length_is_an_adapter_fault_before_any_call() {
    let fake = Fake::new();
    let locator = stored(&fake);
    let calls_before = fake.log().len();
    let message = [0; 32];
    let mut out = RawOutput::with_length(T1Value::LEN).expect("a T1 output");
    let another_input = raw_output(
        SHORT,
        fake.opener(),
        &locator,
        HardwareInput::HmacMessage(&message),
        &mut out,
    );
    assert_eq!(another_input, Err(ADAPTER_FAULT));
    let mut longer = RawOutput::with_length(T1Value::LEN + 1).expect("a longer output");
    let another_length = raw_output(
        SHORT,
        fake.opener(),
        &locator,
        HardwareInput::Stored,
        &mut longer,
    );
    assert_eq!(another_length, Err(ADAPTER_FAULT));
    assert_eq!(fake.log().len(), calls_before, "no store call");
}

#[test]
fn an_exact_search_that_lists_another_account_is_unclassified() {
    let fake = Fake::new();
    let locator = stored(&fake);
    fake.store().listed_as = Some("another-account".to_owned());
    let (answer, out) = read(&fake, &locator);
    assert_eq!(answer, Err(UNCLASSIFIED));
    assert_eq!(out.bytes(), &[0; 32]);
}
