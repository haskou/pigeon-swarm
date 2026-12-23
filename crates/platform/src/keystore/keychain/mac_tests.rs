// SPDX-License-Identifier: AGPL-3.0-only
//! The real-keychain tests of the adapter (macOS only, ignored: they write to the login keychain
//! of the user who runs them and run only on a Mac, with `--run-ignored only`). Every item they
//! create they remove again, with two exceptions: a mark is never deleted, as in the product,
//! and the item of the access-list test stays for the oracle, which reads its access list and
//! removes it.
//!
//! A test program has an ad-hoc signature, which sets up no key. The tests of the item rules
//! therefore run on [`SignedBuild`]; the tests of the signature itself run on the product's
//! keychain.
#![cfg(target_os = "macos")]

use super::calls::PinnedKeychain;
use super::classify::CallFailure;
use super::driver;
use super::seam::{KeychainCalls, KeychainFile, KeychainStatus, Kind, StoredValue};
use super::worker::Bounds;
use crate::keystore::t1_name::{ItemName, StoreTag};
use crate::keystore::{
    Availability, FactorSourceError, HardwareInput, KeyLocator, KeyLossReason, RawOutput, Removal,
    T1Value, TemporaryReason,
};

const LOCKED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::StoreLocked);

/// The real login keychain, asked by a program whose signature passes the check. Every other
/// call is the one of the product.
struct SignedBuild(PinnedKeychain);

impl KeychainCalls for SignedBuild {
    fn keychain_file(&self) -> KeychainFile {
        self.0.keychain_file()
    }

    fn interaction_allowed(&self) -> Result<bool, CallFailure> {
        self.0.interaction_allowed()
    }

    fn own_signature(&self) -> Result<(), CallFailure> {
        Ok(())
    }

    fn status(&self) -> Result<KeychainStatus, CallFailure> {
        self.0.status()
    }

    fn accounts(
        &self,
        kind: Kind,
        account: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, CallFailure> {
        self.0.accounts(kind, account, limit)
    }

    fn read_value(&self, account: &str) -> Result<StoredValue, CallFailure> {
        self.0.read_value(account)
    }

    fn create(&self, kind: Kind, account: &str, value: &[u8]) -> Result<(), CallFailure> {
        self.0.create(kind, account, value)
    }

    fn delete(&self, kind: Kind, account: &str) -> Result<(), CallFailure> {
        self.0.delete(kind, account)
    }
}

fn open() -> SignedBuild {
    SignedBuild(PinnedKeychain::of_the_effective_user())
}

fn value() -> T1Value {
    let mut value = T1Value::zeroed();
    value.bytes_mut().fill(0x5a);
    value
}

fn prepared() -> KeyLocator {
    let boot = super::calls::of_this_boot().expect("the boot session id");
    driver::prepare_locator(Bounds::OF_THE_STORE, open, &boot)
        .expect("a name is prepared")
        .into_locator()
}

fn created() -> KeyLocator {
    let locator = prepared();
    driver::create(
        Bounds::OF_THE_STORE,
        open,
        super::calls::of_this_boot,
        &locator,
        &value(),
    )
    .expect("the item is created");
    locator
}

fn read(locator: &KeyLocator) -> (Result<usize, FactorSourceError>, RawOutput) {
    let mut out = RawOutput::with_length(T1Value::LEN).expect("a T1 output");
    let answer = driver::raw_output(
        Bounds::OF_THE_STORE,
        open,
        locator,
        HardwareInput::Stored,
        &mut out,
    );
    (answer, out)
}

fn removed(locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
    driver::remove(
        Bounds::OF_THE_STORE,
        open,
        super::calls::of_this_boot,
        locator,
    )
}

fn name_of(locator: &KeyLocator) -> ItemName {
    ItemName::from_locator(locator.bytes()).expect("a canonical name")
}

#[test]
#[ignore = "writes to the login keychain; run on a Mac only"]
fn the_t1_item_round_trips_in_the_login_keychain_and_is_removed() {
    let locator = created();
    let (answer, out) = read(&locator);
    assert_eq!(answer, Ok(T1Value::LEN));
    assert_eq!(out.bytes(), &[0x5a; 32]);
    assert_eq!(removed(&locator), Ok(Removal::Deleted));
}

#[test]
#[ignore = "writes to the login keychain; run on a Mac only"]
fn the_item_is_not_synchronizable_and_lies_in_the_pinned_keychain() {
    let locator = created();
    let name = name_of(&locator);
    let listed = open().accounts(Kind::Item, Some(name.as_str()), 2);
    assert_eq!(listed, Ok(vec![name.as_str().to_owned()]));
    assert_eq!(removed(&locator), Ok(Removal::Deleted));
}

#[test]
#[ignore = "needs the login keychain locked first (security lock-keychain); run on a Mac only"]
fn a_locked_login_keychain_answers_store_locked_inside_the_bound_without_a_dialog() {
    let status = open().status().expect("the status of the login keychain");
    assert!(!status.unlocked, "lock the login keychain before this test");
    let boot = super::calls::of_this_boot().expect("the boot session id");
    // A canonical name of this boot that no store holds: every item call below reaches the
    // locked keychain, which answers without a dialog because interaction is off.
    let locator =
        KeyLocator::new(ItemName::prepared(&boot, &StoreTag::new_unique(&boot)).to_locator());
    let within_the_bound = |method: &str, run: &dyn Fn() -> bool| {
        let started = std::time::Instant::now();
        assert!(run(), "{method}: not StoreLocked");
        assert!(
            started.elapsed() < Bounds::OF_THE_STORE.operation,
            "{method}: past the bound"
        );
    };
    within_the_bound("available", &|| {
        driver::available(Bounds::OF_THE_STORE, open)
            == Availability::Temporary(TemporaryReason::StoreLocked)
    });
    within_the_bound("prepare_locator", &|| {
        driver::prepare_locator(Bounds::OF_THE_STORE, open, &boot).err() == Some(LOCKED)
    });
    within_the_bound("create", &|| {
        driver::create(
            Bounds::OF_THE_STORE,
            open,
            super::calls::of_this_boot,
            &locator,
            &value(),
        ) == Err(LOCKED)
    });
    within_the_bound("raw_output", &|| read(&locator).0 == Err(LOCKED));
    within_the_bound("remove", &|| removed(&locator) == Err(LOCKED));
}

#[test]
#[ignore = "reads the item an earlier build created; run on a Mac only"]
fn a_rebuilt_binary_reads_the_item_of_an_earlier_build() {
    let Some(locator) = std::env::var_os("PIGEON_EARLIER_BUILD_LOCATOR") else {
        panic!("set PIGEON_EARLIER_BUILD_LOCATOR to the locator the earlier build printed");
    };
    let locator = KeyLocator::new(locator.into_encoded_bytes());
    let (answer, _) = read(&locator);
    let refusal = open().read_value(name_of(&locator).as_str()).err();
    println!("the read answers {answer:?}, the call itself {refusal:?}");
    let denied = Err(FactorSourceError::Temporary(
        TemporaryReason::PermissionDenied,
    ));
    assert!(answer == Ok(T1Value::LEN) || answer == denied, "{answer:?}");
    let removal = removed(&locator);
    println!("the removal answers {removal:?}");
    // The system refuses the value to another build, not the removal of the item.
    assert_eq!(removal, Ok(Removal::Deleted));
}

#[test]
#[ignore = "writes to the login keychain; the oracle reads the access list; run on a Mac only"]
fn the_access_list_admits_any_application_and_the_partition_is_recorded() {
    let locator = created();
    println!(
        "locator for the oracle: {}",
        String::from_utf8_lossy(locator.bytes())
    );
    assert_eq!(read(&locator).0, Ok(T1Value::LEN));
}

#[test]
#[ignore = "writes to the login keychain; run on a Mac only"]
fn an_absence_with_the_mark_and_the_witness_is_key_lost_and_without_the_witness_is_temporary() {
    let locator = created();
    let name = name_of(&locator);
    open()
        .delete(Kind::Item, name.as_str())
        .expect("the item is deleted past the adapter");
    assert_eq!(
        read(&locator).0,
        Err(FactorSourceError::KeyLost(KeyLossReason::KeyMissing))
    );
    open()
        .delete(Kind::Witness, name.as_str())
        .expect("the witness is deleted past the adapter");
    assert_eq!(
        read(&locator).0,
        Err(FactorSourceError::Temporary(TemporaryReason::Unclassified))
    );
}

/// A name prepared in a store whose mark the login keychain does not hold: the keychain proves
/// the item absent, and the read says another store, never key loss (ADR 0008 section 3).
#[test]
#[ignore = "reads the login keychain; run on a Mac only"]
fn an_absence_in_a_keychain_without_the_mark_of_the_name_is_another_store() {
    let boot = super::calls::of_this_boot().expect("the boot session id");
    let locator =
        KeyLocator::new(ItemName::prepared(&boot, &StoreTag::new_unique(&boot)).to_locator());
    let (answer, out) = read(&locator);
    assert_eq!(
        answer,
        Err(FactorSourceError::Temporary(TemporaryReason::AnotherStore))
    );
    assert_eq!(out.bytes(), &[0; 32], "out stays untouched");
}

#[test]
#[ignore = "writes to the login keychain; run on a Mac only"]
fn create_refuses_a_name_already_in_the_store() {
    let locator = created();
    let again = driver::create(
        Bounds::OF_THE_STORE,
        open,
        super::calls::of_this_boot,
        &locator,
        &value(),
    );
    assert_eq!(
        again,
        Err(FactorSourceError::Temporary(TemporaryReason::Unclassified))
    );
    assert_eq!(removed(&locator), Ok(Removal::Deleted));
}

#[test]
#[ignore = "reads the login keychain; run on a Mac only"]
fn interaction_stays_off_for_the_process_after_the_first_call() {
    assert_eq!(open().interaction_allowed(), Ok(false));
    let _ = driver::available(Bounds::OF_THE_STORE, open);
    assert_eq!(pigeon_macos::keychain::interaction_allowed(), Ok(false));
}

#[test]
#[ignore = "reads the kernel boot session id; run on a Mac only"]
fn the_boot_tag_is_the_boot_session_uuid() {
    let bytes = pigeon_macos::boot_session::read_boot_session_id().expect("the boot session id");
    let digits: String = bytes
        .iter()
        .filter(|byte| byte.is_ascii_hexdigit())
        .map(|byte| char::from(byte.to_ascii_lowercase()))
        .collect();
    let tag = super::calls::of_this_boot().expect("a canonical boot session id");
    assert_eq!(tag.as_str(), digits);
}

/// The product's own answer for a program without an Apple-issued signature: no store, so the
/// first run makes a password-only profile, and no name, so no mark is added.
#[test]
#[ignore = "reads the login keychain; run on a Mac only, with an ad-hoc signature"]
fn an_ad_hoc_build_has_no_store_and_adds_no_mark() {
    let product = PinnedKeychain::of_the_effective_user;
    println!("the signature check: {:?}", product().own_signature());
    let marks = || open().accounts(Kind::Mark, None, usize::from(u8::MAX));
    assert_eq!(open().interaction_allowed(), Ok(false));
    let before = marks();
    assert_eq!(
        driver::available(Bounds::OF_THE_STORE, product),
        Availability::Absent
    );
    let boot = super::calls::of_this_boot().expect("the boot session id");
    assert_eq!(
        driver::prepare_locator(Bounds::OF_THE_STORE, product, &boot).err(),
        Some(FactorSourceError::Temporary(
            TemporaryReason::ServiceUnavailable
        ))
    );
    assert_eq!(marks(), before);
}
