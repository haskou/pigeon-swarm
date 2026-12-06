// SPDX-License-Identifier: AGPL-3.0-only
//! The one transaction helper on a real profile: a closure that fails rolls
//! every write back and its error comes out unchanged, whatever the error type
//! is; a closure that succeeds stores its writes together.

use pigeon_store::{
    database::Transaction,
    error::{SessionError, StoreError},
};

use crate::{
    error::{SdkError, StoreCause},
    profile::Profile,
    profile::devices::own_observation::tests::Scene,
};

/// An error type of its own, as `ReceiveError` is: a failure of the
/// transaction itself reaches it through `From<StoreError>` only.
#[derive(Debug, PartialEq, Eq)]
enum Own {
    Refused,
    Store(StoreError),
}

impl From<StoreError> for Own {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

const NAME: &str = "transaction-test-record";

fn stored(profile: &Profile) -> Option<Vec<u8>> {
    profile
        .database
        .get(NAME)
        .unwrap()
        .map(|value| value.to_vec())
}

fn write(transaction: &Transaction<'_>) {
    assert!(transaction.put_if_absent(NAME, b"written").unwrap());
}

#[test]
fn a_closure_that_succeeds_stores_its_writes_and_returns_its_value() {
    let scene = Scene::new();

    let value = scene
        .profile
        .transact_with::<_, Own>(|transaction| {
            write(transaction);
            Ok(7_u8)
        })
        .unwrap();

    assert_eq!(value, 7);
    assert_eq!(stored(&scene.profile), Some(b"written".to_vec()));
}

#[test]
fn an_error_of_the_closures_own_type_rolls_the_writes_back_and_comes_out_unchanged() {
    let scene = Scene::new();

    let outcome = scene.profile.transact_with::<(), Own>(|transaction| {
        write(transaction);
        Err(Own::Refused)
    });

    assert_eq!(outcome, Err(Own::Refused));
    assert_eq!(stored(&scene.profile), None);
}

#[test]
fn a_store_error_of_the_closure_rolls_back_and_comes_out_as_it_is() {
    let scene = Scene::new();

    let outcome = scene.profile.transact_with::<(), Own>(|transaction| {
        write(transaction);
        Err(Own::Store(StoreError::Session(
            SessionError::SessionRecordChanged,
        )))
    });

    assert_eq!(
        outcome,
        Err(Own::Store(StoreError::Session(
            SessionError::SessionRecordChanged
        )))
    );
    assert_eq!(stored(&scene.profile), None);
}

#[test]
fn the_sdk_form_keeps_a_store_error_and_any_other_error_as_they_are() {
    let scene = Scene::new();

    let store = scene.profile.transact::<()>(|transaction| {
        write(transaction);
        Err(SdkError::Store(StoreCause(StoreError::Session(
            SessionError::SessionRecordChanged,
        ))))
    });
    let other = scene.profile.transact::<()>(|transaction| {
        write(transaction);
        Err(SdkError::OwnDeviceRemoved)
    });

    assert!(matches!(
        store,
        Err(SdkError::Store(StoreCause(StoreError::Session(
            SessionError::SessionRecordChanged
        ))))
    ));
    assert!(matches!(other, Err(SdkError::OwnDeviceRemoved)));
    assert_eq!(stored(&scene.profile), None);
}

#[test]
fn a_failed_closure_never_comes_out_as_a_session_record_not_written() {
    let scene = Scene::new();

    let outcome = scene.profile.transact_with::<(), Own>(|transaction| {
        write(transaction);
        Err(Own::Refused)
    });

    assert_ne!(
        outcome,
        Err(Own::Store(StoreError::Session(
            SessionError::SessionRecordNotWritten
        )))
    );
    assert_eq!(outcome, Err(Own::Refused));
    assert_eq!(stored(&scene.profile), None);
}
