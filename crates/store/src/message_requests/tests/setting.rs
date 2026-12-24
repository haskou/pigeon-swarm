// SPDX-License-Identifier: AGPL-3.0-only
//! The setting that refuses the first messages of strangers in a real database: off without a
//! record, one byte while on, damage read as on by a receive and reported by the getter, and never
//! counted as a request.

use super::fixtures::{Stranger, plant_request};
use crate::database::{Database, RawRecords};
use crate::error::{MessageRequestError, StoreError};
use crate::message_requests::{
    REQUEST_PAGE_ROWS, count_in, heads_in, names, page_in, plant_stranger_setting_for_a_test,
    receive_refuses_strangers, receive_refuses_strangers_in, refuses_strangers,
    set_refuses_strangers_in,
};
use crate::test_fixture::Profile;

const NAME: &str = "message-request.v1.refuse-strangers";

fn set(database: &Database, refuse: bool) {
    database
        .transaction(|transaction| set_refuses_strangers_in(transaction, refuse))
        .unwrap();
}

fn stored(database: &Database) -> Option<Vec<u8>> {
    RawRecords::get(database, NAME)
        .unwrap()
        .map(|value| value.to_vec())
}

/// What the getter, a receive and a receive inside a transaction read.
fn readings(database: &Database) -> (Result<bool, StoreError>, bool, bool) {
    (
        refuses_strangers(database),
        receive_refuses_strangers(database).unwrap(),
        database.transaction(receive_refuses_strangers_in).unwrap(),
    )
}

#[test]
fn the_setting_is_off_with_no_record_and_is_one_byte_while_it_is_on() {
    let profile = Profile::new();
    assert_eq!(names::REFUSE_STRANGERS, NAME);
    assert_eq!(stored(&profile.database), None);
    assert!(matches!(
        readings(&profile.database),
        (Ok(false), false, false)
    ));

    set(&profile.database, true);

    assert_eq!(stored(&profile.database), Some(vec![0x01]));
    assert!(matches!(
        readings(&profile.database),
        (Ok(true), true, true)
    ));

    set(&profile.database, false);

    assert_eq!(stored(&profile.database), None, "off leaves no record");
    assert!(matches!(
        readings(&profile.database),
        (Ok(false), false, false)
    ));
}

#[test]
fn a_malformed_setting_is_on_for_a_receive_an_error_for_the_getter_and_replaced_by_a_write() {
    let profile = Profile::new();
    for value in [&[][..], &[0x00], &[0x02], &[0x01, 0x01], &[0x01, 0x00]] {
        for refuse in [true, false] {
            plant_stranger_setting_for_a_test(&profile.database, value).unwrap();
            assert_eq!(stored(&profile.database).as_deref(), Some(value));

            assert!(
                matches!(
                    readings(&profile.database),
                    (
                        Err(StoreError::MessageRequest(
                            MessageRequestError::StrangerSettingMalformed
                        )),
                        true,
                        true
                    )
                ),
                "{value:?}"
            );

            set(&profile.database, refuse);

            assert_eq!(refuses_strangers(&profile.database).unwrap(), refuse);
        }
    }
}

#[test]
fn the_setting_is_no_request() {
    let profile = Profile::new();
    let stranger = Stranger::new(1);
    plant_request(&profile.database, &stranger, 10, false, &[]);
    let requests = || {
        profile
            .database
            .transaction(|transaction| {
                let page = page_in(transaction, 0, REQUEST_PAGE_ROWS)?;
                Ok::<_, StoreError>((
                    count_in(transaction)?,
                    heads_in(transaction)?.len(),
                    page.rows().len(),
                    page.unreadable(),
                ))
            })
            .unwrap()
    };
    let before = requests();
    assert_eq!(before, (1, 1, 1, 0));

    set(&profile.database, true);

    assert_eq!(requests(), before);
}
