// SPDX-License-Identifier: AGPL-3.0-only
//! The row of one contact read by its account through the owned handle: it is the row the contact
//! list gives, an account the list neither holds nor counts gives none, and a contact the list
//! leaves out and counts is an error and never "no contact".

use pigeon_crypto::mothers;
use pigeon_store::{error::StoreError, local_names::LocalName};

use super::super::message_requests::{FIRST_SEEN, requested};
use super::{
    Peer, SEED_F, SEED_G, SEED_H, added, added_as, added_by_username, change_keys, hold_profile,
    home_with, names, of, running, size, verify, walk,
};
use crate::{
    Profile,
    error::{SdkError, StoreCause},
    handle::{
        ContactAddedBy, ContactHasWritten, ContactRow, ContactTrustState, HandleError,
        tests::{fixture::within, net::Script},
    },
    identifiers::AccountId,
};

/// Every field of a row, to compare two reads of one contact.
#[derive(Debug, PartialEq)]
struct Fields {
    account: AccountId,
    name: String,
    has_display_name: bool,
    local_name: Option<String>,
    username: Option<String>,
    trust: ContactTrustState,
    added_by: ContactAddedBy,
    has_written: ContactHasWritten,
}

fn fields(row: &ContactRow) -> Fields {
    Fields {
        account: row.account_id(),
        name: row.name().to_owned(),
        has_display_name: row.has_display_name(),
        local_name: row.local_name().map(str::to_owned),
        username: row.username().map(str::to_owned),
        trust: row.trust(),
        added_by: row.added_by(),
        has_written: row.has_written(),
    }
}

/// Seven contacts, no two of them alike in what a row says besides its name and its account.
fn plant_seven(profile: &Profile) {
    let verified = added_as(profile, mothers::provisioning_b(), "Ann");
    verify(profile, &verified);
    let renamed = added_as(profile, mothers::provisioning_c(), "Bob");
    profile
        .set_contact_local_name(&renamed.account_id(), &LocalName::new("Cousin").unwrap())
        .unwrap();
    let found = added_by_username(profile, mothers::provisioning_d(), "dan.d");
    profile.mark_heard_from_for_a_test(&found.account_id());
    let asked = requested(profile, mothers::provisioning_e(), FIRST_SEEN);
    hold_profile(profile, &asked, asked.profile(1, "Eve", ""));
    profile
        .add_correspondent_crypto(&asked.account_id())
        .unwrap();
    let changed = added_as(profile, SEED_F, "Fay");
    change_keys(profile, &changed, SEED_G);
    added(profile, SEED_G);
    // Its records no longer verify: the list keeps the row and its trust state and takes its name.
    let broken = added_as(profile, SEED_H, "Hal");
    verify(profile, &broken);
    profile.break_stored_list_signature_for_tests(&broken.account_id());
}

#[tokio::test]
async fn the_row_of_one_contact_is_the_row_of_the_list_wherever_the_contact_stands_in_it() {
    within(async {
        let home = home_with(plant_seven);
        let (handle, script) = running(&home).await;
        let pages = walk(&handle, 3).await;
        assert_eq!(pages.len(), 3, "more contacts than one page holds");
        let listed: Vec<Fields> = pages
            .iter()
            .flat_map(|page| page.rows().iter().map(fields))
            .collect();
        assert_eq!(listed.len(), 7);

        for expected in &listed {
            let row = handle.contact_row(&expected.account).await.unwrap();

            assert_eq!(row.as_ref().map(fields).as_ref(), Some(expected));
        }

        // What the seven rows show between them: a field that no row fills would compare nothing.
        let any = |holds: &dyn Fn(&Fields) -> bool| listed.iter().any(holds);
        assert!(any(
            &|row| row.name == "Ann" && row.trust == ContactTrustState::Verified
        ));
        assert!(any(&|row| row.local_name.as_deref() == Some("Cousin")));
        assert!(any(&|row| row.username.as_deref() == Some("dan.d")
            && row.added_by == ContactAddedBy::Username
            && row.has_written == ContactHasWritten::Yes));
        assert!(any(&|row| row.added_by == ContactAddedBy::Request
            && row.has_written == ContactHasWritten::NotKnown));
        assert!(any(&|row| row.trust == ContactTrustState::KeysChanged));
        assert!(any(&|row| !row.has_display_name));
        assert_eq!(Script::count(&script.own_connects), 0);
        assert_eq!(Script::count(&script.outbound_connects), 0);
        assert_eq!(Script::count(&script.directory_connects), 0);
    })
    .await;
}

#[tokio::test]
async fn an_account_that_is_no_contact_has_no_row() {
    within(async {
        let mut accounts = Vec::new();
        let home = home_with(|profile| {
            added_as(profile, mothers::provisioning_b(), "Sound");
            let asking = requested(profile, mothers::provisioning_c(), FIRST_SEEN);
            let deleted = added_as(profile, mothers::provisioning_d(), "Deleted");
            profile.delete_contact(&deleted.account_id()).unwrap();
            // The contact of a stranger is never read, so its damage is no error either.
            let damaged_stranger = requested(profile, mothers::provisioning_e(), FIRST_SEEN);
            profile.damage_contact_record_for_tests(&damaged_stranger.account_id());
            // Accepted, and the profile holds no contact record of it.
            let without_records = Peer::new(SEED_G);
            profile
                .add_correspondent_crypto(&without_records.account_id())
                .unwrap();
            // The own account, stored as a contact and accepted as one.
            let own = Peer::new(mothers::provisioning_a());
            assert_eq!(&own.account_id(), profile.account_id());
            profile
                .accept_contact_crypto(
                    &own.account_id(),
                    &own.identity_doc(),
                    &own.device_list(1, &own.first_devices()),
                )
                .unwrap();
            profile.add_correspondent_crypto(&own.account_id()).unwrap();
            accounts = vec![
                ("an open request", of(&asking)),
                ("a deleted contact", of(&deleted)),
                ("an unknown account", of(&Peer::new(SEED_F))),
                ("a stranger with a damaged record", of(&damaged_stranger)),
                ("no contact record", of(&without_records)),
                ("the own account", of(&own)),
            ];
        });
        let (handle, _script) = running(&home).await;

        for (which, account) in &accounts {
            let row = handle.contact_row(account).await;

            assert!(matches!(row, Ok(None)), "{which}");
        }
        let page = handle.contact_list(None, size(10)).await.unwrap();
        assert_eq!(names(&page), ["Sound"]);
        assert_eq!(page.unreadable(), 0, "the list counts none of them");
    })
    .await;
}

/// One way to damage a stored record of a contact that was added by its username.
type Damage = fn(&Profile, &Peer);

#[tokio::test]
async fn a_contact_that_does_not_read_back_is_an_error_and_never_no_contact() {
    let ways: [(&str, Damage); 5] = [
        ("contact record", |profile, peer| {
            profile.damage_contact_record_for_tests(&peer.account_id());
        }),
        ("username", |profile, peer| {
            profile.plant_contact_username_for_tests(&peer.account_id(), b"Damaged");
        }),
        ("acceptance record", |profile, peer| {
            profile.damage_correspondent_record_for_tests(&peer.account_id());
        }),
        ("trust record", |profile, peer| {
            profile.damage_trust_record_for_tests(&peer.account_id());
        }),
        ("mark that it wrote", |profile, peer| {
            profile.damage_heard_from_mark_for_tests(&peer.account_id());
        }),
    ];
    for (which, damage) in ways {
        within(async {
            let mut accounts = None;
            let home = home_with(|profile| {
                let damaged = added_by_username(profile, mothers::provisioning_b(), "damaged");
                let sound = added_as(profile, mothers::provisioning_c(), "Sound");
                damage(profile, &damaged);
                accounts = Some((of(&damaged), of(&sound)));
            });
            let (damaged, sound) = accounts.unwrap();
            let (handle, _script) = running(&home).await;

            let refused = handle.contact_row(&damaged).await;
            let row = handle.contact_row(&sound).await.unwrap();

            assert!(
                matches!(
                    refused,
                    Err(HandleError::Sdk(SdkError::Store(StoreCause(
                        StoreError::Contact(_)
                    ))))
                ),
                "{which}"
            );
            assert_eq!(row.unwrap().name(), "Sound", "{which}");
            let page = handle.contact_list(None, size(10)).await.unwrap();
            assert_eq!(names(&page), ["Sound"], "{which}");
            assert_eq!(page.unreadable(), 1, "{which}: the list counts it");
        })
        .await;
    }
}
