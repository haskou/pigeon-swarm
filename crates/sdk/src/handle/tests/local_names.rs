// SPDX-License-Identifier: AGPL-3.0-only
//! The name a user gives a held contact, through the owned handle: it is set, replaced, cleared
//! and read back, shown in the row of the contact apart from the name the contact chose, kept
//! across a restart, and refused for an account that is no contact. The rule of the text is held
//! at the store; what leaves the device is held at the profile and the messenger.

use pigeon_crypto::mothers;

use super::{
    contact_list::{added_as, home_with, of, running},
    fixture::within,
};
use crate::{
    error::{SdkError, StoreCause},
    handle::{ContactListPage, ContactListPageSize, Handle, HandleError, LocalContactName},
    identifiers::AccountId,
    test_profile_net::Peer,
};
use pigeon_store::error::{ContactError, StoreError};

fn local(text: &str) -> LocalContactName {
    LocalContactName::new(text).unwrap()
}

async fn page(handle: &Handle) -> ContactListPage {
    handle
        .contact_list(None, ContactListPageSize::default())
        .await
        .unwrap()
}

/// What the details call gives for `account`.
async fn details(handle: &Handle, account: &AccountId) -> Option<String> {
    handle
        .contact_local_name(account)
        .await
        .unwrap()
        .map(|name| name.as_str().to_owned())
}

/// The local names of a page, in its order.
fn local_names(page: &ContactListPage) -> Vec<Option<String>> {
    page.rows()
        .iter()
        .map(|row| row.local_name().map(str::to_owned))
        .collect()
}

#[tokio::test]
async fn a_name_of_the_user_is_given_by_the_row_and_the_details_apart_from_the_name_the_contact_chose()
 {
    within(async {
        let mut bob = None;
        let home = home_with(|profile| {
            bob = Some(added_as(profile, mothers::provisioning_b(), "Bob"));
        });
        let bob = of(&bob.unwrap());
        let (handle, _script) = running(&home).await;

        handle
            .set_contact_local_name(&bob, local("Mum"))
            .await
            .unwrap();

        let page = page(&handle).await;
        let row = &page.rows()[0];
        assert_eq!(row.local_name(), Some("Mum"));
        assert_eq!(
            row.name(),
            "Bob",
            "the name the contact chose is not replaced"
        );
        assert!(row.has_display_name());
        assert_eq!(row.account_id(), bob);
        assert_eq!(details(&handle, &bob).await.as_deref(), Some("Mum"));
    })
    .await;
}

#[tokio::test]
async fn a_contact_the_user_named_nothing_has_none_in_its_row_and_in_the_details() {
    within(async {
        let mut bob = None;
        let home = home_with(|profile| {
            bob = Some(added_as(profile, mothers::provisioning_b(), "Bob"));
        });
        let bob = of(&bob.unwrap());
        let (handle, _script) = running(&home).await;

        assert_eq!(page(&handle).await.rows()[0].local_name(), None);
        assert_eq!(details(&handle, &bob).await, None);
    })
    .await;
}

#[tokio::test]
async fn a_second_name_replaces_the_first_and_a_clear_gives_the_contact_back_its_own_name() {
    within(async {
        let mut bob = None;
        let home = home_with(|profile| {
            bob = Some(added_as(profile, mothers::provisioning_b(), "Bob"));
        });
        let bob = of(&bob.unwrap());
        let (handle, _script) = running(&home).await;

        handle
            .set_contact_local_name(&bob, local("Mum"))
            .await
            .unwrap();
        handle
            .set_contact_local_name(&bob, local("Mother"))
            .await
            .unwrap();
        assert_eq!(details(&handle, &bob).await.as_deref(), Some("Mother"));

        handle.clear_contact_local_name(&bob).await.unwrap();
        handle.clear_contact_local_name(&bob).await.unwrap();

        assert_eq!(page(&handle).await.rows()[0].local_name(), None);
        assert_eq!(page(&handle).await.rows()[0].name(), "Bob");
        assert_eq!(details(&handle, &bob).await, None);
    })
    .await;
}

#[tokio::test]
async fn an_account_that_is_no_contact_is_the_unknown_contact_error_and_has_no_name() {
    within(async {
        let home = home_with(|profile| {
            added_as(profile, mothers::provisioning_b(), "Bob");
        });
        let stranger = of(&Peer::new(mothers::provisioning_c()));
        let (handle, _script) = running(&home).await;

        let set = handle
            .set_contact_local_name(&stranger, local("Nobody"))
            .await;
        let cleared = handle.clear_contact_local_name(&stranger).await;

        for refused in [set, cleared] {
            assert!(
                matches!(refused, Err(HandleError::Sdk(SdkError::UnknownContact))),
                "{refused:?}"
            );
        }
        assert_eq!(details(&handle, &stranger).await, None);
        assert_eq!(local_names(&page(&handle).await), [None]);
    })
    .await;
}

#[tokio::test]
async fn a_name_that_moves_a_row_refuses_the_cursor_of_the_page_before_it() {
    within(async {
        let mut accounts = Vec::new();
        let home = home_with(|profile| {
            for (seed, name) in [
                (mothers::provisioning_b(), "alpha"),
                (mothers::provisioning_c(), "bravo"),
            ] {
                accounts.push(of(&added_as(profile, seed, name)));
            }
        });
        let (handle, _script) = running(&home).await;
        let cursor = handle
            .contact_list(None, ContactListPageSize::new(1).unwrap())
            .await
            .unwrap()
            .next_cursor();
        assert!(cursor.is_some());

        handle
            .set_contact_local_name(&accounts[0], local("zed"))
            .await
            .unwrap();

        let read = handle
            .contact_list(cursor, ContactListPageSize::new(1).unwrap())
            .await;
        assert!(matches!(read, Err(HandleError::ContactListChanged)));
    })
    .await;
}

#[tokio::test]
async fn a_damaged_name_keeps_the_row_fails_the_details_and_is_repaired_by_a_set() {
    within(async {
        let mut accounts = Vec::new();
        let home = home_with(|profile| {
            let bob = added_as(profile, mothers::provisioning_b(), "Bob");
            profile.damage_local_name_for_tests(&bob.account_id());
            accounts.push(of(&bob));
        });
        let bob = accounts[0];
        let (handle, _script) = running(&home).await;

        let listed = page(&handle).await;
        assert_eq!(listed.rows().len(), 1, "the contact stays listed");
        assert_eq!(listed.rows()[0].local_name(), None);
        assert_eq!(listed.unreadable(), 0);
        let read = handle.contact_local_name(&bob).await;
        assert!(
            matches!(
                read,
                Err(HandleError::Sdk(SdkError::Store(StoreCause(
                    StoreError::Contact(ContactError::LocalNameMalformed)
                ))))
            ),
            "never read as no name"
        );

        handle
            .set_contact_local_name(&bob, local("Mum"))
            .await
            .unwrap();
        assert_eq!(details(&handle, &bob).await.as_deref(), Some("Mum"));
    })
    .await;
}
