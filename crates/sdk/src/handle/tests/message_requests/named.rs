// SPDX-License-Identifier: AGPL-3.0-only
//! Which requests the delete of many takes through the handle: the ones that a list gave the names
//! of and that are still there. What the list names beside its rows is what a delete can remove.

use super::*;

/// How many of the named requests were deleted, stay unreadable and are gone.
const fn counts(done: DeletedMessageRequests) -> (usize, usize, usize) {
    (done.deleted(), done.unreadable(), done.gone())
}

#[tokio::test]
async fn a_delete_of_two_named_requests_leaves_a_later_one_and_a_damaged_one() {
    within(async {
        let home = home_with(|profile| {
            requested(profile, mothers::provisioning_b(), 1);
            requested(profile, mothers::provisioning_c(), 2);
        });
        let (earlier, _script) = running(&home).await;
        let named = listed_names(&earlier).await;
        earlier.close().await.unwrap();
        let (later, damaged, before) = {
            let profile = home.reopened().await;
            let later = of(&requested(&profile, mothers::provisioning_d(), 3));
            let peer = requested(&profile, mothers::provisioning_e(), 4);
            profile.damage_request_head_for_a_test(&peer.account_id());
            let damaged = of(&peer);
            let before = [later, damaged].map(|kept| rows_naming(&profile, &kept));
            (later, damaged, before)
        };
        let (handle, _script) = running(&home).await;

        let deleted = handle.delete_message_requests(&named).await.unwrap();

        assert_eq!(counts(deleted), (2, 0, 0));
        let page = handle.message_requests(None, size(10)).await.unwrap();
        assert_eq!(accounts(&page), [later]);
        assert_eq!(page.unreadable(), 1, "the damaged one is still there");
        handle.close().await.unwrap();
        let profile = home.reopened().await;
        let after = [later, damaged].map(|kept| rows_naming(&profile, &kept));
        assert_eq!(after, before);
    })
    .await;
}

#[tokio::test]
async fn a_named_request_that_was_deleted_before_is_counted_as_gone_and_a_newer_one_stays() {
    within(async {
        let mut replaced = None;
        let home = home_with(|profile| {
            replaced = Some(requested(profile, mothers::provisioning_b(), 1));
            requested(profile, mothers::provisioning_c(), 2);
        });
        let replaced = of(&replaced.unwrap());
        let (earlier, _script) = running(&home).await;
        let named = listed_names(&earlier).await;
        earlier.delete_message_request(&replaced).await.unwrap();
        earlier.close().await.unwrap();
        requested(&home.reopened().await, mothers::provisioning_b(), 3);
        let (handle, _script) = running(&home).await;

        let deleted = handle.delete_message_requests(&named).await.unwrap();

        assert_eq!(counts(deleted), (1, 0, 1));
        let page = handle.message_requests(None, size(10)).await.unwrap();
        let left: Vec<_> = page
            .rows()
            .iter()
            .map(|row| (row.account_id(), row.first_seen()))
            .collect();
        assert_eq!(left, [(replaced, 3)]);
    })
    .await;
}

#[tokio::test]
async fn a_page_names_what_has_no_row_and_can_be_deleted_and_each_name_deletes_its_request() {
    within(async {
        let home = home_with(|profile| {
            requested(profile, mothers::provisioning_b(), 1);
            let trust = requested(profile, mothers::provisioning_c(), 2);
            profile.damage_trust_record_for_tests(&trust.account_id());
            let contact = requested(profile, mothers::provisioning_d(), 3);
            profile.damage_request_contact_for_a_test(&contact.account_id());
            let head = requested(profile, mothers::provisioning_e(), 4);
            profile.damage_request_head_for_a_test(&head.account_id());
        });
        let (handle, _script) = running(&home).await;

        // One request a page, newest first: the damaged contact, the damaged trust record, the row.
        let pages = walk(&handle, 1).await;

        let named: Vec<_> = pages
            .iter()
            .map(|page| {
                (
                    page.rows().len(),
                    (page.left_out(), page.left_out_names().len()),
                    (page.unreadable(), page.unreadable_names().len()),
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                (0, (1, 0), (1, 1)),
                (0, (1, 1), (1, 1)),
                (1, (0, 0), (1, 1))
            ],
            "the name of the damaged head is on every page"
        );
        let trust = handle
            .delete_message_requests(&pages[1].left_out_names())
            .await
            .unwrap();
        assert_eq!(counts(trust), (1, 0, 0));
        let heads: Vec<_> = pages
            .iter()
            .flat_map(MessageRequestPage::unreadable_names)
            .collect();
        assert_eq!(heads.len(), 3);
        let head = handle.delete_message_requests(&heads).await.unwrap();
        assert_eq!(counts(head), (1, 0, 0), "a name given again counts once");
        let left = handle.message_requests(None, size(10)).await.unwrap();
        assert_eq!(
            (left.rows().len(), left.left_out(), left.unreadable()),
            (1, 1, 0),
            "the row and the damaged contact stay"
        );
    })
    .await;
}
