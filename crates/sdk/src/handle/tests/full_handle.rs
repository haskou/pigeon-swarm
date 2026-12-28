// SPDX-License-Identifier: AGPL-3.0-only
//! The lookup of a typed full handle through the queue of the handle (spec 3.6.8): the text is
//! read at the call by the parser of `pigeon_core::full_handle`, whose rules and case table live
//! there. Here the tests prove the wiring only: a spelling that is not canonical reaches the key
//! of its name and suffix, a text that is not a handle is refused at the call with no dial and no
//! character of it, and the entry found is added as an unverified contact.

use pigeon_core::full_handle::FullHandleError;
use pigeon_proto::crockford;

use super::{
    fixture::{network, roles, within},
    link_scene::LinkScene,
    net::Script,
    usernames::{bob, found_bob, scene},
};
use crate::{
    handle::HandleError,
    identifiers::AccountId,
    profile::username::{HandleLookup, LookedUp},
};

async fn typed_lookup(scene: &LinkScene, typed: &str) -> Result<HandleLookup, HandleError> {
    within(
        scene
            .handle
            .find_full_handle(&network(b"public"), &roles(), typed),
    )
    .await
}

/// The suffix symbols of Bob from the Crockford codec, not from the parser under test.
fn symbols_of_bob() -> String {
    crockford::encode(&bob().account_id().as_bytes()[..10]).to_string()
}

/// `bobby#XXXX-XXXX-XXXX-XXXX`, the canonical text.
fn canonical_bob() -> String {
    let symbols = symbols_of_bob();
    let groups: Vec<&str> = symbols
        .as_bytes()
        .chunks(4)
        .map(|group| std::str::from_utf8(group).unwrap())
        .collect();
    format!("bobby#{}", groups.join("-"))
}

#[tokio::test]
async fn a_spelling_that_is_not_canonical_finds_the_entry_under_its_name_and_suffix() {
    Box::pin(within(async {
        let scene = scene().await;
        let entry = found_bob(&scene, &bob()).await;
        // Upper-case name, lower-case symbols, no dashes, whitespace around.
        let typed = format!(" \tBOBBY#{}\n", symbols_of_bob().to_lowercase());

        let found = typed_lookup(&scene, &typed).await.unwrap();

        assert_eq!(found, HandleLookup::Accounts(vec![LookedUp::Found(entry)]));
    }))
    .await;
}

#[tokio::test]
async fn a_text_that_is_not_a_full_handle_is_refused_at_the_call_with_no_dial_and_no_character() {
    Box::pin(within(async {
        let scene = scene().await;
        let marker = '\u{416}';

        let refused = typed_lookup(&scene, &format!("bobby{marker}")).await;

        let Err(HandleError::FullHandle(rule)) = &refused else {
            panic!("the text must be refused as a full handle: {refused:?}");
        };
        assert_eq!(*rule, FullHandleError::MissingTag);
        let said = format!("{} {:?}", refused.as_ref().unwrap_err(), refused);
        assert!(!said.contains(marker), "no character of the text: {said}");
        assert_eq!(Script::count(&scene.script.directory_connects), 0);
    }))
    .await;
}

#[tokio::test]
async fn the_entry_a_typed_handle_finds_is_added_as_an_unverified_contact() {
    Box::pin(within(async {
        let scene = scene().await;
        let bob = bob();
        found_bob(&scene, &bob).await;

        let HandleLookup::Accounts(accounts) =
            typed_lookup(&scene, &canonical_bob()).await.unwrap()
        else {
            panic!("the handle is held");
        };
        let [LookedUp::Found(entry)] = accounts.as_slice() else {
            panic!("one account holds the handle: {accounts:?}");
        };
        let added = within(scene.handle.add_contact_from_entry(
            &crate::NetworkId::public(),
            entry,
            &roles(),
        ))
        .await
        .unwrap();

        assert_eq!(added.account_id(), AccountId::from_crypto(bob.account_id()));
        assert!(!added.trust().verified() && !added.trust().changed());
        assert_eq!(entry.account_id, *bob.account_id().as_bytes());
    }))
    .await;
}
