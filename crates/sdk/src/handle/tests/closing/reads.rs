// SPDX-License-Identifier: AGPL-3.0-only
//! The commands that a close cuts answer `Closed`, never the failure of a node that the close
//! itself caused: with the request to close while a dial waits, and with the request between two
//! requests of one poll of the owner thread, where nothing else would let the cut be seen.

use pigeon_crypto::handle::index_key::HandleSuffix;

use super::{
    super::{
        fixture::{card_of, network, roles, start, within},
        link_scene::LinkScene,
        net::{OpensAtTheEnd, Script},
        usernames::{bob, found_bob, scene},
    },
    closes_in_time, home_with_bob, until_a_dial,
};
use crate::{
    handle::{Handle, HandleError},
    profile::username::HandleLookup,
};

fn is_closed<T>(answer: &Result<T, HandleError>) -> bool {
    matches!(answer, Err(HandleError::Closed))
}

/// The next dial that `script` answers asks `handle` to close first.
fn close_in_the_next_dial(handle: &Handle, script: &Script) {
    let closing = handle.clone();
    script.at_the_next_dial(move || drop(closing.close()));
}

fn look_bob_up(
    scene: &LinkScene,
) -> impl Future<Output = Result<HandleLookup, HandleError>> + use<> {
    scene.handle.find_username(
        &network(b"public"),
        &roles(),
        "bobby",
        HandleSuffix::of(&bob().account_id()),
    )
}

#[tokio::test]
async fn a_lookup_answers_closed_when_the_close_comes_while_its_dial_waits() {
    Box::pin(within(async {
        let scene = scene().await;
        let before = Script::count(&scene.script.directory_connects);
        scene.script.hold_directory();
        let _open = OpensAtTheEnd(&scene.script.directory_gate);

        let find = look_bob_up(&scene);
        until_a_dial(&scene.script, before).await;
        closes_in_time(&scene.handle).await;

        let answer = find.await;
        assert!(is_closed(&answer), "{:?}", answer.err());
    }))
    .await;
}

#[tokio::test]
async fn a_lookup_answers_closed_when_the_close_comes_between_its_dial_and_its_request() {
    Box::pin(within(async {
        let scene = scene().await;
        found_bob(&scene, &bob()).await;
        let asked = scene.script.names.requests();
        close_in_the_next_dial(&scene.handle, &scene.script);

        let answer = look_bob_up(&scene).await;

        assert!(is_closed(&answer), "{:?}", answer.err());
        assert_eq!(scene.script.names.requests(), asked, "nothing was asked");
        closes_in_time(&scene.handle).await;
    }))
    .await;
}

#[tokio::test]
async fn a_profile_fetch_answers_closed_when_the_close_comes_while_its_dial_waits() {
    within(async {
        let (home, script) = (home_with_bob(), Script::new());
        let handle = start(&home, &script).await;
        script.hold_directory();
        let _open = OpensAtTheEnd(&script.directory_gate);

        let fetch = handle
            .fetch_contact_profile(&crate::NetworkId::public(), &card_of(&bob().account_id()));
        until_a_dial(&script, 0).await;
        closes_in_time(&handle).await;

        let answer = fetch.await;
        assert!(is_closed(&answer), "{:?}", answer.err());
    })
    .await;
}

#[tokio::test]
async fn a_profile_fetch_answers_closed_when_the_close_comes_between_its_dial_and_its_request() {
    within(async {
        let (home, script) = (home_with_bob(), Script::new());
        script.serve_names();
        let handle = start(&home, &script).await;
        close_in_the_next_dial(&handle, &script);

        let answer = handle
            .fetch_contact_profile(&crate::NetworkId::public(), &card_of(&bob().account_id()))
            .await;

        assert!(is_closed(&answer), "{:?}", answer.err());
        assert_eq!(script.names.requests(), Vec::<&str>::new());
        closes_in_time(&handle).await;
    })
    .await;
}
