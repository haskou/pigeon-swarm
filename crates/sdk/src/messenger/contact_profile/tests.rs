// SPDX-License-Identifier: AGPL-3.0-only
//! The profile of a contact through the messenger: a real profile on a `SQLCipher` file, accounts
//! and records really signed, a scripted directory node. A test fails when a profile is shown that
//! did not verify against the keys the contact record pins, when a signature runs that a cheaper
//! check could have refused, or when a refused record replaces the held one.

use std::sync::Arc;

use pigeon_crypto::{
    error::RecordError,
    identity_records::profile::ProfileContent,
    mothers::{SignatureHalf, flipped_profile},
    work_count,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::directory::RecordKind;

use super::*;
use crate::{
    ContactCard,
    profile::own_observation::tests::Scene,
    public_profile::{PictureView, ProfilePicture},
    test_profile_net::{Peer, ProfileNet, Served, address, content, webp, webp_with_exif},
};
use pigeon_core::profile_record::PictureSlot;

const BOB_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();
const CAROL_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_c();

fn messenger<'a>(net: &ProfileNet, scene: &'a Scene) -> Messenger<'a, ProfileNet> {
    Messenger::new(net.clone(), &scene.profile, Arc::new(SystemClock)).unwrap()
}

/// The account of `scene` has added `bob` from a card that names the node at `address(1)`; the
/// card, and nothing held yet.
async fn befriended(scene: &Scene, net: &ProfileNet, bob: &Peer) -> ContactCard {
    let Served {
        identity_doc: doc,
        device_list: list,
    } = bob.served(1);
    let account = *bob.account_id().as_bytes();
    net.mesh
        .serve_record_at(&address(1), account, RecordKind::IdentityDoc, doc);
    net.mesh
        .serve_record_at(&address(1), account, RecordKind::DeviceList, list);
    let card = bob.card(&[&address(1)]);
    messenger(net, scene)
        .add_contact(&crate::NetworkId::public(), &card)
        .await
        .unwrap();
    card
}

fn scene() -> Scene {
    let scene = Scene::new();
    scene.baseline();
    scene
}

/// The signature checks (classical, post-quantum) that loading the contact `bob` costs: its two
/// stored records are verified again every time its keys are needed, before the profile is judged.
fn contact_cost(scene: &Scene, bob: &Peer) -> (u32, u32) {
    work_count::reset();
    scene
        .profile
        .contact_crypto(&bob.account_id())
        .unwrap()
        .unwrap();
    let work = work_count::take();
    (
        work.classical_signature_checks,
        work.post_quantum_signature_checks,
    )
}

/// Measures what loading `bob` costs, then starts counting: the profile call that follows is
/// measured by [`checks_of_the_profile`].
fn start_counting(scene: &Scene, bob: &Peer) -> (u32, u32) {
    let cost = contact_cost(scene, bob);
    work_count::reset();
    cost
}

/// The signature checks run since the last reset, less `contact`, the cost of its keys: what the
/// profile itself cost.
fn checks_of_the_profile(contact: (u32, u32)) -> (u32, u32) {
    let work = work_count::take();
    (
        work.classical_signature_checks - contact.0,
        work.post_quantum_signature_checks - contact.1,
    )
}

fn held_bytes(scene: &Scene, bob: &Peer) -> Option<Vec<u8>> {
    scene
        .profile
        .held_contact_profile(&bob.account_id())
        .unwrap()
        .map(|record| record.bytes().to_vec())
}

fn serve(net: &ProfileNet, bob: &Peer, bytes: Vec<u8>) {
    net.serve(&address(1), *bob.account_id().as_bytes(), bytes);
}

#[tokio::test]
async fn a_verified_profile_is_held_and_shown() {
    let (scene, net, bob) = (scene(), ProfileNet::default(), Peer::new(BOB_SEED));
    let card = befriended(&scene, &net, &bob).await;
    serve(
        &net,
        &bob,
        bob.profile(1, "Bob", "Courier\nof notes \u{3a9}"),
    );
    let messenger = messenger(&net, &scene);

    let fetched = messenger
        .fetch_contact_profile(&crate::NetworkId::public(), &card)
        .await
        .unwrap();

    let ContactProfileFetch::Updated(profile) = fetched else {
        panic!("expected an updated profile");
    };
    assert_eq!(
        (profile.version(), profile.display_name(), profile.bio()),
        (1, "Bob", "Courier\nof notes \u{3a9}")
    );
    let shown = messenger
        .contact_profile(&card_account(&scene, &card))
        .unwrap();
    assert_eq!(shown, Some(profile));
}

fn card_account(scene: &Scene, card: &ContactCard) -> crate::identifiers::AccountId {
    scene.profile.held_contact_account(card).unwrap().unwrap()
}

#[tokio::test]
async fn nothing_is_shown_before_a_profile_was_fetched_and_a_node_without_one_says_so() {
    let (scene, net, bob) = (scene(), ProfileNet::default(), Peer::new(BOB_SEED));
    let card = befriended(&scene, &net, &bob).await;
    let messenger = messenger(&net, &scene);

    assert_eq!(
        messenger
            .contact_profile(&card_account(&scene, &card))
            .unwrap(),
        None
    );
    assert_eq!(
        messenger
            .fetch_contact_profile(&crate::NetworkId::public(), &card)
            .await
            .unwrap(),
        ContactProfileFetch::NotPublished
    );
    assert_eq!(held_bytes(&scene, &bob), None);
}

#[tokio::test]
async fn an_account_that_is_no_contact_is_refused_before_any_node_is_asked() {
    let (scene, net) = (scene(), ProfileNet::default());
    let stranger = Peer::new(BOB_SEED);
    let card = stranger.card(&[&address(1)]);
    let messenger = messenger(&net, &scene);

    assert_eq!(
        messenger
            .fetch_contact_profile(&crate::NetworkId::public(), &card)
            .await,
        Err(SdkError::ProfileNotAContact)
    );
    assert_eq!(
        messenger.contact_profile(&crate::identifiers::AccountId::from_crypto(
            stranger.account_id()
        )),
        Err(SdkError::ProfileNotAContact)
    );
    assert_eq!(net.profile_fetches(), 0);
}

#[tokio::test]
async fn a_removed_device_asks_no_node() {
    let (scene, net, bob) = (Scene::new(), ProfileNet::default(), Peer::new(BOB_SEED));
    scene.remove_this_device();
    let messenger = messenger(&net, &scene);

    let fetched = messenger
        .fetch_contact_profile(&crate::NetworkId::public(), &bob.card(&[&address(1)]))
        .await;

    assert_eq!(fetched, Err(SdkError::OwnDeviceRemoved));
    assert_eq!(net.mesh.directory_connections().len(), 0);
}

#[tokio::test]
async fn a_record_of_another_account_is_refused_with_no_signature_run_and_the_held_stays() {
    let (scene, net) = (scene(), ProfileNet::default());
    let (bob, carol) = (Peer::new(BOB_SEED), Peer::new(CAROL_SEED));
    let card = befriended(&scene, &net, &bob).await;
    let messenger = messenger(&net, &scene);
    let held = bob.profile(1, "Bob", "held");
    serve(&net, &bob, held.clone());
    messenger
        .fetch_contact_profile(&crate::NetworkId::public(), &card)
        .await
        .unwrap();
    // A node serves the profile of Carol, valid in itself, as the profile of Bob.
    serve(&net, &bob, carol.profile(2, "Carol", "not Bob"));
    let contact = start_counting(&scene, &bob);

    let refused = messenger
        .fetch_contact_profile(&crate::NetworkId::public(), &card)
        .await;

    assert_eq!(
        refused,
        Err(SdkError::PeerRecord(RecordCause(RecordError::WrongAccount)))
    );
    assert_eq!(
        checks_of_the_profile(contact),
        (0, 0),
        "refused before any signature"
    );
    assert_eq!(held_bytes(&scene, &bob), Some(held));
}

#[tokio::test]
async fn bobs_account_signed_by_the_keys_of_another_account_is_an_invalid_signature() {
    let (scene, net) = (scene(), ProfileNet::default());
    let (bob, carol) = (Peer::new(BOB_SEED), Peer::new(CAROL_SEED));
    let card = befriended(&scene, &net, &bob).await;
    serve(&net, &bob, carol.profile_signed_for(&bob.account_id(), 1));

    let refused = messenger(&net, &scene)
        .fetch_contact_profile(&crate::NetworkId::public(), &card)
        .await;

    assert!(
        matches!(
            refused,
            Err(SdkError::PeerRecord(RecordCause(
                RecordError::InvalidSignature
            )))
        ),
        "{refused:?}"
    );
    assert_eq!(held_bytes(&scene, &bob), None, "no profile was held");
}

#[tokio::test]
async fn the_keys_are_the_pinned_ones_and_no_document_is_asked_for_a_profile() {
    let (scene, net) = (scene(), ProfileNet::default());
    let (bob, carol) = (Peer::new(BOB_SEED), Peer::new(CAROL_SEED));
    let card = befriended(&scene, &net, &bob).await;
    let account = *bob.account_id().as_bytes();
    // From now on the nodes serve a document with the identity key of Bob and the post-quantum
    // key of Carol, and a profile only the pinned keys of Bob make valid.
    let foreign = bob.served_with_pq_key_of(&carol);
    net.mesh.serve_record_at(
        &address(1),
        account,
        RecordKind::IdentityDoc,
        foreign.identity_doc,
    );
    net.mesh.serve_record_at(
        &address(1),
        account,
        RecordKind::DeviceList,
        foreign.device_list,
    );
    serve(&net, &bob, bob.profile(1, "Bob", "pinned"));
    let asked = net.mesh.asks().len();

    let fetched = messenger(&net, &scene)
        .fetch_contact_profile(&crate::NetworkId::public(), &card)
        .await
        .unwrap();

    assert!(
        matches!(fetched, ContactProfileFetch::Updated(ref profile) if profile.bio() == "pinned"),
        "{fetched:?}"
    );
    assert_eq!(
        net.mesh.asks().len(),
        asked,
        "no document and no list was fetched"
    );
}

#[tokio::test]
async fn a_good_classical_signature_with_a_bad_post_quantum_one_is_refused() {
    let (scene, net, bob) = (scene(), ProfileNet::default(), Peer::new(BOB_SEED));
    let card = befriended(&scene, &net, &bob).await;
    serve(
        &net,
        &bob,
        flipped_profile(&bob.profile(1, "Bob", ""), SignatureHalf::PostQuantum),
    );
    let contact = start_counting(&scene, &bob);

    let refused = messenger(&net, &scene)
        .fetch_contact_profile(&crate::NetworkId::public(), &card)
        .await;

    assert!(
        matches!(refused, Err(SdkError::PeerRecord(_))),
        "{refused:?}"
    );
    assert_eq!(
        checks_of_the_profile(contact),
        (1, 1),
        "both halves were checked, the second failed"
    );
    assert_eq!(held_bytes(&scene, &bob), None);
}

#[tokio::test]
async fn a_bad_classical_signature_is_refused_before_the_post_quantum_one_runs() {
    let (scene, net, bob) = (scene(), ProfileNet::default(), Peer::new(BOB_SEED));
    let card = befriended(&scene, &net, &bob).await;
    serve(
        &net,
        &bob,
        flipped_profile(&bob.profile(1, "Bob", ""), SignatureHalf::Classical),
    );
    let contact = start_counting(&scene, &bob);

    let refused = messenger(&net, &scene)
        .fetch_contact_profile(&crate::NetworkId::public(), &card)
        .await;

    assert!(
        matches!(refused, Err(SdkError::PeerRecord(_))),
        "{refused:?}"
    );
    assert_eq!(
        checks_of_the_profile(contact),
        (1, 0),
        "no post-quantum check after the first failure"
    );
}

#[tokio::test]
async fn a_version_at_or_below_the_held_one_is_refused_and_the_held_stays() {
    let (scene, net, bob) = (scene(), ProfileNet::default(), Peer::new(BOB_SEED));
    let card = befriended(&scene, &net, &bob).await;
    let messenger = messenger(&net, &scene);
    let held = bob.profile(3, "Bob", "v3");
    serve(&net, &bob, held.clone());
    messenger
        .fetch_contact_profile(&crate::NetworkId::public(), &card)
        .await
        .unwrap();
    for (what, served) in [
        ("lower version", bob.profile(2, "Bob", "v2")),
        (
            "equal version, other bytes",
            bob.profile(3, "Bob", "v3 again"),
        ),
    ] {
        serve(&net, &bob, served);
        let contact = start_counting(&scene, &bob);

        let refused = messenger
            .fetch_contact_profile(&crate::NetworkId::public(), &card)
            .await;

        assert!(
            matches!(
                refused,
                Err(SdkError::PeerRecord(RecordCause(
                    RecordError::NotNewer { .. }
                )))
            ),
            "{what}: {refused:?}"
        );
        assert_eq!(
            checks_of_the_profile(contact),
            (0, 0),
            "{what}: refused before any signature"
        );
        assert_eq!(held_bytes(&scene, &bob), Some(held.clone()), "{what}");
    }
}

#[tokio::test]
async fn the_held_bytes_served_again_change_nothing_and_run_no_signature() {
    let (scene, net, bob) = (scene(), ProfileNet::default(), Peer::new(BOB_SEED));
    let card = befriended(&scene, &net, &bob).await;
    let messenger = messenger(&net, &scene);
    serve(&net, &bob, bob.profile(2, "Bob", "held"));
    messenger
        .fetch_contact_profile(&crate::NetworkId::public(), &card)
        .await
        .unwrap();
    let contact = start_counting(&scene, &bob);

    let again = messenger
        .fetch_contact_profile(&crate::NetworkId::public(), &card)
        .await
        .unwrap();

    assert_eq!(again, ContactProfileFetch::Unchanged);
    assert_eq!(checks_of_the_profile(contact), (0, 0));
}

#[tokio::test]
async fn a_newer_verified_profile_replaces_the_held_one() {
    let (scene, net, bob) = (scene(), ProfileNet::default(), Peer::new(BOB_SEED));
    let card = befriended(&scene, &net, &bob).await;
    let messenger = messenger(&net, &scene);
    serve(&net, &bob, bob.profile(1, "Bob", "old"));
    messenger
        .fetch_contact_profile(&crate::NetworkId::public(), &card)
        .await
        .unwrap();
    let newer = bob.profile(2, "Bobby", "new");
    serve(&net, &bob, newer.clone());

    let fetched = messenger
        .fetch_contact_profile(&crate::NetworkId::public(), &card)
        .await
        .unwrap();

    assert!(matches!(fetched, ContactProfileFetch::Updated(ref profile) if profile.version() == 2));
    assert_eq!(held_bytes(&scene, &bob), Some(newer));
}

#[tokio::test]
async fn the_held_profile_survives_a_restart_and_is_verified_again_when_shown() {
    let (scene, net, bob) = (scene(), ProfileNet::default(), Peer::new(BOB_SEED));
    let card = befriended(&scene, &net, &bob).await;
    serve(&net, &bob, bob.profile(1, "Bob", "kept"));
    messenger(&net, &scene)
        .fetch_contact_profile(&crate::NetworkId::public(), &card)
        .await
        .unwrap();

    let scene = scene.restart();
    let contact = start_counting(&scene, &bob);
    let shown = messenger(&net, &scene)
        .contact_profile(&card_account(&scene, &card))
        .unwrap()
        .unwrap();

    assert_eq!((shown.display_name(), shown.bio()), ("Bob", "kept"));
    assert_eq!(
        checks_of_the_profile(contact),
        (1, 1),
        "the held bytes were verified again, not trusted"
    );
}

#[tokio::test]
async fn a_held_profile_whose_bytes_were_damaged_is_an_error_and_never_shown() {
    let (scene, net, bob) = (scene(), ProfileNet::default(), Peer::new(BOB_SEED));
    let card = befriended(&scene, &net, &bob).await;
    let messenger = messenger(&net, &scene);
    let held = bob.profile(1, "Bob", "intact");
    serve(&net, &bob, held.clone());
    messenger
        .fetch_contact_profile(&crate::NetworkId::public(), &card)
        .await
        .unwrap();
    let account = bob.account_id();
    let stored = scene
        .profile
        .held_contact_profile(&account)
        .unwrap()
        .unwrap();
    let damaged = SignedRecord::new(2, flipped_profile(&held, SignatureHalf::PostQuantum)).unwrap();
    scene
        .profile
        .hold_contact_profile(&account, Some(&stored), &damaged)
        .unwrap();

    let shown = messenger.contact_profile(&card_account(&scene, &card));

    assert!(matches!(shown, Err(SdkError::PeerRecord(_))), "{shown:?}");
}

#[tokio::test]
async fn a_thumbnail_with_an_exif_chunk_is_dropped_and_the_profile_is_shown() {
    let (scene, net, bob) = (scene(), ProfileNet::default(), Peer::new(BOB_SEED));
    let card = befriended(&scene, &net, &bob).await;
    let good_banner = webp(768, 256);
    let served = ProfileContent {
        avatar_thumbnail: Some(PictureSlot::Avatar.thumbnail(webp_with_exif())),
        banner_thumbnail: Some(PictureSlot::Banner.thumbnail(good_banner.clone())),
        ..content("Bob", "has a camera picture")
    };
    // The record is signed as served: a writer's self-check would refuse it, a reader must not.
    serve(&net, &bob, bob.profile_of(1, served));
    let messenger = messenger(&net, &scene);

    let fetched = messenger
        .fetch_contact_profile(&crate::NetworkId::public(), &card)
        .await
        .unwrap();

    let ContactProfileFetch::Updated(profile) = fetched else {
        panic!("the record is kept and shown");
    };
    assert_eq!(profile.display_name(), "Bob");
    assert_eq!(profile.avatar(), &PictureView::Dropped);
    assert_eq!(
        profile.banner(),
        &PictureView::Shown(ProfilePicture::from_webp(good_banner))
    );
    let again = messenger
        .contact_profile(&card_account(&scene, &card))
        .unwrap()
        .unwrap();
    assert_eq!(
        again.avatar(),
        &PictureView::Dropped,
        "dropped again when shown"
    );
}

#[tokio::test]
async fn the_first_node_that_gives_a_verdict_decides_and_a_failing_node_is_skipped() {
    let (scene, net, bob) = (scene(), ProfileNet::default(), Peer::new(BOB_SEED));
    let (first, second) = (address(1), address(2));
    let Served {
        identity_doc: doc,
        device_list: list,
    } = bob.served(1);
    let account = *bob.account_id().as_bytes();
    for address in [&first, &second] {
        net.mesh
            .serve_record_at(address, account, RecordKind::IdentityDoc, doc.clone());
        net.mesh
            .serve_record_at(address, account, RecordKind::DeviceList, list.clone());
    }
    let card = bob.card(&[&address(9), &first, &second]);
    messenger(&net, &scene)
        .add_contact(&crate::NetworkId::public(), &card)
        .await
        .unwrap();
    // The first node serves a record that names another account: refused, and the next is asked.
    let carol = Peer::new(CAROL_SEED);
    net.serve(&first, account, carol.profile(1, "Carol", "not Bob"));
    net.serve(
        &second,
        account,
        bob.profile(1, "Bob", "from the second node"),
    );

    let fetched = messenger(&net, &scene)
        .fetch_contact_profile(&crate::NetworkId::public(), &card)
        .await
        .unwrap();

    assert!(
        matches!(fetched, ContactProfileFetch::Updated(ref profile) if profile.bio() == "from the second node"),
        "{fetched:?}"
    );
    assert_eq!(net.profile_fetch_addresses(), [first, second]);
}

#[tokio::test]
async fn nodes_that_cannot_be_reached_are_a_transport_error_and_not_a_missing_profile() {
    let (scene, net, bob) = (scene(), ProfileNet::default(), Peer::new(BOB_SEED));
    let card = befriended(&scene, &net, &bob).await;
    net.mesh.silence(&address(1));

    let error = messenger(&net, &scene)
        .fetch_contact_profile(&crate::NetworkId::public(), &card)
        .await
        .unwrap_err();

    assert!(matches!(error, SdkError::Transport(_)), "{error:?}");
    assert_eq!(held_bytes(&scene, &bob), None);
}
