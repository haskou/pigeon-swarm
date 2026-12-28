// SPDX-License-Identifier: AGPL-3.0-only
//! The network of every connection that a messenger asks for (ADR 0038 section 2.1, ADR 0039
//! section 2.1). In a private network each call names that network and no other one, whatever the
//! nodes answer; a connection that names the account proves it there, and the one of the own
//! mailbox never does. In the public network nothing is proven.

use std::time::Duration;

use pigeon_crypto::{clock::Timer as _, handle::name::HandleName, mothers};
use pigeon_platform::timer::TokioTimer;

use crate::{
    contact_card::ContactCard,
    error::{IntroSendError, SdkError, TransportError},
    identifiers::{AccountId, NetworkId},
    messenger::rotation_run::tests::scene::{
        Correspondent, NAMED_NODE, OWN_NODE, Scene, two_node_roles,
    },
    messenger::{Messenger, Receiver},
    own_recheck::{NetworkNodes, RecheckSettings},
    port::NodeConnector,
    profile::username::AccountHandle,
    public_profile::ProfileEdit,
    test_support::mesh::{
        Dialled::{self, Directory, Outbound, Own},
        Join, Mesh,
    },
};

const PRIVATE: &[u8] = b"n1";
const PUBLIC: &[u8] = b"public";

/// Past every deadline of a rotation round, which is at most 48 hours after the revocation.
const AFTER_EVERY_DEADLINE: Duration = Duration::from_hours(48);

type Inbox<'scene> =
    Receiver<'scene, <Mesh as NodeConnector>::Own, <Mesh as NodeConnector>::Outbound>;

/// A call of the messenger that asks a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    Card,
    Inbox,
    Add,
    AddFromEntry,
    FetchProfile,
    PublishProfile,
    ConfirmSenders,
    SendToAContact,
    SendToAStranger,
    Resend,
    Rotate,
    Recheck,
}

/// Every call, with the connections it asks for when its nodes answer.
const CALLS: [(Call, &[Dialled]); 12] = [
    (Call::Card, &[Outbound]),
    (Call::Inbox, &[Own, Outbound, Directory]),
    (Call::Add, &[Directory]),
    (Call::AddFromEntry, &[Directory]),
    (Call::FetchProfile, &[Directory]),
    (Call::PublishProfile, &[Directory]),
    (Call::ConfirmSenders, &[Directory]),
    (Call::SendToAContact, &[Directory, Directory, Outbound]),
    (Call::SendToAStranger, &[Directory, Directory, Outbound]),
    (Call::Resend, &[Directory, Outbound]),
    (
        Call::Rotate,
        &[Own, Directory, Directory, Outbound, Directory, Outbound],
    ),
    (Call::Recheck, &[Directory]),
];

/// What the nodes of a scene do once the call begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Nodes {
    Answer,
    /// No connection opens: a node of a private network closes one that it does not let in, and
    /// gives no reason.
    Refuse,
}

fn card_of(peer: &Correspondent) -> ContactCard {
    let addresses = [OWN_NODE.to_owned(), NAMED_NODE.to_owned()];
    ContactCard::new_crypto(&peer.id(), &addresses).unwrap()
}

/// Two correspondents that a node serves: the first one gave a grant, the second one is unknown.
fn scene_in(network: &[u8]) -> (Scene, Correspondent) {
    let mut scene = Scene::new(network, &[(mothers::provisioning_b(), 1)]);
    let stranger = scene.correspondent(mothers::provisioning_c(), 1, &[network.to_vec()]);
    let _ = scene.list_a_reachable_sibling();
    (scene, stranger)
}

/// Runs `call` in the network of `scene` and returns what its connections named.
async fn joins_of(call: Call, network: &[u8], nodes: Nodes) -> Vec<Join> {
    let (mut scene, stranger) = scene_in(network);
    if call == Call::Rotate {
        scene.revoke_a_sibling();
        scene.advance(AFTER_EVERY_DEADLINE);
    }
    let messenger = scene.messenger();
    let named = NetworkId::new(network.to_vec()).unwrap();
    let mut inbox = None;
    if matches!(
        call,
        Call::SendToAContact | Call::SendToAStranger | Call::Resend
    ) {
        let opened = messenger.publish_inbox(&named, &two_node_roles()).await;
        inbox = Some(opened.unwrap());
    }
    if call == Call::Resend {
        let silence = IntroSendError::Transport(TransportError::TimedOut);
        scene.mesh.answer_intros([Err(silence)]);
        let sent = send(&messenger, &mut inbox, &stranger, &named).await;
        sent.unwrap();
        scene.advance(Duration::from_hours(2));
    }
    scene.mesh.forget_joins();
    if nodes == Nodes::Refuse {
        scene.mesh.take_class_u_down();
        scene.mesh.take_directory_down();
        scene.mesh.silence(OWN_NODE);
        scene.mesh.silence(NAMED_NODE);
    }
    let roles = two_node_roles();
    // What a call ends with is the subject of other tests: the double serves no profile record.
    let _: Result<(), SdkError> = match call {
        Call::Card => messenger.contact_card(&named, &roles).await.map(drop),
        Call::Inbox => messenger.publish_inbox(&named, &roles).await.map(drop),
        Call::Add => {
            let added = messenger.add_contact(&named, &card_of(&stranger)).await;
            added.map(drop)
        }
        Call::AddFromEntry => {
            let entry = AccountHandle {
                account_id: stranger.bytes(),
                name: HandleName::from_canonical(b"carol").unwrap(),
                version: 1,
                published_at: 1,
            };
            let added = messenger.add_contact_from_entry(&named, &entry, &roles);
            added.await.map(drop)
        }
        Call::FetchProfile => {
            let card = card_of(&scene.correspondents[0]);
            let fetched = messenger.fetch_contact_profile(&named, &card).await;
            fetched.map(drop)
        }
        Call::PublishProfile => {
            let edit = ProfileEdit::new("Alice", "");
            let published = messenger.publish_own_profile(&named, &roles, edit).await;
            published.map(drop)
        }
        Call::ConfirmSenders => {
            let card = card_of(&scene.correspondents[0]);
            messenger.confirm_senders(&named, &card).await.map(drop)
        }
        Call::SendToAContact => {
            send(&messenger, &mut inbox, &scene.correspondents[0], &named).await
        }
        Call::SendToAStranger => send(&messenger, &mut inbox, &stranger, &named).await,
        Call::Resend => {
            let account = AccountId::from_crypto(stranger.id());
            let inbox = inbox.as_mut().unwrap();
            let card = card_of(&stranger);
            let resent = messenger.resend_queued(inbox, &account, &card, &named);
            resent.await.map(drop)
        }
        Call::Rotate => messenger.run_due_rotations(&named, &roles).await.map(drop),
        Call::Recheck => {
            let nodes = NetworkNodes::new(named.clone(), vec![NAMED_NODE.to_owned()]);
            let recheck = messenger.own_list_recheck(vec![nodes], RecheckSettings::default());
            let one_check = TokioTimer.sleep(Duration::from_secs(1));
            recheck.await.run(one_check).await;
            Ok(())
        }
    };
    scene.mesh.joins()
}

async fn send<'scene>(
    messenger: &Messenger<'scene, Mesh>,
    inbox: &mut Option<Inbox<'scene>>,
    to: &Correspondent,
    network: &NetworkId,
) -> Result<(), SdkError> {
    let inbox = inbox.as_mut().unwrap();
    let card = card_of(to);
    let sent = messenger.send(inbox, &card, network, b"hello").await;
    sent.map(drop)
}

#[tokio::test(start_paused = true)]
async fn every_call_in_a_private_network_names_it_and_proves_the_account_on_class_n_only() {
    let private = NetworkId::new(PRIVATE.to_vec()).unwrap();
    for (call, dialled) in CALLS {
        let joins = Box::pin(joins_of(call, PRIVATE, Nodes::Answer)).await;

        let seen: Vec<Dialled> = joins.iter().map(|join| join.dialled).collect();
        assert_eq!(seen, dialled, "{call:?}");
        for join in joins {
            assert_eq!(join.network, private, "{call:?}: {join:?}");
            assert_eq!(join.proves, join.dialled != Own, "{call:?}: {join:?}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_private_network_whose_nodes_refuse_gets_no_request_in_another_network() {
    let private = NetworkId::new(PRIVATE.to_vec()).unwrap();
    for (call, _) in CALLS {
        let joins = Box::pin(joins_of(call, PRIVATE, Nodes::Refuse)).await;

        assert!(!joins.is_empty(), "{call:?} asked a node");
        for join in joins {
            assert_eq!(join.network, private, "{call:?}: {join:?}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn every_call_in_the_public_network_names_it_and_proves_nothing() {
    for (call, dialled) in CALLS {
        let joins = Box::pin(joins_of(call, PUBLIC, Nodes::Answer)).await;

        assert_eq!(joins.len(), dialled.len(), "{call:?}");
        for join in joins {
            assert!(join.network.is_public(), "{call:?}: {join:?}");
            assert!(!join.proves, "{call:?}: {join:?}");
        }
    }
}
