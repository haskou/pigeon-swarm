// SPDX-License-Identifier: AGPL-3.0-only
//! Every kind of operation that asks a node lets the reads pass while its node says nothing, and
//! ends as it does with no read beside it.

use std::{any::Any, future::Future, pin::Pin, sync::Arc, time::Duration};

use pigeon_core::outbox::MessageId as CoreMessageId;
use pigeon_crypto::{clock::Clock, mothers};
use pigeon_proto::directory::RecordKind;

use super::{
    super::{
        contact_list::{added, home_with, serve},
        fixture::{card_of, network, roles, runtime, start, until, within},
        link_scene::LinkScene,
        net::{Net, Script},
    },
    READ_BOUND, bob_id,
};
use crate::{
    ContactCard,
    handle::{
        ContactListPageSize, Handle, HandleError, HandleLimits, OutgoingText, PublicationState,
        ReceiverId,
    },
    mailbox_vault::tests::handed_out_round,
    messenger::MIN_RECEIVE_POLL_INTERVAL,
    profile::own_observation::tests::Scene,
    test_profile_net::Peer,
};

use pigeon_crypto::clock::timeout;
use pigeon_platform::timer::TokioTimer;

/// What an operation answered, in a form that two runs can compare: it holds no drawn id.
type Outcome = Pin<Box<dyn Future<Output = String>>>;

/// Where the double holds an operation.
#[derive(Clone, Copy)]
enum At {
    DirectoryDial,
    OwnDial,
    Fetch,
    LinkingReservation,
}

impl At {
    fn hold(self, script: &Script) {
        match self {
            Self::DirectoryDial => script.hold_directory(),
            Self::OwnDial => script.hold_connects(),
            Self::Fetch => script.hold_fetches(),
            Self::LinkingReservation => script.hold_linking(),
        }
    }

    fn arrived(self, script: &Script) -> usize {
        Script::count(match self {
            Self::DirectoryDial => &script.directory_connects,
            Self::OwnDial => &script.own_connects,
            Self::Fetch => &script.fetches,
            Self::LinkingReservation => &script.linking_reserves,
        })
    }

    fn open(self, script: &Script) {
        match self {
            Self::DirectoryDial => script.directory_gate.open(),
            Self::OwnDial => script.connect_gate.open(),
            Self::Fetch => script.fetch_gate.open(),
            Self::LinkingReservation => script.linking_gate.open(),
        }
    }
}

/// A handle and the operation to run on it, not given yet.
struct Ready {
    handle: Handle,
    script: Arc<Script>,
    operation: Box<dyn FnOnce(&Handle) -> Outcome>,
    /// The files and the state the handle works on.
    _kept: Box<dyn Any>,
}

type MakesReady = fn() -> Pin<Box<dyn Future<Output = Ready>>>;

fn outcome<T>(answer: Result<T, HandleError>, say: impl FnOnce(T) -> String) -> String {
    match answer {
        Ok(answer) => say(answer),
        Err(error) => format!("{error:?}"),
    }
}

fn bob_card() -> ContactCard {
    card_of(bob_id().as_crypto())
}

/// A handle that holds Bob as a contact with one copy that no node took, whose directory serves the
/// records of Carol, and `operation` over it and its receiver.
async fn with_bob(operation: impl FnOnce(&Handle, ReceiverId) -> Outcome + 'static) -> Ready {
    let home = home_with(|profile| {
        let bob = added(profile, mothers::provisioning_b());
        let contact = profile.contact_crypto(&bob.account_id()).unwrap().unwrap();
        let copy = CoreMessageId::from_bytes([3; 16]);
        let now = profile.outbox_now().unwrap();
        profile.plant_queued_copy_for_tests(&contact.active_holders()[0], copy, now);
    });
    let script = Script::new();
    let (carol, bob) = (carol(), Peer::new(mothers::provisioning_b()));
    let served = carol.served(1);
    serve(
        &script,
        &carol,
        RecordKind::IdentityDoc,
        served.identity_doc,
    );
    serve(&script, &carol, RecordKind::DeviceList, served.device_list);
    let profile = bob.profile(1, "Bob", "");
    serve(&script, &bob, RecordKind::Profile, profile);
    let handle = start(&home, &script).await;
    let public = network(b"public");
    let receiver = handle.publish_inbox(&public, &roles()).await.unwrap();
    Ready {
        handle,
        script,
        operation: Box::new(move |handle| operation(handle, receiver)),
        _kept: Box::new(home),
    }
}

fn carol() -> Peer {
    Peer::new(mothers::provisioning_c())
}

async fn add_contact() -> Ready {
    with_bob(|handle, _| {
        let add = handle.add_contact(&crate::NetworkId::public(), &card_of(&carol().account_id()));
        Box::pin(async move { outcome(add.await, |added| format!("{added:?}")) })
    })
    .await
}

async fn fetch_contact_profile() -> Ready {
    with_bob(|handle, _| {
        let fetch = handle.fetch_contact_profile(&crate::NetworkId::public(), &bob_card());
        Box::pin(async move { outcome(fetch.await, |fetched| format!("{fetched:?}")) })
    })
    .await
}

async fn send() -> Ready {
    with_bob(|handle, receiver| {
        let text = OutgoingText::new(b"sent".to_vec()).unwrap();
        let send = handle.send(receiver, &bob_card(), &network(b"public"), text);
        Box::pin(async move { outcome(send.await, |report| format!("{:?}", report.devices())) })
    })
    .await
}

async fn resend_queued() -> Ready {
    with_bob(|handle, receiver| {
        let resend = handle.resend_queued(receiver, &bob_id(), &bob_card(), &network(b"public"));
        Box::pin(async move { outcome(resend.await, |report| format!("{report:?}")) })
    })
    .await
}

/// The mailbox serves a blob that nothing opens: the receive ends with it once its node answers.
async fn receive() -> Ready {
    const WAIT: Duration = Duration::from_secs(20);
    let ready = with_bob(|handle, receiver| {
        let receive = handle.receive(receiver, WAIT, MIN_RECEIVE_POLL_INTERVAL);
        Box::pin(async move {
            outcome(receive.await, |received| {
                format!("{:?}", std::mem::discriminant(&received))
            })
        })
    })
    .await;
    ready.script.serve_blob(vec![7; 64]);
    ready
}

async fn run_due_rotations() -> Ready {
    let (scene, _) = handed_out_round();
    let clock: Arc<dyn Clock> = Arc::new(scene.clock.wall_clock());
    let Scene {
        directory, profile, ..
    } = scene;
    let script = Script::new();
    let handle = Handle::spawn_on(
        runtime(),
        HandleLimits::default(),
        clock,
        Net(Arc::clone(&script)),
        move || Ok(profile),
    )
    .await
    .unwrap();
    Ready {
        handle,
        script,
        operation: Box::new(|handle| {
            let run = handle.run_due_rotations(&network(b"public"), &roles());
            Box::pin(async move { outcome(run.await, |report| format!("{report:?}")) })
        }),
        _kept: Box::new(directory),
    }
}

async fn publish_inbox() -> Ready {
    with_bob(|handle, _| {
        let publish = handle.publish_inbox(&network(b"private"), &roles());
        Box::pin(async move { outcome(publish.await, |_| "a receiver".to_owned()) })
    })
    .await
}

async fn publish_username() -> Ready {
    with_bob(|handle, _| {
        let state = PublicationState::FullHandleOnly;
        let publish = handle.publish_username(&network(b"public"), &roles(), "alice", state);
        Box::pin(async move { outcome(publish.await, |published| format!("{published:?}")) })
    })
    .await
}

async fn link_send() -> Ready {
    let scene = LinkScene::ready().await;
    let offer = scene.confirmed_offer().await;
    Ready {
        handle: scene.handle.clone(),
        script: Arc::clone(&scene.script),
        operation: Box::new(move |handle| {
            let send = handle.link_send(offer, LinkScene::password());
            Box::pin(async move { outcome(send.await, |_| "the account was sent".to_owned()) })
        }),
        _kept: Box::new(scene),
    }
}

const OPERATIONS: [(&str, At, MakesReady); 9] = [
    ("add_contact", At::DirectoryDial, || Box::pin(add_contact())),
    ("fetch_contact_profile", At::DirectoryDial, || {
        Box::pin(fetch_contact_profile())
    }),
    ("send", At::DirectoryDial, || Box::pin(send())),
    ("resend_queued", At::DirectoryDial, || {
        Box::pin(resend_queued())
    }),
    ("receive", At::Fetch, || Box::pin(receive())),
    ("run_due_rotations", At::OwnDial, || {
        Box::pin(run_due_rotations())
    }),
    ("publish_inbox", At::OwnDial, || Box::pin(publish_inbox())),
    ("publish_username", At::DirectoryDial, || {
        Box::pin(publish_username())
    }),
    (
        "link_send",
        At::LinkingReservation,
        || Box::pin(link_send()),
    ),
];

/// Runs the operation of `ready` to its end, held at `at` for a while: its answer, and whether two
/// reads given one after the other meanwhile were answered in time. Not `asked`, there is
/// nothing to answer.
async fn run(at: At, ready: Ready, asked: bool) -> (String, bool) {
    let Ready {
        handle,
        script,
        operation,
        _kept,
    } = ready;
    let before = at.arrived(&script);
    at.hold(&script);
    let mut operation = operation(&handle);
    until(|| at.arrived(&script) == before + 1).await;

    let answered = if asked {
        let both = async {
            handle
                .contact_list(None, ContactListPageSize::default())
                .await
                .unwrap();
            handle.own_device_notices().await.unwrap();
        };
        let answered = timeout(&TokioTimer, READ_BOUND, both).await.is_ok();
        assert!(super::still_runs(&mut operation.as_mut()).await);
        answered
    } else {
        true
    };

    at.open(&script);
    (operation.await, answered)
}

#[tokio::test]
async fn every_operation_that_waits_for_its_node_lets_the_reads_pass_and_ends_as_without_them() {
    let mut held_up = Vec::new();
    for (name, at, ready) in OPERATIONS {
        let (alone, _) = Box::pin(within(async { run(at, ready().await, false).await })).await;
        let (beside, answered) =
            Box::pin(within(async { run(at, ready().await, true).await })).await;

        assert_eq!(beside, alone, "{name}");
        if !answered {
            held_up.push(name);
        }
    }
    assert_eq!(held_up, Vec::<&str>::new(), "these held up a read");
}
