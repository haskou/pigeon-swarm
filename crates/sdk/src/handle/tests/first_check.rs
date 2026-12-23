// SPDX-License-Identifier: AGPL-3.0-only
//! The first check of the own device list and the sends of the same open (ADR 0027 O1 and section
//! 10): a send waits for it, so a removal it finds refuses that send, and a silent node holds a
//! send for ten seconds at most, counted from the start of the check.
//!
//! The messenger runs on the paused tokio clock of the test, so a wait costs no real time and its
//! length is read on that clock. The check waits at the gate of the directory double.

use std::{
    future::Future,
    pin::{Pin, pin},
    sync::Arc,
    time::Duration,
};

use pigeon_crypto::clock::{Timer as _, timeout};
use pigeon_platform::{clock::SystemClock, monotonic::ManualMonotonicClock, timer::TokioTimer};

use super::{
    fixture::{network, roles, runtime, until, within},
    net::{Net, Script},
    recheck::{Removal, removal},
};
use crate::{
    AccountId, Messenger, NetworkId, Profile, Receiver, RecheckSettings,
    error::SdkError,
    handle::{Handle, HandleError, HandleLimits, OutgoingText},
    own_recheck::NetworkNodes,
    port::NodeConnector,
    test_profile_net::ADDRESS_TWO,
};

/// How finely the length of a wait is read.
const STEP: Duration = Duration::from_millis(100);

type Inbox<'profile> =
    Receiver<'profile, <Net as NodeConnector>::Own, <Net as NodeConnector>::Outbound>;

fn public_at_node_a() -> Vec<NetworkNodes> {
    vec![NetworkNodes::new(
        network(b"public"),
        vec![ADDRESS_TWO.to_owned()],
    )]
}

/// A profile whose node serves the list that removes this device, and what drives it.
struct Open {
    removal: Removal,
    profile: Profile,
    script: Arc<Script>,
    monotonic: ManualMonotonicClock,
    public: NetworkId,
}

impl Open {
    fn new() -> Self {
        let (removal, monotonic) = (removal(), ManualMonotonicClock::stopped());
        let profile = removal.opener(&monotonic)().unwrap();
        Self {
            removal,
            profile,
            script: Script::new(),
            monotonic,
            public: network(b"public"),
        }
    }

    fn messenger(&self) -> Messenger<'_, Net> {
        let net = Net(Arc::clone(&self.script));
        Messenger::new(net, &self.profile, Arc::new(SystemClock)).unwrap()
    }

    /// Opens the inbox, then has every directory connection wait at the gate.
    async fn inbox<'open>(&'open self, messenger: &Messenger<'open, Net>) -> Inbox<'open> {
        let inbox = messenger
            .publish_inbox(&self.public, &roles())
            .await
            .unwrap();
        self.script.hold_directory();
        inbox
    }

    fn directory_connects(&self) -> usize {
        Script::count(&self.script.directory_connects)
    }

    /// Waits until a connection beside the `before` was asked for, and says how long it took.
    /// `sending` must not end before it.
    async fn time_to_a_connect<T>(
        &self,
        before: usize,
        sending: &mut (impl Future<Output = T> + Unpin),
    ) -> Duration {
        let mut waited = Duration::ZERO;
        while self.directory_connects() == before {
            tokio::select! {
                biased;
                _ = &mut *sending => panic!("the send ended without a connection"),
                () = TokioTimer.sleep(STEP) => waited += STEP,
            }
        }
        waited
    }
}

/// Runs `work` beside the re-check of `messenger`, whose first check starts before `work`.
fn beside_the_recheck<T>(
    messenger: &Messenger<'_, Net>,
    work: impl Future<Output = T>,
) -> Pin<Box<impl Future<Output = T>>> {
    Box::pin(async move {
        let recheck = messenger
            .own_list_recheck(public_at_node_a(), RecheckSettings::default())
            .await;
        tokio::select! {
            biased;
            () = recheck.run(std::future::pending()) => unreachable!("the run has no stop"),
            done = work => done,
        }
    })
}

/// `sending` waits while the check does, asks no node, and is refused once the check found the
/// removal.
async fn waits_and_is_refused<T>(open: &Open, sending: impl Future<Output = Result<T, SdkError>>) {
    let mut sending = pin!(sending);
    let asked = open.directory_connects();
    tokio::select! {
        biased;
        _ = &mut sending => panic!("the send did not wait for the check"),
        () = TokioTimer.sleep(Duration::from_secs(5)) => {}
    }
    assert_eq!(open.directory_connects(), asked, "the send asked no node");

    open.script.directory_gate.open();

    assert!(matches!(sending.await, Err(SdkError::OwnDeviceRemoved)));
    assert_eq!(open.directory_connects(), asked, "nor after the check");
}

#[tokio::test(start_paused = true)]
async fn a_send_right_after_the_start_is_refused_when_the_check_finds_the_removal() {
    let open = Open::new();
    open.removal.serve_on(&open.script);
    let (messenger, card) = (open.messenger(), open.removal.card());
    let mut inbox = open.inbox(&messenger).await;

    beside_the_recheck(
        &messenger,
        waits_and_is_refused(
            &open,
            messenger.send(&mut inbox, &card, &open.public, b"hello"),
        ),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn an_acceptance_waits_too() {
    let open = Open::new();
    open.removal.serve_on(&open.script);
    let (messenger, card) = (open.messenger(), open.removal.card());
    let mut inbox = open.inbox(&messenger).await;

    beside_the_recheck(
        &messenger,
        waits_and_is_refused(&open, messenger.accept(&mut inbox, &card, &open.public)),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_resend_waits_too() {
    let open = Open::new();
    open.removal.serve_on(&open.script);
    let (messenger, card) = (open.messenger(), open.removal.card());
    let account = AccountId::from_crypto(*open.profile.account_id());
    let mut inbox = open.inbox(&messenger).await;

    beside_the_recheck(
        &messenger,
        waits_and_is_refused(
            &open,
            messenger.resend_queued(&mut inbox, &account, &card, &open.public),
        ),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_send_goes_after_ten_seconds_at_a_silent_node_and_the_next_waits_for_nothing() {
    let open = Open::new();
    let (messenger, card) = (open.messenger(), open.removal.card());
    let mut inbox = open.inbox(&messenger).await;

    beside_the_recheck(&messenger, async {
        // The check started four seconds before the person sent.
        let asked = open.directory_connects();
        open.monotonic.advance(Duration::from_secs(4));
        let waited = {
            let mut first = pin!(messenger.send(&mut inbox, &card, &open.public, b"one"));
            open.time_to_a_connect(asked, &mut first).await
        };
        assert!(
            (Duration::from_secs(6)..=Duration::from_secs(6) + 2 * STEP).contains(&waited),
            "the rest of ten seconds: {waited:?}"
        );

        open.monotonic.advance(Duration::from_secs(6));
        let asked = open.directory_connects();
        let mut next = pin!(messenger.send(&mut inbox, &card, &open.public, b"two"));
        let waited = open.time_to_a_connect(asked, &mut next).await;
        assert!(waited <= STEP, "the check still runs: {waited:?}");
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_failed_check_releases_the_send_at_once() {
    let open = Open::new();
    let (messenger, card) = (open.messenger(), open.removal.card());
    let mut inbox = open.inbox(&messenger).await;

    beside_the_recheck(&messenger, async {
        let mut sending = pin!(messenger.send(&mut inbox, &card, &open.public, b"hello"));
        tokio::select! {
            biased;
            _ = &mut sending => panic!("the send did not wait for the check"),
            () = TokioTimer.sleep(Duration::from_secs(1)) => {}
        }
        let asked = open.directory_connects();

        // No list is served, so the connection of the check is refused, and then the one of the
        // send.
        open.script.directory_gate.open();
        let sent = timeout(&TokioTimer, STEP, sending)
            .await
            .expect("it does not wait ten seconds");

        assert!(matches!(sent, Err(SdkError::Transport(_))));
        assert!(open.directory_connects() > asked, "the send asked a node");
    })
    .await;
}

/// Without a re-check, or in a network it does not run, a send waits for nothing.
#[tokio::test(start_paused = true)]
async fn a_send_without_a_check_of_its_network_waits_for_nothing() {
    let open = Open::new();
    let (messenger, card) = (open.messenger(), open.removal.card());
    let mut inbox = open.inbox(&messenger).await;
    let asked = open.directory_connects();
    {
        let mut sending = pin!(messenger.send(&mut inbox, &card, &open.public, b"one"));
        assert!(open.time_to_a_connect(asked, &mut sending).await <= STEP);
    }

    beside_the_recheck(&messenger, async {
        let asked = open.directory_connects();
        let other = network(b"other");
        let mut sending = pin!(messenger.send(&mut inbox, &card, &other, b"two"));
        assert!(open.time_to_a_connect(asked, &mut sending).await <= STEP);
    })
    .await;
}

/// The handle drives the check beside the send that waits for it, with no code of its own, and a
/// read that comes while the check is silent does not wait.
#[tokio::test]
async fn the_handle_runs_the_check_beside_a_waiting_send_and_a_read_does_not_wait() {
    within(async {
        let (removal, script) = (removal(), Script::new());
        removal.serve_on(&script);
        let handle = Handle::spawn_on(
            runtime(),
            HandleLimits::default(),
            Arc::new(SystemClock),
            Net(Arc::clone(&script)),
            removal.opener(&ManualMonotonicClock::stopped()),
        )
        .await
        .unwrap();
        let public = network(b"public");
        let receiver = handle.publish_inbox(&public, &roles()).await.unwrap();
        script.hold_directory();
        let asked = Script::count(&script.directory_connects);
        handle
            .start_own_list_recheck(public_at_node_a(), RecheckSettings::default())
            .await
            .unwrap();
        until(|| Script::count(&script.directory_connects) > asked).await;

        handle.poll(receiver).await.unwrap();
        handle.rotation_status().await.unwrap();
        let card = removal.card();
        let text = OutgoingText::new(b"hello".to_vec()).unwrap();
        let mut sending = pin!(handle.send(receiver, &card, &public, text));
        tokio::select! {
            biased;
            _ = &mut sending => panic!("the send did not wait for the check"),
            () = TokioTimer.sleep(Duration::from_millis(200)) => {}
        }
        script.directory_gate.open();

        assert!(matches!(
            sending.await,
            Err(HandleError::Sdk(SdkError::OwnDeviceRemoved))
        ));
    })
    .await;
}
