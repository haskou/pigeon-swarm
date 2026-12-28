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

use pigeon_core::handle_publication::PublicationState;
use pigeon_crypto::clock::{Timer as _, timeout};
use pigeon_platform::{
    clock::{ManualClock, SystemClock},
    monotonic::ManualMonotonicClock,
    timer::TokioTimer,
};

use super::{
    contact_list::{added, of},
    fixture::{card_of, network, roles, runtime, until, within},
    net::{Net, Script},
    recheck::{Removal, SCENE_PASSWORD, removal},
};
use crate::{
    AccountId, Messenger, NetworkId, Profile, ProfileEdit, Receiver, RecheckSettings,
    error::{SdkError, UnsentRefused},
    handle::{Handle, HandleError, HandleLimits, OutgoingText},
    messenger::HistoryRowId,
    new_device_draft::ProfileEnvironment,
    own_recheck::NetworkNodes,
    port::NodeConnector,
    profile::{own_observation::tests::NOW_SECONDS, username::UsernameOutcome},
    test_profile_net::{ADDRESS_TWO, Peer},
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

/// `sending` is refused for `why` with the clock not moved and no node asked.
async fn is_refused_at_once<T>(
    open: &Open,
    sending: impl Future<Output = Result<T, SdkError>>,
    why: UnsentRefused,
) {
    let asked = open.directory_connects();
    let refused = timeout(&TokioTimer, Duration::from_millis(1), sending).await;
    let refused = refused.expect("it waited for the clock").err();
    assert_eq!(refused, Some(why.into()));
    assert_eq!(open.directory_connects(), asked);
}

/// Bob as an accepted contact of the profile of `open`, and an unsent text for him.
fn a_text_for_bob(open: &Open) -> (crate::ContactCard, HistoryRowId) {
    let bob = added(&open.profile, pigeon_crypto::mothers::provisioning_b());
    let account = of(&bob);
    let row = open
        .profile
        .store_unsent(account.as_crypto(), &open.public, b"to bob", None);
    let row = HistoryRowId::from_core(row.unwrap());
    (card_of(account.as_crypto()), row)
}

#[tokio::test(start_paused = true)]
async fn a_stored_message_cannot_be_sent_again_by_its_unsent_row() {
    let open = Open::new();
    let (messenger, (card, row)) = (open.messenger(), a_text_for_bob(&open));
    let roles = roles();
    let mut inbox = messenger.publish_inbox(&open.public, &roles).await.unwrap();
    // No node serves the list of Bob: the text is kept, and its history row is written.
    let sent = messenger.send_unsent(&mut inbox, &card, row).await.unwrap();
    assert_eq!(sent.history_row(), Some(row));
    open.script.hold_directory();

    beside_the_recheck(
        &messenger,
        is_refused_at_once(
            &open,
            messenger.send_unsent(&mut inbox, &card, row),
            UnsentRefused::NotThere,
        ),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn an_unsent_text_goes_to_its_own_account_only() {
    let open = Open::new();
    let (messenger, (_, row)) = (open.messenger(), a_text_for_bob(&open));
    let carol = Peer::new(pigeon_crypto::mothers::provisioning_c());
    let carol = card_of(&carol.account_id());
    let mut inbox = open.inbox(&messenger).await;

    beside_the_recheck(
        &messenger,
        is_refused_at_once(
            &open,
            messenger.send_unsent(&mut inbox, &carol, row),
            UnsentRefused::OtherAccount,
        ),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn the_send_of_an_unsent_text_waits_too_and_a_removed_device_keeps_the_text() {
    let open = Open::new();
    open.removal.serve_on(&open.script);
    let (messenger, (card, row)) = (open.messenger(), a_text_for_bob(&open));
    let mut inbox = open.inbox(&messenger).await;

    beside_the_recheck(
        &messenger,
        waits_and_is_refused(&open, messenger.send_unsent(&mut inbox, &card, row)),
    )
    .await;

    let refused = messenger.send_unsent(&mut inbox, &card, row).await;
    assert!(matches!(refused, Err(SdkError::OwnDeviceRemoved)));
    let accounts = open.profile.accounts_with_unsent().unwrap().accounts;
    let left = open.profile.unsent_texts(&accounts[0]).unwrap().texts;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id(), row.to_core());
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
    let other = network(b"other");
    let mut in_other = messenger.publish_inbox(&other, &roles()).await.unwrap();
    let mut inbox = open.inbox(&messenger).await;
    let asked = open.directory_connects();
    {
        let mut sending = pin!(messenger.send(&mut inbox, &card, &open.public, b"one"));
        assert!(open.time_to_a_connect(asked, &mut sending).await <= STEP);
    }

    beside_the_recheck(&messenger, async {
        let asked = open.directory_connects();
        let mut sending = pin!(messenger.send(&mut in_other, &card, &other, b"two"));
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

/// The commands that sign or send a username.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UsernameCall {
    Publish,
    Withdraw,
    Rename,
    Renew,
}

/// A handle on a profile with a wall clock that the test moves, whose first check waits at the
/// gate of the directory once [`HeldCheck::start`] ran.
struct HeldCheck {
    removal: Removal,
    script: Arc<Script>,
    clock: ManualClock,
    handle: Handle,
}

impl HeldCheck {
    async fn new() -> Self {
        let (removal, script) = (removal(), Script::new());
        let clock = ManualClock::at_unix_secs(NOW_SECONDS);
        let (path, wall_clock) = (removal.path.clone(), clock.wall_clock());
        let handle = Handle::spawn_on(
            runtime(),
            HandleLimits::default(),
            Arc::new(SystemClock),
            Net(Arc::clone(&script)),
            move || {
                Profile::open_or_create_in(
                    &path,
                    SCENE_PASSWORD,
                    pigeon_crypto::mothers::provisioning_a(),
                    &ProfileEnvironment::for_open().with_wall_clock(wall_clock),
                )
            },
        )
        .await
        .unwrap();
        Self {
            removal,
            script,
            clock,
            handle,
        }
    }

    /// As [`HeldCheck::new`], with the name `alice` published.
    async fn with_a_name() -> Self {
        let held = Self::new().await;
        held.script.serve_names();
        held.call(UsernameCall::Publish).await.unwrap();
        held.script.refuse_directory();
        held
    }

    /// Starts the re-check: its first check is at the gate, and finds the removal when it opens.
    async fn start(&self) {
        self.removal.serve_on(&self.script);
        self.script.hold_directory();
        let asked = self.directory_connects();
        self.handle
            .start_own_list_recheck(public_at_node_a(), RecheckSettings::default())
            .await
            .unwrap();
        until(|| self.directory_connects() > asked).await;
    }

    fn directory_connects(&self) -> usize {
        Script::count(&self.script.directory_connects)
    }

    async fn call(&self, call: UsernameCall) -> Result<UsernameOutcome, HandleError> {
        let (public, roles) = (network(b"public"), roles());
        match call {
            UsernameCall::Publish => {
                self.handle
                    .publish_username(&public, &roles, "alice", PublicationState::FindableByName)
                    .await
            }
            UsernameCall::Withdraw => self.handle.withdraw_username(&public, &roles).await,
            UsernameCall::Rename => self.handle.rename_username(&public, &roles, "alicia").await,
            UsernameCall::Renew => self.handle.renew_username_if_due(&public, &roles).await,
        }
    }

    /// `call` waits while the check does and is refused by the removal that the check finds, with
    /// no node asked.
    async fn waits_and_is_refused<T: std::fmt::Debug>(
        &self,
        name: &str,
        call: impl Future<Output = Result<T, HandleError>>,
    ) {
        let asked = self.directory_connects();
        let mut calling = pin!(call);
        tokio::select! {
            biased;
            ended = &mut calling => panic!("{name} did not wait for the check: {ended:?}"),
            () = TokioTimer.sleep(Duration::from_millis(200)) => {}
        }
        assert_eq!(self.directory_connects(), asked, "{name} dialled a node");

        self.script.directory_gate.open();
        let ended = calling.await;

        assert!(
            matches!(ended, Err(HandleError::Sdk(SdkError::OwnDeviceRemoved))),
            "{name}: {ended:?}"
        );
        assert_eq!(self.directory_connects(), asked, "{name} dialled a node");
    }

    /// The version of the last username record that this device signed; 0 when it signed none.
    async fn last_version_signed(self) -> u64 {
        self.handle.close().await.unwrap();
        let profile = Profile::open_existing_in(
            &self.removal.path,
            SCENE_PASSWORD,
            &ProfileEnvironment::for_open(),
        )
        .unwrap();
        profile
            .own_username(network(b"public").as_proto())
            .unwrap()
            .map_or(0, |own| own.last_version())
    }
}

#[tokio::test]
async fn a_username_command_waits_for_the_first_own_check_and_is_refused_by_the_removal_it_finds() {
    within(async {
        for (call, signed_before) in [
            (UsernameCall::Publish, 0),
            (UsernameCall::Withdraw, 1),
            (UsernameCall::Rename, 1),
            (UsernameCall::Renew, 1),
        ] {
            let held = if signed_before == 0 {
                HeldCheck::new().await
            } else {
                HeldCheck::with_a_name().await
            };
            // A rename is allowed after a day and a renewal is due after 60.
            held.clock.advance(Duration::from_hours(60 * 24));
            held.start().await;

            held.waits_and_is_refused(&format!("{call:?}"), held.call(call))
                .await;

            assert_eq!(
                held.last_version_signed().await,
                signed_before,
                "{call:?} signed a record"
            );
        }
    })
    .await;
}

/// The own profile belongs to the account and to no network, so it waits for the first check of
/// each network.
#[tokio::test]
async fn an_own_profile_waits_for_the_first_own_check() {
    within(async {
        let held = HeldCheck::new().await;
        held.start().await;
        let edit = ProfileEdit {
            display_name: "Alice".to_owned(),
            ..ProfileEdit::default()
        };

        held.waits_and_is_refused(
            "the own profile",
            held.handle
                .publish_own_profile(&crate::NetworkId::public(), &roles(), edit),
        )
        .await;

        assert!(
            matches!(held.handle.own_profile().await, Ok(None)),
            "no profile was signed"
        );
    })
    .await;
}

#[tokio::test]
async fn a_username_command_with_nothing_to_do_waits_for_no_check_and_dials_no_node() {
    within(async {
        let (nameless, named) = (HeldCheck::new().await, HeldCheck::with_a_name().await);
        nameless.start().await;
        named.start().await;
        for (held, call, unchanged) in [
            (&nameless, UsernameCall::Withdraw, true),
            (&nameless, UsernameCall::Rename, false),
            (&nameless, UsernameCall::Renew, true),
            (&named, UsernameCall::Renew, true),
        ] {
            let asked = held.directory_connects();

            let ended = timeout(&TokioTimer, Duration::from_secs(5), held.call(call))
                .await
                .unwrap_or_else(|_| panic!("{call:?} waited for the check"));

            if unchanged {
                assert!(
                    matches!(ended, Ok(UsernameOutcome::Unchanged)),
                    "{call:?}: {ended:?}"
                );
            } else {
                assert!(
                    matches!(ended, Err(HandleError::NoUsername)),
                    "{call:?}: {ended:?}"
                );
            }
            assert_eq!(held.directory_connects(), asked, "{call:?} dialled a node");
        }
        nameless.script.directory_gate.open();
        named.script.directory_gate.open();
    })
    .await;
}
