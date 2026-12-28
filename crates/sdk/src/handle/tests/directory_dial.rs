// SPDX-License-Identifier: AGPL-3.0-only
//! The daily dial of a missing directory connection (ADR 0028 section 2.9, `poll` and `receive`): a
//! read of the handle dials the intro node of its receiver again, at most once every 24 hours, and
//! neither the dial nor its failure takes anything from the read. The dials are counted by the
//! [`Script`] of the connector double.

use std::{sync::Arc, time::Duration};

use pigeon_core::registration::network_ids;
use pigeon_crypto::{clock::Clock as _, mothers};
use pigeon_platform::clock::{ManualClock, SystemClock};

use super::{
    fixture::{Home, PASSWORD, network, roles, runtime, split_roles, until, within},
    net::{Net, OpensAtTheEnd, Script},
    recheck::{SCENE_PASSWORD, removal},
};
use crate::{
    InboxOutcome, NodeRoles, Profile, ProfileError,
    error::SdkError,
    handle::{GatePassword, Handle, HandleError, HandleLimits, MAX_RECEIVE_WAIT, ReceiverId},
    messenger::MIN_RECEIVE_POLL_INTERVAL,
    new_device_draft::ProfileEnvironment,
    profile::own_observation::tests::NOW_SECONDS,
    test_support::signing,
};

const DAY: Duration = Duration::from_hours(24);
const SECOND: Duration = Duration::from_secs(1);
/// The window of a [`Read::Receive`] on a paused clock: a few rounds fit in it.
const WINDOW: Duration = Duration::from_secs(2);

/// The two reads that dial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Read {
    Poll,
    Receive,
}

const READS: [Read; 2] = [Read::Poll, Read::Receive];

/// Keeps the prekeys of a first publication in `profile`, so that its daily step has something to
/// send.
fn keep_first_keys(profile: &Profile) {
    let account = profile.account(mothers::provisioning_a()).unwrap();
    let records = signing::first_records(
        &account,
        profile.device_key_for_test(),
        network_ids(&[b"public".to_vec()]).unwrap(),
        &SystemClock,
    )
    .unwrap();
    profile
        .keep_private_prekeys(&records.private_prekeys)
        .unwrap();
}

/// The clock of the runtime of the owner thread.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Time {
    /// A wait is over as soon as the thread has nothing else to do.
    Paused,
    /// Real time, for a read that has to wait until the test ends it.
    Runs,
}

/// A handle whose receiver was opened, on a wall clock that the test moves.
pub(super) struct Open {
    window: Duration,
    script: Arc<Script>,
    clock: ManualClock,
    pub(super) handle: Handle,
    pub(super) receiver: ReceiverId,
}

impl Open {
    /// The profile of `home`, with its first keys, over the nodes of `roles`.
    async fn new(home: &Home, script: &Arc<Script>, roles: &NodeRoles) -> Self {
        Self::with(Time::Paused, home, script, roles).await
    }

    pub(super) async fn with(
        time: Time,
        home: &Home,
        script: &Arc<Script>,
        roles: &NodeRoles,
    ) -> Self {
        let (path, clock) = (home.path(), ManualClock::at_unix_secs(NOW_SECONDS));
        let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
        let open = move || {
            let seed = mothers::provisioning_a();
            let profile = Profile::open_or_create_in(&path, PASSWORD, seed, &environment)?;
            keep_first_keys(&profile);
            Ok(profile)
        };
        Self::over(time, script, clock, roles, open).await
    }

    async fn over(
        time: Time,
        script: &Arc<Script>,
        clock: ManualClock,
        roles: &NodeRoles,
        open: impl FnOnce() -> Result<Profile, ProfileError> + Send + 'static,
    ) -> Self {
        let mut runtime = runtime();
        runtime.start_paused(time == Time::Paused);
        let handle = Handle::spawn_on(
            runtime,
            HandleLimits::default(),
            Arc::new(SystemClock),
            Net(Arc::clone(script)),
            open,
        )
        .await
        .unwrap();
        let public = network(b"public");
        let receiver = handle.publish_inbox(&public, roles).await.unwrap();
        Self {
            window: match time {
                Time::Paused => WINDOW,
                Time::Runs => MAX_RECEIVE_WAIT,
            },
            script: Arc::clone(script),
            clock,
            handle,
            receiver,
        }
    }

    fn dials(&self) -> usize {
        Script::count(&self.script.directory_connects)
    }

    fn fetches(&self) -> usize {
        Script::count(&self.script.fetches)
    }

    /// Moves the wall clock of the profile to `after` the opening of the receiver.
    fn at(&self, after: Duration) {
        let opened = std::time::UNIX_EPOCH + Duration::from_secs(NOW_SECONDS);
        let now = self.clock.now().duration_since(opened).unwrap();
        self.clock.advance(after.checked_sub(now).unwrap());
    }

    /// The answer of one read of the receiver.
    fn read(
        &self,
        read: Read,
    ) -> impl Future<Output = Result<Option<InboxOutcome>, HandleError>> + use<> {
        let poll = (read == Read::Poll).then(|| self.handle.poll(self.receiver));
        let receive = (read == Read::Receive).then(|| {
            self.handle
                .receive(self.receiver, self.window, MIN_RECEIVE_POLL_INTERVAL)
        });
        async move {
            match (poll, receive) {
                (Some(poll), _) => poll.await,
                (None, Some(receive)) => receive.await.map(Some),
                (None, None) => unreachable!("one of the two"),
            }
        }
    }

    /// One read that finds nothing.
    async fn finds_nothing(&self, read: Read) {
        let answer = self.read(read).await;
        let nothing = match read {
            Read::Poll => matches!(answer, Ok(None)),
            Read::Receive => {
                matches!(answer, Err(HandleError::Sdk(SdkError::NothingReceived)))
            }
        };
        assert!(nothing, "{read:?}: {:?}", answer.err());
    }

    /// Reads that find nothing at `after`, and how many dials there were by then.
    async fn dials_after_reads_at(&self, after: Duration, read: Read) -> usize {
        self.at(after);
        for _ in 0..3 {
            self.finds_nothing(read).await;
        }
        self.dials()
    }
}

// When it dials, and where

#[tokio::test]
async fn a_missing_connection_is_dialled_once_every_24_hours_until_it_works() {
    for read in READS {
        within(async {
            let (home, script) = (Home::new(), Script::new());
            let open = Open::new(&home, &script, &split_roles()).await;
            assert_eq!(open.dials(), 1, "{read:?}: the opening of the inbox");
            for (after, dials) in [
                (Duration::ZERO, 1),
                (DAY.checked_sub(SECOND).unwrap(), 1),
                (DAY, 2),
                ((DAY * 2).checked_sub(SECOND).unwrap(), 2),
            ] {
                let dialled = open.dials_after_reads_at(after, read).await;
                assert_eq!(dialled, dials, "{read:?}: {after:?}");
            }
            assert_eq!(script.names.requests(), [""; 0], "{read:?}: no node");

            // The node is there again. The next step of the prekeys uses the connection.
            script.serve_names();
            let dialled = open.dials_after_reads_at(DAY * 2, read).await;
            assert_eq!(dialled, 3, "{read:?}: a failed dial is tried again");
            assert_eq!(script.names.requests(), ["prekeys"], "{read:?}");
            let dialled = open.dials_after_reads_at(DAY * 5, read).await;
            assert_eq!(dialled, 3, "{read:?}: not with a connection");
            assert_eq!(script.names.requests(), ["prekeys"; 2], "{read:?}");

            let named = split_roles().named().to_owned();
            assert_eq!(
                script.dialled_at("directory"),
                [named.clone(), named.clone(), named],
                "{read:?}: the intro node of the roles and no other"
            );
            assert_eq!(Script::count(&script.own_connects), 1);
            assert_eq!(Script::count(&script.outbound_connects), 1);
        })
        .await;
    }
}

#[tokio::test]
async fn a_receiver_that_has_its_connection_never_dials() {
    for read in READS {
        within(async {
            let (home, script) = (Home::new(), Script::new());
            script.serve_names();
            let open = Open::new(&home, &script, &split_roles()).await;
            for days in 0..4 {
                let dialled = open.dials_after_reads_at(DAY * days, read).await;
                assert_eq!(dialled, 1, "{read:?}: day {days}");
            }
        })
        .await;
    }
}

#[tokio::test]
async fn a_device_that_was_removed_while_its_receiver_ran_dials_nothing() {
    for read in READS {
        within(async {
            let (removal, script) = (removal(), Script::new());
            let (path, clock) = (removal.path.clone(), ManualClock::at_unix_secs(NOW_SECONDS));
            let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
            let open = move || {
                let seed = mothers::provisioning_a();
                Profile::open_or_create_in(&path, SCENE_PASSWORD, seed, &environment)
            };
            let open = Open::over(Time::Paused, &script, clock, &roles(), open).await;
            open.finds_nothing(read).await;
            removal.reaches_the_profile();

            for days in [1, 2] {
                open.at(DAY * days);
                let refused = open.read(read).await;
                assert!(
                    matches!(refused, Err(HandleError::Sdk(SdkError::OwnDeviceRemoved))),
                    "{read:?}: the read says why: {:?}",
                    refused.err()
                );
                assert_eq!(open.dials(), 1, "{read:?}: day {days}");
            }
        })
        .await;
    }
}

#[tokio::test]
async fn a_read_for_a_linking_dials_nothing() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let open = Open::new(&home, &script, &roles()).await;
        open.at(DAY);
        let event = open.handle.poll_linking(open.receiver).await.unwrap();
        assert!(event.is_none());
        assert_eq!(open.dials(), 1);
    })
    .await;
}

#[tokio::test]
async fn a_receive_that_is_refused_for_its_interval_dials_nothing() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let open = Open::new(&home, &script, &roles()).await;
        open.at(DAY);
        let below = MIN_RECEIVE_POLL_INTERVAL
            .checked_sub(Duration::from_millis(1))
            .unwrap();
        let refused = open.handle.receive(open.receiver, WINDOW, below).await;
        assert!(matches!(
            refused,
            Err(HandleError::Sdk(SdkError::PollIntervalBelowFloor { .. }))
        ));
        assert_eq!(open.dials(), 1);
        open.finds_nothing(Read::Receive).await;
        assert_eq!(open.dials(), 2, "the try of the day was not used up");
    })
    .await;
}

// A dial with no answer

#[tokio::test]
async fn a_dial_with_no_answer_ends_at_the_timeout_of_a_receive_and_the_read_has_its_own_time() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let open = Open::new(&home, &script, &roles()).await;
        open.finds_nothing(Read::Receive).await;
        let rounds = open.fetches();
        assert!(rounds > 1, "a read of a few rounds");
        script.hold_directory();
        let _gate = OpensAtTheEnd(&script.directory_gate);
        open.at(DAY);

        open.finds_nothing(Read::Receive).await;

        assert_eq!(open.dials(), 2);
        assert_eq!(open.fetches(), 2 * rounds, "as many rounds as with no dial");
        open.finds_nothing(Read::Receive).await;
        assert_eq!(
            open.dials(),
            2,
            "the dial that was cut was the try of the day"
        );
    })
    .await;
}

/// An open on a clock that runs, whose next read waits for a directory that never answers.
async fn before_a_silent_dial(home: &Home, script: &Arc<Script>) -> Open {
    let open = Open::with(Time::Runs, home, script, &roles()).await;
    script.hold_directory();
    open.at(DAY);
    open
}

#[tokio::test]
async fn a_close_ends_a_read_that_waits_for_its_dial() {
    for read in READS {
        within(async {
            let (home, script) = (Home::new(), Script::new());
            let open = before_a_silent_dial(&home, &script).await;
            let _gate = OpensAtTheEnd(&script.directory_gate);
            let waiting = open.read(read);
            until(|| open.dials() == 2).await;

            open.handle.close().await.unwrap();

            let answer = waiting.await;
            assert!(matches!(answer, Err(HandleError::Closed)), "{read:?}");
            assert_eq!(open.fetches(), 0, "{read:?}: nothing was read");
        })
        .await;
    }
}

#[tokio::test]
async fn a_caller_who_leaves_ends_a_read_that_waits_for_its_dial() {
    for read in READS {
        within(async {
            let (home, script) = (Home::new(), Script::new());
            let open = before_a_silent_dial(&home, &script).await;
            let _gate = OpensAtTheEnd(&script.directory_gate);
            let waiting = open.read(read);
            until(|| open.dials() == 2).await;

            drop(waiting);

            open.handle.rotation_status().await.unwrap();
            assert_eq!(open.fetches(), 0, "{read:?}: nothing was read");
            assert!(open.handle.poll(open.receiver).await.unwrap().is_none());
            assert_eq!(open.dials(), 2, "{read:?}: that was the try of the day");
        })
        .await;
    }
}

#[tokio::test]
async fn a_deletion_of_the_profile_ends_a_read_that_waits_for_its_dial() {
    for read in READS {
        within(async {
            let (home, script) = (Home::new(), Script::new());
            let open = before_a_silent_dial(&home, &script).await;
            let _gate = OpensAtTheEnd(&script.directory_gate);
            let waiting = open.read(read);
            until(|| open.dials() == 2).await;

            let password = GatePassword::new(std::str::from_utf8(PASSWORD).unwrap()).unwrap();
            let deletion = open.handle.delete_this_device_profile(password);
            deletion.await.unwrap();

            let answer = waiting.await;
            assert!(matches!(answer, Err(HandleError::Closed)), "{read:?}");
            assert_eq!(open.fetches(), 0, "{read:?}: nothing was read");
        })
        .await;
    }
}
