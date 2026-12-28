// SPDX-License-Identifier: AGPL-3.0-only
//! The daily renewal of the own username: when it is asked for, which loss is
//! told as one of a renewal, and what the UI is told. And a change that the
//! library was too busy to take, or to say what became of.

use super::super::recording::Leaves;
use super::*;
use crate::backend::chat::open::spawn_renewals;
use crate::backend::chat::session::LastRenewal;
use crate::backend::chat::timing::RENEWAL_CHECK;
use crate::backend::chat::username::{Renewal, write_on};
use crate::port::chat::Findable;
use crate::port::doubles::chat::own_name;
use crate::port::username::{
    HeldNow, KeptStep, OwnName, TypedName, UsernameFault, UsernameWrite, Written,
};

/// A day, the period that the design gives the check.
const DAY: Duration = Duration::from_hours(24);

/// The time after a check at which the next one is still an hour away.
const BEFORE_NEXT: Duration = Duration::from_hours(23);

/// An hour: long enough for all that a check does, and far from the next one.
const HOUR: Duration = Duration::from_hours(1);

/// A rig whose renewals end with `renewals`, with the check started.
fn renewing(renewals: Vec<Renewal>) -> Rig {
    let double = Recording::default();
    double.renewals_end(renewals);
    checking(double)
}

/// A rig that holds the username `held`, whose calls for it end with
/// `renewals`, with the check started.
fn holding(held: OwnName, renewals: Vec<(Renewal, Leaves)>) -> Rig {
    let double = Recording::default();
    double.username_goes(held, renewals);
    checking(double)
}

/// "sam", found as `findable` says, with the step `kept`.
fn sam(findable: Findable, kept: Option<KeptStep>) -> OwnName {
    OwnName {
        kept,
        ..own_name("sam", findable)
    }
}

/// A rig over `double` with the check started.
fn checking(double: Recording) -> Rig {
    let rig = Rig::new(double);
    spawn_renewals(
        &rig.shared,
        &rig.double,
        &rig.place.network,
        &rig.place.roles,
        RENEWAL_CHECK,
    );
    rig
}

impl Rig {
    /// How many times the UI was told to read the username again since the last
    /// question. Nothing else may be told.
    fn told(&mut self) -> usize {
        let mut told = 0;
        while let Ok(event) = self.events.try_recv() {
            assert_eq!(event, ChatEvent::UsernameChanged);
            told += 1;
        }
        told
    }

    /// Whether the last renewal lost a key, as the session holds it.
    fn lost(&self) -> bool {
        self.shared
            .borrow()
            .session
            .as_ref()
            .is_some_and(|session| session.last_renewal == LastRenewal::KeyLost)
    }
}

#[test]
fn the_username_is_renewed_after_the_open_and_then_once_a_day() {
    run(async {
        let started = Instant::now();
        let rig = renewing(Vec::new());
        tokio::time::sleep(DAY * 3 + HOUR).await;
        let asked: Vec<Duration> = rig
            .double
            .times_of(&Call::RenewUsername)
            .into_iter()
            .map(|at| at - started)
            .collect();
        assert_eq!(asked, [Duration::ZERO, DAY, DAY * 2, DAY * 3]);
    });
}

#[test]
fn a_failed_renewal_is_tried_at_the_next_day_tick() {
    run(async {
        let mut rig = renewing(vec![Renewal::NotFinished, Renewal::Sent]);
        tokio::time::sleep(BEFORE_NEXT).await;
        assert_eq!(rig.count(&Call::RenewUsername), 1);
        assert_eq!(rig.told(), 1);
        tokio::time::sleep(HOUR * 2).await;
        assert_eq!(rig.count(&Call::RenewUsername), 2);
        assert_eq!(rig.told(), 1);
    });
}

#[test]
fn a_renewal_whose_result_cannot_be_read_is_told_and_is_no_loss() {
    run(async {
        let mut rig = holding(
            sam(Findable::ByName, None),
            vec![(Renewal::NotFinished, Leaves::Unreadable)],
        );
        // The checks of the next days cannot read it either: they send nothing.
        tokio::time::sleep(DAY * 2 + HOUR).await;
        assert_eq!(rig.count(&Call::RenewUsername), 1);
        assert_eq!(rig.told(), 1);
        assert!(!rig.lost());
    });
}

#[test]
fn a_way_to_be_found_is_lost_by_a_renewal_and_never_by_a_kept_change() {
    let renewal = Some(KeptStep::Renewal);
    let change = Some(KeptStep::Change);
    let by_the_name_alone = OwnName {
        full: None,
        ..sam(Findable::ByName, None)
    };
    for (kept, left, lost) in [
        (None, sam(Findable::FullUsernameOnly, None), true),
        (None, sam(Findable::NotPublished, None), true),
        // The full username is gone, and the name is still found.
        (None, by_the_name_alone, true),
        // The renewal of an earlier run had no answer, and is sent first.
        (renewal, sam(Findable::FullUsernameOnly, None), true),
        // The controls: nothing is lost, or the kept step is what the person
        // asked for, such as a withdrawal or a first publication.
        (None, sam(Findable::ByName, renewal), false),
        (change, sam(Findable::FullUsernameOnly, None), false),
        (change, sam(Findable::NotPublished, None), false),
    ] {
        run(async {
            let shown = format!("{kept:?} {left:?}");
            let mut rig = holding(
                sam(Findable::ByName, kept),
                vec![(Renewal::NotFinished, Leaves::Holds(left))],
            );
            tokio::time::sleep(BEFORE_NEXT).await;
            assert_eq!(rig.lost(), lost, "{shown}");
            // What did not finish waits for the next check.
            assert_eq!(rig.count(&Call::RenewUsername), 1, "{shown}");
            assert_eq!(rig.told(), 1, "{shown}");
        });
    }
}

#[test]
fn a_kept_renewal_whose_time_is_over_loses_nothing_and_is_made_again_at_the_next_check() {
    run(async {
        // The node refuses the kept step: it goes, and the name stays wanted.
        let mut rig = holding(
            sam(Findable::ByName, Some(KeptStep::Renewal)),
            vec![
                (
                    Renewal::NotFinished,
                    Leaves::Holds(sam(Findable::ByName, None)),
                ),
                (Renewal::Sent, Leaves::Holds(sam(Findable::ByName, None))),
            ],
        );
        tokio::time::sleep(BEFORE_NEXT).await;
        // One call, no second one at once, and no way to be found is told lost.
        assert_eq!(rig.count(&Call::RenewUsername), 1);
        assert_eq!(rig.told(), 1);
        assert!(!rig.lost());
        tokio::time::sleep(HOUR * 2).await;
        assert_eq!(rig.count(&Call::RenewUsername), 2);
        assert_eq!(rig.told(), 1);
        assert!(!rig.lost());
    });
}

#[test]
fn a_renewal_waits_for_a_change_that_runs() {
    run(async {
        let rig = Rig::new(Recording::default());
        let turns = rig
            .shared
            .borrow()
            .session
            .as_ref()
            .map(|session| std::rc::Rc::clone(&session.username_turns))
            .expect("the rig holds a session");
        let change = turns.lock().await;
        spawn_renewals(
            &rig.shared,
            &rig.double,
            &rig.place.network,
            &rig.place.roles,
            DAY,
        );
        tokio::time::sleep(HOUR).await;
        assert_eq!(rig.count(&Call::RenewUsername), 0);
        drop(change);
        tokio::time::sleep(HOUR).await;
        assert_eq!(rig.count(&Call::RenewUsername), 1);
    });
}

/// What comes of the change `write` of "sam", when the library answers it with
/// `error`, or takes it, and leaves `leaves`.
async fn changed(write: &UsernameWrite, error: Option<HandleError>, leaves: Leaves) -> Written {
    let double = Recording::default();
    double.change_goes(sam(Findable::ByName, None), error, leaves);
    let rig = Rig::new(double);
    write_on(
        &rig.shared,
        &rig.double,
        &rig.place.network,
        &rig.place.roles,
        write,
    )
    .await
}

#[test]
fn a_change_the_library_was_too_busy_for_changed_nothing_and_a_busy_read_never_says_so() {
    let publish = UsernameWrite::Publish {
        typed: TypedName::new("max".to_owned()),
        findable: Findable::ByName,
    };
    run(async move {
        for write in [publish, UsernameWrite::Withdraw] {
            // It was not taken: nothing was changed, whatever the read after it says.
            let refused = changed(&write, Some(HandleError::Busy), Leaves::Same).await;
            assert_eq!(refused.outcome, Err(UsernameFault::Busy.into()));
            assert_eq!(
                refused.held,
                HeldNow::Read(Some(sam(Findable::ByName, None)))
            );
            let refused = changed(&write, Some(HandleError::Busy), Leaves::Unreadable).await;
            assert_eq!(refused.outcome, Err(UsernameFault::Busy.into()));
            // It was taken, and the read after it was busy: not known, and never
            // that nothing was changed.
            let taken = changed(&write, None, Leaves::Unreadable).await;
            assert_eq!(taken.outcome, Err(UsernameFault::Unclassified.into()));
            assert_eq!(taken.held, HeldNow::NotRead);
            // The control: both went well.
            let max = own_name("max", Findable::ByName);
            let done = changed(&write, None, Leaves::Holds(max.clone())).await;
            assert_eq!(done.outcome, Ok(()));
            assert_eq!(done.held, HeldNow::Read(Some(max)));
        }
    });
}

#[test]
fn the_ui_is_told_nothing_when_there_was_nothing_to_renew() {
    run(async {
        let mut rig = renewing(vec![Renewal::NotDue]);
        tokio::time::sleep(DAY * 2 + HOUR).await;
        assert_eq!(rig.count(&Call::RenewUsername), 3);
        assert_eq!(rig.told(), 0);
    });
}

#[test]
fn a_lost_key_is_kept_until_a_renewal_is_taken() {
    run(async {
        let gone = Leaves::Holds(sam(Findable::FullUsernameOnly, None));
        let mut rig = holding(
            sam(Findable::ByName, None),
            vec![
                (Renewal::NotFinished, gone),
                (Renewal::NotDue, Leaves::Same),
                (Renewal::NotFinished, Leaves::Same),
                (Renewal::Sent, Leaves::Same),
            ],
        );
        tokio::time::sleep(HOUR).await;
        assert!(rig.lost());
        assert_eq!(rig.told(), 1);
        // Neither a check with nothing to do nor one that failed ends it.
        tokio::time::sleep(DAY * 2).await;
        assert!(rig.lost());
        tokio::time::sleep(DAY).await;
        assert!(!rig.lost());
    });
}

#[test]
fn the_renewals_stop_when_the_account_is_gone_and_at_the_quit() {
    run(async {
        let removed = Err(HandleError::Sdk(SdkError::OwnDeviceRemoved));
        let rig = Rig::new(Recording::answering(vec![removed]));
        assert!(rig.spawn(NO_TICK));
        until("the end of the reads", || rig.shared.borrow().ticks_over()).await;
        spawn_renewals(
            &rig.shared,
            &rig.double,
            &rig.place.network,
            &rig.place.roles,
            DAY,
        );
        tokio::time::sleep(DAY * 2).await;
        assert_eq!(rig.count(&Call::RenewUsername), 0);

        let rig = renewing(Vec::new());
        tokio::time::sleep(HOUR).await;
        shut_down(&rig.shared).await;
        tokio::time::sleep(DAY * 2).await;
        assert_eq!(rig.count(&Call::RenewUsername), 1);
    });
}
