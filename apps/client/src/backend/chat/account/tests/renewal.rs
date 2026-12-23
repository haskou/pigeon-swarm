// SPDX-License-Identifier: AGPL-3.0-only
//! The daily renewal of the own username: when it is asked for, the one more
//! call after an entry that expired, and what the UI is told.

use super::super::recording::Leaves;
use super::*;
use crate::backend::chat::open::spawn_renewals;
use crate::backend::chat::session::LastRenewal;
use crate::backend::chat::timing::RENEWAL_CHECK;
use crate::backend::chat::username::Renewal;
use crate::port::chat::Findable;
use crate::port::doubles::chat::own_name;
use crate::port::username::{OwnName, TypedName, UsernameWrite};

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

/// "sam", found as `findable` says, with a step kept or not.
fn sam(findable: Findable, kept: bool) -> OwnName {
    OwnName {
        kept,
        ..own_name("sam", findable)
    }
}

/// The calls for the username that `rig` saw, in order.
fn asked(rig: &Rig) -> Vec<Call> {
    rig.double
        .calls()
        .into_iter()
        .filter(|call| matches!(call, Call::RenewUsername | Call::AskAgain(_)))
        .collect()
}

/// A rig over `double` with the check started.
fn checking(double: Recording) -> Rig {
    let rig = Rig::new(double);
    spawn_renewals(
        &rig.shared,
        &rig.double,
        &rig.network,
        &rig.roles,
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
            .is_some_and(|session| session.renewals.last == LastRenewal::KeyLost)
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
fn an_expired_entry_is_renewed_once_more_at_once_and_never_in_a_loop() {
    run(async {
        let mut rig = renewing(vec![Renewal::Expired; 5]);
        tokio::time::sleep(BEFORE_NEXT).await;
        let asked = rig.double.times_of(&Call::RenewUsername);
        assert_eq!(asked.len(), 2);
        assert_eq!(asked[1], asked[0]);
        assert_eq!(rig.told(), 1);
        // The second refusal waits for the check of the next day.
        tokio::time::sleep(HOUR * 2).await;
        assert_eq!(rig.count(&Call::RenewUsername), 4);
    });
}

#[test]
fn a_first_publication_that_expired_makes_the_page_read_that_nothing_is_published() {
    run(async {
        let dropped = Leaves::Holds(sam(Findable::NotPublished, false));
        let mut rig = holding(
            sam(Findable::ByName, true),
            vec![(Renewal::Expired, dropped)],
        );
        tokio::time::sleep(HOUR).await;
        assert_eq!(rig.count(&Call::RenewUsername), 2);
        assert_eq!(rig.told(), 1);
        assert!(!rig.lost());
    });
}

#[test]
fn a_withdrawal_that_expired_is_asked_for_again_and_the_name_is_never_renewed() {
    // The app was closed until the kept step expired. The node refused it, and
    // the library put back what it had taken away.
    let full_only = UsernameWrite::Publish {
        typed: TypedName::new("sam".to_owned()),
        findable: Findable::FullUsernameOnly,
    };
    for (chosen, again) in [
        (Findable::NotPublished, UsernameWrite::Withdraw),
        (Findable::FullUsernameOnly, full_only),
    ] {
        run(async {
            let mut rig = holding(
                sam(chosen, true),
                vec![
                    (
                        Renewal::Expired,
                        Leaves::Holds(sam(Findable::ByName, false)),
                    ),
                    (Renewal::Sent, Leaves::Holds(sam(chosen, false))),
                ],
            );
            tokio::time::sleep(BEFORE_NEXT).await;
            assert_eq!(asked(&rig), [Call::RenewUsername, Call::AskAgain(again)]);
            assert_eq!(rig.told(), 1);
            // What the person chose is no loss.
            assert!(!rig.lost());
        });
    }
}

#[test]
fn a_withdrawal_that_expires_twice_is_not_asked_for_in_a_loop() {
    run(async {
        let back = || Leaves::Holds(sam(Findable::ByName, false));
        let rig = holding(
            sam(Findable::NotPublished, true),
            vec![(Renewal::Expired, back()); 2],
        );
        tokio::time::sleep(BEFORE_NEXT).await;
        let withdraw = Call::AskAgain(UsernameWrite::Withdraw);
        assert_eq!(asked(&rig), [Call::RenewUsername, withdraw]);
    });
}

#[test]
fn an_expired_step_whose_result_cannot_be_read_is_followed_by_no_call() {
    run(async {
        let mut rig = holding(
            sam(Findable::NotPublished, true),
            vec![(Renewal::Expired, Leaves::Unreadable)],
        );
        // The checks of the next days cannot read it either: they send nothing.
        tokio::time::sleep(DAY * 2 + HOUR).await;
        assert_eq!(asked(&rig), [Call::RenewUsername]);
        assert_eq!(rig.told(), 1);
    });
}

#[test]
fn a_key_lost_by_a_renewal_that_was_kept_is_told_as_lost() {
    // The first request had no answer; the renewal of the next day sends the
    // same step, and the node has no room for the name any more.
    let gone = || Leaves::Holds(sam(Findable::FullUsernameOnly, false));
    let waits = || Leaves::Holds(sam(Findable::ByName, true));
    run(async {
        let rig = holding(
            sam(Findable::ByName, false),
            vec![
                (Renewal::NotFinished, waits()),
                (Renewal::NotFinished, waits()),
                (Renewal::NotFinished, gone()),
            ],
        );
        tokio::time::sleep(DAY + HOUR).await;
        assert!(!rig.lost());
        tokio::time::sleep(DAY).await;
        assert!(rig.lost());
    });
    // A step that was kept before this run can be a first publication.
    run(async {
        let rig = holding(
            sam(Findable::ByName, true),
            vec![(Renewal::NotFinished, gone())],
        );
        tokio::time::sleep(HOUR).await;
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
        spawn_renewals(&rig.shared, &rig.double, &rig.network, &rig.roles, DAY);
        tokio::time::sleep(HOUR).await;
        assert_eq!(rig.count(&Call::RenewUsername), 0);
        drop(change);
        tokio::time::sleep(HOUR).await;
        assert_eq!(rig.count(&Call::RenewUsername), 1);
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
        let gone = Leaves::Holds(sam(Findable::FullUsernameOnly, false));
        let mut rig = holding(
            sam(Findable::ByName, false),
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
        spawn_renewals(&rig.shared, &rig.double, &rig.network, &rig.roles, DAY);
        tokio::time::sleep(DAY * 2).await;
        assert_eq!(rig.count(&Call::RenewUsername), 0);

        let rig = renewing(Vec::new());
        tokio::time::sleep(HOUR).await;
        shut_down(&rig.shared).await;
        tokio::time::sleep(DAY * 2).await;
        assert_eq!(rig.count(&Call::RenewUsername), 1);
    });
}
