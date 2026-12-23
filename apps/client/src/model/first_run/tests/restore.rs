// SPDX-License-Identifier: AGPL-3.0-only
//! The restore: a node, a password, a typed seed, one question to one node.

use super::{NODE, NUMBER, OTHER_NODE, flow_with, form, moved, node_form, refused, take_node};
use crate::model::first_run::strings;
use crate::model::first_run::{
    Effect, Event, ExistingEvent, FirstRun, NodeEvent, NodeFor, NodeStep, Protect, ProtectEvent,
    Refusal, Restore, RestoreEvent, SeedForm, Session, Setup, Stage,
};
use crate::port::doubles::{CHARACTER_SEVEN, account_number, node_address};
use crate::port::first_run::{
    AccountNumber, FindFault, GroupPlaces, Lookup, LowerTierChoice, SeedProblem, Tier,
};
use crate::secret::PasswordVerdict;

/// Every reason a typed seed is not taken.
fn seed_problems() -> [SeedProblem; 6] {
    [
        SeedProblem::TooShort,
        SeedProblem::Character(CHARACTER_SEVEN),
        SeedProblem::TooLong,
        SeedProblem::BetweenForms,
        SeedProblem::Groups(GroupPlaces::new(vec![2, 16])),
        SeedProblem::Unclassified,
    ]
}

/// Every reason a node gave no answer.
const FIND_FAULTS: [FindFault; 6] = [
    FindFault::Unreachable,
    FindFault::AddressRefused,
    FindFault::Refused,
    FindFault::DeviceListMissing,
    FindFault::RecordsRefused,
    FindFault::Unclassified,
];

fn number() -> AccountNumber {
    account_number(NUMBER)
}

/// A session on the way to a restore, at the node [`NODE`].
fn restoring() -> Session {
    Session::new()
        .node_set(node_address(NODE))
        .setup_set(Setup::Restore)
}

/// The flow at `restore`.
fn at(restore: Restore) -> FirstRun {
    flow_with(Stage::Restore(restore), restoring())
}

/// The seed form with `problem` and a masked field.
const fn typing(problem: Option<SeedProblem>) -> Restore {
    Restore::Form(SeedForm {
        problem,
        revealed: false,
    })
}

const fn event(event: RestoreEvent) -> Event {
    Event::Restore(event)
}

/// The effect that asks the node at `text`.
fn find_at(text: &str) -> Effect {
    Effect::FindAccount(node_address(text), LowerTierChoice::FollowSelection)
}

/// The states that hold a number and wait for the person.
fn answered() -> Vec<Restore> {
    let mut all = vec![
        Restore::Found { number: number() },
        Restore::NoAccount { number: number() },
    ];
    all.extend(FIND_FAULTS.map(|fault| Restore::NodeProblem {
        number: number(),
        fault,
    }));
    all
}

#[test]
fn restore_leads_to_the_node_then_the_password_then_the_seed_field() {
    let mut flow = flow_with(Stage::ExistingAccount, Session::new());
    let effect = moved(&mut flow, Event::Existing(ExistingEvent::RestorePressed));
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &Stage::Node(NodeStep {
            form: node_form("", None),
            purpose: NodeFor::Restore,
        })
    );
    assert_eq!(take_node(&mut flow, NODE), Effect::ReadOffer);
    assert_eq!(flow.stage(), &Stage::Protect(Protect::Reading));
    let protect = |event| Event::Protect(event);
    moved(
        &mut flow,
        protect(ProtectEvent::OfferRead(Ok(Tier::PasswordOnly))),
    );
    moved(
        &mut flow,
        protect(ProtectEvent::Submitted(PasswordVerdict::Ready)),
    );
    let effect = moved(&mut flow, protect(ProtectEvent::PasswordSet(Ok(()))));
    // No seed is made and no account: the person types the seed.
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &Stage::Restore(typing(None)));
}

#[test]
fn back_leads_one_step_back_each_time_and_the_way_in_is_open_again() {
    let mut flow = at(typing(None));
    // The password the backend kept is dropped; the fields come back empty.
    assert_eq!(
        moved(&mut flow, event(RestoreEvent::BackPressed)),
        Effect::CancelSetup
    );
    assert_eq!(flow.stage(), &Stage::Protect(Protect::Editing(form(None))));
    moved(&mut flow, Event::Protect(ProtectEvent::BackPressed));
    assert_eq!(
        flow.stage(),
        &Stage::Node(NodeStep {
            form: node_form(NODE, None),
            purpose: NodeFor::Restore,
        })
    );
    moved(&mut flow, Event::Node(NodeEvent::BackPressed));
    assert_eq!(flow.stage(), &Stage::ExistingAccount);
    assert_eq!(flow.session().setup(), Setup::NewAccount);
}

#[test]
fn a_submitted_seed_is_read_and_the_form_is_replaced() {
    let mut flow = at(typing(Some(SeedProblem::TooShort)));
    let first = flow.forms();
    assert_eq!(
        moved(&mut flow, event(RestoreEvent::Submitted)),
        Effect::ReadSeed
    );
    assert_eq!(flow.stage(), &Stage::Restore(Restore::Reading));
    assert_ne!(flow.forms(), first);
}

#[test]
fn show_flips_the_flag_and_keeps_the_problem_and_the_form() {
    let problem = Some(SeedProblem::TooLong);
    let mut flow = at(typing(problem.clone()));
    let first = flow.forms();
    assert_eq!(
        moved(&mut flow, event(RestoreEvent::RevealToggled)),
        Effect::None
    );
    assert_eq!(
        flow.stage(),
        &Stage::Restore(Restore::Form(SeedForm {
            problem: problem.clone(),
            revealed: true,
        }))
    );
    moved(&mut flow, event(RestoreEvent::RevealToggled));
    assert_eq!(flow.stage(), &Stage::Restore(typing(problem)));
    assert_eq!(flow.forms(), first);
}

#[test]
fn each_seed_problem_comes_back_to_the_form() {
    for problem in seed_problems() {
        let mut flow = at(Restore::Reading);
        let answer = RestoreEvent::SeedRead(Err(problem.clone()));
        // Nothing is held and no node is asked.
        assert_eq!(moved(&mut flow, event(answer)), Effect::None);
        assert_eq!(flow.stage(), &Stage::Restore(typing(Some(problem))));
    }
}

#[test]
fn a_read_seed_is_looked_for_on_the_accepted_node() {
    let mut flow = at(Restore::Reading);
    let effect = moved(&mut flow, event(RestoreEvent::SeedRead(Ok(number()))));
    assert_eq!(effect, find_at(NODE));
    assert_eq!(
        flow.stage(),
        &Stage::Restore(Restore::Looking { number: number() })
    );
}

#[test]
fn the_choice_for_a_key_store_that_cannot_answer_goes_with_the_question() {
    let choice = LowerTierChoice::PasswordOnlyIfStoreCannotAnswer;
    let mut flow = flow_with(
        Stage::Restore(Restore::Reading),
        restoring().lower_tier_set(choice),
    );
    assert_eq!(
        moved(&mut flow, event(RestoreEvent::SeedRead(Ok(number())))),
        Effect::FindAccount(node_address(NODE), choice)
    );
}

#[test]
fn a_found_account_waits_for_the_person() {
    let mut flow = at(Restore::Looking { number: number() });
    let effect = moved(&mut flow, event(RestoreEvent::Looked(Ok(Lookup::Found))));
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &Stage::Restore(Restore::Found { number: number() })
    );
    assert_eq!(
        refused(&mut flow, event(RestoreEvent::ConfirmPressed)),
        Refusal::NotBuilt(strings::RESTORE_FROM_SEED)
    );
}

#[test]
fn no_account_offers_the_seed_and_another_node_and_no_way_on() {
    let mut flow = at(Restore::Looking { number: number() });
    moved(
        &mut flow,
        event(RestoreEvent::Looked(Ok(Lookup::NoAccount))),
    );
    let none = Restore::NoAccount { number: number() };
    assert_eq!(flow.stage(), &Stage::Restore(none.clone()));
    for press in [
        RestoreEvent::ConfirmPressed,
        RestoreEvent::TryAgainPressed,
        RestoreEvent::Submitted,
        RestoreEvent::RevealToggled,
    ] {
        assert_eq!(refused(&mut flow, event(press)), Refusal::Unexpected);
    }
    for (press, stage) in [
        (RestoreEvent::BackPressed, Stage::Restore(typing(None))),
        (
            RestoreEvent::AnotherNodePressed,
            Stage::Node(NodeStep {
                form: node_form("", None),
                purpose: NodeFor::RestoreElsewhere { number: number() },
            }),
        ),
    ] {
        let mut flow = at(none.clone());
        moved(&mut flow, event(press));
        assert_eq!(flow.stage(), &stage);
    }
}

#[test]
fn each_node_problem_keeps_the_number_and_may_be_tried_again() {
    for fault in FIND_FAULTS {
        let mut flow = at(Restore::Looking { number: number() });
        let effect = moved(&mut flow, event(RestoreEvent::Looked(Err(fault))));
        assert_eq!(effect, Effect::None);
        assert_eq!(
            flow.stage(),
            &Stage::Restore(Restore::NodeProblem {
                number: number(),
                fault,
            })
        );
        assert_eq!(
            moved(&mut flow, event(RestoreEvent::TryAgainPressed)),
            find_at(NODE)
        );
        assert_eq!(
            flow.stage(),
            &Stage::Restore(Restore::Looking { number: number() })
        );
    }
}

#[test]
fn going_back_drops_the_seed() {
    for state in answered() {
        let mut flow = at(state);
        assert_eq!(
            moved(&mut flow, event(RestoreEvent::BackPressed)),
            Effect::DiscardRestoreSeed
        );
        assert_eq!(flow.stage(), &Stage::Restore(typing(None)));
    }
    // So does "Back" on the step for another node.
    let mut flow = at(Restore::NoAccount { number: number() });
    moved(&mut flow, event(RestoreEvent::AnotherNodePressed));
    assert_eq!(
        moved(&mut flow, Event::Node(NodeEvent::BackPressed)),
        Effect::DiscardRestoreSeed
    );
    assert_eq!(flow.stage(), &Stage::Restore(typing(None)));
}

#[test]
fn another_node_keeps_the_seed_and_looks_again() {
    let mut flow = at(Restore::NodeProblem {
        number: number(),
        fault: FindFault::DeviceListMissing,
    });
    assert_eq!(
        moved(&mut flow, event(RestoreEvent::AnotherNodePressed)),
        Effect::None
    );
    // The accepted node is asked, and it is the node of the session now.
    assert_eq!(take_node(&mut flow, OTHER_NODE), find_at(OTHER_NODE));
    assert_eq!(flow.session().node(), Some(&node_address(OTHER_NODE)));
    assert_eq!(
        flow.stage(),
        &Stage::Restore(Restore::Looking { number: number() })
    );
}

#[test]
fn a_second_press_while_the_node_is_asked_is_refused() {
    for state in [Restore::Reading, Restore::Looking { number: number() }] {
        for press in [
            RestoreEvent::Submitted,
            RestoreEvent::RevealToggled,
            RestoreEvent::BackPressed,
            RestoreEvent::ConfirmPressed,
            RestoreEvent::TryAgainPressed,
            RestoreEvent::AnotherNodePressed,
        ] {
            let mut flow = at(state.clone());
            assert_eq!(refused(&mut flow, event(press)), Refusal::Busy);
        }
    }
    // An answer nobody asked for is not a press.
    let mut flow = at(Restore::Reading);
    assert_eq!(
        refused(&mut flow, event(RestoreEvent::Looked(Ok(Lookup::Found)))),
        Refusal::Unexpected
    );
}
