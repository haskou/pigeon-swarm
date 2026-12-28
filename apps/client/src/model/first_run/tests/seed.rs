// SPDX-License-Identifier: AGPL-3.0-only
//! The recovery seed: the gate, and the screen that shows it.

use super::{NODE, SEED_FAULTS, flow, flow_with, moved, refused, with_node};
use crate::model::first_run::{
    CheckNotes, Effect, Event, Refusal, SeedGate, SeedGateEvent, SeedHistory, SeedShown,
    SeedShownEvent, Session, Stage, Welcome,
};
use crate::port::doubles::{group, node_address};
use crate::port::first_run::{LowerTierChoice, SeedFault};

/// The gate, at rest.
const fn gate(fault: Option<SeedFault>) -> Stage {
    Stage::SeedGate(SeedGate::Idle { fault })
}

/// The gate under the stop question.
const fn gate_asked(fault: Option<SeedFault>) -> Stage {
    Stage::SeedGate(SeedGate::CancelAsked { fault })
}

/// The shown seed that asks back group 5.
fn shown(new_seed: bool) -> Stage {
    Stage::SeedShown(SeedShown::Shown {
        group: group(5),
        new_seed,
    })
}

/// The shown seed under the stop question.
fn shown_asked(new_seed: bool) -> Stage {
    Stage::SeedShown(SeedShown::CancelAsked {
        group: group(5),
        new_seed,
    })
}

/// Every seed history.
const HISTORIES: [SeedHistory; 4] = [
    SeedHistory::First,
    SeedHistory::Discarded,
    SeedHistory::Interrupted,
    SeedHistory::LeftAtUnlock,
];

#[test]
fn show_my_seed_asks_for_a_reveal_and_stays_on_the_gate() {
    for fault in [None, Some(SeedFault::CouldNotMake)] {
        let mut flow = flow(gate(fault));
        let effect = moved(&mut flow, Event::SeedGate(SeedGateEvent::ShowPressed));
        assert_eq!(effect, Effect::RevealSeed);
        assert_eq!(flow.stage(), &gate(fault));
    }
}

#[test]
fn a_revealed_seed_is_the_shown_seed_with_the_group_the_backend_asks() {
    for number in [1, 9, 16] {
        let mut flow = flow(gate(None));
        let effect = moved(
            &mut flow,
            Event::SeedGate(SeedGateEvent::Revealed(Ok(group(number)))),
        );
        assert_eq!(effect, Effect::None);
        assert_eq!(
            flow.stage(),
            &Stage::SeedShown(SeedShown::Shown {
                group: group(number),
                new_seed: false,
            })
        );
    }
}

#[test]
fn a_seed_after_an_earlier_one_is_marked_as_new() {
    let cases = [
        (SeedHistory::First, false),
        (SeedHistory::Discarded, true),
        (SeedHistory::Interrupted, true),
        // No seed of this run was discarded, so none is called worthless.
        (SeedHistory::LeftAtUnlock, false),
    ];
    for (history, new_seed) in cases {
        let mut flow = flow_with(gate(None), Session::new().seed_history_set(history));
        moved(
            &mut flow,
            Event::SeedGate(SeedGateEvent::Revealed(Ok(group(5)))),
        );
        assert_eq!(flow.stage(), &shown(new_seed));
    }
}

#[test]
fn a_seed_that_could_not_be_shown_leaves_the_gate_with_its_fault() {
    for fault in SEED_FAULTS {
        let mut flow = flow(gate(None));
        let effect = moved(
            &mut flow,
            Event::SeedGate(SeedGateEvent::Revealed(Err(fault))),
        );
        assert_eq!(effect, Effect::None);
        assert_eq!(flow.stage(), &gate(Some(fault)));
    }
}

#[test]
fn cancel_on_the_gate_opens_the_stop_question_and_keeps_the_fault() {
    for fault in [None, Some(SeedFault::NoSeed)] {
        let mut flow = flow(gate(fault));
        let effect = moved(&mut flow, Event::SeedGate(SeedGateEvent::CancelPressed));
        assert_eq!(effect, Effect::None);
        assert_eq!(flow.stage(), &gate_asked(fault));
    }
}

#[test]
fn keep_going_closes_the_stop_question_of_the_gate() {
    for fault in [None, Some(SeedFault::NoSeed)] {
        let mut flow = flow(gate_asked(fault));
        let effect = moved(&mut flow, Event::SeedGate(SeedGateEvent::KeepGoing));
        assert_eq!(effect, Effect::None);
        assert_eq!(flow.stage(), &gate(fault));
    }
}

#[test]
fn the_gate_at_rest_has_no_question_to_answer() {
    for answer in [SeedGateEvent::KeepGoing, SeedGateEvent::StopSetup] {
        let mut flow = flow(gate(None));
        assert_eq!(
            refused(&mut flow, Event::SeedGate(answer)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn the_stop_question_of_the_gate_takes_only_its_two_answers() {
    for event in [
        SeedGateEvent::ShowPressed,
        SeedGateEvent::CancelPressed,
        SeedGateEvent::Revealed(Ok(group(5))),
        SeedGateEvent::Revealed(Err(SeedFault::CouldNotMake)),
    ] {
        let mut flow = flow(gate_asked(None));
        assert_eq!(
            refused(&mut flow, Event::SeedGate(event)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn stop_setup_at_the_gate_is_the_welcome_and_the_backend_drops_what_it_holds() {
    let cases = [
        // No seed was shown: the next gate has nothing to say.
        (SeedHistory::First, SeedHistory::First),
        (SeedHistory::Discarded, SeedHistory::Interrupted),
        (SeedHistory::Interrupted, SeedHistory::Interrupted),
        (SeedHistory::LeftAtUnlock, SeedHistory::LeftAtUnlock),
    ];
    for (before, after) in cases {
        let mut flow = flow_with(gate_asked(None), with_node().seed_history_set(before));
        let effect = moved(&mut flow, Event::SeedGate(SeedGateEvent::StopSetup));
        assert_eq!(effect, Effect::CancelSetup);
        assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Idle));
        assert_eq!(flow.session().seed_history(), after);
    }
}

#[test]
fn a_stop_keeps_the_node_and_forgets_the_choices_of_the_password() {
    let session = with_node()
        .lower_tier_set(LowerTierChoice::PasswordOnlyIfStoreCannotAnswer)
        .edge_space_warned_set();
    let mut flow = flow_with(shown_asked(false), session);
    moved(&mut flow, Event::SeedShown(SeedShownEvent::StopSetup));
    assert_eq!(flow.session().node(), Some(&node_address(NODE)));
    assert_eq!(
        flow.session().lower_tier(),
        LowerTierChoice::FollowSelection
    );
    assert!(!flow.session().edge_space_warned());
    assert_eq!(flow.session().tier(), None);
    assert_eq!(flow.session().account_number(), None);
}

#[test]
fn continue_with_the_tick_leads_to_the_check_of_the_asked_group() {
    for new_seed in [false, true] {
        let mut flow = flow(shown(new_seed));
        let effect = moved(
            &mut flow,
            Event::SeedShown(SeedShownEvent::ContinuePressed { acknowledged: true }),
        );
        assert_eq!(effect, Effect::None);
        assert_eq!(
            flow.stage(),
            &Stage::CheckNotes(CheckNotes {
                group: group(5),
                malformed: false,
                reveal: false,
                asked: false,
            })
        );
    }
}

#[test]
fn continue_without_the_tick_is_refused() {
    let mut flow = flow(shown(false));
    let refusal = refused(
        &mut flow,
        Event::SeedShown(SeedShownEvent::ContinuePressed {
            acknowledged: false,
        }),
    );
    assert_eq!(refusal, Refusal::NotAcknowledged);
}

#[test]
fn cancel_over_the_seed_opens_the_stop_question_and_keep_going_closes_it() {
    for new_seed in [false, true] {
        let mut flow = flow(shown(new_seed));
        let effect = moved(&mut flow, Event::SeedShown(SeedShownEvent::CancelPressed));
        assert_eq!(effect, Effect::None);
        assert_eq!(flow.stage(), &shown_asked(new_seed));
        let effect = moved(&mut flow, Event::SeedShown(SeedShownEvent::KeepGoing));
        assert_eq!(effect, Effect::None);
        assert_eq!(flow.stage(), &shown(new_seed));
    }
}

#[test]
fn stop_setup_over_the_seed_is_the_welcome_and_the_next_gate_says_interrupted() {
    for history in HISTORIES {
        let mut flow = flow_with(shown_asked(false), Session::new().seed_history_set(history));
        let effect = moved(&mut flow, Event::SeedShown(SeedShownEvent::StopSetup));
        assert_eq!(effect, Effect::CancelSetup);
        assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Idle));
        assert_eq!(flow.session().seed_history(), SeedHistory::Interrupted);
    }
}

#[test]
fn the_shown_seed_has_no_question_to_answer() {
    for answer in [SeedShownEvent::KeepGoing, SeedShownEvent::StopSetup] {
        let mut flow = flow(shown(false));
        assert_eq!(
            refused(&mut flow, Event::SeedShown(answer)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn the_stop_question_over_the_seed_takes_only_its_two_answers() {
    for event in [
        SeedShownEvent::ContinuePressed { acknowledged: true },
        SeedShownEvent::ContinuePressed {
            acknowledged: false,
        },
        SeedShownEvent::CancelPressed,
    ] {
        let mut flow = flow(shown_asked(false));
        assert_eq!(
            refused(&mut flow, Event::SeedShown(event)),
            Refusal::Unexpected
        );
    }
}
