// SPDX-License-Identifier: AGPL-3.0-only
//! Check your notes, and the group that did not match.

use super::{SEED_FAULTS, flow, flow_with, moved, refused};
use crate::model::first_run::{
    CheckEvent, CheckNotes, Effect, Event, Finishing, MismatchEvent, MismatchStep, Refusal,
    SeedGate, SeedGateEvent, SeedHistory, SeedShown, Session, Stage, Welcome, strings,
};
use crate::port::doubles::group;
use crate::port::first_run::{GroupCheck, LowerTierChoice};
use crate::secret::AnswerShape;
use crate::test_probes::english;

/// The check that asks for group 12.
fn check(malformed: bool, reveal: bool) -> Stage {
    Stage::CheckNotes(CheckNotes {
        group: group(12),
        malformed,
        reveal,
        asked: false,
    })
}

/// The check that asks for group 12 with the question open over it.
fn check_asked() -> Stage {
    Stage::CheckNotes(CheckNotes {
        group: group(12),
        malformed: false,
        reveal: false,
        asked: true,
    })
}

#[test]
fn an_answer_of_four_characters_is_sent_for_the_check() {
    let mut flow = flow(check(true, true));
    let effect = moved(
        &mut flow,
        Event::Check(CheckEvent::Submitted(AnswerShape::FourCharacters)),
    );
    assert_eq!(effect, Effect::ConfirmGroup);
    // The form is new: no problem, and the field is masked.
    assert_eq!(flow.stage(), &check(false, false));
}

#[test]
fn a_malformed_answer_is_not_sent_so_it_cannot_discard_the_seed() {
    let mut flow = flow(check(false, true));
    let effect = moved(
        &mut flow,
        Event::Check(CheckEvent::Submitted(AnswerShape::Malformed)),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &check(true, false));
    assert_eq!(flow.session().seed_history(), SeedHistory::First);
}

#[test]
fn a_matched_group_starts_the_creation_with_the_choice_of_the_session() {
    for choice in [
        LowerTierChoice::FollowSelection,
        LowerTierChoice::PasswordOnlyIfStoreCannotAnswer,
    ] {
        let mut flow = flow_with(check(false, false), Session::new().lower_tier_set(choice));
        let effect = moved(
            &mut flow,
            Event::Check(CheckEvent::Checked(Ok(GroupCheck::Matched))),
        );
        assert_eq!(effect, Effect::CreateProfile(choice));
        assert_eq!(flow.stage(), &Stage::Finishing(Finishing::Creating));
    }
}

#[test]
fn a_group_that_did_not_match_discards_the_seed_and_creates_nothing() {
    let mut flow = flow(check(false, false));
    let effect = moved(
        &mut flow,
        Event::Check(CheckEvent::Checked(Ok(GroupCheck::Mismatch))),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &Stage::Mismatch(MismatchStep::Shown));
    assert_eq!(flow.session().seed_history(), SeedHistory::Discarded);
}

#[test]
fn a_check_that_could_not_be_done_goes_back_to_the_gate_with_its_fault() {
    for fault in SEED_FAULTS {
        let mut flow = flow(check(false, false));
        let effect = moved(&mut flow, Event::Check(CheckEvent::Checked(Err(fault))));
        assert_eq!(effect, Effect::None);
        assert_eq!(
            flow.stage(),
            &Stage::SeedGate(SeedGate::Idle { fault: Some(fault) })
        );
        assert_eq!(flow.session().seed_history(), SeedHistory::Discarded);
    }
}

#[test]
fn start_again_drops_the_seed_and_goes_back_to_the_gate() {
    let mut flow = flow(check(false, false));
    let effect = moved(&mut flow, Event::Check(CheckEvent::StartAgainPressed));
    assert_eq!(effect, Effect::DiscardSeed);
    assert_eq!(
        flow.stage(),
        &Stage::SeedGate(SeedGate::Idle { fault: None })
    );
    assert_eq!(flow.session().seed_history(), SeedHistory::Discarded);
}

#[test]
fn show_and_hide_switch_the_answer_field_and_keep_the_rest() {
    let mut flow = flow(check(true, false));
    assert_eq!(
        moved(&mut flow, Event::Check(CheckEvent::RevealToggled)),
        Effect::None
    );
    assert_eq!(flow.stage(), &check(true, true));
    moved(&mut flow, Event::Check(CheckEvent::RevealToggled));
    assert_eq!(flow.stage(), &check(true, false));
}

#[test]
fn the_group_named_by_the_check_is_never_changed_by_an_event_of_the_check() {
    for event in [
        CheckEvent::Submitted(AnswerShape::FourCharacters),
        CheckEvent::Submitted(AnswerShape::Malformed),
        CheckEvent::RevealToggled,
    ] {
        let mut flow = flow(check(false, false));
        moved(&mut flow, Event::Check(event));
        let Stage::CheckNotes(notes) = flow.stage() else {
            panic!("the check stays");
        };
        assert_eq!(notes.group, group(12));
    }
}

#[test]
fn show_a_new_seed_after_a_mismatch_is_the_gate_that_says_the_last_seed_is_gone() {
    let mut flow = flow(check(false, false));
    moved(
        &mut flow,
        Event::Check(CheckEvent::Checked(Ok(GroupCheck::Mismatch))),
    );
    let effect = moved(
        &mut flow,
        Event::Mismatch(MismatchEvent::ShowNewSeedPressed),
    );
    // Nothing to drop: the backend dropped the seed with the wrong answer.
    assert_eq!(effect, Effect::None);
    assert_eq!(
        flow.stage(),
        &Stage::SeedGate(SeedGate::Idle { fault: None })
    );
    let notice = strings::seed::history(flow.session().seed_history());
    assert_eq!(
        notice.map(|notice| english().plain(notice.title)),
        Some(crate::test_probes::msg("This will be a new seed"))
    );
    // The next seed needs a new reveal, and its screen says that it is new.
    let effect = moved(&mut flow, Event::SeedGate(SeedGateEvent::ShowPressed));
    assert_eq!(effect, Effect::RevealSeed);
    moved(
        &mut flow,
        Event::SeedGate(SeedGateEvent::Revealed(Ok(group(2)))),
    );
    assert_eq!(
        flow.stage(),
        &Stage::SeedShown(SeedShown::Shown {
            group: group(2),
            new_seed: true,
        })
    );
}

#[test]
fn after_start_again_the_gate_says_the_last_seed_is_gone() {
    let mut flow = flow(check(false, false));
    moved(&mut flow, Event::Check(CheckEvent::StartAgainPressed));
    assert!(strings::seed::history(flow.session().seed_history()).is_some());
    moved(
        &mut flow,
        Event::SeedGate(SeedGateEvent::Revealed(Ok(group(2)))),
    );
    assert_eq!(
        flow.stage(),
        &Stage::SeedShown(SeedShown::Shown {
            group: group(2),
            new_seed: true,
        })
    );
}

#[test]
fn cancel_after_a_mismatch_opens_the_stop_question_and_keep_going_closes_it() {
    let mut flow = flow(Stage::Mismatch(MismatchStep::Shown));
    let effect = moved(&mut flow, Event::Mismatch(MismatchEvent::CancelPressed));
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &Stage::Mismatch(MismatchStep::CancelAsked));
    let effect = moved(&mut flow, Event::Mismatch(MismatchEvent::KeepGoing));
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &Stage::Mismatch(MismatchStep::Shown));
}

#[test]
fn stop_setup_after_a_mismatch_is_the_welcome() {
    let mut flow = flow_with(
        Stage::Mismatch(MismatchStep::CancelAsked),
        Session::new().seed_history_set(SeedHistory::Discarded),
    );
    let effect = moved(&mut flow, Event::Mismatch(MismatchEvent::StopSetup));
    assert_eq!(effect, Effect::CancelSetup);
    assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Idle));
    assert_eq!(flow.session().seed_history(), SeedHistory::Interrupted);
}

#[test]
fn the_mismatch_screen_and_its_question_take_only_their_own_actions() {
    let cases = [
        (MismatchStep::Shown, MismatchEvent::KeepGoing),
        (MismatchStep::Shown, MismatchEvent::StopSetup),
        (MismatchStep::CancelAsked, MismatchEvent::ShowNewSeedPressed),
        (MismatchStep::CancelAsked, MismatchEvent::CancelPressed),
    ];
    for (state, event) in cases {
        let mut flow = flow(Stage::Mismatch(state));
        assert_eq!(
            refused(&mut flow, Event::Mismatch(event)),
            Refusal::Unexpected
        );
    }
}

#[test]
fn escape_on_the_check_opens_the_question_and_changes_nothing_else() {
    let mut flow = flow(check(true, true));
    let effect = moved(&mut flow, Event::Check(CheckEvent::CancelPressed));
    assert_eq!(effect, Effect::None);
    let Stage::CheckNotes(notes) = flow.stage() else {
        panic!("not the check: {:?}", flow.stage());
    };
    assert!(notes.asked && notes.malformed && notes.reveal);
}

#[test]
fn keep_going_closes_the_check_question_and_the_screen_is_as_it_was() {
    let mut flow = flow(check(true, true));
    moved(&mut flow, Event::Check(CheckEvent::CancelPressed));
    let effect = moved(&mut flow, Event::Check(CheckEvent::KeepGoing));
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &check(true, true));
}

#[test]
fn stop_setup_on_the_check_drops_the_setup_and_says_it_was_interrupted() {
    let mut flow = flow(check_asked());
    let effect = moved(&mut flow, Event::Check(CheckEvent::StopSetup));
    assert_eq!(effect, Effect::CancelSetup);
    assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Idle));
    assert_eq!(flow.session().seed_history(), SeedHistory::Interrupted);
}

#[test]
fn the_answers_of_the_step_are_refused_while_its_question_is_open() {
    for event in [
        CheckEvent::Submitted(AnswerShape::FourCharacters),
        CheckEvent::Submitted(AnswerShape::Malformed),
        CheckEvent::StartAgainPressed,
        CheckEvent::RevealToggled,
        CheckEvent::CancelPressed,
    ] {
        let mut flow = flow(check_asked());
        assert_eq!(
            refused(&mut flow, Event::Check(event)),
            Refusal::Unexpected,
            "{event:?}"
        );
    }
}

#[test]
fn keep_going_and_stop_are_refused_with_no_question_open() {
    for event in [CheckEvent::KeepGoing, CheckEvent::StopSetup] {
        let mut flow = flow(check(false, false));
        assert_eq!(
            refused(&mut flow, Event::Check(event)),
            Refusal::Unexpected,
            "{event:?}"
        );
    }
}

#[test]
fn a_check_that_was_running_still_moves_the_flow_on_under_the_question() {
    // The group was sent, then Escape opened the question: the answer arrives
    // under it and is not lost.
    let mut flow = flow(check_asked());
    let effect = moved(
        &mut flow,
        Event::Check(CheckEvent::Checked(Ok(GroupCheck::Mismatch))),
    );
    assert_eq!(effect, Effect::None);
    assert_eq!(flow.stage(), &Stage::Mismatch(MismatchStep::Shown));
}
