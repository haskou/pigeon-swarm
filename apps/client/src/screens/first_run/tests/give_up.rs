// SPDX-License-Identifier: AGPL-3.0-only
//! The way out of a restore that can never be finished: what offers it, what the
//! question says, one wiring test for each control, and what no text claims.

use dioxus::core::{AttributeValue, Mutation};
use dioxus::html::input_data::keyboard_types::Key as KeyCode;

use super::{NODE, NUMBER, Run, attempt_states, finishing_a_restore, removed_form, say};
use crate::model::first_run::notices::ANSWER_WAIT;
use crate::model::first_run::{Existing, GivingUp, Restore, Setup, Stage};
use crate::model::removed::Question;
use crate::port::deletion::{DeletionEnd, LeftBehind as Rest};
use crate::port::doubles::{Call, Script, account_number};
use crate::port::first_run::{
    GiveUp, GiveUpCause, GiveUpFault, LowerTierChoice, RemovedBecause, RestoreEnd, RestoreFault,
    RestoreLeft, UnlockFault,
};
use crate::screens::first_run::handlers::Control;
use crate::test_probes::{catalogue, escaped, key_press, marked_parts};
use crate::text::Language;
use crate::text::first_run::{node, restore as key};
use crate::text::removed::delete;

/// The planted text of the password field.
const PLANTED: &str = "planted-heron-ladder-nine";

/// The question about `cause`, with `contacts` stored.
const fn why(cause: GiveUpCause, contacts: u64) -> GiveUp {
    GiveUp { cause, contacts }
}

/// A restore that failed with `fault` and was kept.
const fn kept(fault: RestoreFault) -> Stage {
    Stage::Restore(Restore::Failed {
        fault,
        left: RestoreLeft::Kept,
    })
}

/// The open question about `why`, as it can be answered.
fn asking(why: GiveUp) -> Stage {
    let question = Question {
        waiting: false,
        ..Question::opened()
    };
    Stage::Restore(Restore::GiveUp(GivingUp::Asking { why, question }))
}

/// The flow at `stage` over a backend that gives up as `answer`.
fn run_with(stage: Stage, answer: Result<RestoreEnd, GiveUpFault>) -> Run {
    let mut script = Script::all_good();
    script.give_up = answer;
    Run::with(stage, finishing_a_restore(), script)
}

/// Presses the button that deletes, with the planted password typed.
#[track_caller]
fn press_delete(run: &mut Run) {
    assert!(run.submit(Control::RestoreGiveUpConfirm, &[("password", PLANTED)]));
}

/// The words of `text` in the page, as the page writes them.
#[track_caller]
fn assert_says(html: &str, text: &str) {
    assert!(html.contains(&escaped(text)), "{text:?} not in {html}");
}

#[test]
fn a_stuck_restore_offers_the_way_out_and_marks_nothing_as_not_built() {
    let run = Run::at(kept(RestoreFault::Stuck), finishing_a_restore());
    let html = run.html();
    for text in [
        key::STUCK_TITLE,
        key::GIVE_UP_TITLE,
        key::GIVE_UP_TEXT,
        key::GIVE_UP_ACTION,
        key::FINISH,
    ] {
        assert_says(&html, &say(text));
    }
    assert_eq!(marked_parts(&html).len(), 0);
}

#[test]
fn a_stuck_restore_is_given_up_with_the_seed_a_question_and_the_password() {
    let mut run = run_with(
        kept(RestoreFault::Stuck),
        Ok(RestoreEnd::Removed(RemovedBecause::GivenUp)),
    );
    assert!(run.press(Control::RestoreGiveUp));
    assert_says(&run.html(), &say(key::GIVE_UP_NOTE));
    assert!(run.submit(Control::RestoreContinue, &[("recovery-seed", "a seed")]));
    assert!(run.press(Control::RestoreConfirm));
    let html = run.html();
    for text in [
        key::GIVE_UP_QUESTION,
        key::GIVE_UP_STUCK_BODY,
        key::GIVE_UP_STUCK_FIRST,
        key::GIVE_UP_STUCK_NOTE,
    ] {
        assert_says(&html, &say(text));
    }
    // A copy of this folder leaves the account too, and the question says so.
    assert_says(&html, &say(key::GIVE_UP_STUCK_COPY));
    assert!(!html.contains(&escaped(&say(delete::COPY_TEXT))), "{html}");
    // The answers take a press once the question stood for a moment.
    run.page.redraw();
    // A count of nothing is not said.
    assert!(!html.contains("contact."), "{html}");
    assert!(!html.contains("contacts."), "{html}");
    press_delete(&mut run);
    assert_eq!(
        run.stage(),
        Stage::Restore(removed_form(RemovedBecause::GivenUp))
    );
    assert_eq!(
        run.backend.calls(),
        [
            Call::ReadSeed("a seed".to_owned()),
            Call::FindAccount(NODE.to_owned(), LowerTierChoice::FollowSelection),
            Call::AskToGiveUp(GiveUpCause::Stuck),
            Call::GiveUp(PLANTED.to_owned()),
        ]
    );
    // A new restore starts here, and its title and its words say what is left.
    let html = run.html();
    for text in [
        key::REMOVED_TITLE,
        key::GIVEN_UP_TEXT,
        key::NEW_PROFILE_NOTE,
    ] {
        assert_says(&html, &say(text));
    }
}

#[test]
fn a_removed_device_is_asked_about_before_the_restore_goes_on_and_types_no_seed_again() {
    let mut script = Script::all_good();
    script.restore = Ok(RestoreEnd::CanGiveUp(why(GiveUpCause::DeviceRemoved, 3)));
    script.give_up = Ok(RestoreEnd::Removed(RemovedBecause::Deleted));
    let found = Restore::Found {
        number: account_number(NUMBER),
    };
    let mut run = Run::with(Stage::Restore(found), finishing_a_restore(), script);
    assert!(run.press(Control::RestoreConfirm));
    let html = run.html();
    for text in [
        key::GIVE_UP_QUESTION,
        key::GIVE_UP_REMOVED_BODY,
        key::GIVE_UP_REMOVED_NOTE,
        delete::COPY_TEXT,
    ] {
        assert_says(&html, &say(text));
    }
    assert_says(&html, "It holds 3 contacts.");
    for text in [key::GIVE_UP_STUCK_FIRST, key::GIVE_UP_STUCK_COPY] {
        assert!(!html.contains(&escaped(&say(text))), "{html}");
    }
    run.page.redraw();
    press_delete(&mut run);
    assert_eq!(
        run.stage(),
        Stage::Restore(removed_form(RemovedBecause::Deleted))
    );
    assert_eq!(
        run.backend.calls(),
        [Call::Restore, Call::GiveUp(PLANTED.to_owned())]
    );
    assert_says(&run.html(), &say(key::DELETED_TITLE));
    assert_says(&run.html(), &say(key::DELETED_TEXT));
}

#[test]
fn keep_it_comes_first_with_the_focus_and_escape_gives_it_too() {
    for (cause, fault) in [
        (GiveUpCause::DeviceRemoved, RestoreFault::DeviceRemoved),
        (GiveUpCause::Stuck, RestoreFault::Stuck),
    ] {
        let mut run = Run::at(asking(why(cause, 1)), finishing_a_restore());
        let html = run.html();
        let keep = "<button type=\"submit\" class=\"button primary\" \
                    form=\"restore-give-up-keep\" autofocus=true>Keep it</button>";
        let at = html
            .find(keep)
            .unwrap_or_else(|| panic!("no {keep} in {html}"));
        let deletes = html.rfind(">Delete this restore</button>");
        assert!(deletes.is_some_and(|deletes| at < deletes), "{html}");
        // The backdrop and the close button are the form of the same answer.
        assert_eq!(html.matches("form=\"restore-give-up-keep\"").count(), 3);
        assert!(run.press(Control::RestoreGiveUpKeep));
        assert_eq!(run.stage(), kept(fault.clone()));
        assert_eq!(run.backend.calls(), [Call::DiscardRestoreSeed]);
        let mut run = Run::at(asking(why(cause, 1)), finishing_a_restore());
        run.page.send_last("keydown", key_press(KeyCode::Escape));
        assert_eq!(run.stage(), kept(fault));
        assert_eq!(run.backend.calls(), [Call::DiscardRestoreSeed]);
    }
}

#[test]
fn no_answer_deletes_before_the_question_stood() {
    let mut script = Script::all_good();
    script.pause_ends = false;
    let question = Question::opened();
    let why = why(GiveUpCause::Stuck, 0);
    let stage = Stage::Restore(Restore::GiveUp(GivingUp::Asking { why, question }));
    let mut run = Run::with(stage, finishing_a_restore(), script);
    run.page.redraw();
    assert_eq!(run.backend.pauses(), [ANSWER_WAIT]);
    press_delete(&mut run);
    assert_eq!(run.backend.calls(), []);
    run.backend.rewrite(|script| script.pause_ends = true);
    run.page.redraw();
    run.page.redraw();
    press_delete(&mut run);
    assert_eq!(run.backend.calls(), [Call::GiveUp(PLANTED.to_owned())]);
}

#[test]
fn a_wrong_password_asks_again_with_an_empty_field_and_the_same_words() {
    let mut run = run_with(
        asking(why(GiveUpCause::DeviceRemoved, 1)),
        Err(GiveUpFault::Refused(UnlockFault::WrongPasswordOrFactor)),
    );
    assert!(!run.html().contains("asked-again"), "{}", run.html());
    press_delete(&mut run);
    let html = run.html();
    // The reason stands in the part that comes into sight.
    let again = html.split_once("class=\"below-form stack asked-again\"");
    let part = again.expect("the part with the reason").1;
    for text in [delete::REFUSED_TITLE, delete::WRONG_PASSWORD] {
        assert_says(part, &say(text));
    }
    assert_says(&html, "It holds 1 contact.");
    assert!(!html.contains(PLANTED), "{html}");
    // No password was typed, so nothing is asked.
    assert!(run.submit(Control::RestoreGiveUpConfirm, &[("password", "")]));
    assert_eq!(run.backend.calls(), [Call::GiveUp(PLANTED.to_owned())]);
    assert!(!format!("{:?}", run.model()).contains(PLANTED));
}

#[test]
fn a_try_that_is_answered_at_once_gives_a_new_empty_form_and_the_focus_to_keep() {
    let refused = GiveUpFault::Refused(UnlockFault::KeyStoreTemporary);
    let mut run = run_with(asking(why(GiveUpCause::Stuck, 0)), Err(refused));
    // The first refusal, and one right after another.
    for _ in 0..2 {
        assert!(run.page.submit(
            Control::RestoreGiveUpConfirm.form(),
            &[("password", PLANTED)]
        ));
        // The page made the form, its field, "Keep it" and the part that comes
        // into sight again: an element that stays keeps its typed text, takes no
        // focus and moves nothing into sight.
        let made = |name: &str, text: &str| {
            run.page.last_changes().iter().any(|change| {
                matches!(
                    change,
                    Mutation::SetAttribute { name: set, value: AttributeValue::Text(to), .. }
                        if *set == name && to == text
                )
            })
        };
        assert!(made("id", Control::RestoreGiveUpConfirm.form()));
        assert!(made("id", "field-password"));
        assert!(made("aria-describedby", "removed-delete-refused"));
        assert!(made("class", "below-form stack asked-again"));
    }
}

#[test]
fn an_end_says_what_is_left_and_leads_on() {
    for (left, words) in [
        (Rest::KeyStoreEntry, delete::LEFT_ENTRY),
        (Rest::KeyStoreNote, delete::LEFT_FILE),
        (Rest::DamagedNote, delete::LEFT_DAMAGED),
    ] {
        let mut run = run_with(
            asking(why(GiveUpCause::DeviceRemoved, 0)),
            Err(GiveUpFault::Ended(DeletionEnd::Left(left))),
        );
        press_delete(&mut run);
        let html = run.html();
        for text in [delete::LEFT_TITLE, key::GIVE_UP_LEFT_GONE, words] {
            assert_says(&html, &say(text));
        }
        assert_eq!(run.shown(), [Control::RestoreGiveUpContinue]);
        assert!(run.press(Control::RestoreGiveUpContinue));
        assert_eq!(run.backend.calls().last(), Some(&Call::ProfileStart));
        assert_ne!(run.stage(), Stage::ExistingAccount(Existing::Looking));
        assert_eq!(run.session().setup(), Setup::Restore);
    }
    let mut run = run_with(
        asking(why(GiveUpCause::Stuck, 0)),
        Err(GiveUpFault::Ended(DeletionEnd::NotFinished)),
    );
    press_delete(&mut run);
    assert_says(&run.html(), &say(delete::PARTIAL_TITLE));
    assert_eq!(
        run.shown(),
        [Control::RestoreGiveUpAgain, Control::RestoreGiveUpClose]
    );
}

#[test]
fn a_removal_the_node_does_not_show_names_another_node_and_offers_no_deletion() {
    let run = Run::at(kept(RestoreFault::RemovalNotShown), finishing_a_restore());
    let html = run.html();
    for text in [
        key::REMOVAL_HIDDEN_TITLE,
        key::REMOVAL_HIDDEN_TEXT,
        node::CHOOSE_ANOTHER,
    ] {
        assert_says(&html, &say(text));
    }
    for fault in [
        RestoreFault::RemovalNotShown,
        RestoreFault::DeviceNotListed,
        RestoreFault::LastStepRefused,
    ] {
        let run = Run::at(kept(fault), finishing_a_restore());
        assert!(!run.shown().contains(&Control::RestoreGiveUp));
        let html = run.html();
        assert!(!html.contains(&say(key::GIVE_UP_ACTION)), "{html}");
    }
}

#[test]
fn no_text_of_a_restore_says_that_the_account_is_lost_or_who_removed_the_device() {
    let forbidden = [
        (
            Language::ENGLISH,
            [
                "lost",
                "is gone",
                "no longer works",
                "another device",
                "other device removed",
                "somebody",
                "someone",
            ],
        ),
        (
            Language::SPANISH,
            [
                "perdid",
                "perdiste",
                "ya no sirve",
                "otro dispositivo",
                "ya no existe",
                "alguien",
                "desde otro",
            ],
        ),
    ];
    let mut read = 0;
    for (name, stage, session) in attempt_states() {
        let about_the_way_out = match &stage {
            Stage::Restore(Restore::GiveUp(_)) => true,
            Stage::Restore(Restore::Form(form)) => matches!(
                form.removed,
                Some(RemovedBecause::Deleted | RemovedBecause::GivenUp)
            ),
            Stage::Restore(Restore::Failed { fault, .. }) => matches!(
                fault,
                RestoreFault::Stuck | RestoreFault::DeviceRemoved | RestoreFault::RemovalNotShown
            ),
            _other => false,
        };
        if !about_the_way_out {
            continue;
        }
        for (language, claims) in forbidden {
            let script = Script::all_good();
            let run = Run::in_language(
                stage.clone(),
                session.clone(),
                script,
                catalogue().0,
                language,
            );
            let html = run.html().to_lowercase();
            // No remark of the person who wrote the words is left in them.
            for remark in ["|", "reuse"] {
                assert!(!html.contains(remark), "{remark:?} in {name}: {html}");
            }
            for claim in claims {
                assert!(!html.contains(claim), "{claim:?} in {name}: {html}");
            }
            read += 1;
        }
    }
    assert!(read > 20, "{read}");
}

#[test]
fn every_end_and_every_question_says_that_the_seed_still_restores_the_account() {
    let texts = [Language::ENGLISH, Language::SPANISH]
        .map(|language| crate::text::Texts::new(catalogue().0, language));
    let said = [
        [
            "your seed still works",
            "with your seed you can start a new restore",
        ],
        [
            "tu semilla sigue sirviendo",
            "con tu semilla puedes empezar una restauración nueva",
        ],
    ];
    for (texts, said) in texts.iter().zip(said) {
        for text in [
            key::STUCK_TEXT,
            key::DEVICE_REMOVED_TEXT,
            key::REMOVAL_HIDDEN_TEXT,
            key::DELETED_TEXT,
            key::GIVEN_UP_TEXT,
            key::GIVE_UP_REMOVED_NOTE,
            key::GIVE_UP_STUCK_NOTE,
        ] {
            let words = texts.plain(text).as_str().to_lowercase();
            assert!(said.iter().any(|said| words.contains(said)), "{words}");
        }
    }
}
