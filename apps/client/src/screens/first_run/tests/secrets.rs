// SPDX-License-Identifier: AGPL-3.0-only
//! Where a secret goes. A planted password, a planted group and the planted
//! seed of the scripted backend are followed through the page: each reaches
//! the one call of the port that takes it, once, and is found nowhere else:
//! not in the model, not in the markup, not in a later draw.

use dioxus::html::SerializedClipboardData;

use super::{NODE, PROTECT_REFUSALS, Run, check, every_state, gate, protect, with_node};
use crate::driver::Carried;
use crate::model::first_run::{
    CheckNotes, MismatchStep, ProtectNotice, SeedGate, SeedHistory, SeedShown, Session, Setup,
    Stage,
};
use crate::port::doubles::{CHARACTER_SEVEN, Call, PLANTED_CHECK_LETTERS, Script, group};
use crate::port::first_run::{GroupCheck, LowerTierChoice, ProtectRefusal, SeedFault};
use crate::port::password::BrokenRule;
use crate::screens::first_run::handlers::Control;
use crate::screens::first_run::seed_slot::SeedSlot;
use crate::screens::first_run::{BackendHandle, FLOW_ROOT, Job};
use crate::secret::PasswordRefusal;
use crate::test_probes::implements;

/// A planted password. No text of the client holds these words.
const PASSWORD: &str = "planted-kestrel-harbour-nine";

/// A second planted password.
const OTHER_PASSWORD: &str = "planted-walrus-lantern-four";

/// A planted group: four letters or digits that no text of the client holds.
const ANSWER: &str = "Zq7J";

/// The planted group with a check letter after it.
const ANSWER_WITH_LETTER: &str = "Zq7Jw";

/// The two fields of the protect form, with `password` and `repeat`.
fn fields<'a>(password: &'a str, repeat: &'a str) -> [(&'static str, &'a str); 2] {
    [("password", password), ("password-repeat", repeat)]
}

/// A script that changes one answer of the walk in which every call succeeds.
fn script(change: impl FnOnce(&mut Script)) -> Script {
    let mut script = Script::all_good();
    change(&mut script);
    script
}

/// Checks that `secret` is in no place of the UI a person or a log could read.
fn assert_nowhere(run: &Run, secret: &str) {
    let html = run.html();
    assert!(!html.contains(secret), "{secret} is in the page: {html}");
    let model = format!("{:?}", run.model());
    assert!(!model.contains(secret), "{secret} is in the model: {model}");
}

/// The 16 groups of the planted seed of the scripted backend.
fn planted_groups() -> Vec<String> {
    "abcdefghijklmnop"
        .chars()
        .map(|letter| letter.to_string().repeat(4))
        .collect()
}

/// Checks that no group of the planted seed is in `text`.
fn assert_no_group(text: &str) {
    for group in planted_groups() {
        assert!(!text.contains(&group), "the group {group} is in {text}");
    }
}

/// Checks that no group and no check letter of the planted seed is in `text`.
fn assert_no_seed(text: &str) {
    assert_no_group(text);
    assert!(!text.contains("seed-check"), "a check letter is in {text}");
    assert!(
        !text.contains(PLANTED_CHECK_LETTERS),
        "the check letters are in {text}"
    );
}

// ---- the password ------------------------------------------------------------------

#[test]
fn the_password_reaches_the_backend_once_and_is_nowhere_else() {
    let mut run = Run::at(protect(None), with_node());
    assert!(run.submit(Control::ProtectContinue, &fields(PASSWORD, PASSWORD)));
    assert_eq!(
        run.backend.calls(),
        [Call::SetPassword(
            PASSWORD.to_owned(),
            LowerTierChoice::FollowSelection
        )]
    );
    assert_eq!(run.stage(), gate());
    assert_nowhere(&run, PASSWORD);
    // A later draw brings nothing back.
    let edits = format!("{:?}", run.page.redraw());
    assert!(!edits.contains(PASSWORD), "{edits}");
}

#[test]
fn two_passwords_that_differ_reach_nothing() {
    let mut run = Run::at(protect(None), with_node());
    assert!(run.submit(Control::ProtectContinue, &fields(PASSWORD, OTHER_PASSWORD)));
    assert_eq!(run.backend.calls(), []);
    assert_eq!(
        run.stage(),
        protect(Some(ProtectNotice::NotSent(PasswordRefusal::Mismatch)))
    );
    assert_eq!(new_fields(&run), [0, 0]);
    assert_nowhere(&run, PASSWORD);
    assert_nowhere(&run, OTHER_PASSWORD);
}

#[test]
fn a_form_without_its_fields_sends_no_password() {
    // A submit that names no field is two empty passwords: they are equal, and
    // the backend, which owns the rules of a password, is the one to refuse.
    let mut run = Run::with(
        protect(None),
        with_node(),
        script(|script| script.password = Err(ProtectRefusal::PasswordRefused)),
    );
    assert!(run.submit(Control::ProtectContinue, &[]));
    assert_eq!(
        run.backend.calls(),
        [Call::SetPassword(
            String::new(),
            LowerTierChoice::FollowSelection
        )]
    );
    assert_eq!(
        run.stage(),
        protect(Some(ProtectNotice::Refused(
            ProtectRefusal::PasswordRefused
        )))
    );
}

#[test]
fn a_password_with_a_space_at_an_end_is_held_back_once_and_then_sent_as_typed() {
    let spaced = format!(" {PASSWORD} ");
    let mut run = Run::at(protect(None), with_node());
    assert!(run.submit(Control::ProtectContinue, &fields(&spaced, &spaced)));
    assert_eq!(run.backend.calls(), []);
    assert_eq!(
        run.stage(),
        protect(Some(ProtectNotice::NotSent(PasswordRefusal::EdgeSpace)))
    );
    assert_nowhere(&run, PASSWORD);
    // The repeat field is a new, empty one. A second press sends nothing.
    assert_eq!(new_fields(&run), [0, 1]);
    assert!(run.submit(Control::ProtectContinue, &fields(&spaced, "")));
    assert_eq!(run.backend.calls(), []);
    assert_eq!(new_fields(&run), [0, 0]);
    assert!(run.submit(Control::ProtectContinue, &fields(&spaced, &spaced)));
    assert_eq!(
        run.backend.calls(),
        [Call::SetPassword(spaced, LowerTierChoice::FollowSelection)]
    );
}

#[test]
fn a_refused_password_is_not_kept_and_the_next_submit_sends_the_new_one() {
    let mut run = Run::with(
        protect(None),
        with_node(),
        script(|script| script.password = Err(ProtectRefusal::PasswordRefused)),
    );
    assert!(run.submit(Control::ProtectContinue, &fields(PASSWORD, PASSWORD)));
    assert_eq!(
        run.stage(),
        protect(Some(ProtectNotice::Refused(
            ProtectRefusal::PasswordRefused
        )))
    );
    assert_nowhere(&run, PASSWORD);
    run.backend.rewrite(|script| script.password = Ok(()));
    assert!(run.submit(
        Control::ProtectContinue,
        &fields(OTHER_PASSWORD, OTHER_PASSWORD)
    ));
    assert_eq!(
        run.backend.calls(),
        [
            Call::SetPassword(PASSWORD.to_owned(), LowerTierChoice::FollowSelection),
            Call::SetPassword(OTHER_PASSWORD.to_owned(), LowerTierChoice::FollowSelection),
        ]
    );
    assert_eq!(run.stage(), gate());
    assert_nowhere(&run, OTHER_PASSWORD);
}

/// How many new elements the last event gave the password field and the repeat
/// field. A new one is empty; one that stays keeps what was typed.
fn new_fields(run: &Run) -> [usize; 2] {
    ["field-password", "field-password-repeat"].map(|id| run.page.made_last(id))
}

/// The accessible names of the two Show controls of the protect step.
const SHOWS: [&str; 2] = ["Show password", "Show repeated password"];

/// The two ways to the protect step.
fn both_setups() -> [Session; 2] {
    [Setup::NewAccount, Setup::Restore].map(|setup| with_node().setup_set(setup))
}

#[test]
fn every_password_that_is_handed_on_leaves_two_new_empty_fields() {
    // The backend may refuse for a rule that the check before it missed.
    for refusal in PROTECT_REFUSALS {
        for session in both_setups() {
            let mut run = Run::with(
                protect(None),
                session,
                script(|script| script.password = Err(refusal)),
            );
            for _ in 0..2 {
                assert!(run.submit(Control::ProtectContinue, &fields(PASSWORD, PASSWORD)));
                assert_eq!(new_fields(&run), [1, 1], "{refusal:?}");
                let stage = protect(Some(ProtectNotice::Refused(refusal)));
                assert_eq!(run.stage(), stage);
                assert_nowhere(&run, PASSWORD);
            }
        }
    }
}

#[test]
fn a_password_refused_before_it_is_handed_on_stays_in_its_masked_fields() {
    let broken = [
        BrokenRule::TooShort,
        BrokenRule::Character(CHARACTER_SEVEN),
        BrokenRule::Refused,
    ];
    let spaced = format!("{PASSWORD} ");
    let cases = broken
        .map(|rule| (fields(PASSWORD, PASSWORD), Some(rule), [0, 0]))
        .into_iter()
        .chain([
            (fields(PASSWORD, OTHER_PASSWORD), None, [0, 0]),
            (fields(&spaced, &spaced), None, [0, 1]),
        ]);
    for (typed, rule, renewed) in cases {
        for session in both_setups() {
            let mut run = Run::with(protect(None), session, script(|script| script.rule = rule));
            for show in SHOWS {
                run.page.toggle(show);
            }
            assert!(run.submit(Control::ProtectContinue, &typed));
            assert_eq!(new_fields(&run), renewed, "{rule:?}");
            assert_eq!(run.backend.calls(), [], "{rule:?}");
            let changes = format!("{:?}", run.page.last_changes());
            let later = format!("{:?}", run.page.redraw());
            for secret in [PASSWORD, OTHER_PASSWORD] {
                assert_nowhere(&run, secret);
                assert!(!changes.contains(secret), "{changes}");
                assert!(!later.contains(secret), "{later}");
            }
            let html = run.html();
            assert_eq!(html.matches(" type=\"password\"").count(), 2, "{html}");
            // The page holds no new kind of listener, and the corrected text
            // arrives once.
            let kinds: Vec<&str> = run.page.listener_kinds().into_iter().collect();
            assert_eq!(kinds, ["copy", "cut", "submit", "toggle"]);
            run.backend.rewrite(|script| script.rule = None);
            assert!(run.submit(Control::ProtectContinue, &fields(PASSWORD, PASSWORD)));
            let sent = Call::SetPassword(PASSWORD.to_owned(), LowerTierChoice::FollowSelection);
            assert_eq!(run.backend.calls(), [sent]);
        }
    }
}

#[test]
fn show_after_a_kept_password_is_a_new_control_that_shows_the_same_field() {
    let mut run = Run::at(protect(None), with_node());
    for show in SHOWS {
        run.page.toggle(show);
    }
    // Twice: the same refusal gives new controls too.
    for _ in 0..2 {
        assert!(run.submit(Control::ProtectContinue, &fields(PASSWORD, OTHER_PASSWORD)));
        assert_eq!(run.page.listening_last("toggle"), 2);
        assert_eq!(new_fields(&run), [0, 0]);
        for (place, show) in SHOWS.into_iter().enumerate() {
            run.page.toggle(show);
            assert_eq!(new_fields(&run), [0, 0], "{show}");
            assert_eq!(run.page.listening_last("toggle"), 0, "{show}");
            let shown = run.html().matches(" type=\"text\"").count();
            assert_eq!(shown, place + 1, "{show}");
        }
    }
}

#[test]
fn back_after_a_kept_password_leaves_a_new_empty_form_with_no_notice() {
    let mut run = Run::at(protect(None), with_node());
    assert!(run.submit(Control::ProtectContinue, &fields(PASSWORD, OTHER_PASSWORD)));
    let kept = run.model().forms();
    assert!(run.press(Control::ProtectBack));
    run.take_node(NODE);
    assert_eq!(new_fields(&run), [1, 1]);
    assert_eq!(run.stage(), protect(None));
    assert_ne!(run.model().forms(), kept);
    assert_nowhere(&run, PASSWORD);
}

#[test]
fn show_and_hide_carry_nothing_to_the_backend() {
    let mut run = Run::at(protect(None), with_node());
    run.page.toggle("Show password");
    run.page.toggle("Show repeated password");
    run.page.toggle("Show password");
    assert_eq!(run.backend.calls(), []);
    let mut run = Run::at(check(), with_node());
    run.page.toggle("Show group");
    assert_eq!(run.backend.calls(), []);
}

// ---- the typed group ---------------------------------------------------------------

#[test]
fn the_typed_group_reaches_the_backend_once_and_is_nowhere_else() {
    // As typed: the four characters, or these and the check letter.
    for typed in [ANSWER, ANSWER_WITH_LETTER] {
        let mut run = Run::at(check(), with_node());
        assert!(run.submit(Control::CheckSubmit, &[("group-answer", typed)]));
        assert_eq!(
            run.backend
                .count(|call| matches!(call, Call::ConfirmGroup(_))),
            1
        );
        assert_eq!(run.backend.calls()[0], Call::ConfirmGroup(typed.to_owned()));
        assert!(matches!(run.stage(), Stage::Names(_)), "{:?}", run.stage());
        assert_nowhere(&run, ANSWER);
    }
}

#[test]
fn the_check_letters_are_on_the_page_in_the_seed_node_and_nowhere_else() {
    let mut run = Run::with_seed_shown(with_node());
    let html = run.html();
    let (before, rest) = html
        .split_once("<ol class=\"seed-grid\">")
        .expect("the seed is on the page");
    let (grid, after) = rest.split_once("</ol>").expect("the grid ends");
    let letters: String = grid
        .split("<span class=\"seed-check\">")
        .skip(1)
        .filter_map(|rest| rest.split('<').next())
        .collect();
    assert_eq!(letters, PLANTED_CHECK_LETTERS);
    assert_no_seed(before);
    assert_no_seed(after);
    assert_no_seed(&format!("{:?}", run.model()));
    // They leave the page with their groups.
    assert!(run.submit(Control::SeedContinue, &[("written-down", "yes")]));
    assert!(matches!(run.stage(), Stage::CheckNotes(_)));
    assert_no_seed(&run.html());
}

/// The text the webview keeps in the answer field of `html` when the person
/// types `typed`, and whether that text makes the form valid, by the
/// attributes the page draws: `maxlength` cuts what is typed, `minlength` and
/// the pattern make the form invalid, and an invalid form is not submitted.
fn typed_in_the_answer_field(html: &str, typed: &str) -> (String, bool) {
    let field = html
        .split("<input ")
        .skip(1)
        .filter_map(|rest| rest.split('>').next())
        .find(|field| field.contains("name=\"group-answer\""))
        .expect("the answer field is on the page");
    let attribute = |name: &str| {
        let (_, value) = field.split_once(&format!("{name}=\""))?;
        value.split('"').next()
    };
    let number = |name: &str| attribute(name).map(|value| value.parse().expect("a number"));
    let kept: String = typed
        .chars()
        .take(number("maxlength").unwrap_or(usize::MAX))
        .collect();
    let count = kept.chars().count();
    assert_eq!(attribute("pattern"), Some("[0-9A-Za-z]{4,5}"), "{field}");
    let fits = (4..=5).contains(&count) && kept.chars().all(|typed| typed.is_ascii_alphanumeric());
    let valid = fits && number("minlength").is_none_or(|shortest| count >= shortest);
    (kept, valid)
}

#[test]
fn an_answer_with_a_doubled_key_stays_whole_keeps_check_off_and_reaches_no_backend() {
    // Whether the form can be submitted, and the calls it then makes.
    let answered = |typed: &str| {
        let mut run = Run::at(check(), with_node());
        let html = run.html();
        // Check is drawn off while this form is invalid.
        assert!(html.contains("class=\"stack gated\""), "{html}");
        let (kept, valid) = typed_in_the_answer_field(&html, typed);
        if valid {
            assert!(run.submit(Control::CheckSubmit, &[("group-answer", &kept)]));
        }
        (kept, valid, run.backend.calls())
    };
    for typed in ["Zq7Jww", "ZZq7Jw", "Zq7JwZq7Jw"] {
        assert_eq!(answered(typed), (typed.to_owned(), false, Vec::new()));
    }
    // The two forms of the group go through the same field and are sent.
    for typed in [ANSWER, ANSWER_WITH_LETTER] {
        let (kept, valid, calls) = answered(typed);
        assert_eq!((kept, valid), (typed.to_owned(), true));
        assert_eq!(calls.first(), Some(&Call::ConfirmGroup(typed.to_owned())));
    }
}

#[test]
fn a_group_of_the_wrong_shape_is_not_checked_and_costs_no_seed() {
    for typed in [
        "",
        "abc",
        "abcdef",
        "ab c",
        "ab-d",
        " abc",
        "abcd ",
        "abcd-",
        "abcd e",
        "abcd-e",
        "ab\u{e9}",
        "\u{e9}\u{e9}",
    ] {
        let mut run = Run::at(check(), with_node());
        let first = run.model().forms();
        assert!(run.submit(Control::CheckSubmit, &[("group-answer", typed)]));
        assert_eq!(run.backend.calls(), [], "{typed:?}");
        assert_eq!(
            run.stage(),
            Stage::CheckNotes(CheckNotes {
                group: group(7),
                malformed: true,
                reveal: false,
                asked: false,
            }),
            "{typed:?}"
        );
        // The form is new all the same: the wrong text is not kept in a field.
        assert_ne!(run.model().forms(), first, "{typed:?}");
        assert_eq!(
            run.session().seed_history(),
            SeedHistory::First,
            "{typed:?}"
        );
    }
    // A submit that names no field is an empty answer.
    let mut run = Run::at(check(), with_node());
    assert!(run.submit(Control::CheckSubmit, &[]));
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn a_group_that_does_not_match_discards_the_seed_and_creates_nothing() {
    let mut run = Run::with(
        check(),
        with_node(),
        script(|script| script.confirm = Ok(GroupCheck::Mismatch)),
    );
    assert!(run.submit(Control::CheckSubmit, &[("group-answer", ANSWER)]));
    assert_eq!(run.backend.calls(), [Call::ConfirmGroup(ANSWER.to_owned())]);
    assert_eq!(run.stage(), Stage::Mismatch(MismatchStep::Shown));
    assert_eq!(run.session().seed_history(), SeedHistory::Discarded);
    assert_nowhere(&run, ANSWER);
}

#[test]
fn a_fault_of_the_check_leads_back_to_the_gate_and_creates_nothing() {
    for fault in super::SEED_FAULTS {
        let mut run = Run::with(
            check(),
            with_node(),
            script(|script| script.confirm = Err(fault)),
        );
        assert!(run.submit(Control::CheckSubmit, &[("group-answer", ANSWER)]));
        assert_eq!(run.backend.calls(), [Call::ConfirmGroup(ANSWER.to_owned())]);
        assert_eq!(
            run.stage(),
            Stage::SeedGate(SeedGate::Idle { fault: Some(fault) })
        );
        assert_nowhere(&run, ANSWER);
    }
}

#[test]
fn nothing_but_a_matched_group_makes_the_profile() {
    // Every control of every state but the check is pressed: none of them
    // reaches the creation.
    for (name, stage, session) in super::every_state() {
        if matches!(stage, Stage::CheckNotes(_)) {
            continue;
        }
        for control in Run::at(stage.clone(), session.clone()).shown() {
            let mut run = Run::at(stage.clone(), session.clone());
            run.submit(
                control,
                &[
                    ("group-answer", ANSWER),
                    ("written-down", "yes"),
                    ("node-address", "/typed"),
                ],
            );
            assert_eq!(
                run.backend
                    .count(|call| matches!(call, Call::CreateProfile(_))),
                0,
                "{name}: {control:?}"
            );
        }
    }
}

// ---- the seed ----------------------------------------------------------------------

#[test]
fn the_gate_shows_no_seed_and_asks_the_backend_for_none() {
    let run = Run::at(gate(), with_node());
    assert_no_seed(&run.html());
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn the_seed_is_asked_for_once_by_show_my_seed_and_never_by_a_draw() {
    let mut run = Run::with_seed_shown(with_node());
    let reveals = |run: &Run| run.backend.count(|call| matches!(call, Call::RevealSeed));
    assert_eq!(reveals(&run), 1);
    // A later draw asks for no seed and sends no seed text to the page again.
    for _ in 0..3 {
        let edits = format!("{:?}", run.page.redraw());
        assert_no_seed(&edits);
    }
    assert_eq!(reveals(&run), 1);
    assert!(run.html().contains(">gggg</span>"));
    // Neither does a Continue without the tick, or the question and its "Keep going".
    assert!(run.submit(Control::SeedContinue, &[]));
    assert!(run.press(Control::SeedShownCancel));
    assert!(run.press(Control::SeedShownKeepGoing));
    assert_eq!(reveals(&run), 1);
    assert!(run.html().contains(">gggg</span>"));
    assert_eq!(run.backend.calls(), [Call::RevealSeed]);
}

#[test]
fn no_character_of_the_seed_reaches_the_model() {
    let run = Run::with_seed_shown(with_node());
    let model = format!("{:?}", run.model());
    assert_no_seed(&model);
    // The model knows which group will be asked back, and that is all.
    assert_eq!(
        run.stage(),
        Stage::SeedShown(SeedShown::Shown {
            group: group(7),
            new_seed: false,
        })
    );
}

#[test]
fn the_seed_leaves_the_page_when_its_screen_is_left() {
    // On to the check.
    let mut run = Run::with_seed_shown(with_node());
    assert!(run.submit(Control::SeedContinue, &[("written-down", "yes")]));
    assert_eq!(run.stage(), check());
    assert_no_seed(&run.html());
    for _ in 0..2 {
        assert_no_seed(&format!("{:?}", run.page.redraw()));
    }
    // Out of the setup.
    let mut run = Run::with_seed_shown(with_node());
    assert!(run.press(Control::SeedShownCancel));
    assert!(run.press(Control::SeedShownStop));
    assert_no_seed(&run.html());
    // The next gate shows none either, until Show is pressed again.
    assert!(run.press(Control::WelcomeCreate));
    assert_no_seed(&run.html());
}

#[test]
fn a_new_seed_is_a_new_call_and_replaces_the_one_before() {
    let mut run = Run::with_seed_shown(with_node());
    assert!(run.submit(Control::SeedContinue, &[("written-down", "yes")]));
    assert!(run.press(Control::CheckStartAgain));
    assert_no_seed(&run.html());
    // The backend hands out another text for the second seed.
    run.backend.rewrite(|script| {
        script.seed_text = "qqqqx".repeat(16);
        script.reveal = Ok(group(2));
    });
    assert!(run.press(Control::SeedShow));
    assert_eq!(
        run.backend.calls(),
        [Call::RevealSeed, Call::DiscardSeed, Call::RevealSeed]
    );
    let html = run.html();
    assert_no_group(&html);
    let second = "<span class=\"seed-chars\">qqqq</span><span class=\"seed-check\">x</span>";
    assert_eq!(html.matches(second).count(), 16, "{html}");
    assert_eq!(
        run.stage(),
        Stage::SeedShown(SeedShown::Shown {
            group: group(2),
            new_seed: true,
        })
    );
}

#[test]
fn a_seed_that_could_not_be_made_shows_nothing() {
    for fault in super::SEED_FAULTS {
        let mut run = Run::with(
            gate(),
            with_node(),
            script(|script| script.reveal = Err(fault)),
        );
        assert!(run.press(Control::SeedShow));
        assert_eq!(run.backend.calls(), [Call::RevealSeed]);
        assert_eq!(
            run.stage(),
            Stage::SeedGate(SeedGate::Idle { fault: Some(fault) })
        );
        assert_no_seed(&run.html());
    }
}

#[test]
fn a_seed_text_of_the_wrong_form_shows_nothing() {
    let mut run = Run::with(
        gate(),
        with_node(),
        script(|script| script.seed_text = "not a seed".to_owned()),
    );
    assert!(run.press(Control::SeedShow));
    assert_eq!(
        run.stage(),
        Stage::SeedGate(SeedGate::Idle {
            fault: Some(SeedFault::CouldNotMake)
        })
    );
    assert!(!run.html().contains("not a seed"));
    assert!(!run.html().contains("seed-grid"));
}

#[test]
fn copy_and_cut_are_stopped_on_the_whole_seed_screen() {
    // After Select All the target of a copy is where the selection starts,
    // which is not the seed: the step line, the title, a form. The one
    // listener sits around the whole flow, so the target does not matter.
    for covered in [false, true] {
        let mut run = Run::with_seed_shown(with_node());
        if covered {
            assert!(run.press(Control::SeedShownCancel));
        }
        assert_eq!(run.page.listener_count("copy"), 1);
        assert_eq!(run.page.listener_count("cut"), 1);
        for kind in ["copy", "cut"] {
            // On the root of the flow itself.
            assert!(
                run.page
                    .send_to(FLOW_ROOT, kind, SerializedClipboardData {})
            );
            // On a form that is outside the seed grid: the event goes up.
            let outside = if covered {
                Control::SeedShownStop
            } else {
                Control::SeedContinue
            };
            assert!(
                run.page
                    .send_to(outside.form(), kind, SerializedClipboardData {}),
                "{kind} on {outside:?}"
            );
        }
    }
}

#[test]
fn the_seed_is_text_with_no_listener_and_no_control() {
    let run = Run::with_seed_shown(with_node());
    let html = run.html();
    let grid = html
        .split("<ol class=\"seed-grid\">")
        .nth(1)
        .and_then(|rest| rest.split("</ol>").next())
        .expect("the seed is on the page");
    for forbidden in ["<button", "<input", "<a ", "<form", "<details"] {
        assert!(!grid.contains(forbidden), "{forbidden} in {grid}");
    }
}

#[test]
fn copy_and_cut_are_left_alone_where_no_seed_is_on_screen() {
    // The account number and the node address are public: the person may
    // copy them. Only the seed screen stops the two commands for the page.
    for (name, stage, session) in every_state() {
        if matches!(stage, Stage::SeedShown(_)) {
            continue;
        }
        let mut run = Run::at(stage, session);
        for kind in ["copy", "cut"] {
            assert!(
                !run.page
                    .send_to(FLOW_ROOT, kind, SerializedClipboardData {}),
                "{kind} at {name}"
            );
        }
    }
}

// ---- the types ---------------------------------------------------------------------

#[test]
fn what_holds_a_secret_cannot_be_printed_or_copied() {
    // The control case: the probe sees an implementation that exists.
    assert!(implements!(String: Clone));
    assert!(implements!(String: std::fmt::Debug));
    assert!(!implements!(Carried: Clone));
    assert!(!implements!(Carried: std::fmt::Debug));
    // What a handler leaves to do carries the secret to the driver.
    assert!(!implements!(Job: Clone));
    assert!(!implements!(Job: std::fmt::Debug));
    // The place of the seed node.
    assert!(!implements!(SeedSlot: Clone));
    assert!(!implements!(SeedSlot: std::fmt::Debug));
    // The pointer to the backend, which has custody of the seed.
    assert!(!implements!(BackendHandle: std::fmt::Debug));
}
