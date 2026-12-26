// SPDX-License-Identifier: AGPL-3.0-only
//! The restore from the recovery seed: what each state shows and does not
//! claim, one wiring test per control, and where the typed seed goes.
//!
//! The planted text is no seed. The scripted backend answers for it.

use dioxus::core::{AttributeValue, Mutation};

use super::{
    CHARACTER_SEVEN, FIND_FAULTS, NODE, NUMBER, Run, attempt_states, finishing_a_restore,
    looked_states, node_for, protect, removed_form, restore_faults, restore_form, restore_states,
    restored_at, restoring, say, seed_problems,
};
use crate::model::first_run::strings::restore as notices;
use crate::model::first_run::{
    Existing, NodeFor, Ready, ReadyFor, ReadyPhase, Restore, SeedForm, Session, Setup, Stage,
    Unlock, Welcome,
};
use crate::port::doubles::{Call, Script, account_number, saved_node};
use crate::port::first_run::{
    FindFault, GroupPlaces, Lookup, LowerTierChoice, OpenAppFault, RemovedBecause, RestoreEnd,
    RestoreFailure, RestoreFault, RestoreLeft, SeedProblem, SessionFault, Tier, UnlockAnswer,
    UnlockPolicy,
};
use crate::port::pasted_seed::PastedCopy;
use crate::screens::first_run::handlers::Control;
use crate::test_probes::{escaped, marked_parts};
use crate::text::Language;
use crate::text::first_run::{ready, restore as key};

/// The planted text of the seed field. No text of the client holds these words.
const PLANTED: &str = "planted-osprey-causeway-seven";

/// The number the scripted backend answers with.
const SCRIPTED_NUMBER: &str = "0000 0000 0000 0000";

/// A node address typed for the second lookup.
const OTHER_NODE: &str = "/dns4/other.test/tcp/4001/p2p/12D3KooWOtherNode";

/// The seed form with nothing under its field.
fn form() -> Stage {
    restore_form(None)
}

/// The step at `restore`.
const fn at(restore: Restore) -> Stage {
    Stage::Restore(restore)
}

/// The markup of the flow at `stage`, on the way to a restore.
fn draw(stage: Stage) -> String {
    Run::at(stage, restoring()).html()
}

/// The words of `html` in `language`, over a backend that does `copy` with a
/// pasted seed.
fn draw_with(stage: Stage, copy: PastedCopy, language: Language) -> String {
    let mut script = Script::all_good();
    script.pasted_copy = copy;
    let catalogue = crate::test_probes::catalogue().0;
    Run::in_language(stage, restoring(), script, catalogue, language).html()
}

/// The flow at `stage` over a backend that reads the seed as `read` and finds
/// `find`.
fn run_with(stage: Stage, read: Result<(), SeedProblem>, find: Result<Lookup, FindFault>) -> Run {
    let mut script = Script::all_good();
    script.read_seed = read.map(|()| account_number(SCRIPTED_NUMBER));
    script.find = find;
    Run::with(stage, restoring(), script)
}

/// Submits the seed form with the planted text.
#[track_caller]
fn submit(run: &mut Run) {
    assert!(run.submit(Control::RestoreContinue, &[("recovery-seed", PLANTED)]));
}

/// The number of a state that has one.
fn number() -> crate::port::first_run::AccountNumber {
    account_number(NUMBER)
}

/// The words of `text` in the page, as the page writes them.
#[track_caller]
fn assert_says(html: &str, text: &str) {
    assert!(html.contains(&escaped(text)), "{text:?} not in {html}");
}

// ---- what each state shows ---------------------------------------------------------

#[test]
fn the_steps_before_the_seed_have_no_step_line_and_name_one_node() {
    let html = draw(node_for(NodeFor::Restore));
    assert_says(&html, &say(key::NODE_BODY));
    assert!(!html.contains("step-line"), "{html}");
    let html = draw(protect(None));
    assert_says(&html, "Protect this device");
    assert!(!html.contains("step-line"), "{html}");
}

#[test]
fn the_seed_field_is_masked_and_carries_the_attributes_of_a_secret_field_before_and_after_show() {
    for (revealed, kind) in [(false, "password"), (true, "text")] {
        let html = draw(at(Restore::Form(SeedForm {
            problem: None,
            removed: None,
            revealed,
        })));
        let from = html.find("<input ").expect("the seed field");
        let input = &html[from..];
        let input = &input[..=input.find('>').expect("the end of the field")];
        for attribute in [
            format!("type=\"{kind}\""),
            "name=\"recovery-seed\"".to_owned(),
            "autocomplete=\"off\"".to_owned(),
            "autocapitalize=\"none\"".to_owned(),
            "spellcheck=\"false\"".to_owned(),
            "required".to_owned(),
            "aria-describedby=\"help-recovery-seed\"".to_owned(),
        ] {
            assert!(input.contains(&attribute), "{attribute} not in {input}");
        }
        // The library is the one reader of a seed: no shape is checked here.
        for absent in ["pattern=", "minlength=", "maxlength=", " value="] {
            assert!(!input.contains(absent), "{absent} in {input}");
        }
        assert_eq!(html.matches("<input ").count(), 1);
    }
    let html = draw(form());
    for text in [
        key::TITLE,
        key::BODY,
        key::SEED_LABEL,
        key::SEED_PLACEHOLDER,
        key::SHOW_SEED,
        key::NEW_PROFILE_NOTE,
    ] {
        assert_says(&html, &say(text));
    }
    assert!(html.contains("class=\"stack gated\""), "{html}");
}

/// The sentence of each problem of [`seed_problems`], in its order.
const PROBLEM_WORDS: [&str; 7] = [
    "That seed is too short. Check that you typed all 16 groups.",
    "Character 7 of what you typed, counting spaces and dashes, is not a digit or a letter from a to z. Check it against your notes.",
    "That seed is too long. A seed has 16 groups of 4 characters. If your notes have a fifth character in each group, type those too.",
    "That is too much for 16 groups of 4 characters and too little for 16 groups of 5. Look for a character that is there twice or missing.",
    "The fifth character of a group does not fit the other four. Check this group against your notes:",
    "The fifth character of some groups does not fit the other four. Check these groups against your notes:",
    "The seed could not be checked. Try again.",
];

#[test]
fn each_seed_problem_shows_its_words_over_an_empty_field() {
    for (problem, words) in seed_problems().into_iter().zip(PROBLEM_WORDS) {
        let html = draw(restore_form(Some(problem.clone())));
        assert!(
            html.contains(&format!(
                "<p class=\"field-help\" id=\"help-recovery-seed\">{}</p>",
                escaped(words)
            )),
            "{words} not in {html}"
        );
        assert!(html.contains("class=\"field error\""), "{html}");
        // The error and what stands under it describe the field.
        assert!(
            html.contains("aria-describedby=\"help-recovery-seed recovery-seed-notes\""),
            "{html}"
        );
        assert!(html.contains("id=\"recovery-seed-notes\""), "{html}");
        assert_says(&html, &say(key::FIELD_CLEARED));
        assert!(!html.contains(" value=\""), "{html}");
        let groups = match problem {
            SeedProblem::Groups(groups) => groups.numbers().to_vec(),
            SeedProblem::TooShort
            | SeedProblem::Character(_)
            | SeedProblem::TooLong
            | SeedProblem::BetweenForms
            | SeedProblem::Unclassified => Vec::new(),
        };
        assert_eq!(html.matches("<li").count(), groups.len(), "{html}");
        for group in groups {
            assert_says(&html, &format!("Group {group}"));
        }
    }
}

#[test]
fn the_seed_form_is_off_while_the_seed_is_read() {
    let html = draw(at(Restore::Reading));
    assert_says(&html, &say(key::READING));
    assert!(html.contains("disabled"), "{html}");
    assert!(!html.contains("<summary"), "{html}");
}

/// What the one status region of the card holds.
#[track_caller]
fn region(html: &str) -> &str {
    let (_, rest) = html
        .split_once("<div class=\"doing\" role=\"status\">")
        .expect("the status region");
    assert!(!rest.contains("role=\"status\""), "{html}");
    rest.split("</div>").next().unwrap_or_default()
}

#[test]
fn only_the_question_to_the_node_is_read_aloud() {
    // The region is in the page before the wait, so its words are heard.
    for (name, stage, _) in restore_states() {
        let Stage::Restore(state) = &stage else {
            continue;
        };
        let expected = match state {
            Restore::Looking { .. } => "<p>Asking the node for this account.</p>",
            Restore::Form(_)
            | Restore::Reading
            | Restore::Found { .. }
            | Restore::NoAccount { .. }
            | Restore::NodeProblem { .. }
            | Restore::Stopped { .. }
            | Restore::Restoring
            | Restore::Failed { .. }
            | Restore::OpeningSession
            | Restore::SessionFailed(_)
            | Restore::NewFolder { .. } => "",
            // Its cards ask no node before the person deletes.
            Restore::GiveUp(_) => continue,
        };
        assert_eq!(region(&draw(stage.clone())), expected, "{name}");
    }
}

/// The number of the state is on the page, whole and spoken, and is no live
/// region.
#[track_caller]
fn assert_shows_the_number(html: &str) {
    assert!(html.contains(NUMBER), "{html}");
    assert_says(html, &say(key::NUMBER_LABEL));
    for live in ["aria-live", "role=\"alert\""] {
        assert!(!html.contains(live), "{live} in {html}");
    }
    assert!(!region(html).contains(NUMBER), "{html}");
}

#[test]
fn looking_shows_the_number_and_no_claim() {
    let run = Run::at(at(Restore::Looking { number: number() }), restoring());
    let html = run.html();
    assert_shows_the_number(&html);
    assert_says(&html, &say(key::LOOKING_TITLE));
    assert_says(&html, &say(key::LOOKING_BODY));
    // The bar has a name and no value: nothing says how far it is.
    assert!(
        html.contains("<progress class=\"meter\" aria-label=\"Looking for your account\">"),
        "{html}"
    );
    assert_eq!(run.shown(), []);
}

#[test]
fn found_shows_the_number_and_asks() {
    let run = Run::at(at(Restore::Found { number: number() }), restoring());
    let html = run.html();
    assert_shows_the_number(&html);
    for text in [
        key::FOUND_TITLE,
        key::FOUND_BODY,
        key::FOUND_LINE,
        key::NO,
        key::YES,
    ] {
        assert_says(&html, &say(text));
    }
    assert_eq!(run.shown(), [Control::RestoreBack, Control::RestoreConfirm]);
    assert_eq!(marked_parts(&html).len(), 0);
}

#[test]
fn no_account_speaks_of_this_node_only() {
    let run = Run::at(at(Restore::NoAccount { number: number() }), restoring());
    let html = run.html();
    assert_shows_the_number(&html);
    assert_says(&html, "This node has no account for this seed");
    assert_says(&html, &say(key::NONE_TEXT));
    // The seed comes first and has the focus; there is no way on without an
    // account.
    assert_eq!(
        run.shown(),
        [Control::RestoreBack, Control::RestoreAnotherNode]
    );
    assert!(
        html.contains("form=\"restore-back\" autofocus=true"),
        "{html}"
    );
    assert_eq!(html.matches("autofocus").count(), 1);
    assert!(!html.contains("Continue"), "{html}");
}

#[test]
fn each_node_problem_shows_its_words() {
    for fault in FIND_FAULTS {
        let run = Run::at(
            at(Restore::NodeProblem {
                number: number(),
                fault,
            }),
            restoring(),
        );
        let html = run.html();
        assert_shows_the_number(&html);
        let notice = notices::fault(fault);
        for text in [
            key::LOOKING_TITLE,
            notice.title,
            notice.text,
            key::NOTHING_CHANGED,
        ] {
            assert_says(&html, &say(text));
        }
        // The button that can help is the main one, and it comes first.
        let main = match fault {
            FindFault::Unreachable | FindFault::Refused | FindFault::Unclassified => {
                "restore-try-again"
            }
            FindFault::AddressRefused
            | FindFault::DeviceListMissing
            | FindFault::RecordsRefused => "restore-another-node",
        };
        assert!(
            html.contains(&format!("class=\"button primary\" form=\"{main}\"")),
            "{fault:?}: {html}"
        );
        assert_eq!(html.matches("class=\"button primary\"").count(), 1);
        assert_eq!(
            run.shown(),
            [
                Control::RestoreBack,
                Control::RestoreTryAgain,
                Control::RestoreAnotherNode
            ]
        );
    }
}

// ---- what no state says ------------------------------------------------------------

/// The two languages of the client.
const LANGUAGES: [Language; 2] = [Language::DEFAULT, Language::SPANISH];

#[test]
fn no_state_speaks_of_the_network_or_of_an_account_that_is_restored() {
    // One node was asked and nothing was made.
    let forbidden = [
        ["network", "restored", "recovered"],
        ["la red", "restaurad", "recuperad"],
    ];
    for (language, forbidden) in LANGUAGES.into_iter().zip(forbidden) {
        for (name, stage, _) in looked_states() {
            let html = draw_with(stage, PastedCopy::Tried, language).to_lowercase();
            for word in forbidden {
                assert!(!html.contains(word), "{word} in {name}: {html}");
            }
        }
    }
}

#[test]
fn no_state_offers_to_go_on_without_an_account() {
    let forbidden = [
        ["continue anyway", "anyway"],
        ["continuar igualmente", "de todos modos"],
    ];
    for (language, forbidden) in LANGUAGES.into_iter().zip(forbidden) {
        for (name, stage, _) in restore_states() {
            let html = draw_with(stage, PastedCopy::Tried, language).to_lowercase();
            for word in forbidden {
                assert!(!html.contains(word), "{word} in {name}: {html}");
            }
        }
    }
}

/// The two lines about a pasted seed in `language`: the one for a system where
/// the app tries, and the one for a system where it does not.
fn clipboard_lines(language: Language) -> [String; 2] {
    let texts = crate::text::Texts::new(crate::test_probes::catalogue().0, language);
    [PastedCopy::Tried, PastedCopy::Left]
        .map(|copy| escaped(texts.plain(notices::clipboard(copy)).as_str()))
}

#[test]
fn the_clipboard_line_is_there_before_a_submit_and_beside_each_refusal() {
    let mut stages = vec![form()];
    stages.extend(seed_problems().map(|problem| restore_form(Some(problem))));
    for language in LANGUAGES {
        let [tried, left] = clipboard_lines(language);
        assert_ne!(tried, left);
        for stage in &stages {
            for (copy, there, absent) in [
                (PastedCopy::Tried, &tried, &left),
                (PastedCopy::Left, &left, &tried),
            ] {
                let html = draw_with(stage.clone(), copy, language);
                assert_eq!(html.matches(there.as_str()).count(), 1, "{html}");
                assert!(!html.contains(absent.as_str()), "{html}");
            }
        }
    }
}

#[test]
fn no_text_of_the_restore_says_that_the_clipboard_was_cleared() {
    let claims = [
        [
            "was cleared",
            "has been cleared",
            "is empty",
            "cleared the clipboard",
        ],
        ["se ha borrado", "se borró", "está vacío", "ha borrado"],
    ];
    for (language, claims) in LANGUAGES.into_iter().zip(claims) {
        for copy in [PastedCopy::Tried, PastedCopy::Left] {
            for (name, stage, _) in restore_states() {
                let html = draw_with(stage, copy, language).to_lowercase();
                for claim in claims {
                    assert!(!html.contains(claim), "{claim} in {name}: {html}");
                }
            }
        }
    }
}

// ---- one test per control ----------------------------------------------------------

#[test]
fn restore_with_your_recovery_seed_looks_at_the_folder_and_leads_to_the_node() {
    let mut run = Run::at(Stage::ExistingAccount(Existing::Choosing), Session::new());
    assert!(run.press(Control::ExistingRestore));
    assert_eq!(run.stage(), node_for(NodeFor::Restore));
    assert_eq!(run.backend.calls(), [Call::ProfileStart]);
    assert!(run.press(Control::NodeBack));
    assert_eq!(run.stage(), Stage::ExistingAccount(Existing::Choosing));
    assert_eq!(run.session(), Session::new());
}

#[test]
fn continue_reads_the_seed_and_then_asks_the_node_of_the_session() {
    for (find, state) in [
        (
            Ok(Lookup::Found),
            Restore::Found {
                number: account_number(SCRIPTED_NUMBER),
            },
        ),
        (
            Ok(Lookup::NoAccount),
            Restore::NoAccount {
                number: account_number(SCRIPTED_NUMBER),
            },
        ),
        (
            Err(FindFault::Refused),
            Restore::NodeProblem {
                number: account_number(SCRIPTED_NUMBER),
                fault: FindFault::Refused,
            },
        ),
    ] {
        let mut run = run_with(form(), Ok(()), find);
        submit(&mut run);
        assert_eq!(
            run.backend.calls(),
            [
                Call::ReadSeed(PLANTED.to_owned()),
                Call::FindAccount(NODE.to_owned(), LowerTierChoice::FollowSelection),
            ]
        );
        assert_eq!(run.stage(), at(state));
    }
}

#[test]
fn a_refused_seed_asks_no_node() {
    for problem in seed_problems() {
        let mut run = run_with(form(), Err(problem.clone()), Ok(Lookup::Found));
        submit(&mut run);
        assert_eq!(run.backend.calls(), [Call::ReadSeed(PLANTED.to_owned())]);
        assert_eq!(run.stage(), restore_form(Some(problem)));
    }
}

#[test]
fn back_on_the_seed_leads_to_the_password_and_drops_the_one_that_is_kept() {
    let mut run = Run::at(form(), restoring());
    assert!(run.press(Control::RestoreBack));
    assert_eq!(run.stage(), protect(None));
    assert_eq!(run.backend.calls(), [Call::Cancel]);
}

#[test]
fn back_after_the_seed_was_read_drops_it_and_empties_the_field() {
    for (name, stage, session) in looked_states() {
        if stage == at(Restore::Looking { number: number() }) {
            continue;
        }
        let mut run = Run::at(stage, session);
        assert!(run.press(Control::RestoreBack), "{name}");
        assert_eq!(run.stage(), form(), "{name}");
        assert_eq!(run.backend.calls(), [Call::DiscardRestoreSeed], "{name}");
    }
}

#[test]
fn yes_this_is_my_account_restores_it_and_opens_it() {
    let mut run = Run::at(at(Restore::Found { number: number() }), restoring());
    assert!(run.press(Control::RestoreConfirm));
    assert_eq!(run.backend.calls(), [Call::Restore, Call::OpenSession]);
    let html = run.html();
    assert!(
        html.contains(&title_that_asks("Your account is restored")),
        "{html}"
    );
    assert!(run.press(Control::ReadyOpen));
    assert_eq!(run.backend.calls().last(), Some(&Call::OpenApp));
    assert!(run.model().is_finished());
}

#[test]
fn try_again_asks_the_same_node_with_the_seed_that_is_held() {
    let fault = FindFault::Unreachable;
    let mut run = Run::at(
        at(Restore::NodeProblem {
            number: number(),
            fault,
        }),
        restoring(),
    );
    assert!(run.press(Control::RestoreTryAgain));
    assert_eq!(
        run.backend.calls(),
        [Call::FindAccount(
            NODE.to_owned(),
            LowerTierChoice::FollowSelection
        )]
    );
    assert_eq!(run.stage(), at(Restore::Found { number: number() }));
}

#[test]
fn choose_another_node_asks_that_node_and_back_from_it_drops_the_seed() {
    let elsewhere = || node_for(NodeFor::RestoreElsewhere { number: number() });
    let mut run = Run::at(at(Restore::NoAccount { number: number() }), restoring());
    assert!(run.press(Control::RestoreAnotherNode));
    assert_eq!(run.stage(), elsewhere());
    assert_eq!(run.backend.calls(), []);
    run.take_node(OTHER_NODE);
    assert_eq!(run.stage(), at(Restore::Found { number: number() }));
    assert_eq!(
        run.backend.calls().last(),
        Some(&Call::FindAccount(
            OTHER_NODE.to_owned(),
            LowerTierChoice::FollowSelection
        ))
    );
    let mut run = Run::at(elsewhere(), restoring());
    assert!(run.press(Control::NodeBack));
    assert_eq!(run.stage(), form());
    assert_eq!(run.backend.calls(), [Call::DiscardRestoreSeed]);
}

#[test]
fn show_of_the_seed_field_flips_its_flag_and_nothing_else() {
    let mut run = Run::at(form(), restoring());
    let forms = run.model().forms();
    run.page.toggle("Show the recovery seed");
    assert_eq!(
        run.stage(),
        at(Restore::Form(SeedForm {
            problem: None,
            removed: None,
            revealed: true
        }))
    );
    run.page.toggle("Show the recovery seed");
    assert_eq!(run.stage(), form());
    assert_eq!(run.model().forms(), forms);
    assert_eq!(run.backend.calls(), []);
}

// ---- where the seed goes -----------------------------------------------------------

#[test]
fn a_planted_seed_is_in_no_model_value_and_no_rendered_state_after_submit() {
    let mut answers: Vec<(Result<(), SeedProblem>, Result<Lookup, FindFault>)> = seed_problems()
        .into_iter()
        .map(|problem| (Err(problem), Ok(Lookup::Found)))
        .collect();
    answers.push((Ok(()), Ok(Lookup::Found)));
    answers.push((Ok(()), Ok(Lookup::NoAccount)));
    answers.extend(FIND_FAULTS.map(|fault| (Ok(()), Err(fault))));
    for (read, find) in answers {
        let mut run = run_with(form(), read, find);
        let first = run.model().forms();
        submit(&mut run);
        // The form is replaced, so its field is a new one with no text.
        assert_ne!(run.model().forms(), first);
        assert!(!run.html().contains(PLANTED), "{}", run.html());
        let model = format!("{:?}", run.model());
        assert!(!model.contains(PLANTED), "{model}");
        assert_eq!(
            run.backend.count(|call| matches!(call, Call::ReadSeed(_))),
            1
        );
    }
}

#[test]
fn a_seed_form_without_its_field_sends_no_text() {
    let mut run = run_with(form(), Err(SeedProblem::TooShort), Ok(Lookup::Found));
    assert!(run.press(Control::RestoreContinue));
    assert_eq!(run.backend.calls(), [Call::ReadSeed(String::new())]);
}

#[test]
fn a_debug_print_of_a_refusal_names_no_place_of_the_seed() {
    let groups = format!("{:?}", SeedProblem::Groups(GroupPlaces::new(vec![7, 16])));
    assert!(!groups.contains('7') && !groups.contains("16"), "{groups}");
    let place = format!("{:?}", SeedProblem::Character(CHARACTER_SEVEN));
    assert!(!place.contains('7'), "{place}");
}

/// The elements of the last batch of changes that are new and ask for the
/// focus.
fn asking(run: &Run) -> usize {
    run.page
        .last_changes()
        .iter()
        .filter(|edit| {
            matches!(
                edit,
                Mutation::SetAttribute {
                    name: "autofocus",
                    value: AttributeValue::Bool(true),
                    ..
                }
            )
        })
        .count()
}

/// The title of the card with the words `text`, asking for the focus.
fn title_that_asks(text: &str) -> String {
    format!("<h1 class=\"gate-title\" tabindex=\"-1\" autofocus=true>{text}</h1>")
}

#[test]
fn each_step_of_the_restore_gives_the_focus_to_its_title() {
    let looking = Restore::Looking { number: number() };
    let problem = Restore::NodeProblem {
        number: number(),
        fault: FindFault::Unreachable,
    };
    for (state, text) in [
        (Restore::Form(SeedForm::empty()), key::TITLE),
        (Restore::Reading, key::TITLE),
        (looking, key::LOOKING_TITLE),
        (problem, key::LOOKING_TITLE),
        (Restore::Found { number: number() }, key::FOUND_TITLE),
    ] {
        let html = draw(Stage::Restore(state));
        assert_eq!(html.matches("autofocus").count(), 1, "{html}");
        assert!(html.contains(&title_that_asks(&say(text))), "{html}");
    }
    // Where no account was found the safe button asks, and nothing else.
    let html = draw(Stage::Restore(Restore::NoAccount { number: number() }));
    assert_eq!(html.matches("autofocus").count(), 1, "{html}");
    assert!(
        html.contains("autofocus=true>Check the seed</button>"),
        "{html}"
    );
}

#[test]
fn a_new_step_of_the_restore_has_a_new_title_and_show_of_the_seed_has_none() {
    // Two steps with the same words: an element that stayed would not take the
    // focus again.
    let mut run = run_with(form(), Err(SeedProblem::TooShort), Ok(Lookup::Found));
    submit(&mut run);
    assert!(matches!(run.stage(), Stage::Restore(Restore::Form(_))));
    assert!(asking(&run) > 0, "{:?}", run.page.last_changes());
    // The field that is in use keeps the focus.
    let mut run = Run::at(form(), restoring());
    run.page.toggle("Show the recovery seed");
    assert_eq!(asking(&run), 0, "{:?}", run.page.last_changes());
}

// ---- the restore itself ------------------------------------------------------------

/// The restore that failed with `fault` and left `left`, as the page draws it.
fn failed(fault: RestoreFault, left: RestoreLeft) -> Run {
    let session = match left {
        RestoreLeft::Nothing => restoring(),
        RestoreLeft::Kept => finishing_a_restore(),
    };
    Run::at(at(Restore::Failed { fault, left }), session)
}

#[test]
fn a_restore_that_runs_shows_a_bar_and_no_way_out() {
    for state in [Restore::Restoring, Restore::OpeningSession] {
        let run = Run::at(at(state), restoring());
        let html = run.html();
        assert_says(&html, &say(key::BUSY_TITLE));
        assert_says(&html, &say(key::BUSY_TEXT));
        assert!(
            html.contains("<progress class=\"meter\" aria-label=\"Recovering your account\">"),
            "{html}"
        );
        assert_eq!(run.shown(), []);
    }
}

#[test]
fn a_failure_with_nothing_left_says_so_and_asks_for_the_seed_again() {
    for fault in restore_faults() {
        if fault == RestoreFault::ProfileExists {
            continue;
        }
        let run = failed(fault, RestoreLeft::Nothing);
        let html = run.html();
        for text in [key::FAILED_TITLE, key::NOTHING_LEFT, key::TYPE_AGAIN] {
            assert_says(&html, &say(text));
        }
        assert!(!html.contains(&say(key::KEPT_TEXT)), "{html}");
        assert_eq!(
            run.shown(),
            [Control::RestoreBack, Control::RestoreTypeAgain]
        );
    }
}

#[test]
fn a_failure_that_kept_something_says_what_to_keep_and_offers_to_finish_it() {
    for fault in restore_faults() {
        // The two faults of a device that was removed have ways of their own.
        if matches!(
            fault,
            RestoreFault::DeviceRemoved | RestoreFault::RemovalNotShown
        ) {
            continue;
        }
        let stuck = fault == RestoreFault::Stuck;
        let endless = stuck
            || matches!(
                fault,
                RestoreFault::LastStepRefused | RestoreFault::DeviceNotListed
            );
        let run = failed(fault, RestoreLeft::Kept);
        let html = run.html();
        for text in [key::KEPT_TITLE, key::FINISH] {
            assert_says(&html, &say(text));
        }
        // A restore that may never end is not said to be finished later.
        assert_eq!(
            html.contains(&escaped(&say(key::KEPT_TEXT))),
            !endless,
            "{html}"
        );
        let mut expected = vec![Control::RestoreFinish];
        if endless {
            expected.push(Control::RestoreNewFolder);
        }
        if stuck {
            expected.push(Control::RestoreGiveUp);
        }
        assert_eq!(run.shown(), expected);
    }
}

#[test]
fn no_account_was_left_is_said_only_when_none_is() {
    let claims = [
        (
            "no account was left on this computer",
            "nothing was changed",
        ),
        (
            "no ha quedado ninguna cuenta en este ordenador",
            "no se ha cambiado nada",
        ),
    ];
    for (language, (claim, too_much)) in LANGUAGES.into_iter().zip(claims) {
        for (name, stage, _) in attempt_states() {
            // A folder that got another account did change, and its words say
            // so.
            let empty = matches!(
                &stage,
                Stage::Restore(Restore::Failed {
                    left: RestoreLeft::Nothing,
                    fault,
                }) if *fault != RestoreFault::ProfileExists
            ) || stage == at(removed_form(RemovedBecause::GivenUp));
            let html = draw_with(stage, PastedCopy::Tried, language).to_lowercase();
            assert_eq!(html.contains(claim), empty, "{name}: {html}");
            // The attempt can leave a lock file or an entry of the key store.
            assert!(!html.contains(too_much), "{name}: {html}");
        }
    }
}

#[test]
fn each_cause_shows_its_words() {
    for (fault, title) in [
        (
            RestoreFault::DevicesChanged,
            "The devices of your account changed",
        ),
        (
            RestoreFault::ListNotTaken,
            "The node did not add this device",
        ),
        (
            RestoreFault::DeviceNotListed,
            "This node does not show this device in your account",
        ),
        (
            RestoreFault::ProfileExists,
            "This folder already has an account",
        ),
        (
            RestoreFault::OpenElsewhere,
            "This account is open in another window",
        ),
        (
            RestoreFault::OtherAccount,
            "That seed is for a different account",
        ),
        (RestoreFault::Stuck, "The node does not take the last step"),
        (
            RestoreFault::LastStepRefused,
            "The node does not take the last step",
        ),
        (
            RestoreFault::DeviceRemoved,
            "This device was removed from your account",
        ),
        (
            RestoreFault::RemovalNotShown,
            "The removal of this device is not confirmed",
        ),
        (
            RestoreFault::Memory,
            "Your computer could not give Pigeon Swarm enough memory",
        ),
        (
            RestoreFault::KeyStoreTemporary,
            "The key store is not available right now",
        ),
        (
            RestoreFault::KeyStoreUnusable,
            "The key store cannot be used",
        ),
        (
            RestoreFault::Node(FindFault::Unreachable),
            "Cannot reach this node",
        ),
        (RestoreFault::NoProfile, "Something went wrong"),
        (RestoreFault::Unclassified, "Something went wrong"),
    ] {
        let html = failed(fault, RestoreLeft::Kept).html();
        assert!(
            html.contains(&format!("<p class=\"note-title\">{}</p>", escaped(title))),
            "{title} not in {html}"
        );
    }
}

#[test]
fn a_device_the_node_does_not_show_names_both_causes_and_the_way_out() {
    let words = [
        [
            "This node does not show this device in your account",
            "Check that it is the node the restore started with, and try again.",
            "If you removed this device from another device, this restore cannot be finished.",
            "you can restore your account in another profile folder.",
        ],
        [
            "Este nodo no muestra este dispositivo en tu cuenta",
            "Comprueba que es el nodo con el que empezó la restauración e inténtalo de nuevo.",
            "Si quitaste este dispositivo desde otro, esta restauración no se puede terminar.",
            "puedes restaurar tu cuenta en otra carpeta de perfil.",
        ],
    ];
    let kept = ["do not delete the profile folder", "no borres la carpeta"];
    for ((language, words), kept) in LANGUAGES.into_iter().zip(words).zip(kept) {
        let stage = at(Restore::Failed {
            fault: RestoreFault::DeviceNotListed,
            left: RestoreLeft::Kept,
        });
        let html = draw_with(stage, PastedCopy::Tried, language);
        for said in words {
            assert_says(&html, said);
        }
        assert!(!html.contains(kept), "{html}");
        assert!(html.contains(Control::RestoreFinish.form()), "{html}");
    }
}

#[test]
fn the_node_of_a_stopped_restore_is_asked_for_and_not_claimed() {
    let words = [
        ["Use the node the restore started with.", "This is the node"],
        ["Usa el nodo con el que empezó", "Este es el nodo"],
    ];
    for (language, [asks, claims]) in LANGUAGES.into_iter().zip(words) {
        let html = draw_with(
            node_for(NodeFor::StoppedRestore),
            PastedCopy::Tried,
            language,
        );
        assert_says(&html, asks);
        assert!(!html.contains(claims), "{html}");
    }
}

#[test]
fn the_other_node_is_named_as_text_with_the_hours_that_are_left() {
    for (hours, wait) in [
        (1, "You can use a different node in about 1 hour."),
        (5, "You can use a different node in about 5 hours."),
    ] {
        let node = crate::port::doubles::node_address("<b>/dns4/x</b>");
        let html = failed(RestoreFault::OtherNode { node, hours }, RestoreLeft::Kept).html();
        assert_says(&html, "This restore started with another node");
        assert_says(&html, wait);
        assert!(!html.contains("<b>"), "{html}");
        assert!(html.contains("/dns4/x"), "{html}");
    }
}

#[test]
fn a_folder_that_got_an_account_offers_the_start_and_no_seed() {
    let mut run = failed(RestoreFault::ProfileExists, RestoreLeft::Nothing);
    assert_says(&run.html(), &say(key::FOLDER_TAKEN_TEXT));
    assert_eq!(run.shown(), [Control::RestoreToStart]);
    assert!(run.press(Control::RestoreToStart));
    assert_eq!(run.stage(), Stage::Welcome(Welcome::Idle));
    assert_eq!(run.backend.calls(), [Call::Cancel]);
}

#[test]
fn a_restored_account_that_did_not_open_is_still_restored() {
    let cases = [
        // The password is still held, so the same press can help.
        (
            SessionFault::KeyStoreTemporary,
            "The key store is not available right now",
            "Unlock it and try again.",
        ),
        // It can be dropped, and then only a new start opens the account.
        (
            SessionFault::Unclassified,
            "Your account could not be opened",
            "Close Pigeon Swarm and start it again with the same profile folder. Your account is on this device.",
        ),
    ];
    for (fault, title, text) in cases {
        let mut run = Run::at(at(Restore::SessionFailed(fault)), restoring());
        let html = run.html();
        assert_says(&html, &say(key::DONE_TITLE));
        assert_says(&html, title);
        assert_says(&html, text);
        assert_eq!(run.shown(), [Control::RestoreTryAgain]);
        assert!(run.press(Control::RestoreTryAgain));
        assert_eq!(run.backend.calls(), [Call::OpenSession]);
        assert!(matches!(run.stage(), Stage::Ready(_)));
    }
}

#[test]
fn restored_says_what_is_not_on_this_device_and_what_stays() {
    for phase in [ReadyPhase::Shown, ReadyPhase::Opening] {
        let html = Run::at(restored_at(phase), restoring()).html();
        for text in [
            key::DONE_TITLE,
            key::DONE_TEXT,
            key::DONE_HISTORY,
            key::DONE_DEVICES,
        ] {
            assert_says(&html, &say(text));
        }
        // Nothing of the screen of a new account.
        assert!(!html.contains("Keep your recovery seed"), "{html}");
        assert!(!html.contains(NUMBER), "{html}");
        assert_eq!(html.matches("autofocus").count(), 1, "{html}");
        assert!(
            html.contains(&title_that_asks(&say(key::DONE_TITLE))),
            "{html}"
        );
    }
}

#[test]
fn each_state_of_the_restore_itself_gives_the_focus_to_its_title() {
    for (name, stage, _) in attempt_states() {
        // "Back" has it where a new folder is needed, and the way out of a
        // restore has pages of its own.
        if !matches!(stage, Stage::Restore(_))
            || matches!(
                stage,
                Stage::Restore(Restore::NewFolder { .. } | Restore::GiveUp(_))
            )
        {
            continue;
        }
        let html = draw(stage);
        assert_eq!(html.matches("autofocus").count(), 1, "{name}: {html}");
        assert!(
            html.contains("<h1 class=\"gate-title\" tabindex=\"-1\" autofocus=true>"),
            "{name}: {html}"
        );
    }
}

#[test]
fn a_restored_account_the_app_did_not_take_stays_in_its_folder() {
    let failed = ReadyPhase::Failed(OpenAppFault::Unclassified);
    let html = Run::at(restored_at(failed), restoring()).html();
    assert_says(&html, &say(ready::OPEN_FAULT_TEXT));
    assert!(!html.contains("new profile folder"), "{html}");
}

#[test]
fn the_old_profile_is_not_named_in_a_fresh_folder() {
    let forbidden = [
        ["old profile", "old data", "remove the old"],
        ["perfil antiguo", "datos antiguos", "perfil anterior"],
    ];
    for (language, forbidden) in LANGUAGES.into_iter().zip(forbidden) {
        for (name, stage, _) in attempt_states() {
            let html = draw_with(stage, PastedCopy::Tried, language).to_lowercase();
            for word in forbidden {
                assert!(!html.contains(word), "{word} in {name}: {html}");
            }
        }
    }
}

#[test]
fn restored_is_said_only_of_an_account_that_is() {
    let done = ["your account is restored", "tu cuenta está restaurada"];
    for (language, words) in LANGUAGES.into_iter().zip(done) {
        for (name, stage, _) in restore_states() {
            let restored = matches!(
                stage,
                Stage::Ready(Ready {
                    account: ReadyFor::RestoredAccount,
                    ..
                }) | Stage::Restore(Restore::SessionFailed(_))
            );
            // The question of a stuck restore says it under a condition.
            let html = draw_with(stage, PastedCopy::Tried, language)
                .to_lowercase()
                .replace("if the node takes it, your account is restored", "");
            assert_eq!(html.contains(words), restored, "{name}: {html}");
        }
    }
}

// ---- a restore that stopped half way -------------------------------------------------

#[test]
fn an_unlock_that_finds_a_stopped_restore_leads_to_its_end() {
    let mut script = Script::all_good();
    script.unlock = Ok(UnlockAnswer::RestoreStopped {
        listed: Some(saved_node("node.test:4001")),
    });
    let mut run = Run::with(Stage::Unlock(Unlock::fresh(None)), Session::new(), script);
    assert!(run.submit(
        Control::UnlockSubmit,
        &[("password", "the words of a test")]
    ));
    let html = run.html();
    assert!(
        html.contains(&title_that_asks("Your restore is not finished")),
        "{html}"
    );
    assert_says(&html, &say(key::STOPPED_TEXT));
    assert_eq!(run.shown(), [Control::RestoreFinish]);
    assert!(run.press(Control::RestoreFinish));
    let html = run.html();
    assert_says(&html, &say(key::STOPPED_NODE));
    assert!(html.contains("value=\"node.test:4001\""), "{html}");
    run.take_node(NODE);
    let html = run.html();
    assert_says(&html, &say(key::STOPPED_NOTE));
    assert!(!html.contains(&say(key::NEW_PROFILE_NOTE)), "{html}");
    submit(&mut run);
    assert!(run.press(Control::RestoreConfirm));
    assert!(matches!(run.stage(), Stage::Ready(_)));
    // The password is typed once, at the unlock.
    assert_eq!(
        run.backend.calls(),
        [
            Call::Unlock("the words of a test".to_owned(), UnlockPolicy::Checked),
            Call::ReachNode(NODE.to_owned()),
            Call::SaveNode(NODE.to_owned()),
            Call::ReadSeed(PLANTED.to_owned()),
            Call::FindAccount(NODE.to_owned(), LowerTierChoice::FollowSelection),
            Call::Restore,
            Call::OpenSession,
        ]
    );
}

#[test]
fn back_from_the_node_of_a_stopped_restore_drops_the_password() {
    let mut run = Run::at(node_for(NodeFor::StoppedRestore), finishing_a_restore());
    assert!(run.press(Control::NodeBack));
    let level = Some(Tier::Unrecognised);
    assert_eq!(run.stage(), Stage::Unlock(Unlock::fresh(level)));
    assert_eq!(run.backend.calls(), [Call::Cancel]);
}

#[test]
fn a_removed_restore_says_why_over_the_seed_field() {
    for (because, title, text) in [
        (
            RemovedBecause::NothingWasSent,
            key::REMOVED_TITLE,
            key::REMOVED_TEXT,
        ),
        (
            RemovedBecause::KeyRevoked,
            key::REVOKED_TITLE,
            key::REVOKED_TEXT,
        ),
    ] {
        let mut script = Script::all_good();
        script.restore = Ok(RestoreEnd::Removed(because));
        let mut run = Run::with(
            at(Restore::Found { number: number() }),
            finishing_a_restore(),
            script,
        );
        assert!(run.press(Control::RestoreConfirm));
        assert_eq!(run.stage(), at(removed_form(because)));
        assert_eq!(run.session().setup(), Setup::Restore);
        let html = run.html();
        assert_says(&html, &say(title));
        assert_says(&html, &say(text));
        // The next one makes a new profile.
        assert_says(&html, &say(key::NEW_PROFILE_NOTE));
        assert_eq!(html.matches("<input ").count(), 1);
    }
}

#[test]
fn finish_and_type_again_each_do_one_thing() {
    let mut script = Script::all_good();
    script.restore = Err(RestoreFailure::UNKNOWN);
    let mut run = Run::with(at(Restore::Found { number: number() }), restoring(), script);
    assert!(run.press(Control::RestoreConfirm));
    assert!(run.press(Control::RestoreFinish));
    assert!(matches!(run.stage(), Stage::Node(_)), "{:?}", run.stage());
    assert_eq!(run.backend.calls(), [Call::Restore]);
    let mut run = failed(RestoreFault::Memory, RestoreLeft::Nothing);
    assert!(run.press(Control::RestoreTypeAgain));
    assert_eq!(run.stage(), form());
    assert_eq!(run.backend.calls(), []);
}
