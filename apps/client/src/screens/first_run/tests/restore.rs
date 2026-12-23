// SPDX-License-Identifier: AGPL-3.0-only
//! The restore from the recovery seed: what each state shows and does not
//! claim, one wiring test per control, and where the typed seed goes.
//!
//! The planted text is no seed. The scripted backend answers for it.

use super::{
    CHARACTER_SEVEN, FIND_FAULTS, NODE, NUMBER, Run, looked_states, node_for, protect,
    restore_form, restore_states, restoring, say, seed_problems,
};
use crate::model::first_run::strings::{self, restore as notices};
use crate::model::first_run::{NodeFor, Restore, SeedForm, Session, Stage};
use crate::port::doubles::{Call, Script, account_number};
use crate::port::first_run::{FindFault, GroupPlaces, Lookup, LowerTierChoice, SeedProblem};
use crate::port::pasted_seed::PastedCopy;
use crate::screens::first_run::handlers::Control;
use crate::test_probes::{escaped, marked_parts};
use crate::text::Language;
use crate::text::first_run::restore as key;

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
            | Restore::NodeProblem { .. } => "",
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
    assert!(
        html.contains(&say(strings::RESTORE_FROM_SEED.what)),
        "{html}"
    );
    assert_eq!(marked_parts(&html).len(), 1);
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
fn restore_with_your_recovery_seed_leads_to_the_node_and_asks_the_backend_nothing() {
    let mut run = Run::at(Stage::ExistingAccount, Session::new());
    assert!(run.press(Control::ExistingRestore));
    assert_eq!(run.stage(), node_for(NodeFor::Restore));
    assert_eq!(run.backend.calls(), []);
    assert!(run.press(Control::NodeBack));
    assert_eq!(run.stage(), Stage::ExistingAccount);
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
fn yes_this_is_my_account_does_nothing() {
    let mut run = Run::at(at(Restore::Found { number: number() }), restoring());
    let before = run.html();
    assert!(run.press(Control::RestoreConfirm));
    assert_eq!(run.html(), before);
    assert_eq!(run.stage(), at(Restore::Found { number: number() }));
    assert_eq!(run.backend.calls(), []);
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
