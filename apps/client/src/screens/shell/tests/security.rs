// SPDX-License-Identifier: AGPL-3.0-only
//! The Security and recovery page: its cards at every protection level, what it
//! does not offer, the check of the paper copy with each answer, and where the
//! typed text goes: to the one call that takes it, and nowhere else.

use dioxus::core::{AttributeValue, Mutation};

use super::history::{loaded, settings_page, space};
use super::{Run, changed, held, say};
use crate::model::first_run::strings::restore;
use crate::model::shell::{KeepPage, NotRight, Op, Page, SecurityPage, Shell, ShellEvent};
use crate::port::chat::{ChatEvent, LinkState};
use crate::port::doubles::account_number;
use crate::port::doubles::chat::{ChatCall, ChatScript, Waits};
use crate::port::first_run::Tier;
use crate::port::paper::{PaperCopy, PaperFault};
use crate::port::pasted_seed::PastedCopy;
use crate::screens::shell::handlers::{FieldForm, ShellControl};
use crate::test_probes::{catalogue, escaped};
use crate::text::first_run::notice;
use crate::text::history::settings as menu;
use crate::text::password::{compromised, form};
use crate::text::security::{answer, check, page as key};
use crate::text::shell::account::NUMBER_MISSING;
use crate::text::shell::notice as closed;
use crate::text::{Key, Language, NoArgs, Texts};

/// A planted text. It is no seed, and the client holds no four characters of it.
const PLANTED: &str = "Zq7J Vx9K Wq8H Yz6X";

/// The account number of the tests: digits alone, so it is a word of no language.
const NUMBER: &str = "4829 1637 5504 7718";

/// Every level of protection, and none.
pub(super) const TIERS: [Option<Tier>; 5] = [
    Some(Tier::Hardware),
    Some(Tier::SystemLogin),
    Some(Tier::PasswordOnly),
    Some(Tier::Unrecognised),
    None,
];

/// Every answer of the port to a check.
fn answers() -> [Result<PaperCopy, PaperFault>; 7] {
    [
        Ok(PaperCopy::Match),
        Ok(PaperCopy::NoMatch),
        Ok(PaperCopy::Groups(vec![7])),
        Ok(PaperCopy::Groups(vec![3, 7, 12])),
        Ok(PaperCopy::NotASeed),
        Err(PaperFault::NotChecked),
        Err(PaperFault::Closed),
    ]
}

/// The shell on the page in the state `security`, with the number of the
/// account.
pub(super) fn at(security: SecurityPage) -> Shell {
    let settings = KeepPage {
        page: Page::Security,
        ..loaded(space(40, None))
    };
    changed(settings_page(settings), |shell| shell.security = security)
        .with_account_number(Some(account_number(NUMBER)))
}

/// The form before the first check.
const FIRST: SecurityPage = SecurityPage::Typing {
    revealed: false,
    last: None,
};

/// The form after a check that said `last`.
fn after(last: NotRight) -> SecurityPage {
    SecurityPage::Typing {
        revealed: false,
        last: Some((Op::new(1), last)),
    }
}

/// Every answer that is no match, as the model holds it.
fn not_right_answers() -> [NotRight; 6] {
    [
        NotRight::OtherSeed,
        NotRight::Groups(vec![7]),
        NotRight::Groups(vec![3, 7, 12]),
        NotRight::NoSeed,
        NotRight::NotChecked,
        NotRight::Closed,
    ]
}

/// The states of this page, by name.
pub(super) fn states() -> Vec<(String, Shell)> {
    let mut pages = vec![
        SecurityPage::Overview,
        FIRST,
        SecurityPage::Typing {
            revealed: true,
            last: None,
        },
        SecurityPage::Checking(Op::new(1)),
        SecurityPage::Right,
    ];
    pages.extend(not_right_answers().map(after));
    let mut states: Vec<(String, Shell)> = pages
        .into_iter()
        .map(|page| (format!("security {page:?}"), at(page)))
        .collect();
    for page in [SecurityPage::Overview, SecurityPage::Right] {
        let name = format!("security {page:?}, no number");
        states.push((name, at(page).with_account_number(None)));
    }
    states
}

/// The page `security` in `language`, on a device of `tier`.
fn drawn(security: SecurityPage, tier: Option<Tier>, language: Language) -> String {
    Run::in_language(
        at(security),
        held(),
        tier,
        pigeon_platform::utc_offset::UtcOffset::UTC,
        catalogue().0,
        language,
    )
    .html()
}

/// The words of `key` in `language`, as the page draws them.
fn words(key: Key<NoArgs>, language: Language) -> String {
    escaped(Texts::new(catalogue().0, language).plain(key).as_str())
}

/// The form of the paper copy over a double that answers `paper`, and that waits
/// at `waits`.
fn form_over(paper: Result<PaperCopy, PaperFault>, waits: Waits) -> Run {
    let script = ChatScript {
        waits,
        paper,
        ..held()
    };
    let mut run = Run::with(at(SecurityPage::Overview), script, Some(Tier::SystemLogin));
    assert!(run.press(ShellControl::PaperOpen));
    run
}

/// The fields of a submit of the form with `typed`.
fn typed(typed: &str) -> [(&'static str, &str); 1] {
    [(FieldForm::PaperCopy.field(), typed)]
}

/// Sends the form with the planted text.
fn send(run: &mut Run) {
    assert!(
        run.page
            .submit(FieldForm::PaperCopy.form(), &typed(PLANTED))
    );
}

/// How many checks the port was asked for.
fn checks(run: &Run) -> usize {
    let calls = run.chat.calls();
    calls
        .iter()
        .filter(|call| **call == ChatCall::CheckPaperCopy)
        .count()
}

/// Checks that no four characters of the planted text are in `text`.
#[track_caller]
fn assert_no_piece(text: &str, place: &str) {
    let planted: Vec<char> = PLANTED.chars().collect();
    for piece in planted.windows(4) {
        let piece: String = piece.iter().collect();
        assert!(!text.contains(&piece), "{piece} is in {place}: {text}");
    }
}

// ---- the page --------------------------------------------------------------

#[test]
fn the_menu_opens_the_page_with_its_five_cards() {
    let mut run = Run::at(at(SecurityPage::Overview));
    assert!(run.press(ShellControl::PagePrivacy));
    assert!(run.press(ShellControl::PageSecurity));
    let html = run.html();
    assert_eq!(html.matches("<section class=\"settings-card\"").count(), 5);
    for key in [
        key::INTRO,
        key::PASSWORD_TEXT,
        key::PROTECTION_TITLE,
        key::CAPTURE,
        key::SEED_TITLE,
        key::SEED_ONCE,
        key::SEED_PAPER,
        key::DEVICES_TEXT,
        key::EXPOSED_TITLE,
    ] {
        assert!(html.contains(&escaped(&say(key))), "{html}");
    }
    assert!(html.contains(NUMBER), "{html}");
}

#[test]
fn each_level_of_protection_has_its_own_words_and_no_words_of_another() {
    let texts = [
        key::HARDWARE_TEXT,
        key::SYSTEM_LOGIN_TEXT,
        key::PASSWORD_ONLY_TEXT,
        key::UNKNOWN_TEXT,
    ];
    let chips = ["chip ok", "chip line", "chip warn", "chip warn"];
    for language in [Language::ENGLISH, Language::SPANISH] {
        for tier in TIERS {
            let own = match tier {
                Some(Tier::Hardware) => 0,
                Some(Tier::SystemLogin) => 1,
                Some(Tier::PasswordOnly) => 2,
                Some(Tier::Unrecognised) | None => 3,
            };
            let html = drawn(SecurityPage::Overview, tier, language);
            for (place, text) in texts.into_iter().enumerate() {
                let shown = html.contains(&words(text, language));
                assert_eq!(shown, place == own, "{tier:?}: {html}");
            }
            assert!(html.contains(chips[own]), "{tier:?}: {html}");
            // The notice of the system login, and the banner of the level.
            let login = html.contains(&words(notice::SYSTEM_LOGIN_TITLE, language));
            assert_eq!(login, tier == Some(Tier::SystemLogin), "{tier:?}");
            let banner = html.contains(&words(notice::PASSWORD_ONLY_BANNER_TITLE, language));
            assert_eq!(banner, tier == Some(Tier::PasswordOnly), "{tier:?}");
            let unknown = html.contains(&words(notice::UNKNOWN_PROTECTION_BANNER_TITLE, language));
            assert_eq!(unknown, own == 3, "{tier:?}");
        }
    }
}

#[test]
fn no_control_adds_or_removes_a_password() {
    // Every control of the page: the one about the password changes it.
    let own = [
        ShellControl::Lock,
        ShellControl::SettingsBack,
        ShellControl::PageAccount,
        ShellControl::PageDevices,
        ShellControl::PageSecurity,
        ShellControl::PagePrivacy,
        ShellControl::PageLanguage,
        ShellControl::PageAccessibility,
        ShellControl::PageNodes,
        ShellControl::SecurityDevices,
        ShellControl::PaperOpen,
        ShellControl::PasswordOpen,
        ShellControl::CompromisedOpen,
    ];
    for tier in TIERS {
        let run = Run::with(at(SecurityPage::Overview), held(), tier);
        assert_eq!(run.shown(), own, "{tier:?}");
        for language in [Language::ENGLISH, Language::SPANISH] {
            let html = drawn(SecurityPage::Overview, tier, language);
            // The eight items of the menu with its two buttons, and the four of
            // the page.
            assert_eq!(html.matches("<button").count(), 14, "{html}");
            let (_, main) = html.split_once("<main").expect("the page");
            assert_eq!(main.matches("<button").count(), 4, "{main}");
            assert_eq!(main.matches("todo-").count(), 0, "{main}");
            for own in [
                key::CHECK_OPEN,
                key::DEVICES_OPEN,
                form::TITLE,
                compromised::OPEN,
            ] {
                assert!(main.contains(&words(own, language)), "{main}");
            }
        }
    }
}

#[test]
fn the_page_says_that_only_a_new_account_helps_an_exposed_seed() {
    for language in [Language::ENGLISH, Language::SPANISH] {
        for tier in TIERS {
            let html = drawn(SecurityPage::Overview, tier, language);
            for text in [key::EXPOSED_TEXT, key::DEVICES_TEXT] {
                assert!(html.contains(&words(text, language)), "{tier:?}: {html}");
            }
        }
    }
}

#[test]
fn a_number_that_is_not_held_is_said_and_none_is_drawn() {
    let run = Run::at(at(SecurityPage::Overview).with_account_number(None));
    let html = run.html();
    assert!(html.contains(&escaped(&say(NUMBER_MISSING))), "{html}");
    assert!(!html.contains("device-fingerprint"), "{html}");
    // The check does not need it.
    assert!(run.shown().contains(&ShellControl::PaperOpen));
}

#[test]
fn manage_devices_opens_the_devices_and_reads_them() {
    let mut run = Run::at(at(SecurityPage::Overview));
    assert!(run.press(ShellControl::SecurityDevices));
    assert!(run.chat.calls().contains(&ChatCall::OwnDevices));
    let page = run.model().settings.map(|settings| settings.page);
    assert_eq!(page, Some(Page::Devices));
}

// ---- the check -------------------------------------------------------------

#[test]
fn a_right_seed_shows_the_number_the_shell_holds_and_done_leads_back() {
    let mut run = form_over(Ok(PaperCopy::Match), Waits::None);
    // The number is never beside the field of a seed.
    assert!(!run.html().contains(NUMBER));
    send(&mut run);
    let html = run.html();
    for key in [answer::RIGHT_TITLE, answer::RIGHT_TEXT] {
        assert!(html.contains(&escaped(&say(key))), "{html}");
    }
    assert!(html.contains(NUMBER), "{html}");
    assert!(!run.page.shows_id(FieldForm::PaperCopy.form()));
    assert!(run.press(ShellControl::PaperBack));
    assert_eq!(run.model().security, SecurityPage::Overview);

    let html = Run::at(at(SecurityPage::Right).with_account_number(None)).html();
    assert!(html.contains(&escaped(&say(answer::RIGHT_NO_NUMBER))));
    assert!(!html.contains(&escaped(&say(answer::RIGHT_TEXT))));
    assert!(!html.contains("code-box"), "{html}");
}

#[test]
fn the_groups_whose_check_letter_does_not_fit_are_named_and_nothing_was_compared() {
    for (language, groups, sentence) in [
        (Language::ENGLISH, vec![7], "does not fit in group 7."),
        (Language::ENGLISH, vec![3, 7, 12], "groups 3, 7, 12."),
        (Language::SPANISH, vec![7], "no encaja con el grupo 7."),
        (Language::SPANISH, vec![3, 7, 12], "los grupos 3, 7, 12."),
    ] {
        let html = drawn(after(NotRight::Groups(groups)), None, language);
        assert!(html.contains(sentence), "{html}");
        let nothing = if language == Language::ENGLISH {
            "Nothing was compared with your account."
        } else {
            "No se ha comparado nada con tu cuenta."
        };
        assert!(html.contains(nothing), "{html}");
        for other in [answer::OTHER_TITLE, answer::NOT_RUN_TITLE] {
            assert!(!html.contains(&words(other, language)), "{html}");
        }
    }
}

#[test]
fn while_the_seed_is_checked_the_field_is_off_and_back_is_not() {
    let mut run = form_over(Ok(PaperCopy::Match), Waits::Paper);
    send(&mut run);
    let html = run.html();
    assert!(html.contains(&say(check::BUSY)), "{html}");
    let (_, main) = html.split_once("<main").expect("the page");
    // The field and Check.
    assert_eq!(main.matches("disabled=true").count(), 2, "{main}");
    assert!(run.press(ShellControl::PaperBack));
    // The answer comes after the check was left.
    run.chat.end_the_check(Ok(PaperCopy::Match));
    run.page.redraw();
    assert_eq!(run.model().security, SecurityPage::Overview);
}

/// The title that asks for the focus.
pub(super) const TITLE_FOCUSED: &str =
    "<h1 class=\"settings-title\" tabindex=\"-1\" autofocus=true";

/// The tag of the seed field in `html`.
#[track_caller]
fn field_of(html: &str) -> &str {
    let (_, rest) = html.split_once("<input id=\"field-").expect("the field");
    let (tag, _) = rest.split_once('>').expect("the end of the tag");
    assert!(tag.contains(" name=\"recovery-seed\""), "{tag}");
    tag
}

/// What stands in the element that describes the field after an answer.
#[track_caller]
fn said_of(html: &str) -> &str {
    let open = "<div id=\"paper-said\" class=\"paper-said\">";
    assert_eq!(html.matches("id=\"paper-said\"").count(), 1, "{html}");
    let (_, rest) = html.split_once(open).expect("the notice, with no tabindex");
    let (said, _) = rest.split_once("<p class=\"gate-text\"").expect("its end");
    said
}

#[test]
fn an_answer_that_is_no_match_gives_the_focus_to_the_new_field_it_describes() {
    let whole =
        |keys: &[Key<NoArgs>], language| keys.iter().map(|key| words(*key, language)).collect();
    for language in [Language::ENGLISH, Language::SPANISH] {
        for last in not_right_answers() {
            let sentences: Vec<String> = match &last {
                NotRight::OtherSeed => whole(&[answer::OTHER_TITLE, answer::OTHER_TEXT], language),
                NotRight::NoSeed => whole(&[answer::NO_SEED], language),
                NotRight::NotChecked => {
                    whole(&[answer::NOT_RUN_TITLE, answer::NOT_RUN_TEXT], language)
                }
                NotRight::Closed => {
                    whole(&[closed::CLOSED_TITLE, closed::START_AGAIN_TEXT], language)
                }
                NotRight::Groups(groups) => {
                    let key = match groups.as_slice() {
                        [_] => answer::GROUP,
                        _ => answer::GROUPS_OF_MANY,
                    };
                    let texts = Texts::new(catalogue().0, language);
                    vec![escaped(texts.listing(key, groups).as_str())]
                }
            };
            let html = drawn(after(last.clone()), None, language);
            let field = field_of(&html);
            assert_eq!(html.matches("autofocus").count(), 1, "{html}");
            assert!(field.contains(" autofocus=true"), "{field}");
            assert!(
                field.contains(" aria-describedby=\"paper-said\""),
                "{field}"
            );
            assert!(field.contains(" type=\"password\""), "{field}");
            assert!(!field.contains(" value="), "{field}");
            let said = said_of(&html);
            for text in &sentences {
                assert!(said.contains(text), "{last:?}: {text} in {said}");
            }
            if let NotRight::Groups(groups) = &last {
                for group in groups {
                    assert!(said.contains(&group.to_string()), "{said}");
                }
            }
        }
    }
}

#[test]
fn one_thing_takes_the_focus_at_each_step_and_no_step_has_a_region() {
    for (name, shell) in states() {
        let html = Run::at(shell.clone()).html();
        // The title asks at the first form and after a match, the field after
        // any other answer, and nothing on the page and while a check runs.
        let (titles, fields) = match shell.security {
            SecurityPage::Typing { last: Some(_), .. } => (0, 1),
            SecurityPage::Typing { last: None, .. } | SecurityPage::Right => (1, 0),
            SecurityPage::Overview | SecurityPage::Checking(_) => (0, 0),
            SecurityPage::Password | SecurityPage::Compromised(_) => panic!("not of this file"),
        };
        assert_eq!(
            html.matches(TITLE_FOCUSED).count(),
            titles,
            "{name}: {html}"
        );
        let asking = html.matches("autofocus=true").count();
        assert_eq!(asking, titles + fields, "{name}: {html}");
        match shell.security {
            SecurityPage::Typing { .. } | SecurityPage::Checking(_) => {
                let field = field_of(&html);
                for piece in ["autofocus=true", "aria-describedby"] {
                    assert_eq!(field.matches(piece).count(), fields, "{name}: {field}");
                }
            }
            SecurityPage::Overview
            | SecurityPage::Right
            | SecurityPage::Password
            | SecurityPage::Compromised(_) => {
                assert!(!html.contains("<input"), "{name}: {html}");
            }
        }
        for live in ["role=\"status\"", "role=\"alert\"", "aria-live"] {
            assert!(!html.contains(live), "{name}: {html}");
        }
    }
}

/// How often the last changes ask for the focus on the element of the field.
fn asked_for_the_focus(run: &Run) -> usize {
    let field = run
        .page
        .element(&format!("field-{}", FieldForm::PaperCopy.field()));
    let asks = |change: &&Mutation| {
        matches!(change, Mutation::SetAttribute { name: "autofocus", value, id, .. }
            if *id == field && *value == AttributeValue::Bool(true))
    };
    run.page.last_changes().iter().filter(asks).count()
}

#[test]
fn the_same_answer_twice_is_a_new_masked_field_that_asks_for_the_focus_each_time() {
    for answer in answers().into_iter().skip(1) {
        let mut run = form_over(answer.clone(), Waits::None);
        for _ in 0..2 {
            // The typed text is shown when the form is sent.
            run.page.toggle(&say(check::SHOW));
            assert!(field_of(&run.html()).contains(" type=\"text\""));
            send(&mut run);
            let html = run.html();
            assert!(field_of(&html).contains(" type=\"password\""), "{answer:?}");
            assert_eq!(asked_for_the_focus(&run), 1, "{answer:?}");
        }
        // "Show" asks for nothing again, and the field is still described.
        run.page.toggle(&say(check::SHOW));
        assert_eq!(asked_for_the_focus(&run), 0, "{answer:?}");
        let html = run.html();
        let field = field_of(&html);
        assert!(field.contains(" type=\"text\""), "{field}");
        assert!(
            field.contains(" aria-describedby=\"paper-said\""),
            "{field}"
        );
    }
}

#[test]
fn the_check_says_what_happens_to_a_pasted_seed_at_every_step() {
    for language in [Language::ENGLISH, Language::SPANISH] {
        let line = |copy| words(restore::clipboard(copy), language);
        for copy in [PastedCopy::Tried, PastedCopy::Left] {
            let other = match copy {
                PastedCopy::Tried => PastedCopy::Left,
                PastedCopy::Left => PastedCopy::Tried,
            };
            for (name, shell) in states() {
                let there = usize::from(shell.security != SecurityPage::Overview);
                let script = ChatScript {
                    pasted_copy: copy,
                    ..held()
                };
                let offset = pigeon_platform::utc_offset::UtcOffset::UTC;
                let words = catalogue().0;
                let run = Run::in_language(shell, script, None, offset, words, language);
                let html = run.html();
                assert_eq!(html.matches(&line(copy)).count(), there, "{name}: {html}");
                assert!(!html.contains(&line(other)), "{name}: {html}");
                // It is not read before the answer: it describes no field.
                assert!(!html.contains("help-recovery-seed"), "{name}: {html}");
            }
        }
    }
}

// ---- where the typed text goes ---------------------------------------------

#[test]
fn a_planted_seed_arrives_once_at_the_port_and_in_no_model_value() {
    for answer in answers() {
        let mut run = form_over(answer.clone(), Waits::None);
        send(&mut run);
        assert_eq!(run.chat.typed_seeds(), [PLANTED], "{answer:?}");
        assert_eq!(checks(&run), 1, "{answer:?}");
        assert_no_piece(&run.html(), "the page");
        assert_no_piece(&format!("{:?}", run.model()), "the model");
        assert_no_piece(&format!("{:?}", run.chat.calls()), "the calls");
        assert_no_piece(&format!("{:?}", run.page.last_changes()), "the changes");
        // A later draw brings nothing back.
        assert_no_piece(&format!("{:?}", run.page.redraw()), "a later draw");
    }
}

#[test]
fn every_answer_that_is_no_match_draws_a_new_field() {
    for answer in answers().into_iter().skip(1) {
        let mut run = form_over(answer.clone(), Waits::None);
        let field = format!("field-{}", FieldForm::PaperCopy.field());
        for _ in 0..2 {
            let before = run.page.element(&field);
            // Show keeps the element, and with it what was typed.
            run.page.toggle(&say(check::SHOW));
            assert_eq!(run.page.element(&field), before);
            let form = run.model().security.form_key();
            send(&mut run);
            assert_ne!(run.model().security.form_key(), form, "{answer:?}");
            assert!(run.html().contains("type=\"password\""), "{answer:?}");
        }
        assert_eq!(checks(&run), 2);
    }
}

#[test]
fn a_refused_submit_drops_the_seed_and_calls_nothing() {
    let mut run = form_over(Ok(PaperCopy::Match), Waits::Paper);
    send(&mut run);
    let running = run.model();
    // The form that is drawn off is sent all the same: the model refuses it.
    assert!(
        run.page
            .submit(FieldForm::PaperCopy.form(), &typed("a second text"))
    );
    assert_eq!(run.model(), running);
    assert_eq!(run.chat.typed_seeds(), [PLANTED]);
    assert_eq!(checks(&run), 1);
}

#[test]
fn a_lock_during_the_hand_over_drops_the_secret() {
    let sent: (_, &[_]) = (FieldForm::PaperCopy.form(), &typed(PLANTED));
    let lock: (_, &[_]) = (ShellControl::Lock.form().expect("a form"), &[]);
    for (locks, forms) in [(false, vec![sent]), (true, vec![sent, lock])] {
        let mut run = form_over(Ok(PaperCopy::Match), Waits::Lock);
        // The form is sent, and "Lock Pigeon Swarm" under the menu is pressed
        // before any task runs.
        run.page.submit_in_a_row(&forms);
        assert_eq!(run.model().is_locking(), locks);
        assert_eq!(run.chat.calls().contains(&ChatCall::Lock), locks);
        // The control: with no lock the port is handed the text.
        assert_eq!(checks(&run), usize::from(!locks));
        assert_eq!(run.chat.typed_seeds().len(), usize::from(!locks));
    }
}

#[test]
fn the_lock_of_the_settings_takes_the_field_away_and_hands_nothing_over() {
    let mut run = form_over(Ok(PaperCopy::Match), Waits::Lock);
    let html = run.html();
    // The menu with the lock comes before the page, and the focus goes to the
    // title of the form all the same.
    let place = |piece: &str| html.find(piece).expect("it is drawn");
    assert!(place("form=\"shell-lock\"") < place("autofocus=true"));
    assert!(place("autofocus=true") < place("name=\"recovery-seed\""));
    assert_eq!(html.matches("autofocus=true").count(), 1, "{html}");

    run.page.toggle(&say(check::SHOW));
    assert!(run.press(ShellControl::Lock));
    assert!(run.model().is_locking());
    assert_eq!(run.model().security, SecurityPage::Overview);
    assert!(!run.html().contains("recovery-seed"));
    assert_eq!(run.chat.typed_seeds(), Vec::<String>::new());
}

#[test]
fn a_lock_while_the_check_runs_leaves_nothing_of_it() {
    let mut run = form_over(Ok(PaperCopy::Match), Waits::Paper);
    send(&mut run);
    run.apply(ShellEvent::Runtime(ChatEvent::Link(
        LinkState::DeviceRemoved,
    )));
    let locking = run.model();
    assert!(locking.is_locking());
    run.chat.end_the_check(Ok(PaperCopy::Match));
    run.page.redraw();
    assert_eq!(run.model(), locking);
    assert_eq!(locking.security, SecurityPage::Overview);
}

#[test]
fn the_field_has_the_attributes_of_a_secret_before_and_after_show() {
    let mut run = form_over(Ok(PaperCopy::Match), Waits::None);
    for kind in ["type=\"password\"", "type=\"text\""] {
        let html = run.html();
        for attribute in [
            kind,
            "autocomplete=\"off\"",
            "autocapitalize=\"none\"",
            "autocorrect=\"off\"",
            "spellcheck=\"false\"",
            "writingsuggestions=\"false\"",
            "data-1p-ignore=\"true\"",
            "required",
        ] {
            assert!(html.contains(attribute), "{attribute}: {html}");
        }
        // No length is asked, and none is held: a pasted text is never cut.
        for attribute in ["maxlength", "minlength", "pattern="] {
            assert!(!html.contains(attribute), "{attribute}: {html}");
        }
        run.page.toggle(&say(check::SHOW));
    }
}

#[test]
fn the_page_hears_only_what_a_secret_field_may() {
    let mut run = form_over(Ok(PaperCopy::NoMatch), Waits::None);
    run.page.toggle(&say(check::SHOW));
    send(&mut run);
    assert!(run.press(ShellControl::PaperBack));
    let kinds: Vec<&str> = run.page.listener_kinds().into_iter().collect();
    assert_eq!(kinds, ["copy", "cut", "submit", "toggle"]);
}

#[test]
fn the_menu_item_of_the_open_page_leads_out_of_the_check() {
    let mut run = form_over(Ok(PaperCopy::Match), Waits::None);
    send(&mut run);
    assert!(run.press(ShellControl::PageSecurity));
    assert_eq!(run.model().security, SecurityPage::Overview);
    assert!(run.html().contains(&say(menu::MENU_SECURITY)));
}
