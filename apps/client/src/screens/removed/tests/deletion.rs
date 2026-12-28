// SPDX-License-Identifier: AGPL-3.0-only
//! The deletion of the account data over scripted backends: what the question
//! draws first, where the password goes, and what each answer shows.

use std::path::Path;

use dioxus::core::{AttributeValue, Mutation};

use super::super::RemovedControl;
use super::super::deletion::{DELETE_FORM, ProfileFolder};
use super::{Run, say, with_chats};
use crate::model::first_run::notices::ANSWER_WAIT;
use crate::port::chat::StoredRequests;
use crate::port::deletion::{DeletionEnd, DeletionFault, DeletionRefusal, LeftBehind};
use crate::port::doubles::chat::{ChatCall, ChatScript, Waits};
use crate::port::first_run::{MemorySize, UnlockFault};
use crate::screens::first_run::forms::PASSWORD;
use crate::test_probes::{english, escaped, key_press};
use crate::text::common::words as common;
use crate::text::first_run::unlock;
use crate::text::names::whole_path;
use crate::text::removed::delete;
use crate::text::{Key, Language, NoArgs};

/// A planted password.
const TYPED: &str = "Zq7J-vx9k gone";

/// The folder of the tests.
const FOLDER: &str = "/home/sam/.local/share/pigeon-swarm";

/// The answer that leaves the account open for `refusal`.
const fn refused(refusal: DeletionRefusal) -> Result<(), DeletionFault> {
    Err(DeletionFault::Refused(refusal))
}

/// The answer that no password was confirmed for `fault`.
const fn unconfirmed(fault: UnlockFault) -> Result<(), DeletionFault> {
    refused(DeletionRefusal::Password(fault))
}

/// The answer that closed the account with `end`.
const fn ended(end: DeletionEnd) -> Result<(), DeletionFault> {
    Err(DeletionFault::Ended(end))
}

/// The answer after which no password can be checked.
const LOST: Result<(), DeletionFault> = unconfirmed(UnlockFault::KeyLost);

/// A profile with chats whose deletion answers `answer`.
fn answering(answer: Result<(), DeletionFault>) -> ChatScript {
    ChatScript {
        deletion: answer,
        ..with_chats()
    }
}

/// The question, open on the notice, in `language`; the profile is in `folder`.
fn asked_in(script: ChatScript, language: Language, folder: Option<&Path>) -> Run {
    let shown = ProfileFolder(folder.and_then(whole_path));
    let mut run = Run::with_folder(script, language, shown);
    run.press(RemovedControl::Offer);
    run
}

/// The question, open on the notice.
fn asked(script: ChatScript) -> Run {
    asked_in(script, Language::DEFAULT, Some(Path::new(FOLDER)))
}

/// Submits `password` in the question.
fn confirm(run: &mut Run, password: &str) {
    assert!(run.page.submit(DELETE_FORM, &[(PASSWORD, password)]));
    run.page.redraw();
}

/// The page after a deletion that answered `answer`.
fn after(answer: Result<(), DeletionFault>) -> Run {
    let mut run = asked(answering(answer));
    confirm(&mut run, TYPED);
    run
}

/// Where `text` stands in `html`, which must have it.
#[track_caller]
fn place(html: &str, text: &str) -> usize {
    html.find(text)
        .unwrap_or_else(|| panic!("no {text} in {html}"))
}

/// The open tags of the buttons of `html`, with their labels.
fn buttons(html: &str) -> Vec<(&str, &str)> {
    html.split("<button")
        .skip(1)
        .filter_map(|rest| rest.split_once('>'))
        .map(|(tag, rest)| (tag, rest.split("</button>").next().unwrap_or_default()))
        .collect()
}

/// The open tag of the one button with the label `label`.
#[track_caller]
fn button<'a>(html: &'a str, label: &str) -> &'a str {
    let found: Vec<_> = buttons(html)
        .into_iter()
        .filter(|(_, text)| *text == label)
        .map(|(tag, _)| tag)
        .collect();
    assert_eq!(found.len(), 1, "{label}: {html}");
    found[0]
}

/// The dialog of `html`.
#[track_caller]
fn dialog(html: &str) -> &str {
    &html[place(html, "role=\"dialog\"")..]
}

#[test]
fn the_question_says_what_goes_with_keep_first_and_in_focus() {
    let run = asked(with_chats());
    let html = run.html();
    let html = dialog(&html);
    // The first question opens at its title.
    assert!(!html.contains("asked-again"), "{html}");
    let order: Vec<_> = [
        delete::TITLE,
        delete::BODY,
        delete::COPY_TEXT,
        delete::NOTE,
        delete::KEEP,
        unlock::PASSWORD_LABEL,
    ]
    .iter()
    .map(|key| place(html, &say(*key)))
    // The title has the words of the button too.
    .chain(html.rfind(&say(delete::ACTION)))
    .collect();
    assert!(order.is_sorted(), "{order:?}: {html}");
    let keep = button(html, &say(delete::KEEP));
    assert!(keep.contains("autofocus"), "{keep}");
    assert!(keep.contains("button primary"), "{keep}");
    // It stands in the body, away from what deletes: the dialog has no foot.
    assert!(!html.contains("dialog-foot"), "{html}");
    // Nothing else asks for the focus: no field, and not what deletes.
    assert_eq!(html.matches("autofocus").count(), 1, "{html}");
    let delete = button(html, &say(delete::ACTION));
    assert!(delete.contains("button danger"), "{delete}");
    assert_eq!(run.chat.calls(), []);
}

#[test]
fn the_page_under_the_question_takes_no_press_and_no_focus() {
    let run = asked(with_chats());
    let html = run.html();
    let card = &html[place(&html, "<section class=\"gate")..];
    let card = &card[..card.find('>').expect("the end of the tag")];
    assert!(card.contains("inert=\"true\""), "{card}");
}

#[test]
fn enter_in_the_field_meets_a_button_that_is_off() {
    let html = asked(with_chats()).html();
    let form = &html[place(&html, &format!("<form id=\"{DELETE_FORM}\""))..];
    let form = &form[..place(form, "</form>")];
    let first = buttons(form)[0].0;
    assert!(
        first.contains("type=\"submit\"") && first.contains("disabled") && first.contains("hidden"),
        "{first}"
    );
    // The field is needed, so an empty one submits nothing either.
    let input = &form[place(form, "<input")..];
    assert!(input[..place(input, ">")].contains("required"), "{input}");
}

#[test]
fn escape_and_close_keep_the_account_also_before_the_wait_is_over() {
    for ends in [false, true] {
        for way in ["escape", "keep"] {
            let mut run = Run::with_pause(with_chats(), ends);
            run.press(RemovedControl::Offer);
            if way == "escape" {
                run.page
                    .send_last("keydown", key_press(dioxus::prelude::Key::Escape));
                run.page.redraw();
            } else {
                // The cross and the backdrop submit this form too.
                run.press(RemovedControl::Keep);
            }
            let html = run.html();
            assert!(!html.contains("role=\"dialog\""), "{way}: {html}");
            assert_eq!(run.chat.calls(), []);
            // The offer has the focus back.
            let offer = button(&html, &say(delete::ACTION));
            assert!(offer.contains("autofocus"), "{offer}");
        }
    }
}

#[test]
fn a_double_click_on_the_offer_deletes_nothing() {
    let mut run = Run::with_pause(with_chats(), false);
    run.press(RemovedControl::Offer);
    let html = run.html();
    let html = dialog(&html);
    for label in [delete::KEEP, delete::ACTION] {
        let tag = button(html, &say(label));
        assert!(
            tag.contains("type=\"button\"") && tag.contains("aria-disabled=\"true\""),
            "{tag}"
        );
    }
    // A submit that comes all the same is not taken.
    confirm(&mut run, TYPED);
    assert_eq!(run.chat.calls(), []);
    assert_eq!(run.backend.pauses(), [ANSWER_WAIT]);
    run.backend.rewrite(|script| script.pause_ends = true);
    run.page.redraw();
    let html = run.html();
    let tag = button(dialog(&html), &say(delete::ACTION));
    assert!(tag.contains("type=\"submit\""), "{tag}");
}

#[test]
fn an_empty_field_deletes_nothing() {
    let mut run = asked(with_chats());
    confirm(&mut run, "");
    assert_eq!(run.chat.calls(), []);
    assert!(run.html().contains("role=\"dialog\""));
}

#[test]
fn the_typed_password_goes_to_the_one_call_and_into_no_page() {
    let script = ChatScript {
        waits: Waits::Deletion,
        ..with_chats()
    };
    let mut run = asked(script);
    confirm(&mut run, TYPED);
    assert_eq!(run.chat.calls(), [ChatCall::DeleteProfile]);
    assert_eq!(run.chat.deletion_passwords(), [TYPED]);
    let html = run.html();
    assert!(!html.contains(TYPED), "{html}");
    // The page while it runs has nothing to press.
    for key in [delete::BUSY_TITLE, delete::BUSY_TEXT] {
        assert!(html.contains(&say(key)), "{html}");
    }
    for control in ["<form", "<button", "<input"] {
        assert!(!html.contains(control), "{control}: {html}");
    }
    run.chat.end_the_deletion(Ok(()));
    run.page.redraw();
    assert_eq!(*run.deleted.borrow(), 1);
}

#[test]
fn a_deletion_that_ended_leads_to_the_start_and_shows_nothing_of_the_account() {
    let mut run = Run::on_the_notice(answering(Ok(())), Language::DEFAULT);
    run.press(RemovedControl::Read);
    assert!(run.html().contains("Bruno"));
    run.press(RemovedControl::Back);
    run.press(RemovedControl::Offer);
    confirm(&mut run, TYPED);
    assert_eq!(*run.deleted.borrow(), 1);
    assert!(run.locked.borrow().is_empty());
    assert!(!run.html().contains("Bruno"));
}

#[test]
fn a_gate_refusal_keeps_the_question_and_the_account_open() {
    let short = UnlockFault::MemoryShort {
        needed: MemorySize::bytes(1_500_000_000),
        available: MemorySize::bytes(250_000_000),
    };
    for (fault, title) in [
        (UnlockFault::KeyStoreTemporary, unlock::TEMPORARY_TITLE),
        (short, unlock::MEMORY_TITLE),
        (UnlockFault::AllocFailed, unlock::ALLOC_FAILED_TITLE),
        (
            UnlockFault::KeyStoreAdapterFault,
            unlock::ADAPTER_FAULT_TITLE,
        ),
        (UnlockFault::AnotherKeyStore, unlock::ANOTHER_STORE_TITLE),
        (UnlockFault::KeyOfAnotherBuild, unlock::ANOTHER_BUILD_TITLE),
        (UnlockFault::WrongPasswordOrFactor, delete::WRONG_PASSWORD),
        (UnlockFault::Unclassified, delete::WRONG_PASSWORD),
    ] {
        let mut run = after(unconfirmed(fault));
        assert_refused(&run, title);
        // The next password is tried, and the account can still be read.
        confirm(&mut run, "another");
        assert_eq!(run.chat.deletion_passwords(), [TYPED, "another"]);
        run.press(RemovedControl::Keep);
        run.press(RemovedControl::Read);
        assert!(run.html().contains("Bruno"), "{fault:?}");
        assert!(run.locked.borrow().is_empty() && *run.deleted.borrow() == 0);
    }
    assert_refused(
        &after(refused(DeletionRefusal::Sending)),
        delete::LINKING_TEXT,
    );
}

#[test]
fn a_try_that_is_answered_at_once_gives_a_new_empty_form_and_the_focus_to_keep() {
    let mut run = asked(answering(refused(DeletionRefusal::Sending)));
    assert!(run.page.submit(DELETE_FORM, &[(PASSWORD, TYPED)]));
    // The page made the form, its field and "Keep it" again: an element that
    // stays keeps its typed text and takes no focus.
    let made = |name: &str, text: &str| {
        run.page.last_changes().iter().any(|change| {
            matches!(
                change,
                Mutation::SetAttribute { name: set, value: AttributeValue::Text(to), .. }
                    if *set == name && to == text
            )
        })
    };
    assert!(made("id", DELETE_FORM) && made("id", "field-password"));
    assert!(made("aria-describedby", "removed-delete-refused"));
}

/// The question is open in `run`, says once that nothing was deleted, and says
/// `cause`; the field is there and empty, and "Keep it" has the focus and is
/// described by what is said.
#[track_caller]
fn assert_refused(run: &Run, cause: Key<NoArgs>) {
    let html = run.html();
    let html = dialog(&html);
    // The reason stands in the part that comes into sight.
    let part = &html[place(html, "class=\"below-form stack asked-again\"")..];
    assert!(part.contains(&say(delete::REFUSED_TITLE)), "{html}");
    assert_eq!(
        html.matches(&say(delete::REFUSED_TITLE)).count(),
        1,
        "{html}"
    );
    assert!(html.contains(&say(cause)), "{html}");
    assert!(html.contains("<input") && !html.contains(TYPED), "{html}");
    let keep = button(html, &say(delete::KEEP));
    assert!(
        keep.contains("autofocus") && keep.contains("aria-describedby=\"removed-delete-refused\""),
        "{keep}"
    );
    assert_eq!(html.matches("autofocus").count(), 1, "{html}");
    // It takes a password at once: the wait is over the first question only.
    assert!(!html.contains("aria-disabled"), "{html}");
}

#[test]
fn each_end_has_its_own_page() {
    let nothing = say(delete::REFUSED_TITLE);
    for (end, said, controls) in [
        (
            DeletionEnd::KeyStoreAway,
            vec![delete::REFUSED_TITLE, unlock::TEMPORARY_TITLE],
            vec![common::CONTINUE],
        ),
        (
            DeletionEnd::NotStarted,
            vec![delete::REFUSED_TITLE, delete::REFUSED_TEXT],
            vec![common::CONTINUE],
        ),
        (
            DeletionEnd::NotFinished,
            vec![delete::PARTIAL_TITLE, delete::PARTIAL_TEXT],
            vec![unlock::CLOSE_APP_LABEL, common::TRY_AGAIN],
        ),
        (
            DeletionEnd::Left(LeftBehind::KeyStoreEntry),
            vec![delete::LEFT_TITLE, delete::LEFT_GONE, delete::LEFT_ENTRY],
            vec![common::CONTINUE],
        ),
        (
            DeletionEnd::Left(LeftBehind::KeyStoreNote),
            vec![delete::LEFT_TITLE, delete::LEFT_GONE, delete::LEFT_FILE],
            vec![common::CONTINUE],
        ),
        (
            DeletionEnd::Left(LeftBehind::DamagedNote),
            vec![delete::LEFT_TITLE, delete::LEFT_GONE, delete::LEFT_DAMAGED],
            vec![common::CONTINUE],
        ),
    ] {
        let html = after(ended(end)).html();
        for key in &said {
            assert!(html.contains(&say(*key)), "{end:?}: {html}");
        }
        let says_nothing = said.contains(&delete::REFUSED_TITLE);
        assert_eq!(html.contains(&nothing), says_nothing, "{end:?}: {html}");
        let drawn: Vec<_> = buttons(&html);
        let labels: Vec<_> = drawn.iter().map(|(_, label)| (*label).to_owned()).collect();
        let wanted: Vec<_> = controls.iter().map(|key| say(*key)).collect();
        assert_eq!(labels, wanted, "{end:?}: {html}");
        let last = drawn.last().expect("a way on").0;
        assert!(
            last.contains("autofocus") && last.contains("removed-delete-said"),
            "{end:?}: {last}"
        );
    }
}

#[test]
fn the_ways_on_after_an_end_read_the_folder_again_or_close_the_app() {
    let left = ended(DeletionEnd::Left(LeftBehind::KeyStoreEntry));
    for (answer, control) in [
        (left, RemovedControl::Continue),
        (ended(DeletionEnd::NotFinished), RemovedControl::Again),
        (ended(DeletionEnd::NotStarted), RemovedControl::Continue),
    ] {
        let mut run = after(answer);
        run.press(control);
        assert_eq!(*run.again.borrow(), 1, "{control:?}");
        assert_eq!((*run.closed.borrow(), *run.deleted.borrow()), (0, 0));
        // Nobody locked the app, so nothing says so.
        assert!(run.locked.borrow().is_empty());
    }
    let mut run = after(ended(DeletionEnd::NotFinished));
    run.press(RemovedControl::Close);
    assert_eq!((*run.closed.borrow(), *run.again.borrow()), (1, 0));
}

#[test]
fn with_the_key_gone_the_dialog_names_the_folder_and_takes_no_password() {
    let run = after(LOST);
    let whole = run.html();
    let html = dialog(&whole);
    let order: Vec<_> = [
        delete::BODY,
        delete::NOTE,
        delete::REFUSED_TITLE,
        unlock::LOST_TITLE,
        delete::LOST_TEXT,
        delete::LOST_BY_HAND,
        delete::LOST_FOLDER,
        delete::KEEP,
    ]
    .iter()
    .map(|key| place(html, &say(*key)))
    .collect();
    assert!(order.is_sorted(), "{order:?}: {html}");
    assert!(html.contains(&format!("<span>{FOLDER}</span>")), "{html}");
    // The body is long and scrolls, so "Keep it" stays in sight in the foot.
    assert!(whole.contains("class=\"dialog scrolls\""), "{whole}");
    assert!(html.contains("class=\"dialog-foot at-start\""), "{html}");
    assert!(!html.contains(&say(delete::COPY_TEXT)), "{html}");
    assert!(
        !html.contains("<input") && !html.contains(DELETE_FORM),
        "{html}"
    );
    // The cross and "Keep it": nothing deletes or opens the folder, and there is
    // nothing to copy.
    let labels: Vec<_> = buttons(html).into_iter().map(|(_, label)| label).collect();
    assert_eq!(labels.len(), 2, "{html}");
    assert_eq!(labels[1], say(delete::KEEP));
    assert!(button(html, &say(delete::KEEP)).contains("autofocus"));
}

#[test]
fn a_folder_that_would_be_drawn_as_another_one_is_not_named_and_not_advised() {
    use std::os::unix::ffi::OsStrExt as _;

    let not_text = std::ffi::OsStr::from_bytes(b"/home/sam/\xff");
    for folder in [
        Some(Path::new("/home/sam/\u{202e}gpj")),
        Some(Path::new("/home/sam/a\nb")),
        // The page draws one space for two, and none at an end.
        Some(Path::new("/home/sam/a  b")),
        Some(Path::new("/home/sam/a ")),
        Some(Path::new("/home/sam/a /b")),
        // A blank that looks like a space, and two that nobody sees.
        Some(Path::new("/home/sam/a\u{a0}b")),
        Some(Path::new("/home/sam/a\u{200b}b")),
        Some(Path::new("/home/sam/a\u{feff}b")),
        Some(Path::new(not_text)),
        None,
    ] {
        let mut run = asked_in(answering(LOST), Language::DEFAULT, folder);
        confirm(&mut run, TYPED);
        let html = run.html();
        assert!(html.contains(&say(delete::LOST_TEXT)), "{html}");
        for absent in [delete::LOST_BY_HAND, delete::LOST_FOLDER] {
            assert!(!html.contains(&say(absent)), "{folder:?}: {html}");
        }
        assert!(!html.contains("/home/sam"), "{folder:?}: {html}");
    }
}

#[test]
fn a_folder_with_a_space_in_its_name_is_shown() {
    let folder = "/home/sam/My data";
    let mut run = asked_in(answering(LOST), Language::DEFAULT, Some(Path::new(folder)));
    confirm(&mut run, TYPED);
    let html = run.html();
    assert!(html.contains(&format!("<span>{folder}</span>")), "{html}");
}

#[test]
fn markup_in_the_path_is_text() {
    let folder = "/home/sam/<img src=x onerror=alert(1)>&amp;";
    let mut run = asked_in(answering(LOST), Language::DEFAULT, Some(Path::new(folder)));
    confirm(&mut run, TYPED);
    let html = run.html();
    assert!(
        html.contains(&format!("<span>{}</span>", escaped(folder))),
        "{html}"
    );
    assert!(!html.contains("<img src=x"), "{html}");
}

#[test]
fn the_signed_words_are_drawn_in_both_languages() {
    for &language in Language::ALL {
        let words = english().in_language(language);
        let html = asked_in(with_chats(), language, None).html();
        for key in [
            delete::TITLE,
            delete::BODY,
            delete::COPY_TEXT,
            delete::NOTE,
            delete::KEEP,
            delete::ACTION,
        ] {
            let text = escaped(&words.plain(key).to_string());
            assert!(dialog(&html).contains(&text), "{text}: {html}");
        }
    }
    let copy = |language| {
        let words = english().in_language(language);
        words.plain(delete::COPY_TEXT).to_string()
    };
    assert_eq!(
        copy(Language::ENGLISH),
        "If this profile folder was copied, the other one is not deleted, but it can stop opening."
    );
    assert_eq!(
        copy(Language::SPANISH),
        "Si esta carpeta de perfil se copió, la otra no se elimina, pero puede dejar de abrirse."
    );
}

#[test]
fn no_state_of_the_deletion_has_a_status_region() {
    for run in [
        asked(with_chats()),
        after(LOST),
        after(ended(DeletionEnd::NotFinished)),
    ] {
        let html = run.html();
        assert!(!html.contains("role=\"status\""), "{html}");
        assert!(!html.contains("role=\"alert\""), "{html}");
    }
}

#[test]
fn the_page_that_only_reads_has_no_offer() {
    let html = Run::reading(ChatScript {
        stored_requests: StoredRequests::Perhaps,
        ..with_chats()
    })
    .html();
    assert!(html.contains("Bruno"), "{html}");
    assert!(!html.contains(&say(delete::ACTION)), "{html}");
}
