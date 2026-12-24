// SPDX-License-Identifier: AGPL-3.0-only
//! The pages of a folder that holds no account to open and takes no new one:
//! what each says in both languages, which button has the focus, and that one
//! press alone leads to a deletion.

use std::path::Path;

use super::{FOLDER_PAGES, Run, folder};
use crate::model::first_run::notices::ANSWER_WAIT;
use crate::model::first_run::{FolderPage, Session, Stage, Welcome};
use crate::port::deletion::{LeftBehind, RemainsEnd, RemainsFault};
use crate::port::doubles::{Call, Script};
use crate::port::first_run::ProfileStart;
use crate::screens::first_run::handlers::Control;
use crate::screens::first_run::restore::new_folder::StartLine;
use crate::screens::removed::deletion::ProfileFolder;
use crate::test_probes::{catalogue, escaped};
use crate::text::common::words as common;
use crate::text::first_run::{
    existing, new_folder, no_key, notice, restore_folder, unlock, welcome,
};
use crate::text::names::whole_path;
use crate::text::removed::{delete, key_file, stopped};
use crate::text::{Key, Language, NoArgs, Texts};

const LANGUAGES: [Language; 2] = [Language::DEFAULT, Language::SPANISH];

/// The folder of the tests.
const FOLDER: &str = "/home/sam/.local/share/pigeon-swarm";

/// The question, ready for its answer.
const ASKED: FolderPage = FolderPage::KeyFileAlone { waiting: false };

/// The words of `key` in `language`, as the page holds them.
fn words(language: Language, key: Key<NoArgs>) -> String {
    escaped(&Texts::new(catalogue().0, language).plain(key).to_string())
}

/// The page `page` in `language`, with the profile in `at`.
fn page_in(page: FolderPage, language: Language, at: &str) -> Run {
    Run::in_folder(
        folder(page),
        Session::new(),
        Script::all_good(),
        (catalogue().0, language),
        StartLine::of_system("linux"),
        ProfileFolder(whole_path(Path::new(at))),
    )
}

/// The page `page`, over a backend whose script `change` made.
fn page_with(page: FolderPage, change: impl FnOnce(&mut Script)) -> Run {
    let mut script = Script::all_good();
    change(&mut script);
    Run::with(folder(page), Session::new(), script)
}

/// Checks that `html` holds each of `said`, one after the other.
#[track_caller]
fn assert_in_order(html: &str, said: impl IntoIterator<Item = String>) {
    let mut rest = html;
    for said in said {
        let Some((_, after)) = rest.split_once(&said) else {
            panic!("{said} is not there, or not in its place: {html}");
        };
        rest = after;
    }
}

/// Checks that `page` says `said` in this order in both languages, shows
/// `controls`, and gives the focus to the button of `focused` alone.
#[track_caller]
fn assert_page(page: FolderPage, said: &[Key<NoArgs>], controls: &[Control], focused: Control) {
    for language in LANGUAGES {
        let run = page_in(page, language, FOLDER);
        let html = run.html();
        assert_in_order(&html, said.iter().map(|key| words(language, *key)));
        assert_eq!(run.shown(), controls, "{html}");
        assert_eq!(html.matches("autofocus").count(), 1, "{html}");
        let tag = html
            .split("<button")
            .find(|button| button.contains("autofocus"))
            .and_then(|button| button.split('>').next())
            .unwrap_or_else(|| panic!("no button has the focus: {html}"));
        let form = format!("form=\"{}\"", focused.form());
        assert!(tag.contains(&form) && tag.contains("primary"), "{tag}");
        // What the page says describes the button that has the focus.
        assert!(tag.contains("aria-describedby=\"folder-said\""), "{tag}");
        assert!(!html.contains("<input"), "{html}");
        assert!(!html.contains("not built"), "{html}");
        // The first screen never stands behind such a page.
        assert!(!html.contains("welcome-create"), "{html}");
    }
}

#[test]
fn a_key_file_with_no_messages_file_asks_with_keep_first_and_in_focus() {
    assert_page(
        ASKED,
        &[
            stopped::TITLE,
            stopped::TEXT,
            delete::COPY_TEXT,
            delete::KEEP,
            stopped::DELETE,
        ],
        &[Control::FolderKeep, Control::FolderDelete],
        Control::FolderKeep,
    );
}

#[test]
fn the_question_says_that_a_copy_can_stop_opening_right_after_what_is_deleted() {
    for (language, copy) in [
        (
            Language::DEFAULT,
            "If this profile folder was copied, the other one is not deleted, but it can stop opening.",
        ),
        (
            Language::SPANISH,
            "Si esta carpeta de perfil se copió, la otra no se elimina, pero puede dejar de abrirse.",
        ),
    ] {
        for waiting in [true, false] {
            let html = page_in(FolderPage::KeyFileAlone { waiting }, language, FOLDER).html();
            let text = words(language, stopped::TEXT);
            let after = html.split(&text).nth(1).expect("the text of the question");
            let next = after.split("<p").nth(1).expect("a sentence after it");
            assert!(next.contains(copy), "{next}");
        }
    }
}

#[test]
fn the_question_is_drawn_first_and_ready_later() {
    let mut script = Script::all_good();
    script.start = ProfileStart::KeyFileAlone;
    script.pause_ends = false;
    let mut run = Run::with(Stage::Welcome(Welcome::Idle), Session::new(), script);
    assert!(run.press(Control::WelcomeCreate));
    run.page.redraw();
    assert_eq!(
        run.stage(),
        folder(FolderPage::KeyFileAlone { waiting: true })
    );
    assert_eq!(run.backend.pauses(), [ANSWER_WAIT]);
    let html = run.html();
    for control in [Control::FolderKeep, Control::FolderDelete] {
        let form = format!(" form=\"{}\"", control.form());
        assert!(!html.contains(&form), "{html}");
    }
    assert_eq!(html.matches("aria-disabled=\"true\"").count(), 2, "{html}");
    // A press that reaches the form all the same is refused by the model.
    assert!(run.press(Control::FolderDelete));
    assert_eq!(run.backend.calls(), [Call::ProfileStart]);
    run.backend.rewrite(|script| script.pause_ends = true);
    run.page.redraw();
    run.page.redraw();
    assert_eq!(run.stage(), folder(ASKED));
}

#[test]
fn keep_it_deletes_nothing_and_leaves_the_close_alone() {
    let mut run = page_in(ASKED, Language::DEFAULT, FOLDER);
    assert!(run.press(Control::FolderKeep));
    assert_eq!(run.stage(), folder(FolderPage::KeyFileKept));
    assert_eq!(run.backend.calls(), []);
    assert!(run.press(Control::FolderClose));
    assert_eq!(run.closed.get(), 1);
    assert_page(
        FolderPage::KeyFileKept,
        &[
            stopped::TITLE,
            stopped::TEXT,
            delete::COPY_TEXT,
            unlock::CLOSE_APP_LABEL,
        ],
        &[Control::FolderClose],
        Control::FolderClose,
    );
}

#[test]
fn delete_what_is_left_asks_the_port_once_and_ends_on_the_first_screen_with_its_line() {
    for language in LANGUAGES {
        let mut run = page_in(ASKED, language, FOLDER);
        assert!(run.press(Control::FolderDelete));
        run.page.redraw();
        assert_eq!(
            run.backend.calls(),
            [Call::DeleteRemains, Call::ProfileStart]
        );
        assert_eq!(run.stage(), Stage::Welcome(Welcome::Idle));
        let html = run.html();
        assert!(html.contains(&words(language, stopped::DONE)), "{html}");
        assert_claims_nothing_about_the_messages(&html, language);
        assert!(html.contains("form=\"welcome-create\""), "{html}");
    }
}

/// Checks that `html` does not say that the messages are gone: the messages
/// file may be in another folder of this computer.
#[track_caller]
fn assert_claims_nothing_about_the_messages(html: &str, language: Language) {
    for claim in [delete::DONE, delete::LEFT_GONE] {
        assert!(!html.contains(&words(language, claim)), "{html}");
    }
}

#[test]
fn a_folder_that_changed_under_the_question_shows_what_it_holds_now() {
    let mut run = page_with(ASKED, |script| {
        script.delete_remains = Err(RemainsFault::NotAlone);
        script.start = ProfileStart::ProfileExists { tier: None };
    });
    assert!(run.press(Control::FolderDelete));
    run.page.redraw();
    assert!(matches!(run.stage(), Stage::Unlock(_)), "{:?}", run.stage());
    let html = run.html();
    for line in [stopped::DONE, delete::DONE] {
        assert!(!html.contains(&words(Language::DEFAULT, line)), "{html}");
    }
}

/// The page after a deletion that ended with `end`.
fn ended(end: RemainsEnd) -> Run {
    let mut run = page_with(ASKED, |script| {
        script.delete_remains = Err(RemainsFault::Ended(end));
    });
    assert!(run.press(Control::FolderDelete));
    run.page.redraw();
    assert_eq!(run.stage(), folder(FolderPage::Ended(end)));
    run
}

#[test]
fn a_deletion_while_another_window_has_the_profile_says_to_close_it() {
    let end = RemainsEnd::OpenElsewhere;
    ended(end);
    assert_page(
        FolderPage::Ended(end),
        &[
            delete::PARTIAL_TITLE,
            notice::OPEN_ELSEWHERE_TITLE,
            notice::OPEN_ELSEWHERE_TEXT,
            unlock::CLOSE_APP_LABEL,
            common::TRY_AGAIN,
        ],
        &[Control::FolderReadAgain, Control::FolderClose],
        Control::FolderReadAgain,
    );
}

#[test]
fn a_deletion_with_any_other_failure_says_that_it_did_not_finish() {
    let end = RemainsEnd::NotFinished;
    ended(end);
    assert_page(
        FolderPage::Ended(end),
        &[
            delete::PARTIAL_TITLE,
            delete::PARTIAL_TEXT,
            unlock::CLOSE_APP_LABEL,
            common::TRY_AGAIN,
        ],
        &[Control::FolderReadAgain, Control::FolderClose],
        Control::FolderReadAgain,
    );
}

#[test]
fn a_deletion_that_left_something_names_it_and_only_goes_on() {
    for (left, what) in [
        (LeftBehind::KeyStoreEntry, delete::LEFT_ENTRY),
        (LeftBehind::KeyStoreNote, delete::LEFT_FILE),
        (LeftBehind::DamagedNote, delete::LEFT_DAMAGED),
    ] {
        let end = RemainsEnd::Left(left);
        let page = FolderPage::Ended(end);
        assert_page(
            page,
            &[
                delete::LEFT_TITLE,
                stopped::LEFT_GONE,
                delete::LEFT_WHAT,
                what,
                common::CONTINUE,
            ],
            &[Control::FolderContinue],
            Control::FolderContinue,
        );
        for language in LANGUAGES {
            let html = page_in(page, language, FOLDER).html();
            assert_claims_nothing_about_the_messages(&html, language);
            // Another try would only read the folder.
            assert!(
                !html.contains(&words(language, common::TRY_AGAIN)),
                "{html}"
            );
        }
        // The folder is read again, and it decides.
        let mut run = ended(end);
        assert!(run.press(Control::FolderContinue));
        run.page.redraw();
        assert_eq!(
            run.backend.calls(),
            [Call::DeleteRemains, Call::ProfileStart]
        );
    }
}

#[test]
fn no_page_of_such_a_folder_says_that_nothing_was_deleted() {
    for page in FOLDER_PAGES {
        for language in LANGUAGES {
            let html = page_in(page, language, FOLDER).html();
            assert!(!html.contains(&words(language, delete::REFUSED_TITLE)));
        }
    }
}

#[test]
fn a_key_file_this_version_cannot_use_leads_to_a_restore_elsewhere_or_the_close() {
    let page = FolderPage::UnusableKeyFile;
    assert_page(
        page,
        &[
            key_file::TITLE,
            key_file::TEXT,
            unlock::CLOSE_APP_LABEL,
            existing::RESTORE_TITLE,
        ],
        &[Control::FolderNew, Control::FolderClose],
        Control::FolderNew,
    );
    assert_leads_to_the_restore_of_another_folder(page);
}

#[test]
fn a_folder_that_cannot_be_read_offers_another_look_the_restore_and_the_close() {
    let page = FolderPage::NotRead;
    assert_page(
        page,
        &[
            welcome::FOLDER_UNUSABLE_TITLE,
            welcome::FOLDER_UNUSABLE_TEXT,
            existing::RESTORE_TITLE,
            unlock::CLOSE_APP_LABEL,
            common::TRY_AGAIN,
        ],
        &[
            Control::FolderReadAgain,
            Control::FolderNew,
            Control::FolderClose,
        ],
        Control::FolderReadAgain,
    );
    assert_leads_to_the_restore_of_another_folder(page);
    let mut run = page_with(page, |script| script.start = ProfileStart::Unclassified);
    assert!(run.press(Control::FolderReadAgain));
    run.page.redraw();
    assert_eq!(run.backend.calls(), [Call::ProfileStart]);
    assert_eq!(run.stage(), folder(page));
}

#[test]
fn a_missing_folder_shows_only_the_close() {
    assert_page(
        FolderPage::Missing,
        &[
            welcome::FOLDER_MISSING_TITLE,
            welcome::FOLDER_MISSING_TEXT,
            unlock::CLOSE_APP_LABEL,
        ],
        &[Control::FolderClose],
        Control::FolderClose,
    );
}

/// Checks that `page` leads to the signed screen of a restore in a new folder,
/// and back to itself.
#[track_caller]
fn assert_leads_to_the_restore_of_another_folder(page: FolderPage) {
    let mut run = page_in(page, Language::DEFAULT, FOLDER);
    assert!(run.press(Control::FolderNew));
    let html = run.html();
    for said in [
        restore_folder::TITLE,
        restore_folder::TEXT,
        restore_folder::THEN,
        restore_folder::KEEP,
    ] {
        assert!(html.contains(&words(Language::DEFAULT, said)), "{html}");
    }
    assert!(run.press(Control::RestoreBack));
    assert_eq!(run.stage(), folder(page));
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn a_messages_file_with_no_key_file_has_its_page_and_the_folder_on_it() {
    let page = FolderPage::DatabaseAlone;
    assert_page(
        page,
        &[
            no_key::TITLE,
            no_key::TEXT,
            no_key::PUT_BACK,
            delete::LOST_FOLDER,
            unlock::CLOSE_APP_LABEL,
            no_key::NEW_FOLDER,
        ],
        &[Control::FolderNew, Control::FolderClose],
        Control::FolderNew,
    );
    let html = page_in(page, Language::DEFAULT, FOLDER).html();
    let shown = format!("<span>{FOLDER}</span>");
    assert_eq!(html.matches(&shown).count(), 1, "{html}");
    // A name of a folder is text on the page and never a part of it.
    let html = page_in(page, Language::DEFAULT, "/home/<b>sam</b>/p").html();
    assert!(!html.contains("<b>"), "{html}");
}

#[test]
fn a_folder_that_would_be_drawn_as_another_one_is_left_out_and_the_rest_stays() {
    for odd in ["/home/sam/\u{202e}adb", "/home/sam/a  b"] {
        let html = page_in(FolderPage::DatabaseAlone, Language::DEFAULT, odd).html();
        let label = words(Language::DEFAULT, delete::LOST_FOLDER);
        assert!(!html.contains(&format!(">{label}</span>")), "{html}");
        assert!(!html.contains("code-box"), "{html}");
        for said in [no_key::TITLE, no_key::TEXT, no_key::PUT_BACK] {
            assert!(html.contains(&words(Language::DEFAULT, said)), "{html}");
        }
    }
}

#[test]
fn a_new_folder_for_any_account_has_words_of_its_own_and_the_same_line() {
    for language in LANGUAGES {
        let mut run = page_in(FolderPage::DatabaseAlone, language, FOLDER);
        assert!(run.press(Control::FolderNew));
        let html = run.html();
        let said = [
            new_folder::TITLE,
            new_folder::TEXT,
            restore_folder::LINE_LINUX,
            restore_folder::PATH,
            new_folder::THEN,
            restore_folder::DOUBLE_CLICK_LINUX,
            restore_folder::NOTHING,
            new_folder::KEEP,
        ]
        .map(|key| words(language, key));
        assert_in_order(&html, said);
        for other in [restore_folder::TITLE, restore_folder::KEEP] {
            assert!(!html.contains(&words(language, other)), "{html}");
        }
        assert_eq!(run.shown(), [Control::RestoreBack]);
        assert!(run.press(Control::RestoreBack));
        assert_eq!(run.stage(), folder(FolderPage::DatabaseAlone));
        assert_eq!(run.backend.calls(), []);
    }
}

#[test]
fn close_closes_the_window_from_every_page_that_offers_it() {
    for page in FOLDER_PAGES {
        let mut run = page_in(page, Language::DEFAULT, FOLDER);
        if run.shown().contains(&Control::FolderClose) {
            assert!(run.press(Control::FolderClose));
            assert_eq!(run.closed.get(), 1, "{page:?}");
            assert_eq!(run.backend.calls(), []);
        }
    }
}
