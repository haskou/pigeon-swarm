// SPDX-License-Identifier: AGPL-3.0-only
//! The pages of a folder that holds no account to open and takes no new one,
//! and the one way from them to a deletion.

use super::{flow, moved, refused};
use crate::model::first_run::{
    CameFrom, Deleted, Effect, Event, FirstRun, FolderEvent, FolderPage, Refusal, Restore,
    RestoreEvent, Session, Stage, Welcome, WelcomeEvent,
};
use crate::port::deletion::{LeftBehind, RemainsEnd, RemainsFault};
use crate::port::first_run::ProfileStart;

/// Every way a deletion of what was left can end short.
const ENDS: [RemainsEnd; 5] = [
    RemainsEnd::OpenElsewhere,
    RemainsEnd::Left(LeftBehind::KeyStoreEntry),
    RemainsEnd::Left(LeftBehind::KeyStoreNote),
    RemainsEnd::Left(LeftBehind::DamagedNote),
    RemainsEnd::NotFinished,
];

/// The answers of the folder that have a page, each with it.
const PAGES: [(ProfileStart, FolderPage); 5] = [
    (
        ProfileStart::KeyFileAlone,
        FolderPage::KeyFileAlone { waiting: true },
    ),
    (ProfileStart::UnusableKeyFile, FolderPage::UnusableKeyFile),
    (ProfileStart::DatabaseAlone, FolderPage::DatabaseAlone),
    (ProfileStart::Unclassified, FolderPage::NotRead),
    (ProfileStart::FolderMissing, FolderPage::Missing),
];

const fn event(event: FolderEvent) -> Event {
    Event::Welcome(WelcomeEvent::Folder(event))
}

const fn stage(page: FolderPage) -> Stage {
    Stage::Welcome(Welcome::Folder(page))
}

/// The flow after the folder answered `start` to a flow that was `waiting`.
#[track_caller]
fn looked(waiting: Welcome, start: ProfileStart) -> FirstRun {
    let mut flow = flow(Stage::Welcome(waiting));
    let answer = Event::Welcome(WelcomeEvent::StartChecked(start));
    assert_eq!(moved(&mut flow, answer), Effect::None);
    flow
}

/// The flow on the question, which stood long enough.
#[track_caller]
fn asked() -> FirstRun {
    let mut flow = looked(Welcome::Opening, ProfileStart::KeyFileAlone);
    assert_eq!(
        moved(&mut flow, event(FolderEvent::QuestionStood)),
        Effect::None
    );
    flow
}

/// The flow after the deletion answered `answer`, with the effect that follows.
#[track_caller]
fn deleted(answer: Result<(), RemainsFault>) -> (FirstRun, Effect) {
    let mut flow = asked();
    let pressed = moved(&mut flow, event(FolderEvent::DeletePressed));
    assert_eq!(pressed, Effect::DeleteRemains);
    assert_eq!(flow.stage(), &stage(FolderPage::Deleting));
    let effect = moved(&mut flow, event(FolderEvent::Deleted(answer)));
    (flow, effect)
}

/// The folder is being read again, as at the start of the app.
#[track_caller]
fn assert_reads_again(flow: &FirstRun, effect: &Effect) {
    assert_eq!(effect, &Effect::CheckStart);
    assert_eq!(flow.stage(), &Stage::Welcome(Welcome::Opening));
}

#[test]
fn each_folder_that_takes_no_account_has_its_page_at_the_launch_and_on_create() {
    for (start, page) in PAGES {
        for waiting in [Welcome::Opening, Welcome::Starting] {
            assert_eq!(looked(waiting, start).stage(), &stage(page), "{start:?}");
        }
    }
}

#[test]
fn a_start_with_a_key_file_and_no_database_asks_first() {
    let mut flow = looked(Welcome::Opening, ProfileStart::KeyFileAlone);
    // The second press of a double click deletes nothing.
    assert_eq!(
        refused(&mut flow, event(FolderEvent::DeletePressed)),
        Refusal::Busy
    );
    assert_eq!(
        moved(&mut flow, event(FolderEvent::QuestionStood)),
        Effect::None
    );
    assert_eq!(
        moved(&mut flow, event(FolderEvent::DeletePressed)),
        Effect::DeleteRemains
    );
}

#[test]
fn keep_it_deletes_nothing_also_during_the_wait_and_only_the_close_is_left() {
    for mut flow in [
        looked(Welcome::Opening, ProfileStart::KeyFileAlone),
        asked(),
    ] {
        assert_eq!(
            moved(&mut flow, event(FolderEvent::KeepPressed)),
            Effect::None
        );
        assert_eq!(flow.stage(), &stage(FolderPage::KeyFileKept));
        for press in [
            FolderEvent::DeletePressed,
            FolderEvent::KeepPressed,
            FolderEvent::QuestionStood,
            FolderEvent::ReadAgainPressed,
            FolderEvent::NewFolderPressed,
        ] {
            assert_eq!(refused(&mut flow, event(press)), Refusal::Unexpected);
        }
        assert_eq!(
            moved(&mut flow, event(FolderEvent::ClosePressed)),
            Effect::CloseApp
        );
    }
}

#[test]
fn nothing_is_taken_while_the_deletion_runs() {
    let mut flow = asked();
    moved(&mut flow, event(FolderEvent::DeletePressed));
    for press in [
        FolderEvent::DeletePressed,
        FolderEvent::KeepPressed,
        FolderEvent::QuestionStood,
        FolderEvent::ReadAgainPressed,
        FolderEvent::NewFolderPressed,
        FolderEvent::ClosePressed,
    ] {
        assert_eq!(refused(&mut flow, event(press)), Refusal::Busy);
    }
}

#[test]
fn after_all_is_gone_the_folder_is_read_and_the_first_screen_says_so() {
    let (mut flow, effect) = deleted(Ok(()));
    assert_reads_again(&flow, &effect);
    let fresh = Event::Welcome(WelcomeEvent::StartChecked(ProfileStart::Fresh));
    assert_eq!(moved(&mut flow, fresh), Effect::None);
    // The same screen as after a deletion on the open account, with a line of
    // its own: nobody knows where the messages are.
    let first_half = FirstRun::after_deletion();
    assert_eq!(flow.stage(), first_half.stage());
    assert_eq!(first_half.session().deleted(), Some(Deleted::Account));
    assert_eq!(flow.session().deleted(), Some(Deleted::Remains));
}

#[test]
fn a_folder_that_changed_under_the_question_is_read_again_and_nothing_is_claimed() {
    let (flow, effect) = deleted(Err(RemainsFault::NotAlone));
    assert_reads_again(&flow, &effect);
    assert_eq!(flow.session().deleted(), None);
}

#[test]
fn each_end_of_the_deletion_has_its_page_and_its_ways() {
    for end in ENDS {
        let (at_the_end, effect) = deleted(Err(RemainsFault::Ended(end)));
        assert_eq!(effect, Effect::None);
        assert_eq!(at_the_end.stage(), &stage(FolderPage::Ended(end)));
        // The folder is read again, and what it holds says what can be done.
        let mut again = at_the_end.clone();
        let effect = moved(&mut again, event(FolderEvent::ReadAgainPressed));
        assert_reads_again(&again, &effect);
        assert_eq!(again.session().deleted(), None);
        let mut close = at_the_end.clone();
        let press = event(FolderEvent::ClosePressed);
        match end {
            // The files are gone: the app goes on, and has no reason to close.
            RemainsEnd::Left(_) => assert_eq!(refused(&mut close, press), Refusal::Unexpected),
            RemainsEnd::OpenElsewhere | RemainsEnd::NotFinished => {
                assert_eq!(moved(&mut close, press), Effect::CloseApp);
            }
        }
        for press in [
            FolderEvent::DeletePressed,
            FolderEvent::KeepPressed,
            FolderEvent::NewFolderPressed,
        ] {
            assert_eq!(
                refused(&mut at_the_end.clone(), event(press)),
                Refusal::Unexpected
            );
        }
    }
}

/// Checks that no press on `page` leads to a deletion.
#[track_caller]
fn assert_offers_no_deletion(page: FolderPage) {
    for press in [
        FolderEvent::QuestionStood,
        FolderEvent::KeepPressed,
        FolderEvent::DeletePressed,
        FolderEvent::Deleted(Ok(())),
    ] {
        let mut flow = flow(stage(page));
        assert_eq!(refused(&mut flow, event(press)), Refusal::Unexpected);
    }
}

/// Checks that `page` closes the app, and leads to the screen of a new folder
/// and back.
#[track_caller]
fn assert_leads_to_a_new_folder_and_closes(page: FolderPage) {
    let mut leaving = flow(stage(page));
    assert_eq!(
        moved(&mut leaving, event(FolderEvent::NewFolderPressed)),
        Effect::None
    );
    let from = CameFrom::Folder(page);
    assert_eq!(
        leaving.stage(),
        &Stage::Restore(Restore::NewFolder { from })
    );
    let back = Event::Restore(RestoreEvent::BackPressed);
    assert_eq!(moved(&mut leaving, back), Effect::None);
    assert_eq!(leaving.stage(), &stage(page));
    assert_eq!(leaving.session(), &Session::new());
    let press = event(FolderEvent::ClosePressed);
    assert_eq!(moved(&mut leaving, press), Effect::CloseApp);
}

#[test]
fn a_folder_that_cannot_be_read_offers_no_deletion() {
    assert_offers_no_deletion(FolderPage::NotRead);
    assert_leads_to_a_new_folder_and_closes(FolderPage::NotRead);
    let mut flow = flow(stage(FolderPage::NotRead));
    let effect = moved(&mut flow, event(FolderEvent::ReadAgainPressed));
    assert_reads_again(&flow, &effect);
}

#[test]
fn a_key_file_that_cannot_be_used_and_a_database_alone_offer_neither_a_deletion_nor_another_try() {
    for page in [FolderPage::UnusableKeyFile, FolderPage::DatabaseAlone] {
        assert_offers_no_deletion(page);
        assert_leads_to_a_new_folder_and_closes(page);
        let mut flow = flow(stage(page));
        let again = event(FolderEvent::ReadAgainPressed);
        assert_eq!(refused(&mut flow, again), Refusal::Unexpected);
    }
}

#[test]
fn a_missing_folder_offers_only_the_close() {
    assert_offers_no_deletion(FolderPage::Missing);
    for press in [FolderEvent::ReadAgainPressed, FolderEvent::NewFolderPressed] {
        let mut flow = flow(stage(FolderPage::Missing));
        assert_eq!(refused(&mut flow, event(press)), Refusal::Unexpected);
    }
    let mut flow = flow(stage(FolderPage::Missing));
    let press = event(FolderEvent::ClosePressed);
    assert_eq!(moved(&mut flow, press), Effect::CloseApp);
}
