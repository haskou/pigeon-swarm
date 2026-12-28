// SPDX-License-Identifier: AGPL-3.0-only
//! The saved nodes in the whole app: the root has them checked at the first
//! unlock screen, once, and no later unlock screen has the panel.

use std::rc::Rc;

use dioxus::prelude::*;

use super::{UNLOCK_NODE, full_session, ready, removed_device};
use crate::app::{AppBody, Root};
use crate::model::first_run::unlock::Why;
use crate::model::first_run::{FirstRun, ReadyPhase, Session, Stage, Unlock, UnlockState};
use crate::port::chat::ChatBackend;
use crate::port::doubles::chat::ChatDouble;
use crate::port::doubles::{Script, ScriptedBackend, held, node_address};
use crate::port::first_run::{
    FirstRunBackend, Leftover, MemorySize, ProfileStart, PublishFailure, SendAgainFault,
    SessionFault, Tier, Unfinished, UnlockAnswer, UnlockFault,
};
use crate::port::first_run::{OpenAppFault, OpenStop};
use crate::port::notices::Unread;
use crate::port::saved_nodes::doubles::HeldNodes;
use crate::port::saved_nodes::{NodeAnswer, SavedNodes};
use crate::screens::first_run::BackendHandle;
use crate::screens::first_run::node_list::{SavedNodesHandle, use_node_list};
use crate::screens::shell::{ChatHandle, OffsetHandle};
use crate::test_probes::Page;
use crate::text::first_run::start_line::StartLine;

const FIRST: &str = "mynode.example.org:2049";
const SECOND: &str = "node-b.example.net:2049";

/// The panel in the markup.
const PANEL: &str = "class=\"signin-nodes\"";

/// A folder that answers `start`, in which everything else works.
fn folder(start: ProfileStart) -> Script {
    Script {
        start,
        ..Script::all_good()
    }
}

/// Gives the page the ports of the app over `script`, `nodes` among them.
fn provide_ports(script: &Script, nodes: &Rc<HeldNodes>) {
    use_context_provider(|| {
        let backend: Rc<dyn FirstRunBackend> = Rc::new(ScriptedBackend::new(script.clone()));
        BackendHandle(backend)
    });
    use_context_provider(|| StartLine::of_system("linux"));
    use_context_provider(|| {
        let port: Rc<dyn ChatBackend> = Rc::new(ChatDouble::opened());
        ChatHandle(port)
    });
    use_context_provider(OffsetHandle::utc);
    use_context_provider(|| {
        let port: Rc<dyn SavedNodes> = nodes.clone();
        SavedNodesHandle(port)
    });
}

/// The app at its launch over a folder that answers `start`.
fn launched(start: ProfileStart) -> (Page, Rc<HeldNodes>) {
    launched_over(folder(start))
}

/// The app at its launch over `script`.
fn launched_over(script: Script) -> (Page, Rc<HeldNodes>) {
    let nodes = Rc::new(HeldNodes::at(&[FIRST, SECOND]));
    let mut page = Page::open({
        let nodes = Rc::clone(&nodes);
        move || {
            provide_ports(&script, &nodes);
            rsx! {
                Root {}
            }
        }
    });
    page.redraw();
    page.redraw();
    (page, nodes)
}

/// The unlock screen of the app in `state`.
fn unlock_screen(state: UnlockState) -> String {
    let nodes = Rc::new(HeldNodes::at(&[FIRST]));
    let mut page = Page::open(move || {
        provide_ports(&folder(ProfileStart::ProfileExists { tier: None }), &nodes);
        use_node_list(false);
        let model = use_signal(|| {
            let unlock = Unlock {
                tier: None,
                state,
                revealed: false,
            };
            FirstRun::at(Stage::Unlock(unlock), Session::new())
        });
        rsx! {
            AppBody { model }
        }
    });
    page.redraw();
    page.html()
}

#[test]
fn the_first_unlock_screen_has_every_saved_node_checked_and_shows_them_under_the_card() {
    let (page, nodes) = launched(ProfileStart::ProfileExists { tier: None });

    assert_eq!(nodes.asked(), [0, 1]);
    let html = page.html();
    let (card, panel) = (html.find("id=\"unlock-submit\""), html.find(PANEL));
    assert!(card.is_some() && card < panel, "{html}");
}

#[test]
fn a_folder_with_no_account_asks_no_node() {
    let (page, nodes) = launched(ProfileStart::Fresh);

    assert_eq!(nodes.asked(), [0_usize; 0]);
    assert!(!page.html().contains(PANEL));
}

#[test]
fn the_first_unlock_ends_the_panel_and_no_lock_or_late_answer_brings_it_back() {
    let (mut page, nodes) = launched(ProfileStart::ProfileExists { tier: None });
    assert!(page.html().contains(PANEL));
    nodes.answer(1, NodeAnswer::WrongId);

    for (form, fields) in [
        ("unlock-submit", &[("password", "planted-password")][..]),
        ("node-connect", &[("node-address", UNLOCK_NODE)]),
        ("node-use", &[]),
    ] {
        assert!(page.submit(form, fields), "{form}");
        page.redraw();
        assert!(!page.html().contains(PANEL), "{form}");
    }
    assert!(page.html().contains("id=\"shell\""));
    nodes.answer(0, NodeAnswer::Up);
    page.redraw();
    assert!(page.submit("shell-lock", &[]));
    page.redraw();
    page.redraw();

    let html = page.html();
    assert!(html.contains("id=\"unlock-submit\""), "{html}");
    assert!(!html.contains(PANEL), "{html}");
    assert_eq!(nodes.asked(), [0, 1]);
}

/// Back from the node step closes the account again: the gate that follows is
/// not the first one of the run.
#[test]
fn the_gate_after_an_unlock_that_was_taken_back_has_no_panel() {
    let (mut page, nodes) = launched(ProfileStart::ProfileExists { tier: None });
    assert!(page.submit("unlock-submit", &[("password", "planted-password")]));
    page.redraw();
    assert!(page.submit("node-back", &[]));
    page.redraw();
    page.redraw();

    let html = page.html();
    assert!(html.contains("id=\"unlock-submit\""), "{html}");
    assert!(!html.contains(PANEL), "{html}");
    assert_eq!(nodes.asked(), [0, 1]);
}

/// The page of a removed device has no panel, and the gate after its lock is
/// not the first one of the run.
#[test]
fn the_account_of_a_removed_device_ends_the_panel_too() {
    let (mut page, nodes) = launched_over(Script {
        unlock: Ok(removed_device(Ok(Vec::new()))),
        ..folder(ProfileStart::ProfileExists { tier: None })
    });
    assert!(page.html().contains(PANEL));
    assert!(page.submit("unlock-submit", &[("password", "planted-password")]));
    page.redraw();
    let html = page.html();
    assert!(html.contains("id=\"removed\""), "{html}");
    assert!(!html.contains(PANEL), "{html}");

    assert!(page.submit("removed-lock", &[]));
    page.redraw();
    page.redraw();

    let html = page.html();
    assert!(html.contains("id=\"unlock-submit\""), "{html}");
    assert!(!html.contains(PANEL), "{html}");
    assert_eq!(nodes.asked(), [0, 1]);
}

/// An account of which something cannot be read is open too: the gate after its
/// lock is not the first one of the run.
#[test]
fn an_account_with_something_unread_ends_the_panel_too() {
    for unread in [Unread::State, Unread::Notices] {
        let (mut page, nodes) = launched_over(Script {
            unlock: Ok(UnlockAnswer::NotRead(held(), unread)),
            ..folder(ProfileStart::ProfileExists { tier: None })
        });
        assert!(page.submit("unlock-submit", &[("password", "planted-password")]));
        page.redraw();
        assert!(page.submit("unlock-lock", &[]));
        page.redraw();
        page.redraw();

        let html = page.html();
        assert!(html.contains("id=\"unlock-submit\""), "{html}");
        assert!(!html.contains(PANEL), "{html}");
        assert_eq!(nodes.asked(), [0, 1]);
    }
}

/// One press of a walk: the form and its fields.
type Press = (&'static str, &'static [(&'static str, &'static str)]);

const PASSWORD: Press = ("unlock-submit", &[("password", "planted-password")]);
const TYPE_NODE: Press = ("node-connect", &[("node-address", UNLOCK_NODE)]);
const USE_NODE: Press = ("node-use", &[]);

/// The app at its launch over `script`, after `presses`.
fn walked(script: Script, presses: &[Press]) -> (Page, Rc<HeldNodes>) {
    let (mut page, nodes) = launched_over(script);
    for (form, fields) in presses {
        assert!(page.submit(form, fields), "{form}");
        page.redraw();
        page.redraw();
    }
    (page, nodes)
}

/// The folder with an account whose password opens to `answer`.
fn unlocks_to(answer: UnlockAnswer) -> Script {
    Script {
        unlock: Ok(answer),
        ..folder(ProfileStart::ProfileExists { tier: None })
    }
}

/// An account that is not finished, as an unlock finds it.
const fn not_finished(found: Unfinished) -> UnlockAnswer {
    UnlockAnswer::Unfinished {
        found,
        tier: Tier::PasswordOnly,
    }
}

/// The folder with an account whose records no node confirmed.
fn not_confirmed() -> Script {
    unlocks_to(not_finished(Unfinished::NotConfirmed {
        node: node_address(UNLOCK_NODE),
    }))
}

/// The folder of an account that is gone at the unlock, so it takes a new one
/// at the next look. At every later look it holds an account again.
fn account_gone_for_a_while() -> Script {
    let account = ProfileStart::ProfileExists { tier: None };
    Script {
        first_starts: [account, ProfileStart::Fresh].into(),
        unlock: Err(UnlockFault::IncompleteCreation),
        ..folder(account)
    }
}

/// The gate of each walk is not the first one of the run: the password was
/// accepted before it, or a node was saved. `said` is on that gate.
#[test]
fn no_later_gate_has_the_panel_and_no_node_is_asked_again() {
    let form = "id=\"unlock-submit\"";
    let send_again = [PASSWORD, ("finishing-send-again", &[])];
    let walks: [(&str, Script, &[Press], &str); 5] = [
        (
            "the backend closed the account before it was sent again",
            Script {
                send_again: Err(SendAgainFault::Closed),
                ..not_confirmed()
            },
            &send_again,
            form,
        ),
        (
            "the account was sent again and did not open",
            Script {
                open: Err(SessionFault::Unclassified),
                ..not_confirmed()
            },
            &send_again,
            "The node confirmed your account",
        ),
        (
            "a removal left the account",
            Script {
                remove_unfinished: Err(Leftover::Account),
                ..unlocks_to(not_finished(Unfinished::NeverSigned))
            },
            &[
                PASSWORD,
                ("finishing-new-account", &[]),
                ("finishing-remove", &[]),
                ("finishing-continue", &[]),
            ],
            form,
        ),
        (
            "back from the node of a restore that had stopped",
            unlocks_to(UnlockAnswer::RestoreStopped { listed: None }),
            &[PASSWORD, ("restore-finish", &[]), ("node-back", &[])],
            form,
        ),
        (
            "a node was saved for a new account that was not made",
            account_gone_for_a_while(),
            &[
                PASSWORD,
                ("welcome-create", &[]),
                TYPE_NODE,
                USE_NODE,
                ("protect-back", &[]),
                ("node-back", &[]),
                ("welcome-create", &[]),
            ],
            form,
        ),
    ];
    let mut with_the_panel = Vec::new();
    for (way, script, presses, said) in walks {
        let (page, nodes) = walked(script, presses);

        let html = page.html();
        assert!(html.contains(form) && html.contains(said), "{way}: {html}");
        assert_eq!(nodes.asked(), [0, 1], "{way}");
        if html.contains(PANEL) {
            with_the_panel.push(way);
        }
    }
    assert_eq!(with_the_panel, Vec::<&str>::new());
}

/// The control of the last walk above: with no node saved the settings file is
/// the one of the start, and the list still tells the truth.
#[test]
fn a_new_account_given_up_before_its_node_was_saved_leaves_the_panel() {
    let (page, nodes) = walked(
        account_gone_for_a_while(),
        &[
            PASSWORD,
            ("welcome-create", &[]),
            ("node-back", &[]),
            ("welcome-create", &[]),
        ],
    );

    assert!(page.html().contains(PANEL), "{}", page.html());
    assert_eq!(nodes.asked(), [0, 1]);
}

/// The first gate of this run comes after an account was made: the nodes of the
/// file of the start are not asked then either.
#[test]
fn a_publication_that_ends_at_the_gate_shows_no_panel_and_asks_no_node() {
    let (page, nodes) = walked(
        Script {
            publish: Err(PublishFailure::UNKNOWN),
            ..folder(ProfileStart::Fresh)
        },
        &[
            ("welcome-create", &[]),
            TYPE_NODE,
            USE_NODE,
            (
                "protect-continue",
                &[
                    ("password", "planted-password-of-a-setup"),
                    ("password-repeat", "planted-password-of-a-setup"),
                ],
            ),
            ("seed-show", &[]),
            ("seed-continue", &[("written-down", "yes")]),
            ("check-submit", &[("group-answer", "gggg")]),
        ],
    );

    let html = page.html();
    assert!(html.contains("id=\"unlock-submit\""), "{html}");
    assert!(!html.contains(PANEL), "{html}");
    assert_eq!(nodes.asked(), [0_usize; 0]);
}

/// No account opened: Back from the page about a new folder shows the first
/// gate again, with the answers that came.
#[test]
fn the_page_about_a_new_folder_has_no_panel_and_back_asks_no_node_again() {
    let (mut page, nodes) = launched(ProfileStart::ProfileExists { tier: None });

    assert!(page.submit("unlock-restore", &[]));
    page.redraw();
    let html = page.html();
    assert!(html.contains("id=\"restore-back\""), "{html}");
    assert!(!html.contains(PANEL), "{html}");

    assert!(page.submit("restore-back", &[]));
    page.redraw();
    assert!(page.html().contains(PANEL));
    assert_eq!(nodes.asked(), [0, 1]);
}

#[test]
fn a_first_run_that_ends_in_a_lock_shows_no_panel_and_asks_no_node() {
    let nodes = Rc::new(HeldNodes::at(&[FIRST, SECOND]));
    let mut page = Page::open({
        let nodes = Rc::clone(&nodes);
        move || {
            provide_ports(&folder(ProfileStart::ProfileExists { tier: None }), &nodes);
            let model = use_signal(|| FirstRun::at(ready(ReadyPhase::Opened), full_session()));
            let ended = model.read().ends_the_saved_nodes();
            use_node_list(ended);
            rsx! {
                AppBody { model }
            }
        }
    });
    page.redraw();
    assert!(page.submit("shell-lock", &[]));
    page.redraw();
    page.redraw();

    let html = page.html();
    assert!(html.contains("id=\"unlock-submit\""), "{html}");
    assert!(!html.contains(PANEL), "{html}");
    assert_eq!(nodes.asked(), [0_usize; 0]);
}

/// The states alone, in a run whose list has not ended. A run gets to the form
/// after a send only with an account that was made, so the list is over there.
#[test]
fn the_panel_is_there_while_the_password_can_still_open_the_account() {
    let (needed, available) = (MemorySize::bytes(2), MemorySize::bytes(1));
    for state in [
        UnlockState::Form { problem: None },
        UnlockState::FormAfterSend,
        UnlockState::FormTryAnyway { needed, available },
        UnlockState::Unlocking,
        UnlockState::UnlockingAnyway,
        UnlockState::Improving,
        UnlockState::ImprovingAnyway,
        UnlockState::MemoryShort { needed, available },
        UnlockState::AllocFailed,
        UnlockState::KeyStoreTemporary,
        UnlockState::OpenElsewhere,
        UnlockState::NotOpened(Why::Stopped(OpenStop::Files)),
        UnlockState::NotOpened(Why::Stopped(OpenStop::RecordMissing)),
        UnlockState::NotOpened(Why::Stopped(OpenStop::SelfTest)),
        UnlockState::NotOpened(Why::Stopped(OpenStop::NodeAddress)),
        UnlockState::NotOpened(Why::Stopped(OpenStop::Session)),
        UnlockState::NotOpened(Why::Busy),
        UnlockState::NotOpened(Why::NotKnown),
    ] {
        assert!(unlock_screen(state).contains(PANEL), "{state:?}");
    }
    for state in [
        UnlockState::AnotherKeyStore {
            old_store_gone: false,
        },
        UnlockState::AnotherKeyStore {
            old_store_gone: true,
        },
        UnlockState::AskingOldStoreGone,
        UnlockState::KeyStoreAdapterFault,
        UnlockState::KeyOfAnotherBuild,
        UnlockState::KeyLost,
        UnlockState::Damaged,
        UnlockState::TargetRefused,
        UnlockState::Opening,
        UnlockState::HandOverFailed(OpenAppFault::NotOpen),
        UnlockState::HandOverFailed(OpenAppFault::Unclassified),
        UnlockState::NotRead(Unread::State),
        UnlockState::NotRead(Unread::Notices),
        UnlockState::ReadingAgain(Unread::State),
        UnlockState::ReadingAgain(Unread::Notices),
        UnlockState::OpeningToRead,
        UnlockState::OpenedToRead,
    ] {
        assert!(!unlock_screen(state).contains(PANEL), "{state:?}");
    }
}
