// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the comparison and the clear on a board in memory, and of the
//! signature of the one function. Two tests use the real pasteboard of the
//! system. Another program (`pbcopy`, or `xclip` for each selection) puts the
//! text there before each of them, so they run only when asked for. It must serve
//! the text more than once (no `xclip -loops`); the proof is what it reads after
//! the test. A failure prints nothing that the pasteboard held.

use std::cell::Cell;

use super::access::{self, PasteboardAccess};
use super::selections::{Outcome, SELECTIONS, clear_where_allowed, clear_where_held, read_text};
use super::*;

/// A planted text, never a real secret.
const PLANTED: &str = "PLANTEDX7Q";

/// A pasteboard with one entry per selection: `None` cannot be read.
#[derive(Default)]
struct Board {
    held: Vec<Option<String>>,
    refuses_clear: bool,
    clears: u32,
}

impl Board {
    fn read(&mut self, selection: usize) -> Result<String, arboard::Error> {
        self.held[selection]
            .clone()
            .ok_or(arboard::Error::ContentNotAvailable)
    }

    fn clear(&mut self, selection: usize) -> Result<(), arboard::Error> {
        self.clears += 1;
        if self.refuses_clear {
            return Err(arboard::Error::ClipboardOccupied);
        }
        self.held[selection] = None;
        Ok(())
    }
}

/// Runs the function on `board` and gives back the outcome of each selection.
fn run(board: &mut Board, pasted: &str) -> Vec<Outcome> {
    let selections: Vec<usize> = (0..board.held.len()).collect();
    clear_where_held(
        pasted,
        &selections,
        || Ok(board),
        |board, selection| board.read(selection),
        |board, selection| board.clear(selection),
    )
    .expect("a board in memory always connects")
}

/// Runs the function on a pasteboard with one selection that holds `held`, and
/// gives back the outcome and what is left.
fn run_on(held: &str, pasted: &str) -> (Vec<Outcome>, Option<String>) {
    let mut board = Board {
        held: vec![Some(held.to_owned())],
        ..Board::default()
    };
    let outcomes = run(&mut board, pasted);
    (outcomes, board.held.remove(0))
}

#[test]
fn the_clipboard_is_cleared_when_it_still_holds_the_pasted_text() {
    assert_eq!(run_on(PLANTED, PLANTED), (vec![Outcome::Cleared], None));
}

#[test]
fn another_text_is_never_cleared() {
    let other = "a text of the user";

    assert_eq!(
        run_on(other, PLANTED),
        (vec![Outcome::AnotherText], Some(other.to_owned()))
    );
}

#[test]
fn a_text_that_only_contains_the_pasted_text_is_never_cleared() {
    for longer in ["PLANTEDX7Q and more", "more PLANTEDX7Q", "PLANTEDX7"] {
        assert_eq!(
            run_on(longer, PLANTED),
            (vec![Outcome::AnotherText], Some(longer.to_owned()))
        );
    }
}

#[test]
fn line_breaks_and_spaces_do_not_hide_the_pasted_text() {
    for (held, pasted) in [
        ("abcd efgh\r\nijkl\n", "abcd efgh ijkl"),
        ("abcdefghijkl", "\tabcd efgh\u{a0}ijkl "),
    ] {
        assert_eq!(run_on(held, pasted), (vec![Outcome::Cleared], None));
    }
}

#[test]
fn a_difference_in_case_is_another_text() {
    let lower = "plantedx7q";

    assert_eq!(
        run_on(lower, PLANTED),
        (vec![Outcome::AnotherText], Some(lower.to_owned()))
    );
}

#[test]
fn a_blank_pasted_text_opens_no_connection() {
    for blank in ["", " \r\n\t\u{a0}"] {
        let mut opened = 0;

        let outcomes = clear_where_held(
            blank,
            &[0],
            || {
                opened += 1;
                Ok(Board {
                    held: vec![Some(String::new())],
                    ..Board::default()
                })
            },
            Board::read,
            Board::clear,
        );

        assert_eq!((outcomes.unwrap(), opened), (Vec::new(), 0));
    }
}

#[test]
fn a_failed_connection_is_an_error_and_not_an_empty_answer() {
    let unreachable = clear_where_held(
        PLANTED,
        &[0],
        || Err::<Board, _>(arboard::Error::ClipboardNotSupported),
        Board::read,
        Board::clear,
    );

    assert!(matches!(
        unreachable,
        Err(arboard::Error::ClipboardNotSupported)
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn without_a_display_the_clear_reports_that_there_is_no_connection() {
    if std::env::var_os("DISPLAY").is_some() {
        return;
    }

    assert!(selections::clear_on_the_system(PLANTED).is_err());
}

#[test]
fn an_unreadable_clipboard_is_left_alone() {
    let mut without_text = Board {
        held: vec![None],
        ..Board::default()
    };
    assert_eq!(run(&mut without_text, PLANTED), [Outcome::Unreadable]);
    assert_eq!(without_text.clears, 0);
}

#[test]
fn a_failed_read_of_one_selection_does_not_stop_the_other() {
    let mut board = Board {
        held: vec![None, Some(PLANTED.to_owned())],
        ..Board::default()
    };

    let outcomes = run(&mut board, PLANTED);

    assert_eq!(outcomes, [Outcome::Unreadable, Outcome::Cleared]);
    assert_eq!(board.held, [None, None]);
}

#[test]
fn each_selection_has_its_own_comparison() {
    let other = Some("a text of the user".to_owned());
    let mut board = Board {
        held: vec![Some(PLANTED.to_owned()), other.clone()],
        ..Board::default()
    };

    let outcomes = run(&mut board, PLANTED);

    assert_eq!(outcomes, [Outcome::Cleared, Outcome::AnotherText]);
    assert_eq!(board.held, [None, other]);
}

#[test]
fn a_failed_clear_does_not_stop_the_other_selection() {
    let mut board = Board {
        held: vec![Some(PLANTED.to_owned()), None],
        refuses_clear: true,
        ..Board::default()
    };

    let outcomes = run(&mut board, PLANTED);

    assert_eq!(outcomes, [Outcome::NotCleared, Outcome::Unreadable]);
}

#[test]
fn the_function_takes_a_wiping_text_and_gives_nothing_back() {
    let _: fn(&Zeroizing<String>) = clear_if_still_held;
}

/// How often one or more calls asked, opened a handle, read and cleared.
#[derive(Debug, Default, PartialEq, Eq)]
struct Calls {
    asked: u32,
    opened: u32,
    read: u32,
    cleared: u32,
}

/// Clears a pasteboard that holds the pasted text, once for each of `answers`,
/// and gives back the counts and the outcomes of each call.
fn clear_with(answers: &[PasteboardAccess]) -> (Calls, Vec<Vec<Outcome>>) {
    let count = |counter: &Cell<u32>| counter.set(counter.get() + 1);
    let [asked, opened, read, cleared] = [const { Cell::new(0) }; 4];
    let outcomes = answers
        .iter()
        .map(|&answer| {
            clear_where_allowed(
                || {
                    assert_eq!(opened.get(), read.get(), "asked before the handle");
                    count(&asked);
                    answer
                },
                PLANTED,
                &[()],
                || {
                    count(&opened);
                    Ok(())
                },
                |(), ()| {
                    count(&read);
                    Ok(PLANTED.to_owned())
                },
                |(), ()| {
                    count(&cleared);
                    Ok(())
                },
            )
            .expect("a handle in memory always opens")
        })
        .collect();
    let calls = Calls {
        asked: asked.get(),
        opened: opened.get(),
        read: read.get(),
        cleared: cleared.get(),
    };
    (calls, outcomes)
}

/// Checks that `answer` leads to one question and to nothing else.
fn assert_leaves_the_pasteboard_alone(answer: PasteboardAccess) {
    let only_asked = Calls {
        asked: 1,
        ..Calls::default()
    };
    assert_eq!(clear_with(&[answer]), (only_asked, vec![Vec::new()]));
}

#[test]
fn always_allow_reads_and_clears_once() {
    let each_once = Calls {
        asked: 1,
        opened: 1,
        read: 1,
        cleared: 1,
    };
    assert_eq!(
        clear_with(&[PasteboardAccess::AlwaysAllow]),
        (each_once, vec![vec![Outcome::Cleared]])
    );
}

#[test]
fn default_opens_reads_and_clears_nothing() {
    assert_leaves_the_pasteboard_alone(PasteboardAccess::Default);
}

#[test]
fn ask_opens_reads_and_clears_nothing() {
    assert_leaves_the_pasteboard_alone(PasteboardAccess::Ask);
}

#[test]
fn always_deny_opens_reads_and_clears_nothing() {
    assert_leaves_the_pasteboard_alone(PasteboardAccess::AlwaysDeny);
}

#[test]
fn an_unknown_answer_opens_reads_and_clears_nothing() {
    assert_leaves_the_pasteboard_alone(PasteboardAccess::Unknown);
}

#[test]
fn a_missing_setting_opens_reads_and_clears_nothing() {
    assert_leaves_the_pasteboard_alone(PasteboardAccess::Missing);
}

#[test]
fn each_call_asks_again_and_no_answer_is_remembered() {
    let (calls, outcomes) = clear_with(&[
        PasteboardAccess::AlwaysAllow,
        PasteboardAccess::Ask,
        PasteboardAccess::AlwaysAllow,
    ]);

    assert_eq!(
        calls,
        Calls {
            asked: 3,
            opened: 2,
            read: 2,
            cleared: 2,
        }
    );
    assert_eq!(
        outcomes,
        [vec![Outcome::Cleared], vec![], vec![Outcome::Cleared]]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_has_no_question_and_always_allows_the_read() {
    assert_eq!(access::of_the_system(), PasteboardAccess::AlwaysAllow);
}

/// Asks the system, prints the answer and stops the test unless a read is always
/// allowed, so the test itself never causes a question. Before it stops, it makes
/// the call, which must leave the planted text where it is.
fn require_always_allowed() {
    let answer = access::of_the_system();
    println!("pasteboard access before the call: {answer:?}");
    if answer != PasteboardAccess::AlwaysAllow {
        clear_if_still_held(&Zeroizing::new(PLANTED.to_owned()));
        panic!(
            "the answer is {answer:?}: nothing is cleared on this system, the planted text must \
             still be there, and the answer goes on the page of the checks"
        );
    }
}

/// Whether each selection of the real pasteboard passes `check`, which gets its
/// text, or `None` for no text. It opens and drops a handle of its own.
fn each_selection(check: impl Fn(Option<&str>) -> bool) -> bool {
    let Ok(mut clipboard) = arboard::Clipboard::new() else {
        return false;
    };
    SELECTIONS
        .iter()
        .all(|&selection| check(read_text(&mut clipboard, selection).ok().as_deref()))
}

#[test]
#[ignore = "needs PLANTEDX7Q on the real pasteboard, put there by another program"]
fn the_real_clipboard_loses_the_planted_text() {
    require_always_allowed();
    assert!(
        each_selection(|held| held == Some(PLANTED)),
        "the text is not planted"
    );

    clear_if_still_held(&Zeroizing::new(PLANTED.to_owned()));

    assert!(
        each_selection(|held| held.is_none()),
        "the pasteboard still holds a text"
    );
    println!(
        "pasteboard access after the call: {:?}",
        access::of_the_system()
    );
}

#[test]
#[ignore = "needs 'PLANTEDX7Q of the user' on the real pasteboard, put there by another program"]
fn the_real_clipboard_keeps_another_text() {
    let other = "PLANTEDX7Q of the user";
    require_always_allowed();
    assert!(
        each_selection(|held| held == Some(other)),
        "the text is not planted"
    );

    clear_if_still_held(&Zeroizing::new(PLANTED.to_owned()));

    assert!(
        each_selection(|held| held == Some(other)),
        "the text of the user is gone"
    );
    println!(
        "pasteboard access after the call: {:?}",
        access::of_the_system()
    );
}

#[test]
fn the_clear_is_tried_on_linux_and_macos_only() {
    let expected = if cfg!(any(target_os = "linux", target_os = "macos")) {
        PastedClear::Tried
    } else {
        PastedClear::NotTried
    };
    assert_eq!(PastedClear::CURRENT, expected);
}
