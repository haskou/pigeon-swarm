// SPDX-License-Identifier: AGPL-3.0-only
//! The screen that says how to restore in a new folder: its words in both
//! languages on both systems, the ways to it and the one way back.

use super::{Run, finishing_a_restore, restore_faults, say};
use crate::args::parse;
use crate::model::first_run::restore::attempt::may_never_end;
use crate::model::first_run::{CameFrom, Existing, Restore, Session, Stage, Unlock, UnlockState};
use crate::port::doubles::{Call, Script};
use crate::port::first_run::{LeftBehind, ProfileStart, RestoreFault, Tier};
use crate::screens::first_run::handlers::Control;
use crate::screens::first_run::restore::new_folder::StartLine;
use crate::test_probes::{catalogue, escaped};
use crate::text::first_run::restore_folder as key;
use crate::text::{Key, Language, NoArgs, Texts};

/// The systems with a line of their own, with that line and what a start
/// without it opens.
const SYSTEMS: [(&str, Key<NoArgs>, Key<NoArgs>); 2] = [
    ("linux", key::LINE_LINUX, key::DOUBLE_CLICK_LINUX),
    ("macos", key::LINE_MACOS, key::DOUBLE_CLICK_MACOS),
];
const LANGUAGES: [Language; 2] = [Language::DEFAULT, Language::SPANISH];

/// The words of `key` in `language`.
fn words(language: Language, key: Key<NoArgs>) -> String {
    Texts::new(catalogue().0, language).plain(key).to_string()
}

/// The screen on the system `os` in `language`.
fn shown_on(os: &str, language: Language) -> Run {
    Run::on_system(
        Stage::Restore(Restore::NewFolder {
            from: CameFrom::ExistingAccount,
        }),
        Session::new(),
        Script::all_good(),
        (catalogue().0, language),
        StartLine::of_system(os),
    )
}

#[test]
fn the_screen_says_the_way_of_its_own_system_and_has_one_way_back() {
    for language in LANGUAGES {
        for (index, (os, line, without)) in SYSTEMS.into_iter().enumerate() {
            let run = shown_on(os, language);
            let html = run.html();
            for said in [
                key::TITLE,
                key::TEXT,
                line,
                key::PATH,
                key::THEN,
                without,
                key::NOTHING,
                key::KEEP,
            ] {
                let said = escaped(&words(language, said));
                assert!(html.contains(&said), "{said} not in {html}");
            }
            let (_, other, _) = SYSTEMS[1 - index];
            assert!(!html.contains(&escaped(&words(language, other))), "{html}");
            // No seed, no node and no password are asked for.
            assert!(!html.contains("<input"), "{html}");
            assert_eq!(run.shown(), [Control::RestoreBack]);
            // "Back" has the focus: the title does not ask for it too.
            assert_eq!(html.matches("autofocus").count(), 1, "{html}");
            assert!(
                !html.contains("<h1 class=\"gate-title\" tabindex"),
                "{html}"
            );
        }
    }
}

/// The words of the line `line` as a shell gives them to the program. In single
/// quotes nothing has a meaning; outside them a `$` would be read by the shell.
fn shell_words(line: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut quote = None;
    for character in line.chars() {
        match (quote, character) {
            (Some(open), _) if character == open => quote = None,
            (None, '\'' | '"') => quote = Some(character),
            (None, ' ') => words.push(String::new()),
            (None | Some('"'), '$') => panic!("the shell reads {character} in {line}"),
            _ => words.last_mut().expect("a word").push(character),
        }
    }
    assert_eq!(quote, None, "an open quote in {line}");
    words
}

#[test]
fn the_start_line_takes_no_value_and_holds_no_curly_quote() {
    let mac = ["open", "-n", "-a", "Pigeon Swarm", "--args"];
    for language in LANGUAGES {
        for (os, line, _) in SYSTEMS {
            let line = words(language, line);
            assert!(
                !line.contains(['‘', '’', '“', '”', '{', '}', '\n']),
                "{line}"
            );
            let example = line.split('\'').nth(1).expect("a path in straight quotes");
            assert!(example.starts_with('/'), "{line}");
            // The path of the person takes the place of the example: one with a
            // space and one with a `$` reach the start as they are.
            for path in [example, "/home/ada/my new folder", "/home/ada/$HOME"] {
                let typed = shell_words(&line.replace(example, path));
                let program: &[&str] = if os == "macos" {
                    &mac
                } else {
                    &["pigeon-client"]
                };
                let (start, arguments) = typed.split_at(program.len());
                assert_eq!(start, program, "{line}");
                let parsed = parse(arguments.iter().map(Into::into));
                let parsed = parsed.expect("the start takes the line");
                assert_eq!(parsed.profile_dir, Some(path.into()));
            }
        }
    }
}

#[test]
fn no_text_of_the_screen_claims_a_restore_or_a_removal() {
    let forbidden: [&[&str]; 2] = [
        &[
            "restored",
            "removed",
            "delete",
            "key store",
            "keychain",
            "keyring",
        ],
        &[
            "restaurad",
            "quitad",
            "elimin",
            "borra",
            "almacén de claves",
            "llavero",
        ],
    ];
    for (language, forbidden) in LANGUAGES.into_iter().zip(forbidden) {
        for (os, ..) in SYSTEMS {
            let html = shown_on(os, language).html().to_lowercase();
            for word in forbidden {
                assert!(!html.contains(word), "{word} in {html}");
            }
        }
    }
}

#[test]
fn a_folder_with_account_data_or_a_damaged_key_file_leads_to_a_new_folder() {
    for start in [
        ProfileStart::ProfileExists { tier: None },
        ProfileStart::KeyFileAlone,
        ProfileStart::UnusableKeyFile,
        ProfileStart::DatabaseAlone,
        ProfileStart::Unclassified,
    ] {
        let mut script = Script::all_good();
        script.start = start;
        let before = Stage::ExistingAccount(Existing::Choosing);
        let mut run = Run::with(before.clone(), Session::new(), script);
        assert!(run.press(Control::ExistingRestore));
        assert!(run.html().contains(&say(key::TITLE)), "{start:?}");
        assert!(run.press(Control::RestoreBack));
        assert_eq!(run.stage(), before);
        assert_eq!(run.backend.calls(), [Call::ProfileStart]);
    }
}

#[test]
fn restore_from_seed_on_the_unlock_gate_leads_to_a_new_folder_and_keeps_the_banner() {
    let stage = Stage::Unlock(Unlock {
        tier: Some(Tier::PasswordOnly),
        state: UnlockState::Form { problem: None },
        revealed: false,
    });
    let mut run = Run::at(stage.clone(), Session::new());
    let banner = "tier-banner";
    assert!(run.html().contains(banner), "{}", run.html());
    assert!(run.press(Control::UnlockRestore));
    let html = run.html();
    assert!(html.contains(&say(key::TITLE)), "{html}");
    assert!(html.contains(banner), "{html}");
    assert!(run.press(Control::RestoreBack));
    assert_eq!(run.stage(), stage);
    assert_eq!(run.backend.calls(), []);
}

/// A kept restore that failed with `fault`.
fn kept(fault: RestoreFault) -> Run {
    let left = LeftBehind::Kept;
    Run::at(
        Stage::Restore(Restore::Failed { fault, left }),
        finishing_a_restore(),
    )
}

#[test]
fn a_restore_the_node_refuses_for_good_leads_to_a_new_folder_too() {
    let give_up = Some(Control::RestoreGiveUp);
    leads_to_a_new_folder(RestoreFault::Stuck, Some(Control::RestoreFinish), give_up);
    leads_to_a_new_folder(
        RestoreFault::LastStepRefused,
        Some(Control::RestoreFinish),
        None,
    );
}

#[test]
fn a_restore_whose_device_is_not_listed_leads_to_a_new_folder_too() {
    leads_to_a_new_folder(
        RestoreFault::DeviceNotListed,
        Some(Control::RestoreFinish),
        None,
    );
}

#[test]
fn a_restore_of_a_removed_device_leads_to_a_new_folder_too() {
    let give_up = Some(Control::RestoreGiveUp);
    leads_to_a_new_folder(RestoreFault::DeviceRemoved, None, give_up);
    leads_to_a_new_folder(
        RestoreFault::RemovalNotShown,
        Some(Control::RestoreAnotherNode),
        None,
    );
}

/// The kept restore with `fault` offers the way to a new folder beside `main` and
/// `last`, and "Back" returns to it.
#[track_caller]
fn leads_to_a_new_folder(fault: RestoreFault, main: Option<Control>, last: Option<Control>) {
    let mut run = kept(fault);
    let before = run.stage();
    let expected = [main, Some(Control::RestoreNewFolder), last];
    let expected: Vec<_> = Control::ALL
        .into_iter()
        .filter(|control| expected.contains(&Some(*control)))
        .collect();
    assert_eq!(run.shown(), expected);
    assert!(run.press(Control::RestoreNewFolder));
    assert!(run.html().contains(&say(key::TITLE)), "{}", run.html());
    assert!(run.press(Control::RestoreBack));
    assert_eq!(run.stage(), before);
    assert_eq!(run.backend.calls(), []);
}

#[test]
fn every_other_kept_restore_has_no_such_way() {
    for fault in restore_faults() {
        if !may_never_end(&fault) {
            assert_eq!(kept(fault).shown(), [Control::RestoreFinish]);
        }
    }
}
