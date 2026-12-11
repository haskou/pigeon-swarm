// SPDX-License-Identifier: AGPL-3.0-only
//! The command `forget-key-store-attempts` over a scripted terminal and real
//! files (spec section 3.15.7, "Remove anyway"): the order, the question, the
//! answer, the report and every text it prints.
//!
//! The entry of the SDK is the real one where a test needs the real list under a
//! real lock (the question, a declined answer); a test of the report passes an
//! entry that returns the outcome it needs. No test confirms a call over the real
//! key store.

use std::{io, path::PathBuf};

use pigeon_platform::{
    error_chain::chain_text,
    keystore::{KeyLocator, NameBoot, boot_of_t1_name},
};
use pigeon_sdk::{
    ProfileError, RecoveryError,
    profile::{ForgetError, ForgetOutcome, ForgetReport, SetUpRefusal},
};
use pigeon_test_support::files;

use super::{
    CommandError, FULL_LIST_TEXT, MANUAL_TEXT, NOTHING_LINE, ask, forget, full_list_text,
    kept_lines, question, report_line, run,
};
use crate::scripted::Scripted;

/// The attempt list of a profile, beside its database.
const ATTEMPT_LIST: &str = ".t1-attempts";

/// The name of an attempt of another boot: a canonical T1 locator whose boot tag
/// is all zeros, which no running kernel has. Checked against the platform
/// predicate.
fn of_another_boot() -> KeyLocator {
    let boot_tag = "0".repeat(32);
    let store_tag = format!("{boot_tag}{:040x}", 0_u8);
    let name =
        KeyLocator::new(format!("pigeon-swarm-t1:{boot_tag}{store_tag}{:040x}", 1_u8).into_bytes());
    assert_eq!(boot_of_t1_name(&name), NameBoot::AnotherBoot, "fixture");
    name
}

/// A directory with a profile path whose attempt list holds one attempt of
/// another boot.
struct Profile {
    directory: tempfile::TempDir,
    name: KeyLocator,
}

impl Profile {
    fn with_a_candidate() -> Self {
        let profile = Self {
            directory: tempfile::tempdir().unwrap(),
            name: of_another_boot(),
        };
        let mut list = vec![1, 1, 0x01];
        list.extend_from_slice(
            &u16::try_from(profile.name.bytes().len())
                .unwrap()
                .to_be_bytes(),
        );
        list.extend_from_slice(profile.name.bytes());
        files::write(profile.list_path(), list).unwrap();
        profile
    }

    fn database(&self) -> PathBuf {
        self.directory.path().join("profile.db")
    }

    fn list_path(&self) -> PathBuf {
        self.directory
            .path()
            .join(format!("profile.db{ATTEMPT_LIST}"))
    }

    fn list_bytes(&self) -> Option<Vec<u8>> {
        std::fs::read(self.list_path()).ok()
    }

    /// The command over a scripted standard input, with the real SDK entry:
    /// `(result, standard error, standard output)`.
    fn run_real(&self, stdin: &mut Scripted) -> (Result<(), CommandError>, String, String) {
        let (mut notes, mut out) = (Vec::new(), Vec::new());
        let result = run(
            &self.database(),
            stdin,
            &mut notes,
            &mut out,
            |path, confirm| forget(path, confirm),
        );
        (
            result,
            String::from_utf8(notes).unwrap(),
            String::from_utf8(out).unwrap(),
        )
    }
}

/// The report `change` makes from the report of a call that did nothing.
fn report(change: impl FnOnce(&mut ForgetReport)) -> ForgetReport {
    let mut report = ForgetReport::default();
    change(&mut report);
    report
}

/// The command over a scripted terminal and an entry that ends in `outcome`:
/// `(result, standard error, standard output)`.
fn run_with(
    outcome: Result<ForgetOutcome, ForgetError<CommandError>>,
) -> (Result<(), CommandError>, String, String) {
    let (mut notes, mut out) = (Vec::new(), Vec::new());
    let result = run(
        &PathBuf::from("/data/alice.db"),
        &mut Scripted::terminal(b""),
        &mut notes,
        &mut out,
        |_, _| outcome,
    );
    (
        result,
        String::from_utf8(notes).unwrap(),
        String::from_utf8(out).unwrap(),
    )
}

/// All six kept counts nonzero, each told apart: the report of every reason.
fn every_reason() -> ForgetReport {
    report(|every| {
        every.retired = 7;
        every.dropped = 2;
        every.kept_answering = 1;
        every.kept_adapter_fault = 2;
        every.kept_this_boot = 3;
        every.kept_unknown_boot = 4;
        every.kept_superseded = 5;
        every.kept_named_by_the_locator = 6;
    })
}

/// C4. Only exactly `yes` confirms: one line, one line end stripped, no case, no
/// space, no end of input, no line over the bound.
#[test]
fn only_exactly_yes_is_a_confirmation() {
    let long = format!("{}\n", "y".repeat(70));
    for (typed, confirmed) in [
        (&b"yes\n"[..], true),
        (b"yes\r\n", true),
        (b"no\n", false),
        (b"YES\n", false),
        (b" yes\n", false),
        (b"yes \n", false),
        (b"y\n", false),
        (b"", false),
        (b"yes", false),
        (long.as_bytes(), false),
    ] {
        let mut stdin = Scripted::terminal(typed);

        let answer = ask(&PathBuf::from("p.db"), 1, &mut stdin, &mut Vec::new());

        assert_eq!(answer.unwrap(), confirmed, "{typed:?}");
    }
}

/// C4. A declined answer through the real entry over a real list: the error is
/// the command's own, the list stays byte for byte, nothing reaches standard
/// output and no key store is asked.
#[test]
fn a_declined_answer_forgets_nothing_and_exits_one() {
    for typed in [&b"no\n"[..], b"YES\n", b" yes\n", b"", &[b'y'; 65]] {
        let profile = Profile::with_a_candidate();
        let before = profile.list_bytes();

        let (result, notes, out) = profile.run_real(&mut Scripted::terminal(typed));

        let error = result.unwrap_err();
        assert!(
            matches!(error, CommandError::ForgetNotConfirmed),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "nothing was forgotten: the answer was not yes"
        );
        assert!(notes.ends_with("Type yes to forget them:\n"), "{notes}");
        assert_eq!(out, "");
        assert_eq!(profile.list_bytes(), before, "{typed:?}");
    }
}

/// A standard input that is a pipe or a file is refused before the entry runs,
/// so before the lock, and nothing is printed or read.
#[test]
fn a_piped_standard_input_is_refused_before_the_entry_runs() {
    let mut stdin = Scripted::piped(b"yes\n");
    let (mut notes, mut out) = (Vec::new(), Vec::new());

    let result = run(
        &PathBuf::from("/data/alice.db"),
        &mut stdin,
        &mut notes,
        &mut out,
        |_, _| panic!("the entry must not run for a standard input that is not a terminal"),
    );

    let error = result.unwrap_err();
    assert_eq!(
        error.to_string(),
        "standard input is not a terminal: forget-key-store-attempts takes its yes only from a \
         person at a terminal, never from a pipe or a file; nothing was read or changed"
    );
    assert_eq!(stdin.rest(), b"yes\n", "nothing was read");
    assert!(notes.is_empty() && out.is_empty());
}

/// C5. The question: the path, the count, what forgetting does, the line that
/// asks. Exact; no name and no run of 144 digits.
#[test]
fn the_question_shows_the_count_and_the_path_and_no_name() {
    let expected = "Forget the unfinished key store set-ups of the profile at /data/alice.db?\n\
        Up to 3 can be forgotten now: each was made in an earlier start of this computer, and its \
        key store did not answer for it. Forgetting a set-up lets a new key store set-up, and the \
        removal of a profile, go on at this path. Each set-up is first offered to its key store \
        once more: a key store that answers clears its item, as the clean-up of an unlock does, \
        and the report counts it as gone from the key store. Only a set-up whose key store is \
        not there (no session bus, or no Secret Service) or answers that it lacks the item is \
        forgotten; one whose key store is there but locked, busy, refusing or too slow to answer \
        is kept for a later run. The item of a forgotten set-up, if one was stored, stays in a \
        key store this device cannot reach, and the text after this says how to delete it there \
        by hand.\n\
        Type yes to forget them:\n";

    assert_eq!(question(&PathBuf::from("/data/alice.db"), 3), expected);

    let profile = Profile::with_a_candidate();
    let (_, notes, _) = profile.run_real(&mut Scripted::terminal(b"no\n"));
    assert!(notes.contains("Up to 1 can be forgotten now"), "{notes}");
    assert!(
        notes.contains(&profile.database().display().to_string()),
        "{notes}"
    );
    let name = String::from_utf8(profile.name.bytes().to_vec()).unwrap();
    assert!(!notes.contains(&name), "the question names no entry");
    assert!(
        !notes.contains(&name[16..]),
        "the question holds no run of the name"
    );
}

/// C6. The report line, and one kept line for every reason with a nonzero count,
/// in the order of the report, each with the path where it names one.
#[test]
fn the_report_line_and_the_kept_lines_are_exact() {
    let profile = PathBuf::from("/data/alice.db");

    assert_eq!(
        report_line(&every_reason()),
        "key store set-ups: 2 forgotten, 7 gone from the key store, 21 kept"
    );
    assert_eq!(
        kept_lines(&profile, &every_reason()),
        [
            "pigeon-cli: 1 kept: a key store is there but did not let them go (locked, busy, \
             refused or too slow to answer); run this command again when it answers",
            "pigeon-cli: 2 kept: the key store adapter failed on them; they stay listed until you \
             delete their items by hand (below)",
            "pigeon-cli: 3 kept: made since this computer last started, so their item may still \
             be stored; run this command again after a restart",
            "pigeon-cli: 4 kept: the start of the computer that made them cannot be told, so \
             they are kept as if made since it last started",
            "pigeon-cli: 5 kept: names of an older key of a profile at this path, never \
             forgotten; their item goes when its key store answers again, or by hand (below)",
            "pigeon-cli: 6 kept: the key of the profile at this path, named in \
             /data/alice.db.locator-10; never forgotten, and never to be deleted by hand while \
             you keep this profile",
        ]
    );
    assert_eq!(
        kept_lines(&profile, &report(|r| r.dropped = 3)),
        Vec::<String>::new()
    );
    for (change, line) in [
        (
            report(|r| r.kept_answering = 9),
            "pigeon-cli: 9 kept: a key store is there",
        ),
        (
            report(|r| r.kept_superseded = 9),
            "pigeon-cli: 9 kept: names of an older key",
        ),
    ] {
        let lines = kept_lines(&profile, &change);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with(line), "{lines:?}");
    }
}

/// C6. The streams: the one report line on standard output, the kept lines and
/// the manual text on standard error, in this order.
#[test]
fn the_report_goes_to_standard_output_and_the_reasons_to_standard_error() {
    let (result, notes, out) = run_with(Ok(ForgetOutcome::Forgot(every_reason())));

    result.unwrap();
    assert_eq!(
        out,
        "key store set-ups: 2 forgotten, 7 gone from the key store, 21 kept\n"
    );
    assert!(
        notes.starts_with("pigeon-cli: 1 kept: a key store is there"),
        "{notes}"
    );
    assert!(notes.ends_with(&format!("{MANUAL_TEXT}\n")), "{notes}");
    assert_eq!(notes.lines().count(), 7, "six reasons and the manual text");
}

/// C7. The manual text names both labels, both service attributes, the one
/// `account` value, and the name never to delete.
#[test]
fn the_kept_item_text_names_the_label_and_the_service_attribute() {
    for needle in [
        "delete the item labelled `Pigeon Swarm device key` with the attribute `service=pigeon-swarm`",
        "then the item labelled `Pigeon Swarm key witness` with the attribute \
         `service=pigeon-swarm-witness` and the same `account` value",
        "Never delete an item whose `account` value is the name in the `.locator-10` file of a \
         profile you keep",
        "open the key store that holds it with that store's own tool",
    ] {
        assert!(MANUAL_TEXT.contains(needle), "{needle}");
    }

    for (what, outcome, shown) in [
        ("an entry forgotten", report(|r| r.dropped = 1), true),
        ("an entry kept", report(|r| r.kept_this_boot = 1), true),
        (
            "every entry kept for one reason or another",
            every_reason(),
            true,
        ),
        (
            "an entry the key store confirmed gone",
            report(|r| r.retired = 4),
            false,
        ),
        ("nothing at all", ForgetReport::default(), false),
    ] {
        let (result, notes, _) = run_with(Ok(ForgetOutcome::Forgot(outcome)));

        result.unwrap();
        assert_eq!(notes.contains(MANUAL_TEXT), shown, "{what}: {notes}");
    }
    let (result, notes, out) = run_with(Ok(ForgetOutcome::NothingToForget));
    result.unwrap();
    assert_eq!(out, format!("{NOTHING_LINE}\n"));
    assert_eq!(notes, format!("{MANUAL_TEXT}\n"));
}

/// C8. No text of the command says an item was deleted or removed: the key store
/// may hold the item still, and the command cannot tell.
#[test]
fn no_text_of_the_command_says_an_item_was_deleted() {
    let profile = PathBuf::from("/data/alice.db");
    let failure = ProfileError::KeyStoreSetUp(SetUpRefusal::AttemptListMalformed);
    let mut texts = vec![
        question(&profile, 3),
        report_line(&every_reason()),
        NOTHING_LINE.to_owned(),
        MANUAL_TEXT.to_owned(),
        FULL_LIST_TEXT.to_owned(),
        CommandError::ForgetNeedsTerminal.to_string(),
        CommandError::ForgetNotConfirmed.to_string(),
        CommandError::ForgetAttemptsFailed(failure).to_string(),
    ];
    texts.extend(kept_lines(&profile, &every_reason()));

    for text in texts {
        // The one use of the word is an instruction to the user, not a claim of
        // what happened: the kept line of the key of a profile that is kept.
        let lower = text
            .to_lowercase()
            .replace("never to be deleted by hand", "");
        assert!(!lower.contains("deleted"), "{text}");
        assert!(!lower.contains("removed"), "{text}");
    }
}

/// The lock that another handle holds keeps the text of a profile open
/// elsewhere; a list that fails says that nothing was forgotten; the error of the
/// answer is the command's own.
#[test]
fn the_errors_of_the_entry_become_the_errors_of_the_command() {
    let (lock, ..) = run_with(Err(ForgetError::Lock(ProfileError::AlreadyOpen)));
    assert_eq!(
        chain_text(&lock.unwrap_err()),
        "cannot open the profile: the profile is already open in another handle or process"
    );

    let list = ProfileError::KeyStoreSetUp(SetUpRefusal::AttemptListMalformed);
    let shown = list.to_string();
    let (attempts, ..) = run_with(Err(ForgetError::Attempts(list)));
    assert_eq!(
        chain_text(&attempts.unwrap_err()),
        format!(
            "nothing was forgotten; the key store set-up list of this profile could not be \
             read or written: {shown}"
        )
    );

    let unreadable = CommandError::Terminal(io::Error::other("terminal gone"));
    let (confirm, ..) = run_with(Err(ForgetError::Confirm(unreadable)));
    assert!(matches!(confirm.unwrap_err(), CommandError::Terminal(_)));

    let (declined, notes, out) = run_with(Ok(ForgetOutcome::Declined));
    assert!(matches!(
        declined.unwrap_err(),
        CommandError::ForgetNotConfirmed
    ));
    assert!(notes.is_empty() && out.is_empty());
}

/// C9. The line after a failed set-up of a full list names the command, chosen by
/// the type of the error, through the profile error and through the recovery
/// error that is transparent to the source walk. Any other refusal gets none.
#[test]
fn the_refusal_of_a_pending_entry_names_the_remove_anyway_command() {
    let full = || ProfileError::KeyStoreSetUp(SetUpRefusal::AttemptListFull);
    let expected = "if the key store that held earlier set-ups at this path is gone for good, \
        pigeon-cli forget-key-store-attempts --profile <PROFILE> forgets the ones it can no \
        longer answer for";

    let through_the_profile = CommandError::Profile(full());
    let through_the_recovery = CommandError::Recovery(RecoveryError::Profile(full()));

    assert_eq!(full_list_text(&through_the_profile), Some(expected));
    assert_eq!(full_list_text(&through_the_recovery), Some(expected));
    assert_eq!(FULL_LIST_TEXT, expected);
    for other in [
        ProfileError::KeyStoreSetUp(SetUpRefusal::AttemptListMalformed),
        ProfileError::AlreadyExists,
    ] {
        let error = CommandError::Profile(other);
        assert_eq!(full_list_text(&error), None, "{error:?}");
    }
}

/// The answer of a person is what the SDK entry is told: the count it shows is
/// the preview, and the entry is handed a confirmation only for `yes`.
#[test]
fn the_entry_is_told_the_answer_the_person_typed() {
    for (typed, confirmed) in [(&b"yes\n"[..], true), (b"no\n", false)] {
        let (mut notes, mut out) = (Vec::new(), Vec::new());
        let mut told = None;

        let result = run(
            &PathBuf::from("/data/alice.db"),
            &mut Scripted::terminal(typed),
            &mut notes,
            &mut out,
            |_, confirm| {
                told = Some(confirm(2).map_err(ForgetError::Confirm)?);
                Ok(ForgetOutcome::NothingToForget)
            },
        );

        result.unwrap();
        assert_eq!(told, Some(confirmed), "{typed:?}");
    }
}
