// SPDX-License-Identifier: AGPL-3.0-only
//! `forget-key-store-attempts` (spec section 3.15.7, "Remove anyway"): forgets
//! the key store set-up attempts of a profile path that its key store can no
//! longer answer for, after the user typed `yes`.
//!
//! The command holds no list, key-file or store logic: it calls the one SDK
//! entry [`forget_key_store_attempts`] and prints what it returns. The order is
//! fixed, cheap refusals first:
//!
//! 1. standard input must be a terminal, else the command refuses before the
//!    lock, before any file of the path is opened or made and before anything
//!    is read: no flag, variable or file gives the answer;
//! 2. the SDK counts what a call could forget, under the lock, and releases it;
//!    a count of 0 asks nothing;
//! 3. the question goes to standard error and the answer is read with the rule
//!    of `revoke-device` (one line, at most 64 bytes, exactly `yes`), with no
//!    lock held;
//! 4. the SDK judges the list again under the lock and the report is printed:
//!    one line on standard output, the kept reasons and the manual text on
//!    standard error.
//!
//! No text says that an item was deleted, and no text holds a name: the entry
//! names are no secret, but they are 160 characters of noise, and the report is
//! counts only. A name is read by hand from the files of the profile, as the
//! manual text and the guide say.

use std::{
    fmt::Write as _,
    io::{Read, Write},
    path::Path,
};

use pigeon_platform::terminal::{SecretLines, UnbufferedStdin};
use pigeon_sdk::profile::{
    ForgetError, ForgetOutcome, ForgetReport, ProfileError, SetUpRefusal,
    forget_key_store_attempts as forget,
};

use super::{CommandError, revoke_device::answer};
use crate::{args::ForgetKeyStoreAttemptsArgs, profile::profile_error_in};

/// The confirmation the SDK entry asks for: the count it shows the user in, and
/// the answer or the failure to read it out. A box, because the entry takes any
/// closure and the seam of the tests takes a function of this shape.
type Confirm<'a> = Box<dyn FnOnce(usize) -> Result<bool, CommandError> + 'a>;

/// The line on standard output when no entry could be forgotten now.
const NOTHING_LINE: &str = "key store set-ups: 0 forgotten, nothing to forget now";

/// What standard error says after a call that forgot or kept an entry, and after
/// a call with nothing to forget: where the item of a set-up can still be, and
/// how to delete it by hand without deleting the key of a profile that is kept
/// (the `account` value is the name of an item; the `.locator-10` file of a
/// profile holds the name of its own key).
const MANUAL_TEXT: &str = "pigeon-cli: the items of forgotten or kept set-ups stay where they \
    are. To delete one by hand, open the key store that holds it with that store's own tool and \
    delete the item labelled `Pigeon Swarm device key` with the attribute \
    `service=pigeon-swarm`, then the item labelled `Pigeon Swarm key witness` with the attribute \
    `service=pigeon-swarm-witness` and the same `account` value. Never delete an item whose \
    `account` value is the name in the `.locator-10` file of a profile you keep: that item is \
    the key of that profile. The guide, section The profile, shows how to read that name.";

/// The line after a failed set-up of a full list, naming this command. `<PROFILE>`
/// stands for the path the user gave, as in the other lines that name a command.
const FULL_LIST_TEXT: &str = "if the key store that held earlier set-ups at this path is gone \
    for good, pigeon-cli forget-key-store-attempts --profile <PROFILE> forgets the ones it can \
    no longer answer for";

/// `forget-key-store-attempts`: the question on standard error, the answer from a
/// terminal, the report on standard output.
///
/// # Errors
/// [`CommandError::ForgetNeedsTerminal`] for a standard input that is not a
/// terminal (before any file is opened); [`CommandError::ForgetNotConfirmed`]
/// for an answer that is not `yes`; [`CommandError::Profile`] for a profile lock
/// that another handle holds; [`CommandError::ForgetAttemptsFailed`] for a list
/// that cannot be read or written; [`CommandError::Terminal`] and
/// [`CommandError::Output`] for a terminal or a standard output that fails.
pub fn forget_key_store_attempts(args: &ForgetKeyStoreAttemptsArgs) -> Result<(), CommandError> {
    let mut stdin = UnbufferedStdin::new().map_err(CommandError::Terminal)?;
    run(
        &args.profile,
        &mut stdin,
        &mut std::io::stderr(),
        &mut std::io::stdout().lock(),
        |path, confirm| forget(path, confirm),
    )
}

/// The command over its streams and its SDK entry: the seam of the tests, which
/// pass a scripted terminal and an entry over a double of the key store.
fn run<S, F>(
    profile: &Path,
    stdin: &mut S,
    notes: &mut impl Write,
    out: &mut impl Write,
    entry: F,
) -> Result<(), CommandError>
where
    S: Read + SecretLines,
    F: FnOnce(&Path, Confirm<'_>) -> Result<ForgetOutcome, ForgetError<CommandError>>,
{
    if !stdin.is_terminal() {
        return Err(CommandError::ForgetNeedsTerminal);
    }
    let outcome = entry(profile, Box::new(|count| ask(profile, count, stdin, notes)))
        .map_err(command_error)?;
    match outcome {
        ForgetOutcome::NothingToForget => {
            writeln!(out, "{NOTHING_LINE}").map_err(CommandError::Output)?;
            writeln!(notes, "{MANUAL_TEXT}")?;
            Ok(())
        }
        ForgetOutcome::Declined => Err(CommandError::ForgetNotConfirmed),
        ForgetOutcome::Forgot(report) => print_report(profile, &report, notes, out),
    }
}

/// Shows the question with the count and reads the answer: `true` only for
/// exactly `yes`.
fn ask<S: Read>(
    profile: &Path,
    count: usize,
    stdin: &mut S,
    notes: &mut impl Write,
) -> Result<bool, CommandError> {
    notes
        .write_all(question(profile, count).as_bytes())
        .and_then(|()| notes.flush())?;
    match answer::confirmed(stdin) {
        Ok(()) => Ok(true),
        Err(CommandError::NotConfirmed) => Ok(false),
        Err(failure) => Err(failure),
    }
}

/// The question: the path, the count (advisory, checked again after the answer)
/// and what forgetting does and does not do, ending with the line that asks for
/// the answer. It holds no name.
fn question(profile: &Path, count: usize) -> String {
    let mut text = format!(
        "Forget the unfinished key store set-ups of the profile at {}?\n",
        profile.display()
    );
    let _ = writeln!(
        text,
        "Up to {count} can be forgotten now: each was made in an earlier start of this \
         computer, and its key store did not answer for it. Forgetting a set-up lets a new key \
         store set-up, and the removal of a profile, go on at this path. Each set-up is first \
         offered to its key store once more: a key store that answers clears its item, as the \
         clean-up of an unlock does, and the report counts it as gone from the key store. Only \
         a set-up whose key store is not there (no session bus, or no Secret Service) or \
         answers that it lacks the item is forgotten; one whose key store is there but locked, \
         busy, refusing or too slow to answer is kept for a later run. The item of a forgotten \
         set-up, if one was stored, stays in a key store this device cannot reach, and the \
         text after this says how to delete it there by hand."
    );
    text.push_str("Type yes to forget them:\n");
    text
}

/// Maps the error of the SDK entry to the command's own: the lock keeps the
/// existing text of a profile that is open elsewhere, a list that fails says that
/// nothing was forgotten, and the error of the answer is the command's own.
fn command_error(error: ForgetError<CommandError>) -> CommandError {
    match error {
        ForgetError::Lock(error) => CommandError::Profile(error),
        ForgetError::Attempts(error) => CommandError::ForgetAttemptsFailed(error),
        ForgetError::Confirm(error) => error,
    }
}

/// The report: one line on `out`, a line on `notes` for every reason that kept an
/// entry, and the manual text when an entry was forgotten or kept.
fn print_report(
    profile: &Path,
    report: &ForgetReport,
    notes: &mut impl Write,
    out: &mut impl Write,
) -> Result<(), CommandError> {
    writeln!(out, "{}", report_line(report)).map_err(CommandError::Output)?;
    for line in kept_lines(profile, report) {
        writeln!(notes, "{line}")?;
    }
    if report.dropped + report.kept() > 0 {
        writeln!(notes, "{MANUAL_TEXT}")?;
    }
    Ok(())
}

/// The one line of the report: what the call forgot, what the key store
/// confirmed gone, and how many entries were kept, whatever the reason.
fn report_line(report: &ForgetReport) -> String {
    format!(
        "key store set-ups: {} forgotten, {} gone from the key store, {} kept",
        report.dropped,
        report.retired,
        report.kept()
    )
}

/// One line for every reason with a nonzero count, in the order of the report.
/// `profile` is the path the user gave, which the locator file of the key it
/// names sits beside.
fn kept_lines(profile: &Path, report: &ForgetReport) -> Vec<String> {
    let reasons = [
        (
            report.kept_answering,
            "a key store is there but did not let them go (locked, busy, refused or too slow \
             to answer); run this command again when it answers"
                .to_owned(),
        ),
        (
            report.kept_adapter_fault,
            "the key store adapter failed on them; they stay listed until you delete their \
             items by hand (below)"
                .to_owned(),
        ),
        (
            report.kept_this_boot,
            "made since this computer last started, so their item may still be stored; run \
             this command again after a restart"
                .to_owned(),
        ),
        (
            report.kept_unknown_boot,
            "the start of the computer that made them cannot be told, so they are kept as if \
             made since it last started"
                .to_owned(),
        ),
        (
            report.kept_superseded,
            "names of an older key of a profile at this path, never forgotten; their item goes \
             when its key store answers again, or by hand (below)"
                .to_owned(),
        ),
        (
            report.kept_named_by_the_locator,
            format!(
                "the key of the profile at this path, named in {}.locator-10; never forgotten, \
                 and never to be deleted by hand while you keep this profile",
                profile.display()
            ),
        ),
    ];
    reasons
        .into_iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, reason)| format!("pigeon-cli: {count} kept: {reason}"))
        .collect()
}

/// What a failed set-up says after the retry line when its list is full: the
/// command that forgets the entries it can no longer answer for. Chosen by the
/// type of the error, never by its message, as the retry and restore lines are;
/// the text of the SDK error is unchanged.
#[must_use]
pub fn full_list_text(error: &(dyn std::error::Error + 'static)) -> Option<&'static str> {
    match profile_error_in(error) {
        Some(ProfileError::KeyStoreSetUp(SetUpRefusal::AttemptListFull)) => Some(FULL_LIST_TEXT),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
