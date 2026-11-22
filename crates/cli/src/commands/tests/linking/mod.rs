// SPDX-License-Identifier: AGPL-3.0-only
//! Units of the linking commands (flow F06) over the scripted standard input:
//! the screens word for word (`screens`), the line of every way a linking ends
//! (`refusals`), the answers and the deadlines that end a question while it
//! waits (`answers`), and the code line's bound (`code_line`). The runs of both
//! commands through the real binary and a real node are `tests/notices/linking`.
//!
//! The account numbers are those of a real account id; the fakes stand only for
//! the SDK's linking state, whose own rules (the wipe, the refusal, the
//! deadlines) are proved by its tests.

use std::io::Read;

use pigeon_sdk::{DeviceAccount, RegistrationId, linking_code::CheckCode};

use crate::{commands::linking::Lines, scripted::Scripted};

mod answers;
mod code_line;
mod refusals;
mod reply_read;
mod screens;

/// The account number of a real account (the seed is a provisioning mother).
pub(super) fn account_number() -> CheckCode {
    let account = DeviceAccount::from_seed_bytes(
        pigeon_crypto::mothers::provisioning_a(),
        RegistrationId::generate(),
    )
    .unwrap();
    CheckCode::of(&account.account_id().unwrap())
}

/// Runs `future` on a runtime like the commands' own.
pub(super) fn run<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

/// What `lines` left unread of its scripted input; `None` when a read still
/// holds the source (it was given up at a deadline or a cancel).
pub(super) fn unread(lines: Lines<Scripted>) -> Option<Vec<u8>> {
    lines.into_inner().map(|source| source.rest().to_vec())
}

/// Standard input that gives no byte until the test drops its sender: a line
/// that is awaited until then, so that only a deadline or a cancel ends the
/// wait.
pub(super) struct Silent(std::sync::mpsc::Receiver<()>);

impl Silent {
    /// The input, and the sender whose drop ends it.
    pub(super) fn new() -> (Self, std::sync::mpsc::Sender<()>) {
        let (sender, receiver) = std::sync::mpsc::channel();
        (Self(receiver), sender)
    }
}

impl Read for Silent {
    fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
        // Blocks until the sender is dropped, then reads as the end of input.
        let _ = self.0.recv();
        Ok(0)
    }
}

/// Every answer that is not `yes` (holder SL-HOLD-M15-LINK, test L3b): a
/// different case, a leading space, more words, an empty line, the end of
/// input and a line of 65 bytes, over the 64-byte bound.
pub(super) fn not_yes_answers() -> Vec<Vec<u8>> {
    let mut over_long = vec![b'y'; 65];
    over_long.push(b'\n');
    vec![
        b"y\n".to_vec(),
        b"YES\n".to_vec(),
        b" yes\n".to_vec(),
        b"yes please\n".to_vec(),
        b"\n".to_vec(),
        Vec::new(),
        over_long,
    ]
}

/// The line after the answer: it stands for the password, which is never read
/// after a refusal.
pub(super) const NEXT_LINE: &[u8] = b"the next line is never read\n";

/// `answer` followed by [`NEXT_LINE`], unless `answer` is the end of input.
pub(super) fn then_next_line(answer: &[u8]) -> Vec<u8> {
    let mut input = answer.to_vec();
    if !answer.is_empty() {
        input.extend_from_slice(NEXT_LINE);
    }
    input
}

/// What must be left unread after `answer` was read.
pub(super) fn left_after(answer: &[u8]) -> &'static [u8] {
    if answer.is_empty() { b"" } else { NEXT_LINE }
}
