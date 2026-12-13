// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the `PendingSeed` compile-fail tests (ADR 0001
//! section 2.5 (a), (c), (d) and (e)): `creation::begin` is callable, the
//! display compiles on a `PendingSeed`, a closure that returns an owned value
//! derived from the text compiles, and one `confirm` compiles, so the fail
//! tests fail for the reason they name and not for a missing import.
use pigeon_crypto::creation::{CreationWitness, GROUP_LEN, PendingSeed, begin};
use pigeon_crypto::error::{ConfirmError, CryptoError};
use pigeon_crypto::seed::Seed;

fn show(pending: &mut PendingSeed) -> usize {
    let group = pending.confirmation_group();
    pending
        .expose_for_display(|text| text.len() + group * GROUP_LEN)
        .unwrap_or(0)
}

fn confirm_once(pending: PendingSeed) -> Result<(Seed, CreationWitness), ConfirmError> {
    pending.confirm("abcd")
}

fn start() -> Result<PendingSeed, CryptoError> {
    begin()
}

fn main() {
    let _ = (show, confirm_once, start);
}
