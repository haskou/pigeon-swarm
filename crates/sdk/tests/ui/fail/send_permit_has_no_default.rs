// SPDX-License-Identifier: AGPL-3.0-only
//! A `SendPermit` has no `Default`: a default value would be a permit that
//! no refusal checked (ADR 0027 section 2.4; holder SL-HOLD-PS1114, T2).
//! It is made only by the refusal of the removed state.
use pigeon_sdk::port::SendPermit;

fn probe() -> SendPermit<'static> {
    SendPermit::default()
}

fn main() {}
