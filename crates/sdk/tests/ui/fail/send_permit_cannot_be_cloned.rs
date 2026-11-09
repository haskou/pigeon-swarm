// SPDX-License-Identifier: AGPL-3.0-only
//! A `SendPermit` is not `Clone`: one refusal covers one send, so a copy
//! would let a refusal made once serve a second send (ADR 0027 section 2.4;
//! holder SL-HOLD-PS1114, T3).
use pigeon_sdk::port::SendPermit;

fn probe(permit: SendPermit<'_>) -> (SendPermit<'_>, SendPermit<'_>) {
    (permit.clone(), permit)
}

fn main() {}
