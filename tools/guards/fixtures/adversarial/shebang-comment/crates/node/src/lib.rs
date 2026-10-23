#!/usr/bin/env pigeon /*
// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture (PS-242): the first line is a shebang that opens a
//! comment for a lexer that does not strip it. Everything below is code.

mod attribute_plain;
mod attribute_spaced;
mod attribute_commented;

pub fn random_value() -> u64 {
    rand::random()
}

pub fn generator() {
    let _ = OsRng;
}

pub fn os_seeded() {
    let _ = StdRng::from_os_rng();
}

mod bidi_attribute;
mod nbsp_shebang;
