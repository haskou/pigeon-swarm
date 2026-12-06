// SPDX-License-Identifier: AGPL-3.0-only
//! An `IntroSigner` holds the device key, so it implements no `Display`
//! (ADR 0028). A derive or a hand impl would make this compile.
use pigeon_sdk::port::IntroSigner;

fn needs<T: std::fmt::Display>() {}

fn probe() {
    needs::<IntroSigner<'static>>();
}

fn main() {}
