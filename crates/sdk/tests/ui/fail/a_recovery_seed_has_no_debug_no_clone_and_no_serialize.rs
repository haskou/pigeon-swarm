// SPDX-License-Identifier: AGPL-3.0-only
//! A parsed recovery seed, and the refusal that gives it back, hold the seed:
//! neither has `Debug`, `Display`, `Clone` or `Serialize` (E0277). A derive or a
//! hand impl of one of them removes its error below.
use pigeon_sdk::{FindRefused, RecoverySeed};

fn debug<T: std::fmt::Debug>() {}
fn display<T: std::fmt::Display>() {}
fn cloned<T: Clone>() {}
fn serialized<T: serde::Serialize>() {}

fn probe() {
    debug::<RecoverySeed>();
    display::<RecoverySeed>();
    cloned::<RecoverySeed>();
    serialized::<RecoverySeed>();
    debug::<FindRefused>();
    display::<FindRefused>();
    cloned::<FindRefused>();
    serialized::<FindRefused>();
}

fn main() {}
