// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial, pinned as a pass: the known limits of the lexical scan. A
//! function-like procedural macro that assembles both names from pieces
//! names neither (11); a derive macro (12, 13) and an attribute macro (14,
//! 15) receive the item they annotate and can emit
//! `<DeviceAuthKey>::generate()` for its field or its return type. A `Fn`
//! trait renamed by `use … as` (16) makes the `Make() -> DeviceAuthKey`
//! sugar (17) unreadable as a binding of `Output`: the trait is matched by
//! its name, and the guard does not resolve `use` renames of other items.
//! Only the type itself is followed through renames.
fn pasted() { paste::paste! { let key = [<Device AuthKey>]::[<gen erate>](); } }
#[derive(Make)]
struct Holder { #[make(with = generate)] key: DeviceAuthKey }
#[unhedged]
fn key() -> DeviceAuthKey { made() }
use std::ops::FnOnce as Make;
fn renamed<F: Make() -> DeviceAuthKey>(make: F) -> DeviceAuthKey { F::Output::generate().unwrap() }
