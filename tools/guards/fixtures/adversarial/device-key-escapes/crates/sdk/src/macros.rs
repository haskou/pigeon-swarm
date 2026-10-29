// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial: the type handed to a macro, named in a macro body or an
//! attribute, and macro fragments before `generate` (see tests/adversarial.rs).
fn argument() { make!(DeviceAuthKey); }
fn path_argument() { crate::make![pigeon_crypto::device_auth::DeviceAuthKey]; }
fn string_argument() { make!("DeviceAuthKey"); }
fn nested() { outer!({ inner!(DeviceAuthKey) }); }
macro_rules! names_it { () => { DeviceAuthKey }; }
macro_rules! by_type { ($t:ty) => { <$t>::generate() }; }
macro_rules! by_ident { ($t:ident) => { $t::generate() }; }
#[make_key(DeviceAuthKey)]
struct Holder;
#[make_key(name = "pigeon_crypto::device_auth::DeviceAuthKey")]
struct Other;
impl Maker for DeviceAuthKey { fn make() -> Self { build!(Self) } }
macro_rules! fine { () => { $crate::random::generate() }; }
fn negated(ready: bool) -> bool { if !(ready) { true } else { false } }
macro_rules! builds_self { () => { Self::generate() }; }
