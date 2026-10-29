// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial: paths whose type the guard cannot read before `generate`,
//! `zeroed` or `fill_in_place`, and `Self` inside an `impl` of the type (see
//! tests/adversarial.rs).
fn angle() { let key = <DeviceAuthKey>::generate(); }
fn trait_path() { let key = <DeviceAuthKey as Maker>::generate(); }
impl Maker for DeviceAuthKey {
    fn make() -> Self { Self::generate().unwrap() }
    fn angle_self() -> Self { <Self>::generate().unwrap() }
}
fn turbofish() { let key = DeviceAuthKey::<>::generate(); }
fn generic() { let key = Holder::<DeviceAuthKey>::generate(); }
fn absolute() { let key = ::generate(); }
impl Holder { fn fresh() -> Self { Self::generate() } }
impl Wrapper<DeviceAuthKey> { fn fresh() -> Self { Self::generate() } }
fn other_trait() { let key = <SigningKey<MlDsa65> as Generate>::generate(); }
type Id<T> = T;
impl Mk for Id<DeviceAuthKey> { fn mk() -> Self { Self::generate().unwrap() } }
fn projection() { let key = <W<DeviceAuthKey> as Tr>::Out::generate(); }
fn projection_block() { let key = <W<DeviceAuthKey> as Tr>::Out::zeroed(); }
impl Filler for DeviceAuthKey { fn fill() { <W<Self> as Tr>::Out::fill_in_place(); } }
fn turbofish_block() { let key = Holder::<DeviceAuthKey>::Inner::zeroed(); }
fn other_projection() { let key = <W<RootKey> as Tr>::Out::generate(); }
fn other_block() { let block = Secret::<[u8; 32]>::zeroed(); }
fn absolute_path() { let key = ::rand::rngs::OsRng::generate(); }
