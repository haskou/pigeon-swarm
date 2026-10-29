// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial: the type as the value of a generic binding, which gives it a
//! second name (`T::Out`, `<T as Tr>::Out`, `<T::Out>`, `F::Output`) that
//! reaches `generate` while no path names the type (see
//! tests/adversarial.rs).
pub trait Tr { type Out; }
fn projected<T: Tr<Out = DeviceAuthKey>>() { let key = T::Out::generate(); }
fn as_trait<T: Tr<Out = DeviceAuthKey>>() { let key = <T as Tr>::Out::generate(); }
fn angled<T: Tr<Out = DeviceAuthKey>>() { let key = <T::Out>::generate(); }
fn where_clause<T>() where T: Tr<Out = DeviceAuthKey> { let key = T::Out::generate(); }
struct Defaulted<T = DeviceAuthKey>(T);
trait Super: Tr<Out = DeviceAuthKey> {}
fn sugar<F: FnOnce() -> DeviceAuthKey>() { let key = F::Output::generate(); }
fn hidden(maker: impl Tr<Out = DeviceAuthKey>) {}
fn clean<I: Iterator<Item = u8>, F: FnOnce(&DeviceAuthKey) -> u8>() -> DeviceAuthKey { made() }
fn lent<T: Lend<Out<u8> = DeviceAuthKey>>() { let key = T::Out::<u8>::generate(); }
