// SPDX-License-Identifier: AGPL-3.0-only
//! Unit tests of the device-key scan, one behaviour each. The fixture
//! workspaces are in `tests/device_key.rs` and `tests/adversarial.rs`.

use super::{associated_functions, findings};

const SDK: (&str, &str) = ("pigeon-sdk", "src/lib.rs");
const TEMPORARY: (&str, &str) = (
    "pigeon-crypto",
    "src/identity_records/linking_bundle/temporary.rs",
);
const STAND_IN: (&str, &str) = (
    "pigeon-crypto",
    "src/identity_records/device_join/stand_in.rs",
);
const INTRO: (&str, &str) = ("pigeon-node", "src/intro/service.rs");
const KEY_WRAP: (&str, &str) = ("pigeon-crypto", "src/local_protection/device_key_wrap.rs");
const DEFINING: (&str, &str) = ("pigeon-crypto", "src/device_auth.rs");

fn lines_in(place: (&str, &str), src: &str) -> Vec<usize> {
    findings(src, place.0, place.1)
        .into_iter()
        .map(|finding| finding.line)
        .collect()
}

fn lines(src: &str) -> Vec<usize> {
    lines_in(SDK, src)
}

fn none() -> Vec<usize> {
    Vec::new()
}

#[test]
fn generate_through_the_type_is_reported_outside_the_sites() {
    let src = "\
fn a() { let key = DeviceAuthKey::generate(); }
fn b() { let key = pigeon_crypto::device_auth::DeviceAuthKey::generate(); }
fn c() { let key = crate::device_auth::DeviceAuthKey::generate(); }
fn d() { let key = ::pigeon_crypto::device_auth::DeviceAuthKey::generate(); }
fn e() { let key = r#DeviceAuthKey::r#generate(); }
";
    assert_eq!(lines(src), vec![1, 2, 3, 4, 5]);
}

#[test]
fn generate_through_the_type_is_allowed_in_every_site() {
    let src = "fn a() { let key = DeviceAuthKey::generate()?; }\n";
    assert_eq!(lines_in(TEMPORARY, src), none());
    assert_eq!(lines_in(STAND_IN, src), none());
    assert_eq!(lines_in(INTRO, src), none());
}

#[test]
fn a_site_file_name_in_another_crate_is_no_site() {
    let src = "fn a() { let key = DeviceAuthKey::generate()?; }\n";
    assert_eq!(lines_in(("pigeon-sdk", INTRO.1), src), vec![1]);
    assert_eq!(lines_in(("pigeon-node", TEMPORARY.1), src), vec![1]);
}

#[test]
fn the_function_passed_as_a_value_is_reported() {
    let src = "\
fn a() { let make = DeviceAuthKey::generate; }
fn b() { let keys: Vec<_> = (0..2).map(|_| DeviceAuthKey::generate()).collect(); }
fn c() { let keys = std::iter::repeat_with(DeviceAuthKey::generate); }
";
    assert_eq!(lines(src), vec![1, 2, 3]);
}

#[test]
fn self_generate_inside_an_impl_of_the_type_is_reported() {
    let src = "\
impl Maker for DeviceAuthKey {
    fn make() -> Self { Self::generate().unwrap_or_else(|_| todo!()) }
}
impl Maker for pigeon_crypto::device_auth::DeviceAuthKey {
    fn make() -> Self { <Self>::generate().unwrap() }
}
impl<T: Bound> Maker for &DeviceAuthKey where T: Other {
    fn make() -> Self { Self::generate() }
}
";
    assert_eq!(lines(src), vec![2, 5, 8]);
}

#[test]
fn self_in_an_impl_of_another_type_is_not_the_type() {
    let src = "\
impl RootKey {
    fn fresh() -> Self { Self::generate(None) }
}
impl From<DeviceAuthKey> for Wrapper {
    fn from(key: DeviceAuthKey) -> Self { Self::generate() }
}
impl DeviceAuthKey {
    fn outer() {
        struct Inner;
        impl Inner { fn fresh() -> Self { Self::generate() } }
    }
}
";
    assert_eq!(lines(src), none());
}

#[test]
fn an_impl_trait_argument_is_not_an_impl_block() {
    let src = "\
impl TemporaryIdentity {
    pub fn with_device_key<R>(&self, show: impl FnOnce(&DeviceAuthKey) -> R) -> R {
        Self::generate_with(show)
    }
    fn other() -> Self { Self::generate() }
}
";
    assert_eq!(lines(src), none());
}

#[test]
fn a_const_argument_in_an_impl_header_does_not_end_it() {
    let src = "\
impl Maker<{ 32 }> for DeviceAuthKey {
    fn make() -> Self { Self::generate() }
}
";
    assert_eq!(lines(src), vec![2]);
}

#[test]
fn qualified_and_generic_paths_around_the_type_are_reported() {
    let src = "\
fn a() { <DeviceAuthKey>::generate(); }
fn b() { <DeviceAuthKey as Maker>::generate(); }
fn c() { Holder::<DeviceAuthKey>::generate(); }
fn d() { <Wrapper<pigeon_crypto::device_auth::DeviceAuthKey> as Maker>::generate(); }
fn e() { ::generate(); }
";
    // `b` breaks two forms on one line (`as`, and the qualified path).
    assert_eq!(lines(src), vec![1, 2, 2, 3, 4, 5]);
}

#[test]
fn qualified_and_generic_paths_of_other_types_are_allowed() {
    let src = "\
fn a() { let key = <SigningKey<MlDsa65> as ml_dsa::Generate>::generate(); }
fn b() { <K as Maker>::generate(); Holder::<u8>::generate(); }
fn c(f: impl Fn() -> u8) { <Vec<[u8; 2]> as Maker>::generate(); }
impl Maker for Holder { fn make() -> Self { <Self>::generate() } }
";
    assert_eq!(lines(src), none());
}

#[test]
fn a_qualified_path_that_never_opens_is_reported() {
    assert_eq!(lines("fn a() { x > y; Holder>::generate(); }\n"), vec![1]);
}

#[test]
fn macro_fragments_before_generate_are_reported() {
    let src = "\
macro_rules! make { ($t:ty) => { <$t>::generate() }; }
macro_rules! call { ($t:ident) => { $t::generate() }; }
macro_rules! pasted { () => { paste::paste! { [<Device AuthKey>]::generate() } }; }
macro_rules! fine { () => { $crate::random::generate() }; }
macro_rules! also_fine { () => { $crate::generate() }; }
";
    assert_eq!(lines(src), vec![1, 2, 3]);
}

#[test]
fn renames_of_the_type_are_reported() {
    let src = "\
use pigeon_crypto::device_auth::DeviceAuthKey as Key;
use pigeon_crypto::device_auth::{DeviceAuthKey as Other, DeviceAuthPublicKey};
use pigeon_crypto::device_auth::{DeviceAuthPublicKey, r#DeviceAuthKey as Raw};
use pigeon_crypto::device_auth::DeviceAuthKey as _;
";
    assert_eq!(lines(src), vec![1, 2, 3]);
}

#[test]
fn type_aliases_of_the_type_are_reported() {
    let src = "\
type Key = DeviceAuthKey;
pub(crate) type Key2 = pigeon_crypto::device_auth::DeviceAuthKey;
impl Maker for Wrapper { type Output = DeviceAuthKey; }
impl Maker for DeviceAuthKey { type Output = Self; }
type Keys = Vec<DeviceAuthKey>;
";
    assert_eq!(lines(src), vec![1, 2, 3, 4, 5]);
}

#[test]
fn the_type_in_a_macro_or_an_attribute_is_reported() {
    let src = "\
fn a() { make!(DeviceAuthKey); }
fn b() { crate::macros::make![pigeon_crypto::device_auth::DeviceAuthKey]; }
fn c() { make!(\"DeviceAuthKey\"); }
macro_rules! named { () => { DeviceAuthKey }; }
#[make_key(DeviceAuthKey)]
struct Holder;
#[make_key(name = \"pigeon_crypto::device_auth::DeviceAuthKey\")]
struct Other;
impl Maker for DeviceAuthKey { fn make() -> Self { build!(Self) } }
";
    assert_eq!(lines(src), vec![1, 2, 3, 4, 5, 7, 9]);
}

#[test]
fn a_negation_is_not_a_macro_call() {
    let src = "fn a(key: &DeviceAuthKey) -> bool { if !(check(key)) { true } else { false } }\n";
    assert_eq!(lines(src), none());
}

#[test]
fn associated_functions_outside_the_table_are_reported() {
    let src = "\
fn a() { DeviceAuthKey::generate_unhedged(); }
fn b() { DeviceAuthKey::from_bytes(&[0; 32]); }
fn c() { DeviceAuthKey::default(); }
fn d() { DeviceAuthKey::<>::generate(); }
";
    // `d` breaks two forms on one line: the turbofish after the type, and the
    // path before `::generate`, whose first segment is the type.
    assert_eq!(lines(src), vec![1, 2, 3, 4, 4]);
}

#[test]
fn reviewed_associated_functions_are_allowed_anywhere() {
    let src = "\
fn a(root_key: &RootKey) { let key = DeviceAuthKey::generate_hedged(root_key)?; }
fn b() { let key = DeviceAuthKey::open(&root_key, &wrapped, id)?; }
fn c(key: &DeviceAuthKey) { DeviceAuthKey::sign(key, b\"m\"); DeviceAuthKey::public_key(key); }
";
    assert_eq!(lines(src), none());
}

#[test]
fn the_key_block_functions_are_allowed_only_in_the_key_wrap() {
    let src = "\
impl DeviceAuthKey {
    fn open() -> Self { let mut key = Self::zeroed(); fill(DeviceAuthKey::fill_in_place(&mut key)); key }
}
";
    assert_eq!(lines_in(KEY_WRAP, src), none());
    assert_eq!(lines_in(TEMPORARY, src), vec![2, 2]);
}

#[test]
fn the_defining_file_may_build_the_key_only_in_its_constructors() {
    let src = "\
pub struct DeviceAuthKey(Secret<[u8; 32]>);
impl ZeroizeOnDrop for DeviceAuthKey {}
impl DeviceAuthKey {
    pub fn generate() -> Result<Self, CryptoError> { let mut key = Self(Secret::zeroed()); Ok(key) }
    pub fn generate_hedged(root_key: &RootKey) -> Result<Self, CryptoError> { Ok(Self(Secret::zeroed())) }
    pub(crate) fn zeroed() -> Self { Self(Secret::zeroed()) }
    pub fn public_key(&self) -> Result<DeviceAuthPublicKey, CryptoError> { public_of(self) }
    pub fn quick() -> Self { Self(Secret::zeroed()) }
    pub fn braced() -> Self { Self { 0: Secret::zeroed() } }
    pub fn mapped(secret: Option<Secret<[u8; 32]>>) -> Option<Self> { secret.map(Self) }
}
pub fn sneaky() -> DeviceAuthKey { DeviceAuthKey(Secret::zeroed()) }
";
    // One finding per line: the two `Self` (or `DeviceAuthKey`) of a line give
    // the same message, and findings are deduplicated by line and message.
    assert_eq!(lines_in(DEFINING, src), vec![8, 9, 10, 12]);
}

#[test]
fn the_same_file_elsewhere_is_not_the_defining_file() {
    let src = "pub fn sneaky() -> DeviceAuthKey { todo!() }\n";
    assert_eq!(lines_in(("pigeon-sdk", DEFINING.1), src), none());
}

#[test]
fn other_generate_forms_are_allowed() {
    let src = "\
fn generate() {}
fn a() { let key = RootKey::generate(None); }
fn b() { let pair = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng); }
fn c() { generate(identity, device_id); let x = builder.generate; }
fn d<T: Maker>() -> T { T::generate() }
fn e() { let key = WrappedDeviceAuthKey::generate(); let other = DeviceAuthKeyLike::generate(); }
fn f() { super::generate(); self::generate(); crate::prekeys::generate(); }
";
    assert_eq!(lines(src), none());
}

#[test]
fn the_type_as_a_type_is_allowed() {
    let src = "\
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey as Public};
pub use pigeon_crypto::device_auth::*;
struct Holder { key: DeviceAuthKey, keys: Vec<DeviceAuthKey> }
fn a(key: &DeviceAuthKey) -> Result<DeviceAuthKey, Error> { todo!() }
fn b<K: Into<DeviceAuthKey>>(key: K) where K: Iterator<Item = u8> {}
";
    assert_eq!(lines(src), none());
}

#[test]
fn comments_and_strings_outside_macros_are_not_reported() {
    let src = r#"
// DeviceAuthKey::generate() in a comment.
/// `DeviceAuthKey::generate` in a doc comment.
const A: &str = "DeviceAuthKey::generate()";
fn b() -> Result<(), Error> { Err(Error::new("DeviceAuthKey generate")) }
"#;
    assert_eq!(lines(src), none());
}

#[test]
fn a_comment_between_the_segments_does_not_hide_the_call() {
    let src = "fn a() { DeviceAuthKey/* hidden */::/* hidden */generate(); }\n";
    assert_eq!(lines(src), vec![1]);
}

#[test]
fn test_code_is_skipped() {
    let src = "\
fn real() {}
#[cfg(test)]
mod tests {
    fn t() { let key = DeviceAuthKey::generate(); }
}
fn after() { let key = DeviceAuthKey::generate(); }
";
    assert_eq!(lines(src), vec![6]);
    let whole_file = "#![cfg(test)]\nfn t() { DeviceAuthKey::generate(); }\n";
    assert_eq!(lines(whole_file), none());
}

#[test]
fn the_message_names_the_sites_and_the_hedged_constructor() {
    let found = findings("fn a() { DeviceAuthKey::generate(); }", SDK.0, SDK.1);
    let detail = &found[0].detail;
    assert!(detail.contains("generate_hedged"), "{detail}");
    assert!(
        detail.contains("pigeon-crypto: src/identity_records/linking_bundle/temporary.rs"),
        "{detail}"
    );
    assert!(
        detail.contains("pigeon-node: src/intro/service.rs"),
        "{detail}"
    );
}

#[test]
fn associated_functions_lists_the_functions_of_every_impl_of_the_type() {
    let src = "\
impl DeviceAuthKey {
    pub fn generate() -> Self { fn helper() {} todo!() }
    fn scalar(&self) {}
}
impl ZeroizeOnDrop for DeviceAuthKey {}
impl DeviceAuthPublicKey { pub fn verify(&self) {} }
impl DeviceAuthKey { pub fn wrap(&self) {} }
#[cfg(test)]
impl DeviceAuthKey { fn only_in_tests() {} }
";
    assert_eq!(associated_functions(src), ["generate", "scalar", "wrap"]);
}

#[test]
fn self_in_an_impl_of_a_generic_alias_of_the_type_is_the_type() {
    // PS-724 review 1: `Id<DeviceAuthKey>` is `DeviceAuthKey` itself.
    let src = "\
type Id<T> = T;
impl Mk for Id<DeviceAuthKey> { fn mk() -> Self { Self::generate().unwrap() } }
impl Mk for Id<Id<crate::device_auth::DeviceAuthKey>> { fn mk() -> Self { Self::generate() } }
";
    assert_eq!(lines(src), vec![2, 3]);
}

#[test]
fn self_in_an_impl_of_a_generic_around_the_type_is_an_accepted_false_positive() {
    let src = "impl Holder<DeviceAuthKey> { fn fresh() -> Self { Self::generate() } }\n";
    assert_eq!(lines(src), vec![1]);
}

#[test]
fn self_in_a_macro_rules_body_may_be_the_type() {
    // `Self` is not hygienic: the macro can expand inside `impl DeviceAuthKey`.
    let src = "\
macro_rules! builds { () => { Self::generate() }; }
macro_rules! fine { () => { Self::new() }; }
macro_rules! other { () => { RootKey::generate() }; }
";
    assert_eq!(lines(src), vec![1, 2]);
}

#[test]
fn projections_through_an_angle_group_around_the_type_are_reported() {
    // PS-724 review 2: every angle group of the path is read, for every row
    // that restricts its callers.
    let src = "\
fn a() { <W<DeviceAuthKey> as Tr>::Out::generate(); }
fn b() { <W<DeviceAuthKey> as Tr>::Out::zeroed(); }
fn c() { <W<DeviceAuthKey> as Tr>::Out::fill_in_place(); }
fn d() { Holder::<DeviceAuthKey>::Inner::zeroed(); }
fn e() { outer::Holder::<u8, DeviceAuthKey>::Inner::More::generate(); }
impl Maker for DeviceAuthKey { fn f() { <W<Self> as Tr>::Out::generate(); } }
";
    assert_eq!(lines(src), vec![1, 2, 3, 4, 5, 6]);
}

#[test]
fn projections_and_paths_of_other_types_are_allowed() {
    let src = "\
fn a() { <W<RootKey> as Tr>::Out::generate(); }
fn b() { Secret::<[u8; 32]>::zeroed(); }
fn c() { ::rand::rngs::OsRng::generate(); }
fn d() { $crate::random::generate(); }
fn e<T: Tr>() { T::Out::zeroed(); }
";
    assert_eq!(lines(src), none());
}

#[test]
fn macro_fragments_and_built_names_in_a_projection_are_reported() {
    let src = "\
macro_rules! m { ($t:ty) => { <W<$t> as Tr>::Out::zeroed() }; }
fn b() { paste! { [<Device AuthKey>]::Out::generate() } }
";
    assert_eq!(lines(src), vec![1, 2]);
}

#[test]
fn a_free_function_named_like_a_constructor_is_no_constructor() {
    // PS-724 review 3a.
    let src = "\
pub struct DeviceAuthKey(Secret);
pub fn generate() -> DeviceAuthKey { DeviceAuthKey(Secret::zeroed()) }
pub fn zeroed() -> DeviceAuthKey { DeviceAuthKey(Secret::zeroed()) }
";
    assert_eq!(lines_in(DEFINING, src), vec![2, 3]);
}

#[test]
fn a_trait_function_named_like_a_constructor_is_no_constructor() {
    // PS-724 review 3b.
    let src = "\
pub trait Fresh { fn zeroed() -> Self; }
impl Fresh for DeviceAuthKey { fn zeroed() -> Self { Self(Secret::zeroed()) } }
impl DeviceAuthKey { fn generate() -> Self { fn zeroed() -> DeviceAuthKey { DeviceAuthKey(Secret::zeroed()) } zeroed() } }
";
    assert_eq!(lines_in(DEFINING, src), vec![2, 3]);
}

#[test]
fn a_module_or_a_macro_call_in_the_defining_file_is_reported() {
    // PS-724 review 3c, 3d and r2 finding 2: the field is visible in
    // descendant modules and in included code, and a macro defined in
    // another file can declare a child module (`declare!(raw);` with the
    // body `mod $n;`).
    let src = "\
mod raw;
pub mod inline { pub fn f() {} }
include!(\"device_auth_extra.rs\");
const TEXT: &str = include_str!(\"text.rs\");
declare!(hidden);
crate::declare! { hidden }
fn f() -> Vec<u8> { vec![0; 32] }
#[derive(Clone)]
#[cfg(test)]
mod tests { fn t() { declare!(raw); assert!(true); } }
";
    assert_eq!(lines_in(DEFINING, src), vec![1, 2, 3, 4, 5, 6, 7]);
}

#[test]
fn a_module_or_a_macro_call_elsewhere_is_allowed() {
    let src = "mod raw;\ninclude!(\"extra.rs\");\ndeclare!(raw);\n";
    assert_eq!(lines_in(KEY_WRAP, src), none());
    assert_eq!(lines(src), none());
}

#[test]
fn the_type_bound_to_an_associated_type_is_reported() {
    // PS-724 r2 finding 1: `T::Out`, `<T as Tr>::Out` and `<T::Out>` name
    // the key while no path names the type.
    let src = "\
fn a<T: Tr<Out = DeviceAuthKey>>() { T::Out::generate(); }
fn b<T: Tr<Out = DeviceAuthKey>>() { <T as Tr>::Out::generate(); }
fn c<T: Tr<Out = DeviceAuthKey>>() { <T::Out>::generate(); }
fn d<T>() where T: Tr<Out = DeviceAuthKey> { T::Out::generate(); }
fn e<T: Tr<Out = pigeon_crypto::device_auth::DeviceAuthKey>>() {}
";
    assert_eq!(lines(src), vec![1, 2, 3, 4, 5]);
}

#[test]
fn every_binding_place_of_the_type_is_reported() {
    let src = "\
struct W<T = DeviceAuthKey>(T);
trait G<T = DeviceAuthKey> {}
trait S: Tr<Out = DeviceAuthKey> {}
fn a(maker: impl Tr<Out = DeviceAuthKey>) {}
fn b(maker: Box<dyn Tr<Out = DeviceAuthKey>>) {}
fn c<I: Iterator<Item = DeviceAuthKey>>(keys: I) {}
fn d<T: Tr<Out = Vec<DeviceAuthKey>>>() {}
fn e<T: Tr<Item = u8, Out = DeviceAuthKey>>() {}
fn f<T: Lend<Out<u8> = DeviceAuthKey>>() { T::Out::<u8>::generate(); }
fn g<T: Lend<Out<'a> = DeviceAuthKey>>() {}
";
    assert_eq!(lines(src), vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
}

#[test]
fn the_type_as_the_output_of_the_fn_sugar_is_reported() {
    // `F::Output::generate()` names the key through the `Output` binding.
    let src = "\
fn a<F: FnOnce() -> DeviceAuthKey>(make: F) { F::Output::generate(); }
fn b<F>() where F: Fn(u8) -> DeviceAuthKey {}
trait S: FnMut() -> DeviceAuthKey {}
fn c(make: Box<dyn AsyncFn() -> DeviceAuthKey>) {}
fn d<F: FnOnce() -> Result<DeviceAuthKey, Error>>() {}
";
    assert_eq!(lines(src), vec![1, 2, 3, 4, 5]);
}

#[test]
fn the_type_in_returns_arguments_and_comparisons_is_no_binding() {
    let src = "\
fn a() -> DeviceAuthKey { todo() }
fn b<F: FnOnce(&DeviceAuthKey) -> u8>(use_key: F) {}
fn c<I: Iterator<Item = u8>>(bytes: I) { let held: Vec<u8> = DeviceAuthKey::generate_hedged(root); }
fn d() { let same = ok == DeviceAuthKey::generate_hedged(root).is_ok(); let less = ok <= DeviceAuthKey::generate_hedged(root).is_ok(); }
fn e() { match size { _ => DeviceAuthKey::generate_hedged(root) } }
fn f() { let k: Option<DeviceAuthKey> = None; let n = a < b && DeviceAuthKey::generate_hedged(root).is_ok(); }
fn g() -> impl Fn() -> u8 { let key = make::<DeviceAuthKey>(); move || 0 }
fn h() { let more = ok >= DeviceAuthKey::generate_hedged(root).is_ok(); }
fn i() { let both = a < b && ok >= DeviceAuthKey::generate_hedged(root).is_ok(); }
";
    assert_eq!(lines(src), none());
}
