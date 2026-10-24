// SPDX-License-Identifier: AGPL-3.0-only
//! Unit tests of the generator-trait rule. The same spellings, planted in a
//! whole crate, are in `fixtures/bad-rng-impls` and
//! `fixtures/adversarial/rng-impl-escapes`.

use super::{RNG_IMPL_SITES, RNG_TRAIT_NAMES, allowed_rng_traits, findings};

fn lines(src: &str) -> Vec<usize> {
    findings(src, &[])
        .into_iter()
        .map(|finding| finding.line)
        .collect()
}

fn details(src: &str) -> String {
    findings(src, &[])
        .into_iter()
        .map(|finding| finding.detail)
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_six_traits_of_the_card_are_in_the_list() {
    for name in [
        "RngCore",
        "TryRngCore",
        "CryptoRng",
        "TryCryptoRng",
        "SeedableRng",
        "BlockRngCore",
    ] {
        assert!(RNG_TRAIT_NAMES.contains(&name), "{name}");
    }
}

#[test]
fn every_listed_trait_is_refused_in_its_plain_spelling() {
    for name in RNG_TRAIT_NAMES {
        let src = format!("struct W;\nimpl {name} for W {{}}\n");
        assert_eq!(lines(&src), vec![2], "{name}");
        assert!(
            details(&src).contains(&format!("`impl {name} for")),
            "{name}"
        );
    }
}

#[test]
fn every_spelling_of_the_path_is_refused() {
    for header in [
        "impl rand_core::RngCore for W",
        "impl ::rand_core::RngCore for W",
        "impl ::rand_core::block::BlockRngCore for W",
        "impl $crate::RngCore for W",
        "impl rand::rand_core::TryRng for W",
        "impl crate::local::SeedableRng for W",
        "impl self::inner::CryptoRng for W",
        "impl super::RngCore for W",
        "impl r#RngCore for W",
        "impl rand_core::r#RngCore for W",
        "impl SeedableRng<[u8; 32]> for W",
        "impl<T> RngCore for W<T>",
        "impl<T: Clone + Send> RngCore for W<T>",
        "impl<T> rand_core::RngCore for W<T> where T: Clone",
        "impl<F: Fn() -> u8> RngCore for W<F>",
        "impl<const N: usize, T: Tr<{ N > 2 }>> RngCore for W<T>",
        "impl<const N: usize> RngCore for W<N>",
        "impl<'a, T: ?Sized> RngCore for &'a mut T",
        "impl<T> RngCore for Box<T>",
        "unsafe impl RngCore for W",
        "pub(crate) unsafe impl<T> CryptoRng for W<T>",
        "impl !RngCore for W",
        "impl\n    RngCore\n    for\n    W",
    ] {
        let src = format!("{header} {{}}\n");
        assert!(!lines(&src).is_empty(), "{header}");
    }
}

#[test]
fn a_header_that_spans_lines_is_reported_on_the_trait_line() {
    let src = "impl<T>\n    rand_core::\n    RngCore\n    for W<T> {}\n";
    assert_eq!(lines(src), vec![3]);
}

#[test]
fn nested_modules_functions_and_blocks_are_scanned() {
    let src = "\
mod outer {
    pub mod inner {
        pub struct W;
        impl rand_core::RngCore for W {}
    }
}
fn make() {
    struct Local;
    impl TryRng for Local {}
    {
        impl SeedableRng for Local {}
    }
}
const _: () = {
    impl CryptoRng for Q {}
};
trait T { fn f() { impl Rng for Z {} } }
";
    assert_eq!(lines(src), vec![4, 9, 11, 15, 17]);
}

#[test]
fn a_re_export_through_a_local_module_keeps_the_trait_name() {
    let src = "\
mod reexport { pub use rand_core::RngCore; }
impl reexport::RngCore for W {}
pub use rand_core::*;
impl RngCore for V {}
";
    assert_eq!(lines(src), vec![2, 4]);
}

#[test]
fn a_rename_of_a_generator_trait_is_refused_so_no_alias_can_hide_an_impl() {
    for src in [
        "use rand_core::RngCore as R;",
        "pub use rand_core::RngCore as R;",
        "pub(crate) use ::rand_core::{CryptoRng as Safe, RngCore as _};",
        "use rand::{SeedableRng as Seed};",
        "use rand_core::block::{BlockRngCore as Block};",
        "use rand::TryRng as r#Alias;",
        "mod m { pub use rand_core::Rng as Gen; }",
    ] {
        let found = details(src);
        assert!(
            found.contains("renames a generator trait"),
            "{src}: {found}"
        );
    }
    // The rename is refused before any use of the alias, so this is one finding.
    let both = "use rand_core::RngCore as R;\nstruct W;\nimpl R for W {}\n";
    assert_eq!(lines(both), vec![1]);
}

#[test]
fn an_import_as_underscore_and_plain_imports_are_fine() {
    let src = "\
use rand_core::RngCore as _;
use rand_core::{CryptoRng as _, TryRng};
use rand_core::RngCore;
use rand_core::SeedableRng;
";
    assert_eq!(lines(src), Vec::<usize>::new());
}

#[test]
fn impls_written_inside_a_macro_rules_body_are_scanned() {
    let src = "\
macro_rules! make_rng {
    ($t:ty) => {
        impl RngCore for $t {}
        impl<T> $crate::CryptoRng for Wrapper<T> {}
    };
}
";
    assert_eq!(lines(src), vec![3, 4]);
}

#[test]
fn a_trait_the_guard_cannot_read_is_refused() {
    for header in [
        "impl $tr for $t",
        "impl<$($g),*> $tr for $t",
        "impl $crate::$tr for $t",
        "impl [<$prefix Core>] for $t",
        "impl (RngCore) for W",
    ] {
        let src = format!("{header} {{}}\n");
        assert!(!lines(&src).is_empty(), "{header}");
    }
    assert!(details("impl $tr for $t {}").contains("macro fragment"));
    assert!(details("impl [<$a Core>] for $t {}").contains("bracket group"));
}

#[test]
fn a_fragment_in_the_arguments_or_the_type_is_not_a_trait_position() {
    let src = "\
macro_rules! m { ($t:ty, $n:expr) => {
    impl From<$t> for X {}
    impl Tr<{ $n + 1 }> for Y<$t> {}
    impl<$t> Other for $t {}
    impl Foo for $t where $t: RngCore {}
} }
";
    assert_eq!(lines(src), Vec::<usize>::new());
}

#[test]
fn an_impl_header_that_never_ends_is_refused() {
    for src in [
        "impl Foo",
        "impl<T",
        "fn f() -> impl",
        "impl Foo<{ 1",
        "impl (",
    ] {
        let found = details(src);
        assert!(found.contains("never ends"), "{src}: {found}");
    }
}

#[test]
fn empty_and_comment_only_sources_have_nothing_to_report() {
    for src in [
        "",
        "\n\n",
        "// impl RngCore for W {}\n",
        "/* impl CryptoRng for W {} */",
    ] {
        assert_eq!(lines(src), Vec::<usize>::new(), "{src:?}");
    }
}

#[test]
fn implementations_of_other_traits_and_non_implementations_are_fine() {
    let src = r#"
struct W;
impl W { fn new() -> Self { W } }
impl Clone for W { fn clone(&self) -> Self { W } }
impl<T: RngCore> Wrapper for T {}
impl<T> Wrapper for T where T: RngCore + CryptoRng {}
impl Wrapper for Box<dyn RngCore> {}
impl From<Box<dyn RngCore>> for W { fn from(_: Box<dyn RngCore>) -> Self { W } }
impl Tr<RngCore> for W {}
impl RngExt for W {}
impl MyRngCore for W {}
impl RngCoreLike for W {}
impl Distribution<u8> for W {}
fn arg(r: impl RngCore, s: &mut impl CryptoRng) -> impl Rng { for x in 0..3 {} todo!() }
fn ret() -> impl RngCore + 'static { for x in 0..3 {} todo!() }
fn bound<R: RngCore + ?Sized>(r: &mut R) where R: CryptoRng { for x in 0..3 {} }
fn dynamic(r: &mut dyn RngCore) { for x in 0..3 {} }
fn nested(v: Vec<impl RngCore>, n: u8) { for x in 0..3 {} }
type Alias = Box<dyn TryRng>;
const S: &str = "impl RngCore for W {}";
// impl RngCore for W {}
/// impl CryptoRng for W {}
trait Mine: RngCore {}
"#;
    assert_eq!(lines(src), Vec::<usize>::new(), "{}", details(src));
}

#[test]
fn test_code_is_exempt_and_nothing_else_is() {
    let exempt = "\
#[cfg(test)]
mod tests {
    impl RngCore for Fake {}
    use rand_core::RngCore as R;
}
#[cfg(test)]
impl TryRng for Fake {}
#[cfg(test)] impl CryptoRng for Fake {}
";
    assert_eq!(lines(exempt), Vec::<usize>::new());
    assert_eq!(
        lines("#![cfg(test)]\nimpl RngCore for Fake {}\n"),
        Vec::<usize>::new()
    );
    assert_eq!(
        lines("#![allow(dead_code)]\n#![cfg(test)]\nimpl RngCore for Fake {}\n"),
        Vec::<usize>::new()
    );
    // The first line is the attribute, the impl is the second.
    for attribute in [
        "#[cfg(all(test, unix))]",
        "#[cfg(any(test, feature = \"x\"))]",
        "#[cfg(not(test))]",
        "#[cfg_attr(test, derive(Debug))]",
        "#[test]",
        "#[cfg(feature = \"test-support\")]",
        "#[cfg(debug_assertions)]",
    ] {
        let src = format!("{attribute}\nimpl RngCore for Fake {{}}\n");
        assert_eq!(lines(&src), vec![2], "{attribute}");
    }
    let after = "#[cfg(test)]\nmod tests {}\nimpl RngCore for Real {}\n";
    assert_eq!(lines(after), vec![3]);
    let hidden = "hide!(#![cfg(test)]);\nimpl RngCore for Real {}\n";
    assert_eq!(lines(hidden), vec![2]);
}

#[test]
fn an_approved_site_may_implement_only_the_traits_it_lists() {
    let src = "impl RngCore for A {}\nimpl CryptoRng for A {}\nimpl TryRng for A {}\n";
    let found = |allowed: &[&str]| -> Vec<usize> {
        findings(src, allowed)
            .into_iter()
            .map(|finding| finding.line)
            .collect()
    };
    assert_eq!(found(&["RngCore", "CryptoRng"]), vec![3]);
    assert_eq!(found(&["TryRng"]), vec![1, 2]);
    assert_eq!(found(&[]), vec![1, 2, 3]);
    // Aliases, fragments and unreadable headers are refused in a site too.
    let escapes = "use rand_core::RngCore as R;\nimpl $tr for A {}\nimpl";
    assert_eq!(
        findings(escapes, &["RngCore", "CryptoRng", "TryRng"]).len(),
        3
    );
}

#[test]
fn the_site_table_is_well_formed_and_looked_up_by_crate_and_file() {
    for site in RNG_IMPL_SITES {
        assert!(!site.traits.is_empty(), "{}", site.file);
        assert!(!site.reason.is_empty(), "{}", site.file);
        for name in site.traits {
            assert!(RNG_TRAIT_NAMES.contains(name), "{name}");
        }
        assert_eq!(allowed_rng_traits(site.crate_name, site.file), site.traits);
    }
    assert_eq!(
        allowed_rng_traits("pigeon-crypto", "src/other.rs"),
        &[] as &[&str]
    );
    assert_eq!(
        allowed_rng_traits("pigeon-net", "src/random.rs"),
        &[] as &[&str]
    );
}
