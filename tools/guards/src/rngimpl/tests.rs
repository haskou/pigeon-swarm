// SPDX-License-Identifier: AGPL-3.0-only
//! Unit tests of the generator-trait rule. The same spellings, planted in a
//! whole crate, are in `fixtures/bad-rng-impls` and
//! `fixtures/adversarial/rng-impl-escapes`.

use super::{AllowedImpl, RNG_IMPL_SITES, RNG_TRAIT_NAMES, allowed_rng_impls, findings};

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
        "impl #tr for #name",
        "impl<T> #tr<T> for W<T>",
        "impl ::#krate::#tr for #name",
    ] {
        let src = format!("{header} {{}}\n");
        assert!(!lines(&src).is_empty(), "{header}");
    }
    assert!(details("impl $tr for $t {}").contains("macro fragment"));
    assert!(details("impl [<$a Core>] for $t {}").contains("bracket group"));
    assert!(details("impl #tr for #name {}").contains("quote interpolation"));
}

#[test]
fn a_quote_interpolation_outside_the_trait_position_is_fine() {
    let src = "\
fn expand(name: &Ident, ty: &Type) -> TokenStream {
    quote! {
        impl From<#ty> for #name {}
        impl<T: Bound<#ty>> Other for #name {}
        impl Display for #name {}
    }
}
";
    assert_eq!(lines(src), Vec::<usize>::new(), "{}", details(src));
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

/// A pinned implementation, for the tests below.
const fn pin(trait_name: &'static str, self_type: &'static str) -> AllowedImpl {
    AllowedImpl {
        trait_name,
        self_type,
    }
}

fn site_lines(src: &str, allowed: &[AllowedImpl]) -> Vec<usize> {
    findings(src, allowed)
        .into_iter()
        .map(|finding| finding.line)
        .collect()
}

#[test]
fn an_approved_site_may_implement_only_the_traits_it_lists() {
    let src = "impl RngCore for A {}\nimpl CryptoRng for A {}\nimpl TryRng for A {}\n";
    let both = [pin("RngCore", "A"), pin("CryptoRng", "A")];
    assert_eq!(site_lines(src, &both), vec![3]);
    assert_eq!(site_lines(src, &[pin("TryRng", "A")]), vec![1, 2]);
    assert_eq!(site_lines(src, &[]), vec![1, 2, 3]);
    // Aliases, fragments and unreadable headers are refused in a site too.
    let escapes = "use rand_core::RngCore as R;\nimpl $tr for A {}\nimpl";
    let all = [
        pin("RngCore", "A"),
        pin("CryptoRng", "A"),
        pin("TryRng", "A"),
    ];
    assert_eq!(findings(escapes, &all).len(), 3);
}

#[test]
fn a_second_impl_of_a_pinned_trait_for_the_pinned_type_is_refused() {
    let src = "impl RngCore for A {}\nimpl RngCore for A {}\nmod m { impl RngCore for A {} }\n";
    let found = findings(src, &[pin("RngCore", "A")]);
    assert_eq!(found.iter().map(|f| f.line).collect::<Vec<_>>(), vec![2, 3]);
    assert!(
        found[0].detail.contains("a second implementation"),
        "{found:?}"
    );
    // Listing the pair twice allows two impls, and no third.
    let twice = [pin("RngCore", "A"), pin("RngCore", "A")];
    assert_eq!(site_lines(src, &twice), vec![3]);
}

#[test]
fn a_pinned_trait_for_another_type_is_refused_and_the_message_names_the_pinned_type() {
    let src = "impl RngCore for Other {}\nimpl RngCore for Box<A> {}\nimpl RngCore for &mut A {}\n";
    let found = findings(src, &[pin("RngCore", "A")]);
    assert_eq!(
        found.iter().map(|f| f.line).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    for finding in &found {
        assert!(
            finding
                .detail
                .contains("not for the type the approved site pins (A)"),
            "{finding:?}"
        );
    }
}

#[test]
fn the_self_type_is_read_whole_through_generics_lifetimes_and_where_clauses() {
    for (header, self_type) in [
        ("impl RngCore for Wrapper<T>", "Wrapper<T>"),
        ("impl<'a> RngCore for Wrapper<'a>", "Wrapper<'a>"),
        ("impl RngCore for crate::a::B", "crate::a::B"),
        ("impl RngCore for Wrapper < T >", "Wrapper<T>"),
        ("impl RngCore for Wrapper<{ N + 1 }>", "Wrapper<{N+1}>"),
        ("impl<T> RngCore for W<T> where T: Clone", "W<T>"),
        ("impl RngCore for $t", "$t"),
        ("impl RngCore for [u8; 4]", "[u8;4]"),
    ] {
        let src = format!("{header} {{}}\n");
        let found = findings(&src, &[]);
        assert_eq!(found.len(), 1, "{header}");
        assert!(
            found[0]
                .detail
                .starts_with(&format!("`impl RngCore for {self_type}`")),
            "{header}: {}",
            found[0].detail
        );
        // Pinned under exactly that text, the same header passes.
        assert_eq!(
            site_lines(&src, &[pin("RngCore", self_type)]),
            Vec::<usize>::new(),
            "{header}"
        );
    }
}

#[test]
fn a_macro_fragment_as_the_self_type_does_not_match_a_named_pin() {
    let src = "macro_rules! m { ($t:ty) => { impl RngCore for $t {} } }\n";
    assert_eq!(site_lines(src, &[pin("RngCore", "A")]), vec![1]);
}

#[test]
fn the_site_table_is_well_formed_and_looked_up_by_crate_and_file() {
    for site in RNG_IMPL_SITES {
        assert!(!site.impls.is_empty(), "{}", site.file);
        assert!(!site.reason.is_empty(), "{}", site.file);
        for entry in site.impls {
            assert!(RNG_TRAIT_NAMES.contains(&entry.trait_name), "{entry:?}");
            assert!(!entry.self_type.is_empty(), "{entry:?}");
            assert!(
                !entry.self_type.contains(char::is_whitespace),
                "{entry:?}: the self type is pinned without whitespace"
            );
        }
        assert_eq!(allowed_rng_impls(site.crate_name, site.file), site.impls);
    }
    assert_eq!(
        allowed_rng_impls("pigeon-crypto", "src/other.rs"),
        &[] as &[AllowedImpl]
    );
    assert_eq!(
        allowed_rng_impls("pigeon-net", "src/random.rs"),
        &[] as &[AllowedImpl]
    );
}

#[test]
fn a_trait_name_handed_to_a_macro_is_refused() {
    for src in [
        "crate::macros::implement!(RngCore, Wrapper);",
        "implement!(rand_core::CryptoRng, W);",
        "implement![SeedableRng; W];",
        "implement!{ TryRng for W }",
        "other::make!(W, r#RngCore);",
        "make!(\"RngCore\", W);",
        "make!(\"rand_core::RngCore\", W);",
        "make!(\"RngCore + Send\", W);",
        "make!(\"uses RngCore inside\");",
        "make!(\"a,TryRng;b\");",
        "make!(r#\"rand_core::CryptoRng\"#, W);",
        "make!(r#\"CryptoRng\"#, W);",
        "make!(group(W, (RngCore)));",
        "$crate::implement!(RngCore, $t);",
        "fn f() { let _ = implement!(Rng, W); }",
        "macro_rules! outer { () => { inner!(BlockRngCore, W); } }",
    ] {
        let found = details(src);
        assert!(found.contains("is passed to the macro"), "{src}: {found}");
    }
    assert_eq!(lines("a!(\n\nTryRng);"), vec![3]);
}

#[test]
fn the_message_for_a_macro_argument_names_the_macro_and_the_trait() {
    let found = details("crate::macros::implement!(RngCore, Wrapper);");
    assert!(
        found.contains("`RngCore` is passed to the macro `implement!`"),
        "{found}"
    );
    assert!(found.contains("ADR 0013 section 3.8 rule 8"), "{found}");
}

#[test]
fn macro_calls_without_a_trait_name_and_negations_are_fine() {
    let src = r#"
fn f(a: bool, b: bool) {
    println!("{}", 1);
    vec![1, 2, 3];
    assert!(!(a && b));
    if !(a || b) { return; }
    while !(a) {}
    let _ = matches!(a, true);
    implement!(Wrapper, "RngCoreLike", MyRngCore, rng_core);
    let c = !(a);
    let d = a != b;
}
macro_rules! make { ($t:ty) => { struct $t; } }
"#;
    assert_eq!(lines(src), Vec::<usize>::new(), "{}", details(src));
}

#[test]
fn a_macro_definition_is_not_an_invocation_but_its_body_is_scanned() {
    // The matcher names no trait in a call; the body's calls and impls count.
    let src = "macro_rules! m { (RngCore) => { struct S; } }\n";
    assert_eq!(lines(src), Vec::<usize>::new());
    let body = "macro_rules! m { () => { inner!(RngCore); impl CryptoRng for W {} } }\n";
    assert_eq!(lines(body), vec![1, 1]);
}

#[test]
fn a_derive_or_attribute_naming_a_generator_trait_is_refused() {
    for src in [
        "#[derive(RngCore)]\nstruct S;",
        "#[derive(Debug, rand_core::CryptoRng)]\nstruct S;",
        "#[derive(Clone, r#SeedableRng)] struct S;",
        "#[cfg_attr(unix, derive(TryRng))]\nstruct S;",
        "#[implement(TryCryptoRng)]\nstruct S;",
        "#![implement(Generator)]",
        "#[implement(trait = \"CryptoBlockRng\")]\nstruct S;",
        "#[implement(trait = \"rand_core::RngCore\")]\nstruct S;",
        "#[doc = \"RngCore is a trait\"]\nstruct S;",
        "#[derive(\n    Debug,\n    RngCore,\n)]\nstruct S;",
    ] {
        let found = details(src);
        assert!(found.contains("named in an attribute"), "{src}: {found}");
    }
    assert_eq!(
        lines("#[derive(\n    Debug,\n    RngCore,\n)]\nstruct S;"),
        vec![3]
    );
}

#[test]
fn attributes_without_a_trait_name_are_fine() {
    let src = r#"
#![allow(dead_code)]
#[derive(Debug, Clone, DeriveGenerator)]
#[cfg_attr(unix, derive(Default))]
#[doc = "RngCoreLike is a trait"]
#[deprecated(note = "use MyRngCore or rng_core")]
struct S;
"#;
    assert_eq!(lines(src), Vec::<usize>::new(), "{}", details(src));
}

#[test]
fn macro_arguments_and_attributes_in_test_code_are_exempt() {
    let src = "\
#[cfg(test)]
mod tests {
    #[derive(RngCore)]
    struct S;
    implement!(RngCore, S);
}
";
    assert_eq!(lines(src), Vec::<usize>::new());
    assert_eq!(
        lines("#![cfg(test)]\nimplement!(RngCore, S);\n"),
        Vec::<usize>::new()
    );
    assert_eq!(lines("implement!(RngCore, S);\n"), vec![1]);
}

#[test]
fn a_dependency_macro_that_spells_the_trait_in_its_own_body_stays_a_documented_pass() {
    // The decision of PS-367 (module docs, "Macros, derives and attributes").
    let src = "other_crate::make_generators!(Wrapper);\n#[derive(DeriveGenerator)]\nstruct S;\n";
    assert_eq!(lines(src), Vec::<usize>::new());
}
