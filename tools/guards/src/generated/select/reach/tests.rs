// SPDX-License-Identifier: AGPL-3.0-only
#![allow(clippy::needless_pass_by_value, clippy::too_many_lines)]
//! The `returning` and `taking-bound` selectors against planted documents:
//! one test per shape of a signature that names the type or the bound.

use super::super::{Scope, Selector, Version};
use crate::generated::corpus::Corpus;
use crate::generated::exclusions::Row;
use crate::generated::testsupport::{Builder, Scratch};
use serde_json::{Value, json};

const NO_ROWS: &[Row] = &[];
const BOUND: Version = Version(1, 99, 1);
const NO_GENERICS: fn() -> Value = || json!({"params": [], "where_predicates": []});

fn path_to(id: u64) -> Value {
    json!({"resolved_path": {"path": "X", "id": id, "args": null}})
}

fn with_arg(id: u64, argument: &Value) -> Value {
    json!({"resolved_path": {"path": "X", "id": id, "args": {"angle_bracketed": {"args": [{"type": argument}], "constraints": []}}}})
}

fn function(inputs: &[(&str, Value)], output: Option<Value>, generics: &Value) -> Value {
    let inputs: Vec<Value> = inputs.iter().map(|(name, ty)| json!([name, ty])).collect();
    json!({"sig": {"inputs": inputs, "output": output, "is_c_variadic": false}, "generics": generics, "header": {}, "has_body": true})
}

fn bound(trait_id: u64) -> Value {
    json!({"trait_bound": {"trait": {"path": "T", "id": trait_id, "args": null}, "generic_params": [], "modifier": "none"}})
}

/// The type `tm::Instant` with a method that returns `Self`.
fn tm() -> Builder {
    Builder::new("tm", "1.0.0")
        .root(&[1])
        .strukt(1, "Instant", &["Instant"], &[5])
        .impl_block(5, None, 1, &[6])
        .raw_item(
            6,
            Some("now"),
            "public",
            "function",
            function(&[], Some(json!({"generic": "Self"})), &NO_GENERICS()),
        )
}

/// A crate that returns `tm::Instant` in every shape the selector must see,
/// and a few that it must not.
fn user() -> Builder {
    let instant = path_to(50);
    let mut builder = Builder::new("user", "1.0.0")
        .external(1, "tm", "t1m")
        .foreign(50, 1, &["tm", "Instant"])
        .root(&[10, 11, 12, 13, 14, 15, 16, 17, 30, 31, 32, 40, 41, 60])
        .raw_item(
            10,
            Some("now"),
            "public",
            "function",
            function(&[], Some(instant.clone()), &NO_GENERICS()),
        )
        .define(10, 0, &["now"])
        .raw_item(
            11,
            Some("maybe"),
            "public",
            "function",
            function(&[], Some(with_arg(70, &instant)), &NO_GENERICS()),
        )
        .foreign(70, 1, &["core", "option", "Option"])
        .raw_item(
            12,
            Some("aliased"),
            "public",
            "function",
            function(&[], Some(path_to(41)), &NO_GENERICS()),
        )
        .raw_item(
            13,
            Some("boxed"),
            "public",
            "function",
            function(
                &[],
                Some(json!({"dyn_trait": {"traits": [{"trait": {"path": "Fn", "id": 71, "args": {"parenthesized": {"inputs": [], "output": instant}}}, "generic_params": []}], "lifetime": null}})),
                &NO_GENERICS(),
            ),
        )
        .foreign(71, 1, &["core", "ops", "Fn"])
        .raw_item(
            14,
            Some("future"),
            "public",
            "function",
            function(
                &[],
                Some(json!({"impl_trait": [{"trait_bound": {"trait": {"path": "Future", "id": 72, "args": {"angle_bracketed": {"args": [], "constraints": [{"name": "Output", "args": null, "binding": {"equality": {"type": instant}}}]}}}, "generic_params": [], "modifier": "none"}}]})),
                &NO_GENERICS(),
            ),
        )
        .foreign(72, 1, &["core", "future", "Future"])
        .raw_item(
            15,
            Some("takes_it"),
            "public",
            "function",
            function(&[("at", instant.clone())], None, &NO_GENERICS()),
        )
        .raw_item(
            16,
            Some("unrelated"),
            "public",
            "function",
            function(&[], Some(json!({"primitive": "u32"})), &NO_GENERICS()),
        )
        .raw_item(
            17,
            Some("hidden_in_a_private_module"),
            "crate",
            "function",
            function(&[], Some(instant.clone()), &NO_GENERICS()),
        )
        .raw_item(
            41,
            Some("Stamp"),
            "public",
            "type_alias",
            json!({"type": instant, "generics": NO_GENERICS()}),
        )
        .define(41, 0, &["Stamp"]);
    builder = builder
        .strukt(30, "Timer", &["Timer"], &[33])
        .impl_block(33, None, 30, &[34, 35])
        .raw_item(
            34,
            Some("deadline"),
            "public",
            "function",
            function(
                &[("self", json!({"borrowed_ref": {"lifetime": null, "is_mutable": false, "type": {"generic": "Self"}}}))],
                Some(instant.clone()),
                &NO_GENERICS(),
            ),
        )
        .raw_item(
            35,
            Some("same"),
            "public",
            "function",
            function(&[], Some(json!({"generic": "Self"})), &NO_GENERICS()),
        )
        .raw_item(
            31,
            Some("Deadline"),
            "public",
            "trait",
            json!({"is_auto": false, "is_unsafe": false, "is_dyn_compatible": true, "items": [36], "generics": NO_GENERICS(), "bounds": [], "implementations": []}),
        )
        .define(31, 0, &["Deadline"])
        .raw_item(
            36,
            Some("at"),
            "default",
            "function",
            function(&[("self", json!({"borrowed_ref": {"lifetime": null, "is_mutable": false, "type": {"generic": "Self"}}}))], Some(instant), &NO_GENERICS()),
        );
    builder
}

fn open(scratch: &Scratch, builders: &[(&str, Builder)]) -> Corpus {
    let dir = scratch.0.join("stores/member");
    for (index, (root, builder)) in builders.iter().enumerate() {
        builder.store(
            &dir,
            &format!("h{index}"),
            root,
            "none",
            &[("t1m", "/src/tm/lib.rs")],
        );
    }
    let mut corpus = Corpus::open(Some(&dir), &scratch.0.join("sysroot")).expect("open");
    corpus.keep_functions();
    corpus
}

fn scope(lines: &[&str]) -> Scope {
    Scope::from_lines(
        &lines
            .iter()
            .map(|line| (*line).to_owned())
            .collect::<Vec<_>>(),
    )
}

fn selector(corpus: &Corpus) -> Selector<'_> {
    Selector {
        corpus,
        bound: BOUND,
        exclusions: NO_ROWS,
    }
}

fn names(selection: &super::super::Selection) -> Vec<String> {
    selection
        .entries
        .iter()
        .map(|entry| format!("{} {}", entry.kind.name(), entry.path))
        .collect()
}

fn path(text: &str) -> Vec<String> {
    text.split("::").map(str::to_owned).collect()
}

#[test]
fn returning_lists_every_shape_that_names_the_type_and_nothing_else() {
    let scratch = Scratch::new("returning-shapes");
    let corpus = open(
        &scratch,
        &[("/src/tm/lib.rs", tm()), ("/src/user/lib.rs", user())],
    );
    let home = corpus.find("tm", "1.0.0").expect("tm");
    let selection = selector(&corpus)
        .returning(
            home,
            &path("tm::Instant"),
            &scope(&["tm 1.0.0 crates.io", "user 1.0.0 crates.io"]),
        )
        .expect("selects");
    assert_eq!(
        names(&selection),
        [
            "method tm::Instant::now",
            "trait-method user::Deadline::at",
            "method user::Timer::deadline",
            "function user::aliased",
            "function user::boxed",
            "function user::future",
            "function user::maybe",
            "function user::now",
        ]
    );
}

#[test]
fn returning_ignores_a_package_outside_the_scope() {
    let scratch = Scratch::new("returning-scope");
    let corpus = open(
        &scratch,
        &[("/src/tm/lib.rs", tm()), ("/src/user/lib.rs", user())],
    );
    let home = corpus.find("tm", "1.0.0").expect("tm");
    let selection = selector(&corpus)
        .returning(home, &path("tm::Instant"), &scope(&["tm 1.0.0 crates.io"]))
        .expect("selects");
    assert_eq!(names(&selection), ["method tm::Instant::now"]);
}

#[test]
fn returning_leaves_out_the_workspace_crates_of_the_closure() {
    let scratch = Scratch::new("returning-workspace");
    let corpus = open(
        &scratch,
        &[("/src/tm/lib.rs", tm()), ("/src/user/lib.rs", user())],
    );
    let home = corpus.find("tm", "1.0.0").expect("tm");
    let selection = selector(&corpus)
        .returning(
            home,
            &path("tm::Instant"),
            &scope(&["tm 1.0.0 crates.io", "user 1.0.0 path"]),
        )
        .expect("selects");
    assert_eq!(names(&selection), ["method tm::Instant::now"]);
}

#[test]
fn returning_a_type_no_function_returns_is_an_error_not_an_empty_block() {
    let scratch = Scratch::new("returning-empty");
    let corpus = open(
        &scratch,
        &[(
            "/src/tm/lib.rs",
            tm().root(&[1, 7])
                .raw_item(
                    7,
                    Some("Unused"),
                    "public",
                    "struct",
                    json!({"kind": "unit", "generics": NO_GENERICS(), "impls": []}),
                )
                .define(7, 0, &["Unused"]),
        )],
    );
    let home = corpus.find("tm", "1.0.0").expect("tm");
    let message = selector(&corpus)
        .returning(home, &path("tm::Unused"), &scope(&["tm 1.0.0 crates.io"]))
        .expect_err("empty")
        .to_string();
    assert!(message.contains("empty block"), "{message}");
}

/// A trait impl whose associated type is the type: the trait item does not
/// say so, and a ban on it would reach every implementor, so it is reported.
/// The reviewed keys of a `Source` impl for `for_type` whose associated type is
/// the selected type.
fn indirect_keys_for(name: &str, for_type: Value) -> Vec<String> {
    let scratch = Scratch::new(name);
    let user = user()
        .raw_item(
            80,
            Some("Source"),
            "public",
            "trait",
            json!({"is_auto": false, "is_unsafe": false, "is_dyn_compatible": true, "items": [81], "generics": NO_GENERICS(), "bounds": [], "implementations": []}),
        )
        .define(80, 0, &["Source"])
        .raw_item(
            81,
            Some("read"),
            "default",
            "function",
            function(
                &[("self", json!({"borrowed_ref": {"lifetime": null, "is_mutable": false, "type": {"generic": "Self"}}}))],
                Some(json!({"qualified_path": {"name": "Out", "args": null, "self_type": {"generic": "Self"}, "trait": null}})),
                &NO_GENERICS(),
            ),
        )
        .raw_item(
            82,
            None,
            "default",
            "impl",
            json!({"is_unsafe": false, "generics": NO_GENERICS(), "provided_trait_methods": [], "trait": {"path": "Source", "id": 80, "args": null}, "for": for_type, "items": [83, 84], "is_negative": false, "is_synthetic": false, "blanket_impl": null}),
        )
        .raw_item(
            83,
            Some("Out"),
            "default",
            "assoc_type",
            json!({"generics": NO_GENERICS(), "bounds": [], "type": path_to(50), "default_unstable": null}),
        )
        .raw_item(
            84,
            Some("read"),
            "default",
            "function",
            function(
                &[("self", json!({"borrowed_ref": {"lifetime": null, "is_mutable": false, "type": {"generic": "Self"}}}))],
                Some(json!({"qualified_path": {"name": "Out", "args": null, "self_type": {"generic": "Self"}, "trait": null}})),
                &NO_GENERICS(),
            ),
        );
    let corpus = open(
        &scratch,
        &[("/src/tm/lib.rs", tm()), ("/src/user/lib.rs", user)],
    );
    let home = corpus.find("tm", "1.0.0").expect("tm");
    let selection = selector(&corpus)
        .returning(
            home,
            &path("tm::Instant"),
            &scope(&["tm 1.0.0 crates.io", "user 1.0.0 crates.io"]),
        )
        .expect("selects");
    assert!(
        !names(&selection)
            .iter()
            .any(|entry| entry.contains("Source"))
    );
    selection.indirect.into_iter().collect()
}

#[test]
fn a_trait_impl_that_returns_the_type_through_an_associated_type_is_indirect() {
    assert_eq!(
        indirect_keys_for("returning-indirect", path_to(30)),
        ["user::Source::read for user::Timer"],
        "the reviewed key names the implementing type, so a new implementor needs its own row"
    );
}

#[test]
fn the_implementing_type_of_a_row_keeps_references_and_generic_arguments() {
    let reference =
        json!({"borrowed_ref": {"lifetime": null, "is_mutable": true, "type": path_to(30)}});
    assert_eq!(
        indirect_keys_for("returning-indirect-ref", reference),
        ["user::Source::read for &mut user::Timer"]
    );
    let generic = json!({"generic": "T"});
    assert_eq!(
        indirect_keys_for("returning-indirect-generic", generic),
        ["user::Source::read for generic T"]
    );
    let with_argument = with_arg(30, &json!({"primitive": "u8"}));
    assert_eq!(
        indirect_keys_for("returning-indirect-arg", with_argument),
        ["user::Source::read for user::Timer<u8>"]
    );
}

/// The traits `rc::RngCore`, `rc::CryptoRng: RngCore` and a crate `gen` with
/// a function for each way to take a generator.
fn generators() -> (Builder, Builder) {
    let rc = Builder::new("rc", "1.0.0")
        .root(&[1, 2])
        .raw_item(
            1,
            Some("RngCore"),
            "public",
            "trait",
            json!({"is_auto": false, "is_unsafe": false, "is_dyn_compatible": true, "items": [3], "generics": NO_GENERICS(), "bounds": [], "implementations": []}),
        )
        .define(1, 0, &["RngCore"])
        .raw_item(
            3,
            Some("next"),
            "default",
            "function",
            function(
                &[("self", json!({"borrowed_ref": {"lifetime": null, "is_mutable": true, "type": {"generic": "Self"}}}))],
                Some(json!({"primitive": "u32"})),
                &NO_GENERICS(),
            ),
        )
        .raw_item(
            2,
            Some("CryptoRng"),
            "public",
            "trait",
            json!({"is_auto": false, "is_unsafe": false, "is_dyn_compatible": true, "items": [], "generics": NO_GENERICS(), "bounds": [bound(1)], "implementations": []}),
        )
        .define(2, 0, &["CryptoRng"]);
    let on_param = |name: &str, bounds: &[Value]| json!({"params": [{"name": name, "kind": {"type": {"bounds": bounds, "default": null, "is_synthetic": false}}}], "where_predicates": []});
    let borrowed = |inner: Value| json!({"borrowed_ref": {"lifetime": null, "is_mutable": true, "type": inner}});
    let user = Builder::new("gen", "1.0.0")
        .external(1, "rc", "r1c")
        .foreign(50, 1, &["rc", "RngCore"])
        .foreign(51, 1, &["rc", "CryptoRng"])
        .foreign(78, 1, &["core", "convert", "From"])
        .root(&[10, 11, 12, 13, 14, 15, 16, 20])
        .raw_item(10, Some("direct"), "public", "function",
            function(&[("rng", borrowed(json!({"generic": "R"})))], None, &on_param("R", &[bound(50)])))
        .raw_item(11, Some("through_supertrait"), "public", "function",
            function(&[("rng", borrowed(json!({"generic": "R"})))], None, &on_param("R", &[bound(51)])))
        .raw_item(12, Some("in_where"), "public", "function",
            function(&[("rng", borrowed(json!({"generic": "R"})))], None, &json!({"params": [{"name": "R", "kind": {"type": {"bounds": [], "default": null, "is_synthetic": false}}}], "where_predicates": [{"bound_predicate": {"type": {"generic": "R"}, "bounds": [bound(50)], "generic_params": []}}]})))
        .raw_item(13, Some("as_dyn"), "public", "function",
            function(&[("rng", borrowed(json!({"dyn_trait": {"traits": [{"trait": {"path": "RngCore", "id": 50, "args": null}, "generic_params": []}], "lifetime": null}})))], None, &NO_GENERICS()))
        .raw_item(14, Some("as_impl"), "public", "function",
            function(&[("rng", json!({"generic": "impl RngCore"}))], None,
                &json!({"params": [{"name": "impl RngCore", "kind": {"type": {"bounds": [bound(50)], "default": null, "is_synthetic": true}}}], "where_predicates": []})))
        .raw_item(15, Some("plain"), "public", "function",
            function(&[("count", json!({"primitive": "u32"}))], None, &NO_GENERICS()))
        .raw_item(16, Some("other_bound"), "public", "function",
            function(&[("value", json!({"generic": "T"}))], None, &on_param("T", &[bound(77)])))
        .foreign(77, 1, &["core", "clone", "Clone"])
        .strukt(20, "Wrapper", &["Wrapper"], &[21, 24])
        .raw_item(21, None, "default", "impl",
            json!({"is_unsafe": false, "generics": on_param("R", &[bound(50)]), "provided_trait_methods": [], "trait": null, "for": path_to(20), "items": [22, 23], "is_negative": false, "is_synthetic": false, "blanket_impl": null}))
        .raw_item(22, Some("new"), "public", "function",
            function(&[("rng", json!({"generic": "R"}))], Some(json!({"generic": "Self"})), &NO_GENERICS()))
        .raw_item(23, Some("reset"), "public", "function",
            function(&[("self", borrowed(json!({"generic": "Self"})))], None, &NO_GENERICS()))
        .raw_item(24, None, "default", "impl",
            json!({"is_unsafe": false, "generics": on_param("R", &[bound(50)]), "provided_trait_methods": [], "trait": {"path": "From", "id": 78, "args": null}, "for": path_to(20), "items": [25], "is_negative": false, "is_synthetic": false, "blanket_impl": null}))
        .raw_item(25, Some("from"), "default", "function",
            function(&[("rng", json!({"generic": "R"}))], Some(json!({"generic": "Self"})), &NO_GENERICS()));
    (rc, user)
}

fn open_generators(scratch: &Scratch) -> Corpus {
    let (rc, user) = generators();
    let dir = scratch.0.join("stores/member");
    rc.store(&dir, "h0", "/src/rc/lib.rs", "none", &[]);
    user.store(
        &dir,
        "h1",
        "/src/gen/lib.rs",
        "none",
        &[("r1c", "/src/rc/lib.rs")],
    );
    let mut corpus = Corpus::open(Some(&dir), &scratch.0.join("sysroot")).expect("open");
    corpus.keep_functions();
    corpus
}

#[test]
fn taking_bound_lists_every_way_to_take_a_generator() {
    let scratch = Scratch::new("taking-shapes");
    let corpus = open_generators(&scratch);
    let home = corpus.find("rc", "1.0.0").expect("rc");
    let selection = selector(&corpus)
        .taking_bound(
            home,
            &path("rc::RngCore"),
            &scope(&["rc 1.0.0 crates.io", "gen 1.0.0 crates.io"]),
        )
        .expect("selects");
    assert_eq!(
        names(&selection),
        [
            "method gen::Wrapper::new",
            "function gen::as_dyn",
            "function gen::as_impl",
            "function gen::direct",
            "function gen::in_where",
            "function gen::through_supertrait",
        ]
    );
}

#[test]
fn taking_bound_by_a_subtrait_root_lists_only_functions_bounded_by_it() {
    let scratch = Scratch::new("taking-sub");
    let corpus = open_generators(&scratch);
    let home = corpus.find("rc", "1.0.0").expect("rc");
    let selection = selector(&corpus)
        .taking_bound(
            home,
            &path("rc::CryptoRng"),
            &scope(&["rc 1.0.0 crates.io", "gen 1.0.0 crates.io"]),
        )
        .expect("selects");
    assert_eq!(names(&selection), ["function gen::through_supertrait"]);
}

/// A type in a private module that nothing re-exports, reachable through a
/// public alias: its associated functions can be called as `Alias::make()`.
fn hidden_owner() -> Builder {
    let instant = path_to(50);
    Builder::new("hid", "1.0.0")
        .external(1, "tm", "t1m")
        .foreign(50, 1, &["tm", "Instant"])
        .root(&[1, 6])
        .raw_item(
            6,
            Some("Alias"),
            "public",
            "type_alias",
            json!({"generics": NO_GENERICS(), "type": path_to(2)}),
        )
        .module(1, "inner", false, &[2])
        .strukt(2, "Hidden", &["inner", "Hidden"], &[3])
        .impl_block(3, None, 2, &[4, 5])
        .raw_item(
            4,
            Some("make"),
            "public",
            "function",
            function(&[], Some(instant.clone()), &NO_GENERICS()),
        )
        .raw_item(
            5,
            Some("read"),
            "public",
            "function",
            function(
                &[("self", json!({"borrowed_ref": {"lifetime": null, "is_mutable": false, "type": {"generic": "Self"}}}))],
                Some(instant),
                &NO_GENERICS(),
            ),
        )
}

#[test]
fn an_associated_function_of_a_private_owner_is_an_entry_under_its_definition_path() {
    let scratch = Scratch::new("returning-hidden");
    let corpus = open(
        &scratch,
        &[
            ("/src/tm/lib.rs", tm()),
            ("/src/hid/lib.rs", hidden_owner()),
        ],
    );
    let home = corpus.find("tm", "1.0.0").expect("tm");
    let selection = selector(&corpus)
        .returning(
            home,
            &path("tm::Instant"),
            &scope(&["tm 1.0.0 crates.io", "hid 1.0.0 crates.io"]),
        )
        .expect("selects");
    assert_eq!(
        names(&selection),
        [
            "method hid::inner::Hidden::make",
            "method hid::inner::Hidden::read",
            "method tm::Instant::now"
        ],
        "`make` has no receiver but `Alias::make()` calls it without the private name"
    );
    assert!(selection.indirect.is_empty());
}

#[test]
fn a_trait_impl_method_with_a_generator_bound_its_trait_item_lacks_is_indirect() {
    let scratch = Scratch::new("taking-impl-bound");
    let corpus = open_generators(&scratch);
    let home = corpus.find("rc", "1.0.0").expect("rc");
    let selection = selector(&corpus)
        .taking_bound(
            home,
            &path("rc::RngCore"),
            &scope(&["rc 1.0.0 crates.io", "gen 1.0.0 crates.io"]),
        )
        .expect("selects");
    assert_eq!(
        selection.indirect.iter().collect::<Vec<_>>(),
        ["core::convert::From::from for gen::Wrapper"],
        "`impl<R: RngCore> From<R> for Wrapper` takes a generator that `From::from` does not"
    );
}
