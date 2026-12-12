// SPDX-License-Identifier: AGPL-3.0-only
//! The PRK wipe rule of the C1 derivation.

use super::support::{SRC, assert_manifest_equals, fixtures_in};
use std::fs;
use std::path::Path;
use syn::ext::IdentExt as _;

/// The fixtures of the PRK-wipe rule, in `clean/`, `violations/` and
/// `refused/`; each folder is checked against its manifest below.
const PRK_WIPE_FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/prk_wipe");

/// The function whose body is the one C1 derivation (ADR 0013 section 3.2):
/// extract, wipe the PRK, expand.
const PRK_RULE_FUNCTION: &str = "derive_from_pieces";

/// The file that holds [`PRK_RULE_FUNCTION`], relative to this crate's `src`:
/// the hedged derivation lives in the primitive layer.
const PRK_RULE_FILE: &str = "../../crypto-primitives/src/random/hedge.rs";

/// The `hkdf` methods that run the expand step.
const EXPAND_METHODS: &[&str] = &["expand", "expand_multi_info"];

/// Methods that give a mutable view of the same bytes (not a copy), so
/// `prk.as_mut_slice().zeroize()` still wipes the PRK.
const IN_PLACE_VIEWS: &[&str] = &["as_mut", "as_mut_slice", "deref_mut"];

/// Wiped, not read as a pass: the PRK is wiped, but not before the expand.
const PRK_WIPE_VIOLATIONS: &[&str] = &[
    "early_question_mark_before_the_wipe",
    "early_return_before_the_wipe",
    "early_return_in_a_nested_block_before_the_wipe",
    "expand_hidden_in_a_macro_before_the_wipe",
    "let_through_a_macro_before_the_wipe",
    "prk_copied_before_the_wipe",
    "prk_copied_in_a_closure_before_the_wipe",
    "return_inside_a_closure_before_the_wipe",
    "shadowed_expander",
    "shadowed_in_a_tuple_pattern",
    "shadowed_prk_by_a_clone",
    "shadowed_prk_by_a_new_array",
    "wipe_after_expand",
    "wipe_gated_by_cfg_any",
    "wipe_gated_by_cfg_test",
    "wipe_hidden_in_a_macro",
    "wipe_inside_a_condition",
    "wipe_is_a_value_not_a_statement",
    "wipe_of_a_clone",
    "wipe_of_a_prefix_only",
    "wipe_of_another_value",
    "wipe_only_in_a_comment",
    "wipe_only_in_a_string",
    "wipe_removed",
    "zeroizing_wrapper_drops_after_expand",
];

/// Shapes the rule accepts.
const PRK_WIPE_CLEAN: &[&str] = &[
    "a_helper_with_a_similar_name_is_ignored",
    "expand_named_in_a_string_before_the_wipe",
    "raw_identifier_bindings",
    "renamed_bindings_are_followed_from_the_pattern",
    "return_after_the_wipe_is_allowed",
    "review_item_local_type_with_a_noop_zeroize",
    "review_item_process_exit_before_the_wipe",
    "review_item_unwrap_before_the_wipe",
    "wipe_before_expand",
    "wipe_through_as_mut_slice",
    "wipe_through_the_trait_call",
];

/// Inputs the rule cannot judge and must refuse with an error, never pass.
const PRK_WIPE_REFUSED: &[&str] = &[
    "does_not_parse",
    "empty_file",
    "function_missing",
    "no_expand_call",
    "no_finalize_binding",
    "prk_binding_cannot_be_followed",
    "prk_discarded",
    "prk_read_with_field_access",
    "two_functions_of_the_name",
];

/// Collects the body of every function named [`PRK_RULE_FUNCTION`], free or in
/// an `impl`, at any depth.
struct RuleFunctionFinder<'ast> {
    bodies: Vec<&'ast syn::Block>,
}

impl<'ast> syn::visit::Visit<'ast> for RuleFunctionFinder<'ast> {
    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        if item.sig.ident.unraw() == PRK_RULE_FUNCTION {
            self.bodies.push(&item.block);
        }
        syn::visit::visit_item_fn(self, item);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if item.sig.ident.unraw() == PRK_RULE_FUNCTION {
            self.bodies.push(&item.block);
        }
        syn::visit::visit_impl_item_fn(self, item);
    }
}

/// True when `expr` is the single identifier `name`.
fn is_identifier(expr: &syn::Expr, name: &str) -> bool {
    matches!(expr, syn::Expr::Path(path) if path.qself.is_none()
        && path.path.get_ident().is_some_and(|ident| ident.unraw() == name))
}

/// Finds the statement `let (prk, expander) = <something>.finalize();` and
/// returns its index and the two bindings. The bindings are read from the
/// pattern, so a renamed PRK is followed; a shape that cannot be followed is an
/// error, never a pass.
fn find_finalize_binding(block: &syn::Block) -> Result<(usize, String, String), String> {
    let mut found = None;
    for (index, statement) in block.stmts.iter().enumerate() {
        let local = match statement {
            syn::Stmt::Local(local) => local,
            syn::Stmt::Item(_) | syn::Stmt::Expr(..) | syn::Stmt::Macro(_) => continue,
        };
        let Some(init) = &local.init else { continue };
        let syn::Expr::MethodCall(call) = &*init.expr else {
            continue;
        };
        if call.method != "finalize" {
            continue;
        }
        let names = tuple_binding_names(&local.pat)?;
        if found.replace((index, names.0, names.1)).is_some() {
            return Err("several `finalize()` bindings: cannot tell which is the PRK".to_owned());
        }
    }
    found.ok_or_else(|| {
        "no `let (prk, expander) = ….finalize();` statement: the PRK cannot be followed".to_owned()
    })
}

/// The two identifiers of `(prk, expander)`; any other pattern is refused.
fn tuple_binding_names(pattern: &syn::Pat) -> Result<(String, String), String> {
    let refused = || "the `finalize()` result is not bound as `(prk, expander)`".to_owned();
    let syn::Pat::Tuple(tuple) = pattern else {
        return Err(refused());
    };
    let elements: Vec<&syn::Pat> = tuple.elems.iter().collect();
    match elements.as_slice() {
        [syn::Pat::Ident(prk), syn::Pat::Ident(expander)]
            if prk.subpat.is_none() && expander.subpat.is_none() =>
        {
            Ok((
                prk.ident.unraw().to_string(),
                expander.ident.unraw().to_string(),
            ))
        }
        _ => Err(refused()),
    }
}

/// Looks for `<expander>.expand(…)` or `<expander>.expand_multi_info(…)`.
struct ExpandCallFinder<'a> {
    expander: &'a str,
    found: bool,
}

impl<'ast> syn::visit::Visit<'ast> for ExpandCallFinder<'_> {
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let method = call.method.unraw().to_string();
        if EXPAND_METHODS.contains(&method.as_str()) && is_identifier(&call.receiver, self.expander)
        {
            self.found = true;
        }
        syn::visit::visit_expr_method_call(self, call);
    }
}

/// The index of the first top-level statement that runs the expand step.
fn find_expand_statement(block: &syn::Block, expander: &str) -> Result<usize, String> {
    for (index, statement) in block.stmts.iter().enumerate() {
        let mut finder = ExpandCallFinder {
            expander,
            found: false,
        };
        syn::visit::Visit::visit_stmt(&mut finder, statement);
        if finder.found {
            return Ok(index);
        }
    }
    Err(format!(
        "no `{expander}.expand…(…)` call: the expand step cannot be found"
    ))
}

/// True when `expr` is `name`, or a view of its bytes in place: `name[..]`
/// (the whole range, a prefix would leave bytes), `(name)`, `&mut name`,
/// `*name`, or `name.as_mut_slice()` and the like. A clone is not a view. Any other expression is "not the PRK" (fail closed).
fn is_the_whole_prk(expr: &syn::Expr, name: &str) -> bool {
    match expr {
        syn::Expr::Path(_) => is_identifier(expr, name),
        syn::Expr::Index(index) => {
            matches!(&*index.index, syn::Expr::Range(range)
                if range.start.is_none() && range.end.is_none())
                && is_the_whole_prk(&index.expr, name)
        }
        syn::Expr::Paren(inner) => is_the_whole_prk(&inner.expr, name),
        syn::Expr::Reference(inner) => is_the_whole_prk(&inner.expr, name),
        syn::Expr::Unary(inner) => is_the_whole_prk(&inner.expr, name),
        syn::Expr::MethodCall(call) => {
            call.args.is_empty()
                && IN_PLACE_VIEWS.contains(&call.method.unraw().to_string().as_str())
                && is_the_whole_prk(&call.receiver, name)
        }
        _ => false,
    }
}

/// True when `statement` is, at the top level of the body, a plain wipe of the
/// whole PRK: `prk[..].zeroize();` or `Zeroize::zeroize(&mut prk);`, with no
/// attribute (`#[cfg(test)]` would compile it out). A wipe in a branch, a
/// closure, a macro, a `let` or a string is not one.
fn is_a_wipe_of(statement: &syn::Stmt, prk: &str) -> bool {
    match statement {
        syn::Stmt::Expr(expr, Some(_semicolon)) => match expr {
            syn::Expr::MethodCall(call) => {
                call.attrs.is_empty()
                    && call.method == "zeroize"
                    && call.args.is_empty()
                    && is_the_whole_prk(&call.receiver, prk)
            }
            syn::Expr::Call(call) => {
                call.attrs.is_empty()
                    && matches!(&*call.func, syn::Expr::Path(path)
                    if path.path.segments.last().is_some_and(|last| last.ident == "zeroize"))
                    && call.args.len() == 1
                    && call
                        .args
                        .first()
                        .is_some_and(|argument| is_the_whole_prk(argument, prk))
            }
            _ => false,
        },
        syn::Stmt::Expr(_, None)
        | syn::Stmt::Local(_)
        | syn::Stmt::Item(_)
        | syn::Stmt::Macro(_) => false,
    }
}

/// Every identifier a pattern binds. A pattern the rule cannot read (a macro
/// or tokens it does not know) is an error, never "binds nothing".
fn bound_names(pattern: &syn::Pat, names: &mut Vec<String>) -> Result<(), String> {
    match pattern {
        syn::Pat::Ident(binding) => {
            names.push(binding.ident.unraw().to_string());
            if let Some((_at, inner)) = &binding.subpat {
                bound_names(inner, names)?;
            }
        }
        syn::Pat::Tuple(inner) => bound_all(inner.elems.iter(), names)?,
        syn::Pat::Slice(inner) => bound_all(inner.elems.iter(), names)?,
        syn::Pat::Or(inner) => bound_all(inner.cases.iter(), names)?,
        syn::Pat::TupleStruct(inner) => bound_all(inner.elems.iter(), names)?,
        syn::Pat::Struct(inner) => bound_all(inner.fields.iter().map(|field| &*field.pat), names)?,
        syn::Pat::Paren(inner) => bound_names(&inner.pat, names)?,
        syn::Pat::Reference(inner) => bound_names(&inner.pat, names)?,
        syn::Pat::Type(inner) => bound_names(&inner.pat, names)?,
        syn::Pat::Const(_)
        | syn::Pat::Lit(_)
        | syn::Pat::Path(_)
        | syn::Pat::Range(_)
        | syn::Pat::Rest(_)
        | syn::Pat::Wild(_) => {}
        syn::Pat::Macro(_) | syn::Pat::Verbatim(_) => {
            return Err("a `let` pattern the rule cannot read".to_owned());
        }
        _ => return Err("a `let` pattern of a kind the rule does not know".to_owned()),
    }
    Ok(())
}

/// [`bound_names`] over several patterns.
fn bound_all<'a>(
    patterns: impl Iterator<Item = &'a syn::Pat>,
    names: &mut Vec<String>,
) -> Result<(), String> {
    for pattern in patterns {
        bound_names(pattern, names)?;
    }
    Ok(())
}

/// The names among `watched` that a top-level `let` in `statements` rebinds.
/// After `let (prk, expander) = …finalize()`, a `let prk = prk.clone();` or
/// `let prk = [0; 32];` would make the later wipe hit another value, and a new
/// `expander` would make the expand run on another one.
fn rebound_names(statements: &[syn::Stmt], watched: [&str; 2]) -> Result<Vec<String>, String> {
    let mut rebound = Vec::new();
    for statement in statements {
        match statement {
            syn::Stmt::Local(local) => {
                let mut names = Vec::new();
                bound_names(&local.pat, &mut names)?;
                rebound.extend(
                    names
                        .into_iter()
                        .filter(|name| watched.contains(&name.as_str())),
                );
            }
            syn::Stmt::Item(_) | syn::Stmt::Expr(..) | syn::Stmt::Macro(_) => {}
        }
    }
    Ok(rebound)
}

/// In the one C1 body the PRK is wiped by a plain statement that comes
/// after the extract and before the expand (a test cannot see the wipe, so it
/// is pinned in the source). `Ok` holds the findings (empty is a pass). `Err`
/// means the rule cannot judge the source: it does not parse, the function is
/// missing or defined twice, or the PRK or the expand call cannot be followed.
/// A `Zeroizing` wrapper is not accepted: it wipes when it drops, after the
/// expand.
fn prk_wipe_violations(source: &str) -> Result<Vec<String>, String> {
    let file = syn::parse_file(source).map_err(|error| format!("does not parse: {error}"))?;
    let mut finder = RuleFunctionFinder { bodies: Vec::new() };
    syn::visit::Visit::visit_file(&mut finder, &file);
    let body = match finder.bodies.as_slice() {
        [] => return Err(format!("no function `{PRK_RULE_FUNCTION}`")),
        [one] => *one,
        _ => return Err(format!("several functions `{PRK_RULE_FUNCTION}`")),
    };
    let (finalize_at, prk, expander) = find_finalize_binding(body)?;
    let expand_at = find_expand_statement(body, &expander)?;
    if expand_at <= finalize_at {
        return Err("the expand call comes before the extract result".to_owned());
    }
    let between = &body.stmts[finalize_at + 1..expand_at];
    let rebound = rebound_names(between, [&prk, &expander])?;
    if !rebound.is_empty() {
        return Ok(vec![format!(
            "{rebound:?} rebound by a `let` between the extract and the expand: the wipe or the expand would hit another value"
        )]);
    }
    let first_wipe = body
        .stmts
        .iter()
        .enumerate()
        .skip(finalize_at + 1)
        .find(|(_, statement)| is_a_wipe_of(statement, &prk))
        .map(|(index, _)| index);
    Ok(match first_wipe {
        None => vec![format!(
            "`{prk}` is never wiped by a plain `zeroize()` statement"
        )],
        Some(index) if index > expand_at => {
            vec![format!(
                "`{prk}` is wiped after the expand step, not before"
            )]
        }
        Some(wipe_at) => unwiped_window_findings(
            &body.stmts[finalize_at + 1..wipe_at],
            &body.stmts[finalize_at + 1..expand_at],
            &prk,
        ),
    })
}

/// What the statements that run while the PRK is still alive (`before_wipe`)
/// and until the expand (`before_expand`) must not contain. The syntactic part
/// of the known escapes, all fail-closed:
/// - a `return` or `?` at any depth in `before_wipe` leaves the function with
///   the PRK unwiped;
/// - any macro in `before_expand` can hide an expand, a wipe or a `let`
///   (`m!(let prk = x;)`) that the rule cannot see;
/// - any read of the PRK in `before_wipe` (`let keep = prk;` copies it, as
///   `GenericArray` is `Copy`) leaves a second, unwiped copy.
fn unwiped_window_findings(
    before_wipe: &[syn::Stmt],
    before_expand: &[syn::Stmt],
    prk: &str,
) -> Vec<String> {
    let mut scan = UnwipedWindowScan {
        prk,
        early_exit: false,
        reads_prk: false,
        macro_call: false,
    };
    for statement in before_wipe {
        syn::visit::Visit::visit_stmt(&mut scan, statement);
    }
    let (early_exit, reads_prk) = (scan.early_exit, scan.reads_prk);
    scan.macro_call = false;
    for statement in before_expand {
        syn::visit::Visit::visit_stmt(&mut scan, statement);
    }
    let mut findings = Vec::new();
    if early_exit {
        findings.push(format!(
            "a `return` or `?` between the extract and the wipe: `{prk}` would leave unwiped"
        ));
    }
    if reads_prk {
        findings.push(format!(
            "`{prk}` is read before it is wiped: a copy of it would outlive the wipe"
        ));
    }
    if scan.macro_call {
        findings.push(
            "a macro call between the extract and the expand: the rule cannot see what it hides"
                .to_owned(),
        );
    }
    findings
}

/// Walks statements and records the three things [`unwiped_window_findings`]
/// refuses. Every node is visited (the default traversal), so a nested
/// closure, block or match arm is covered.
struct UnwipedWindowScan<'a> {
    prk: &'a str,
    early_exit: bool,
    reads_prk: bool,
    macro_call: bool,
}

impl<'ast> syn::visit::Visit<'ast> for UnwipedWindowScan<'_> {
    fn visit_expr_return(&mut self, expr: &'ast syn::ExprReturn) {
        self.early_exit = true;
        syn::visit::visit_expr_return(self, expr);
    }

    fn visit_expr_try(&mut self, expr: &'ast syn::ExprTry) {
        self.early_exit = true;
        syn::visit::visit_expr_try(self, expr);
    }

    fn visit_expr_path(&mut self, expr: &'ast syn::ExprPath) {
        if is_identifier(&syn::Expr::Path(expr.clone()), self.prk) {
            self.reads_prk = true;
        }
        syn::visit::visit_expr_path(self, expr);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.macro_call = true;
        syn::visit::visit_macro(self, mac);
    }
}

// Review items, not closed by this rule (they need type information):
// - a local type whose `zeroize` is a no-op, brought in by `use` or defined
//   next to the function, so that `prk[..].zeroize()` does nothing. The rule
//   sees the call, not which `Zeroize` it resolves to. Fixture
//   `clean/review_item_local_type_with_a_noop_zeroize` passes on purpose, and
//   the real file is checked by eye in the security review of hedge.rs.
// - a panic between the extract and the wipe (`unwrap`, indexing, overflow)
//   unwinds with the PRK unwiped; a `panic!` itself is a macro and is refused.
//   Fixture `clean/review_item_unwrap_before_the_wipe`.
// - a diverging call between the extract and the wipe (`std::process::exit`,
//   `abort`, a `let ... else { abort() }`) ends the process with the PRK
//   unwiped. Fixture `clean/review_item_process_exit_before_the_wipe`.
// - a `return` inside a closure between the extract and the wipe is reported
//   although it only leaves the closure: a deliberate false positive (the
//   rule does not track scopes). Fixture
//   `violations/return_inside_a_closure_before_the_wipe`.

#[test]
fn the_prk_wipe_fixture_manifests_equal_their_directories() {
    assert_manifest_equals(PRK_WIPE_FIXTURES, "violations", PRK_WIPE_VIOLATIONS);
    assert_manifest_equals(PRK_WIPE_FIXTURES, "clean", PRK_WIPE_CLEAN);
    assert_manifest_equals(PRK_WIPE_FIXTURES, "refused", PRK_WIPE_REFUSED);
}

/// ADR 0013 section 3.2: the shipped C1 body wipes the PRK before
/// the expand.
#[test]
fn the_c1_derivation_wipes_its_prk_before_the_expand() {
    let text = fs::read_to_string(Path::new(SRC).join(PRK_RULE_FILE)).expect("hedge.rs");
    assert_eq!(
        prk_wipe_violations(&text),
        Ok(Vec::new()),
        "{PRK_RULE_FUNCTION} must `zeroize()` its PRK before `expand`"
    );
}

/// Negative control on the real file: the same source without its wipe line, and
/// with the wipe moved after the expand, is reported.
#[test]
fn the_shipped_c1_body_loses_its_pass_when_the_wipe_is_removed_or_moved() {
    let text = fs::read_to_string(Path::new(SRC).join(PRK_RULE_FILE)).expect("hedge.rs");
    let wipe = "    prk[..].zeroize();\n";
    assert_eq!(
        text.matches(wipe).count(),
        1,
        "the wipe line of the real source"
    );
    let removed = text.replace(wipe, "");
    assert!(matches!(prk_wipe_violations(&removed), Ok(found) if !found.is_empty()));
    let expand = "    let _cannot_fail = expander.expand(info, out);\n";
    assert_eq!(
        text.matches(expand).count(),
        1,
        "the expand line of the real source"
    );
    let moved = removed.replace(expand, &format!("{expand}{wipe}"));
    assert!(matches!(prk_wipe_violations(&moved), Ok(found) if !found.is_empty()));
}

#[test]
fn every_planted_prk_wipe_violation_is_reported() {
    for (name, text) in fixtures_in(PRK_WIPE_FIXTURES, "violations") {
        let found = prk_wipe_violations(&text);
        assert!(
            matches!(&found, Ok(findings) if !findings.is_empty()),
            "violations/{name}.rs.txt passed the PRK rule: {found:?}"
        );
    }
}

#[test]
fn each_prk_wipe_violation_names_its_own_reason() {
    let reason = |name: &str| {
        let text = fixtures_in(PRK_WIPE_FIXTURES, "violations")
            .into_iter()
            .find(|(fixture, _)| fixture == name)
            .expect("fixture exists")
            .1;
        prk_wipe_violations(&text).expect("judged").join("; ")
    };
    assert!(reason("wipe_after_expand").contains("after the expand"));
    assert!(reason("wipe_removed").contains("never wiped"));
    for shadowed in [
        "shadowed_expander",
        "shadowed_in_a_tuple_pattern",
        "shadowed_prk_by_a_clone",
        "shadowed_prk_by_a_new_array",
    ] {
        assert!(reason(shadowed).contains("rebound"), "{shadowed}");
    }
    for early in [
        "early_question_mark_before_the_wipe",
        "early_return_before_the_wipe",
        "early_return_in_a_nested_block_before_the_wipe",
    ] {
        assert!(reason(early).contains("`return` or `?`"), "{early}");
    }
    for copied in [
        "prk_copied_before_the_wipe",
        "prk_copied_in_a_closure_before_the_wipe",
    ] {
        assert!(reason(copied).contains("is read before"), "{copied}");
    }
    for hidden in [
        "expand_hidden_in_a_macro_before_the_wipe",
        "let_through_a_macro_before_the_wipe",
    ] {
        assert!(reason(hidden).contains("macro call"), "{hidden}");
    }
    assert!(reason("wipe_gated_by_cfg_test").contains("never wiped"));
    assert!(reason("wipe_gated_by_cfg_any").contains("never wiped"));
    assert!(reason("wipe_only_in_a_string").contains("never wiped"));
    assert!(reason("zeroizing_wrapper_drops_after_expand").contains("never wiped"));
}

#[test]
fn the_accepted_shapes_of_the_prk_wipe_rule_are_not_reported() {
    for (name, text) in fixtures_in(PRK_WIPE_FIXTURES, "clean") {
        assert_eq!(
            prk_wipe_violations(&text),
            Ok(Vec::new()),
            "clean/{name}.rs.txt"
        );
    }
}

#[test]
fn a_source_the_prk_rule_cannot_judge_is_an_error_not_a_pass() {
    for (name, text) in fixtures_in(PRK_WIPE_FIXTURES, "refused") {
        let found = prk_wipe_violations(&text);
        assert!(
            found.is_err(),
            "refused/{name}.rs.txt was judged: {found:?}"
        );
    }
}

#[test]
fn each_refusal_of_the_prk_rule_says_why() {
    let refusal = |name: &str| {
        let text = fixtures_in(PRK_WIPE_FIXTURES, "refused")
            .into_iter()
            .find(|(fixture, _)| fixture == name)
            .expect("fixture exists")
            .1;
        prk_wipe_violations(&text).expect_err("refused")
    };
    assert!(refusal("does_not_parse").contains("does not parse"));
    assert!(refusal("empty_file").contains("no function"));
    assert!(refusal("function_missing").contains("no function"));
    assert!(refusal("two_functions_of_the_name").contains("several functions"));
    assert!(refusal("prk_binding_cannot_be_followed").contains("not bound as"));
    assert!(refusal("prk_discarded").contains("not bound as"));
    assert!(refusal("no_finalize_binding").contains("cannot be followed"));
    assert!(refusal("no_expand_call").contains("expand step cannot be found"));
}
