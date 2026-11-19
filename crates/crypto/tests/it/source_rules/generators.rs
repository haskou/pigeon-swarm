// SPDX-License-Identifier: AGPL-3.0-only
//! No source picks its own generator, and the guarded imports (`rand`, `ml_dsa`, `signature`).

use super::source_scan::code_only;
use super::support::{SRC, relative_to_src, rust_sources};
use std::path::Path;
use syn::ext::IdentExt as _;

/// ADR 0013 section 3.1 rule 4 (D2) and rule 3.8.1: names that mean a
/// generator other than the crate's one aborting draw path. Library functions
/// that pick their own generator (`KyberPreKeyRecord::generate`), the OS
/// generator outside `src/random.rs`, and every user-space generator or
/// seeding call.
const OWN_GENERATOR_NAMES: &[&str] = &[
    "KyberPreKeyRecord::generate",
    // libsignal: decrypts with its own `OsRng.unwrap_err()` (review SL-R-PS235).
    "sealed_sender_decrypt",
    // Every `getrandom` version and path (`getrandom02::getrandom`,
    // `getrandom03::fill`, `getrandom04::fill`, review SL-R-PS235).
    "getrandom",
    // `crypto_common::Generate` (re-exported as `ml_dsa::Generate`): its
    // `generate` and `try_generate` draw from `SysRng` outside the draw path;
    // they exist here through feature unification (review SL-R-PS242). The
    // trait has to be in scope to call them, so its name is refused, and
    // `try_generate` by name; a glob import that would bring it in unnamed is
    // refused by `import_violations` (GUARDED_IMPORT_CRATES). (`generate`
    // alone is not refused: it is also the name of our own constructors.)
    "Generate",
    "try_generate(",
    "OsRng",
    "SysRng",
    "ThreadRng",
    "thread_rng",
    "rand09::rng(",
    "rand::rng(",
    "rand09::random",
    "rand::random",
    "from_entropy",
    "from_os_rng",
    "::from_seed(",
    "seed_from_u64",
    "StdRng",
    "SmallRng",
    "ChaCha",
];

/// The one file allowed to name the OS generator (ADR 0013 section 3.6).
const DRAW_PATH_FILE: &str = "random.rs";

/// Functions of `rand09` (and `rand`) that hand out a user-space generator or
/// a value from one when imported by name: `use rand09::rng; rng()` or
/// `use rand09::{rng, Rng}` (code review CR-PS235).
const IMPORTED_GENERATOR_FUNCTIONS: &[&str] =
    &["rng", "random", "thread_rng", "random_iter", "random_range"];

/// The lines (1-based) of `source` that name an own generator; `OsRng` is
/// allowed only when `allow_os_generator` (the draw-path file).
fn own_generator_lines(source: &str, allow_os_generator: bool) -> Vec<(usize, &'static str)> {
    let code = code_only(source);
    let mut found = Vec::new();
    for (number, line) in code.lines().enumerate() {
        for name in OWN_GENERATOR_NAMES {
            if allow_os_generator && *name == "OsRng" {
                continue;
            }
            if line.contains(name) {
                found.push((number + 1, *name));
            }
        }
    }
    found
}

/// Crates whose items may not be imported by a glob (a glob brings `Generate`
/// or a signing trait into scope without naming it) and which may not be
/// renamed (an alias would hide the crate from every other rule): review
/// SL-R-PS265 F2.
const GUARDED_IMPORT_CRATES: &[&str] = &["ml_dsa", "crypto_common", "signature"];

/// The `rand` crates whose generator functions may not be imported by name.
const RAND_CRATES: &[&str] = &["rand09", "rand"];

/// The `use` and `extern crate` items of `source` that bring a generator in
/// under another name or hide a guarded crate: a generator function of
/// [`RAND_CRATES`] imported (renamed or not), any glob under
/// [`GUARDED_IMPORT_CRATES`] (also inside groups), and any rename of those
/// crates (`use … as`, `use …::{self as …}`, `extern crate … as`). The file is
/// parsed with `syn` and every item is visited, nested modules, functions and
/// blocks included; use trees are resolved to full paths, so spacing, `::`
/// roots and groups do not matter. A file that does not parse is an error,
/// never a pass. Not seen: items produced by macros (a known escape class,
/// follow-up per the handbook's guard rule).
fn import_violations(source: &str) -> Result<Vec<String>, syn::Error> {
    let file = syn::parse_file(source)?;
    let mut scan = ImportScan(Vec::new());
    syn::visit::Visit::visit_file(&mut scan, &file);
    Ok(scan.0)
}

/// The visitor of [`import_violations`]; collects one line per finding. Every
/// identifier is read through `IdentExt::unraw`, so `r#ml_dsa` is `ml_dsa`.
struct ImportScan(Vec<String>);

impl<'ast> syn::visit::Visit<'ast> for ImportScan {
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        judge_use_tree(&item.tree, &mut Vec::new(), &mut self.0);
        syn::visit::visit_item_use(self, item);
    }

    fn visit_item_extern_crate(&mut self, item: &'ast syn::ItemExternCrate) {
        let name = item.ident.unraw().to_string();
        if item.rename.is_some() && GUARDED_IMPORT_CRATES.contains(&name.as_str()) {
            self.0.push(format!("extern crate {name} renamed"));
        }
        syn::visit::visit_item_extern_crate(self, item);
    }
}

/// Resolves one use tree below `prefix` (the path segments so far) and judges
/// every leaf. `UseTree` is matched exhaustively (it is not `non_exhaustive`).
fn judge_use_tree(tree: &syn::UseTree, prefix: &mut Vec<String>, found: &mut Vec<String>) {
    match tree {
        syn::UseTree::Path(path) => {
            prefix.push(path.ident.unraw().to_string());
            judge_use_tree(&path.tree, prefix, found);
            prefix.pop();
        }
        syn::UseTree::Name(name) => {
            judge_leaf(prefix, &name.ident.unraw().to_string(), false, found);
        }
        syn::UseTree::Rename(rename) => {
            judge_leaf(prefix, &rename.ident.unraw().to_string(), true, found);
        }
        syn::UseTree::Glob(_) => {
            if let Some(root) = prefix.first()
                && GUARDED_IMPORT_CRATES.contains(&root.as_str())
            {
                found.push(format!("glob import under {}", prefix.join("::")));
            }
        }
        syn::UseTree::Group(group) => {
            for item in &group.items {
                judge_use_tree(item, prefix, found);
            }
        }
    }
}

/// One imported name `prefix::name`, renamed if `renamed`.
fn judge_leaf(prefix: &[String], name: &str, renamed: bool, found: &mut Vec<String>) {
    let crate_itself = prefix.is_empty() || (prefix.len() == 1 && name == "self");
    let crate_name = prefix.first().map_or(name, String::as_str);
    if renamed && crate_itself && GUARDED_IMPORT_CRATES.contains(&crate_name) {
        found.push(format!("crate {crate_name} renamed"));
    }
    if !prefix.is_empty()
        && RAND_CRATES.contains(&crate_name)
        && IMPORTED_GENERATOR_FUNCTIONS.contains(&name)
    {
        found.push(format!("{}::{name} imported", prefix.join("::")));
    }
}

/// ADR 0013 D2 rule 4 and rule 3.8.1 (card PS-235): no product source calls a
/// library function that picks its own generator, and only the draw-path
/// file names the OS generator.
#[test]
fn no_source_picks_its_own_generator_and_only_the_draw_path_names_the_os_one() {
    let mut draw_path_seen = false;
    for (path, text) in rust_sources(Path::new(SRC)) {
        let draw_path = relative_to_src(&path) == DRAW_PATH_FILE;
        draw_path_seen |= draw_path;
        let found = own_generator_lines(&text, draw_path);
        assert!(
            found.is_empty(),
            "{path}: {found:?}: draw through crate::random"
        );
        let imports = import_violations(&text).unwrap_or_else(|error| {
            panic!("{path} does not parse, so it cannot be judged: {error}")
        });
        assert!(imports.is_empty(), "{path}: {imports:?}");
    }
    assert!(
        draw_path_seen,
        "src/{DRAW_PATH_FILE} not found: the rule would pass vacuously"
    );
}

#[test]
fn the_generator_rule_reports_every_planted_name_and_ignores_comments_and_strings() {
    for planted in [
        "let k = KyberPreKeyRecord::generate(id, ts, &key);",
        "let mut rng = OsRng.unwrap_err();",
        "let mut rng = rand09::rngs::OsRng;",
        "let x: u8 = rand::random();",
        "let mut rng = rand09::rng();",
        "let mut rng = StdRng::seed_from_u64(1);",
        "let mut rng = ChaCha20Rng::from_entropy();",
        "let mut rng = SmallRng::from_os_rng();",
        "let t = thread_rng();",
        "let n = getrandom02::getrandom(&mut buffer);",
        "getrandom03::fill(&mut buffer)?;",
        "getrandom04::fill(&mut buffer)?;",
        "let r = getrandom::u64();",
        "let plaintext = sealed_sender_decrypt(&ciphertext, &trust_root, ts, None, id, dev, &mut a, &mut b, &mut c, &mut d).await?;",
        "use ml_dsa::Generate;",
        "let key = <SigningKey<MlDsa65> as ml_dsa::Generate>::generate();",
        "let bytes = <[u8; 32]>::try_generate()?;",
    ] {
        assert!(!own_generator_lines(planted, false).is_empty(), "{planted}");
    }
    assert!(
        own_generator_lines("OsRng.try_fill_bytes(b);", true).is_empty(),
        "draw path"
    );
    assert!(
        !own_generator_lines("KyberPreKeyRecord::generate(a);", true).is_empty(),
        "never allowed"
    );
    assert!(
        own_generator_lines(
            "// OsRng\nlet s = \"KyberPreKeyRecord::generate\";\nKyberPreKeyRecord::new(a);",
            false
        )
        .is_empty(),
        "comments and strings are not code"
    );
}

/// Review SL-R-PS265 F2: every way found to import a generator function or a
/// glob under a guarded crate, or to rename a guarded crate, is reported.
/// Permanent fixtures; a new escape becomes one more line here.
const PLANTED_IMPORTS: &[&str] = &[
    "use rand09::rng;",
    "use rand09::{Rng, rng};",
    "use rand09::{\n    Rng,\n    rng,\n};",
    "use rand::random;",
    "use rand09::rng as r;",
    "use ml_dsa::*;",
    "use ml_dsa::common::*;",
    "use ml_dsa::{*};",
    "use ml_dsa::{\n    KeyInit,\n    signature::*,\n};",
    "pub use ::ml_dsa::*;",
    "use crypto_common::*;",
    "use signature::{Signer, *};",
    "use {ml_dsa::common::*};",
    "use::ml_dsa::common::*;",
    "use\tml_dsa::common::*;",
    "use ml_dsa as m;\nuse m::common::*;",
    "use ml_dsa::{self as m};",
    "extern crate ml_dsa as m;",
    "use {signature as s};",
    "mod nested {\n    use crypto_common::*;\n}",
    "fn f() {\n    use ml_dsa::common::*;\n}",
    "fn g() {\n    if true {\n        use rand09::rng;\n    }\n}",
    "use r#ml_dsa::common::*;",
    "use r#ml_dsa as m;",
    "extern crate r#ml_dsa as m;",
];

#[test]
fn every_planted_import_is_reported() {
    for planted in PLANTED_IMPORTS {
        let found = import_violations(planted).unwrap_or_else(|error| panic!("{planted}: {error}"));
        assert!(!found.is_empty(), "not reported: {planted}");
    }
}

/// Positive control: named imports, `as _` of a trait, an unrenamed crate,
/// comments and strings are fine.
#[test]
fn the_accepted_imports_are_not_reported() {
    let accepted = "use rand09::{CryptoRng, Rng};\nuse rand09::Rng as _;\nuse ml_dsa::{B32, KeyInit, MlDsa65};\nuse ml_dsa::signature::rand_core::{TryCryptoRng, TryRng};\nextern crate ml_dsa;\n// use ml_dsa::*;\nconst NOTE: &str = \"use ml_dsa::*;\";\nfn f() {\n    let mut rng = AbortingRng;\n    rng.random_range(1..=9);\n}\n";
    assert_eq!(import_violations(accepted).unwrap(), Vec::<String>::new());
}

#[test]
fn a_file_that_does_not_parse_is_an_error_not_a_pass() {
    assert!(
        import_violations("use ml_dsa::*").is_err(),
        "missing semicolon"
    );
    assert!(import_violations("fn {").is_err());
}
