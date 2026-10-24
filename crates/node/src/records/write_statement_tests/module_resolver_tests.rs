// SPDX-License-Identifier: AGPL-3.0-only
//! The module resolver of the row-replacing scan: which file each `mod <name>;`
//! declaration loads, the way rustc finds it, and whether every declaration
//! that loads a given file is under `#[cfg(test)]`.
//!
//! A module file keeps its child modules in a directory named after it
//! (`a.rs` has `a/b.rs`), except `mod.rs` and a file loaded through
//! `#[path = "..."]`, which keep them beside themselves (PS-428: rustc treats a
//! `#[path]` file as the `mod.rs` of its own module). A file loaded both ways
//! is an error: the scan does not guess which one counts.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use super::module_declarations_tests::{ModuleDeclaration, module_declarations};
use super::scan_error_tests::ScanError;
use super::test_support::ScratchCrate;

/// Whether `file` is named `mod.rs`.
fn is_mod_rs(file: &Path) -> bool {
    file.file_name().is_some_and(|name| name == "mod.rs")
}

/// The files that the `declaration` made in the module file `file` can mean,
/// as paths that need not exist. Without `#[path]` they are `<name>.rs` and
/// `<name>/mod.rs` in the module's directory: the one of `file` when it is a
/// `mod.rs` or `loaded_through_path`, else the one named after it, then the
/// inline modules around the declaration. With `#[path]` the file is named from
/// the directory of `file`; inside an inline module the rule differs, so it is
/// refused.
pub(super) fn declared_files(
    file: &Path,
    declaration: &ModuleDeclaration,
    loaded_through_path: bool,
) -> Result<Vec<PathBuf>, ScanError> {
    let directory = file.parent().unwrap_or(Path::new(""));
    if let Some(path) = &declaration.path {
        if !declaration.inline_modules.is_empty() {
            return Err(ScanError::PathAttributeNotModelled(
                declaration.name.clone(),
            ));
        }
        return Ok(vec![directory.join(path)]);
    }
    let mut module_directory = directory.to_path_buf();
    if !is_mod_rs(file) && !loaded_through_path {
        module_directory.extend(file.file_stem());
    }
    module_directory.extend(&declaration.inline_modules);
    Ok(vec![
        module_directory.join(format!("{}.rs", declaration.name)),
        module_directory.join(&declaration.name).join("mod.rs"),
    ])
}

/// The module declarations in the file at `file`.
fn declarations_in(file: &Path) -> Result<Vec<ModuleDeclaration>, ScanError> {
    let source = fs::read_to_string(file)
        .map_err(|_| ScanError::IncludedFileUnreadable(file.display().to_string()))?;
    module_declarations(&source)
}

/// The canonical files that a `#[path]` declaration in one of `files` loads.
fn path_loaded_files(files: &[PathBuf]) -> Result<HashSet<PathBuf>, ScanError> {
    let mut loaded = HashSet::new();
    for file in files {
        for declaration in declarations_in(file)? {
            if declaration.path.is_some() {
                for candidate in declared_files(file, &declaration, false)? {
                    loaded.extend(fs::canonicalize(candidate).ok());
                }
            }
        }
    }
    Ok(loaded)
}

/// The file among `loaded` (what a plain `mod` declaration loads) that some
/// `#[path]` declaration loads too, if there is one.
fn also_loaded_by_path<'a>(
    declaration: &ModuleDeclaration,
    loaded: &'a [PathBuf],
    path_loaded: &HashSet<PathBuf>,
) -> Option<&'a PathBuf> {
    if declaration.path.is_some() {
        return None;
    }
    loaded
        .iter()
        .find(|candidate| path_loaded.contains(*candidate))
}

/// Whether each declaration that resolves to `target` (a canonical path) is
/// under `#[cfg(test)]`, over the module `files`. Empty when none does.
pub(super) fn declarations_of_file(
    files: &[PathBuf],
    target: &Path,
) -> Result<Vec<bool>, ScanError> {
    let path_loaded = path_loaded_files(files)?;
    let mut found = Vec::new();
    for file in files {
        let loaded_through_path =
            fs::canonicalize(file).is_ok_and(|canonical| path_loaded.contains(&canonical));
        for declaration in declarations_in(file)? {
            let loaded: Vec<PathBuf> = declared_files(file, &declaration, loaded_through_path)?
                .into_iter()
                .filter_map(|candidate| fs::canonicalize(candidate).ok())
                .collect();
            if let Some(twice) = also_loaded_by_path(&declaration, &loaded, &path_loaded) {
                return Err(ScanError::ModuleLoadedInTwoWays(
                    twice.display().to_string(),
                ));
            }
            if loaded.iter().any(|candidate| candidate == target) {
                found.push(declaration.under_cfg_test);
            }
        }
    }
    if found.is_empty() {
        return Err(ScanError::ModuleNotDeclared(target.display().to_string()));
    }
    Ok(found)
}

#[test]
fn a_path_inside_an_inline_module_is_refused_when_the_declaration_is_resolved() {
    // A path inside an inline module is read from another directory.
    let inside = module_declarations("mod outer {\n    #[path = \"a.rs\"]\n    mod x;\n}").unwrap();
    assert_eq!(
        declared_files(Path::new("/c/src/m.rs"), &inside[0], false),
        Err(ScanError::PathAttributeNotModelled("x".to_owned()))
    );
}

#[test]
fn a_declaration_means_the_file_rust_would_load() {
    let declaration = |source: &str| module_declarations(source).unwrap().remove(0);
    let files =
        |file: &str, source: &str| declared_files(Path::new(file), &declaration(source), false);
    let paths = |names: [&str; 2]| Ok(names.map(PathBuf::from).to_vec());
    assert_eq!(
        files("/c/src/m.rs", "mod x;"),
        paths(["/c/src/m/x.rs", "/c/src/m/x/mod.rs"])
    );
    assert_eq!(
        files("/c/src/m/mod.rs", "mod x;"),
        paths(["/c/src/m/x.rs", "/c/src/m/x/mod.rs"])
    );
    assert_eq!(
        files("/c/src/m.rs", "mod a { mod x; }"),
        paths(["/c/src/m/a/x.rs", "/c/src/m/a/x/mod.rs"])
    );
    assert_eq!(
        files("/c/src/m.rs", "#[path = \"t/y.rs\"] mod x;"),
        Ok(vec![PathBuf::from("/c/src/t/y.rs")])
    );
}

#[test]
fn a_file_loaded_through_a_path_attribute_keeps_its_child_modules_beside_it() {
    // What rustc does (checked with rustc 1.99): `t/y.rs` loaded by `#[path]`
    // acts as a `mod.rs`, so its `mod x;` is `t/x.rs`, not `t/y/x.rs`.
    let declaration = module_declarations("mod x;").unwrap().remove(0);
    assert_eq!(
        declared_files(Path::new("/c/src/t/y.rs"), &declaration, true),
        Ok(["/c/src/t/x.rs", "/c/src/t/x/mod.rs"]
            .map(PathBuf::from)
            .to_vec())
    );
    assert_eq!(
        declared_files(Path::new("/c/src/t/y.rs"), &declaration, false),
        Ok(["/c/src/t/y/x.rs", "/c/src/t/y/x/mod.rs"]
            .map(PathBuf::from)
            .to_vec())
    );
}

#[test]
fn a_module_declared_through_a_path_attribute_is_checked_where_it_really_is() {
    let scratch = ScratchCrate::new("path-remap");
    let lib = scratch.write(
        "src/mod.rs",
        "#[cfg(test)]\n#[path = \"helpers/x_tests.rs\"]\nmod remapped;\n\
         #[path = \"loose_tests.rs\"]\nmod loose;\n\
         #[cfg(test)]\nmod plain_tests;\n",
    );
    let remapped = scratch.write("src/helpers/x_tests.rs", "");
    let loose = scratch.write("src/loose_tests.rs", "");
    let plain = scratch.write("src/plain_tests.rs", "");
    let orphan = scratch.write("src/orphan_tests.rs", "");
    let files = [lib];
    let check = |target: &Path| declarations_of_file(&files, &fs::canonicalize(target).unwrap());
    // The module name `remapped` is not the file name `x_tests`.
    assert_eq!(check(&remapped), Ok(vec![true]));
    assert_eq!(check(&loose), Ok(vec![false]));
    assert_eq!(check(&plain), Ok(vec![true]));
    assert!(matches!(
        check(&orphan),
        Err(ScanError::ModuleNotDeclared(_))
    ));
}

#[test]
fn the_children_of_a_path_loaded_file_are_found_beside_it() {
    let scratch = ScratchCrate::new("path-children");
    let lib = scratch.write(
        "src/mod.rs",
        "#[cfg(test)]\n#[path = \"helpers/loader_tests.rs\"]\nmod loader;\n",
    );
    let loader = scratch.write(
        "src/helpers/loader_tests.rs",
        "#[cfg(test)]\nmod child_tests;\n",
    );
    let child = scratch.write("src/helpers/child_tests.rs", "");
    // Where a plain `loader_tests.rs` would keep its child, which rustc never reads here.
    let stray = scratch.write("src/helpers/loader_tests/stray_tests.rs", "");
    let files = [lib, loader];
    let check = |target: &Path| declarations_of_file(&files, &fs::canonicalize(target).unwrap());
    assert_eq!(check(&child), Ok(vec![true]));
    assert!(matches!(
        check(&stray),
        Err(ScanError::ModuleNotDeclared(_))
    ));
}

#[test]
fn a_file_loaded_by_path_and_by_a_plain_mod_is_an_error() {
    let scratch = ScratchCrate::new("path-twice");
    let lib = scratch.write(
        "src/mod.rs",
        "#[cfg(test)]\n#[path = \"helpers/shared_tests.rs\"]\nmod by_path;\n",
    );
    let helpers = scratch.write("src/helpers/mod.rs", "#[cfg(test)]\nmod shared_tests;\n");
    let shared = scratch.write("src/helpers/shared_tests.rs", "");
    let files = [lib, helpers];
    assert!(matches!(
        declarations_of_file(&files, &fs::canonicalize(shared).unwrap()),
        Err(ScanError::ModuleLoadedInTwoWays(_))
    ));
}
