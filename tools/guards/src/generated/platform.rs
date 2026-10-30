// SPDX-License-Identifier: AGPL-3.0-only
//! The platform modules of `std::os` each triple of the matrix needs, and the
//! ones the sysroot JSON cannot show (SL-R-PS771 item 4).
//!
//! The sysroot JSON of `rust-docs-json` is the host's, built with `--cfg doc`.
//! Platform modules gated on `doc` show up (`std::os::windows`, `linux`,
//! `unix`); the ones that are not (`std::os::android`, `macos`, `ios` in the
//! pinned nightly) do not, so the extension traits they hold (a
//! `MetadataExt` on `std::fs::Metadata`) have no source for the triples that
//! use them. A `std` block records those modules in `unsourced` and the gate
//! of [`super::dependents`] refuses to apply a block while one is open. A
//! triple whose operating system has no module of its own (the browser)
//! needs none.

use super::cfgs::os_and_family;
use std::collections::BTreeMap;

/// The module of `std::os` for an operating system (`target_os`), if `std`
/// has one.
fn os_module(os: &str) -> Option<&'static str> {
    match os {
        "linux" => Some("std::os::linux"),
        "windows" => Some("std::os::windows"),
        "macos" => Some("std::os::macos"),
        "ios" => Some("std::os::ios"),
        "android" => Some("std::os::android"),
        _ => None,
    }
}

/// The module of `std::os` for a family (`target_family`), if `std` has one.
fn family_module(family: &str) -> Option<&'static str> {
    match family {
        "unix" => Some("std::os::unix"),
        "windows" => Some("std::os::windows"),
        _ => None,
    }
}

/// The platform modules of `std::os` that `triple` uses, sorted and unique.
///
/// # Errors
/// If the triple is not in the matrix.
pub fn modules_of(triple: &str) -> Result<Vec<&'static str>, String> {
    let (os, family) = os_and_family(triple)?;
    let mut modules: Vec<&'static str> = [os_module(os), family_module(family)]
        .into_iter()
        .flatten()
        .collect();
    modules.sort_unstable();
    modules.dedup();
    Ok(modules)
}

/// The `unsourced` value for the block's `triples`: each module a triple needs
/// and `has_module` does not know, with the triples that need it; `none` if
/// all are there.
///
/// # Errors
/// If a triple is not in the matrix.
pub fn unsourced(triples: &[String], has_module: impl Fn(&str) -> bool) -> Result<String, String> {
    let mut missing: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for triple in triples {
        for module in modules_of(triple)? {
            if !has_module(module) {
                missing.entry(module).or_default().push(triple);
            }
        }
    }
    if missing.is_empty() {
        return Ok("none".to_owned());
    }
    Ok(missing
        .into_iter()
        .map(|(module, on)| format!("{module} [{}]", on.join(",")))
        .collect::<Vec<_>>()
        .join("; "))
}

/// Whether `value` is a well-formed `unsourced` key of a block of `package`
/// over `triples`: `none`, or only modules those triples use, for a `std` block.
///
/// # Errors
/// What is wrong with the value.
pub fn check_unsourced(package: &str, value: &str, triples: &[String]) -> Result<(), String> {
    if value == "none" {
        return Ok(());
    }
    if package != "std" {
        return Err(format!(
            "`{value}`: only a `std` block reads the sysroot, so a package block says `none`"
        ));
    }
    for part in value.split("; ") {
        let (module, rest) = part
            .split_once(" [")
            .ok_or_else(|| format!("`{part}` is not `module [triple,triple]`"))?;
        let on = rest
            .strip_suffix(']')
            .ok_or_else(|| format!("`{part}` is not `module [triple,triple]`"))?;
        for triple in on.split(',') {
            let known = triples.iter().any(|found| found == triple);
            if !known || !modules_of(triple)?.contains(&module) {
                return Err(format!(
                    "`{module}` is not a platform module of `{triple}` among the block's triples"
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
