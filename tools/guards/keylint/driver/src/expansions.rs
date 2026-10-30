// SPDX-License-Identifier: AGPL-3.0-only
//! The definition-site rule for the key adapter (PS-796 criteria 11 and 16, SL-PS785-rescope): every
//! macro expansion whose source call site lies in `crates/crypto/src/keys` must expand a macro of a
//! trusted origin ([`crate::origin`]): the standard library or a reviewed registry crate. A macro written
//! in this crate, inside `src/keys` or outside it, is never one (the adapter defines none, see
//! [`crate::source_files`]). The rule reads the compiler's own
//! expansion records, so the way a macro is named (a rebound `std`, a glob, a re-export under another
//! name, a path call, a `$crate` path) does not matter: rustc has already resolved it to a definition.
//!
//! What it enumerates: all local expansions of the unit, bang macros, attribute macros and derives, each
//! link of an expansion chain (a macro that calls a macro is one record per call). A macro that only
//! passes its tokens through leaves no mark on any span but has a record like any other. The expansions
//! with a call site in `src/keys` are returned as sites, to be matched against the invocations the
//! parser finds in the same files ([`crate::source_files`]).

use crate::keys::Reporter;
use crate::origin::{Origin, Trust};
use crate::scope::Scope;
use pigeon_keylint_support::expansions::local_expansion_count;
use rustc_middle::ty::TyCtxt;
use rustc_span::hygiene::{ExpnKind, LocalExpnId, debug_hygiene_data};
use std::collections::BTreeSet;

/// The macros of the standard library that load a file at compile time; the code of such a file is not
/// covered by the digest of `src/keys` (SL-PS785-r2, criterion 11).
const INCLUDE_MACROS: [&str; 3] = ["include", "include_str", "include_bytes"];

/// Checks every expansion with a call site in the adapter and returns the call sites it saw.
pub fn check(
    tcx: TyCtxt<'_>,
    scope: &Scope,
    trust: &Trust,
    reporter: &mut Reporter<'_>,
) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let count = match local_expansion_count(&debug_hygiene_data(false)) {
        Ok(count) => count,
        Err(message) => {
            reporter.fatal(format!(
                "keylint: cannot enumerate the macro expansions: {message}"
            ));
            return seen;
        }
    };
    for index in 0..count {
        let data = LocalExpnId::from_u32(index).expn_data();
        if !matches!(data.kind, ExpnKind::Macro(..)) {
            continue;
        }
        let source = data.call_site.source_callsite();
        if !scope.span_file_inside(tcx, source) {
            continue;
        }
        if scope.span_file_inside(tcx, data.call_site)
            && let Some(site) = scope.site(tcx, data.call_site)
        {
            seen.insert(site);
        }
        let Some(definition) = data.macro_def_id else {
            reporter.error(
                data.call_site,
                "keylint: a macro expansion in src/keys has no macro definition, so its origin cannot be judged".to_owned(),
            );
            continue;
        };
        match trust.classify(tcx, scope, definition) {
            Ok(Origin::Standard) if INCLUDE_MACROS.contains(&tcx.item_name(definition).as_str()) => {
                reporter.error(
                    data.call_site,
                    format!(
                        "keylint: `{}!` in src/keys loads code the reviewed digest does not cover",
                        tcx.item_name(definition)
                    ),
                );
            }
            Ok(_) => {}
            Err(message) => reporter.error(
                data.call_site,
                format!("keylint: a macro expanded in src/keys must come from a trusted origin: {message}"),
            ),
        }
    }
    seen
}
