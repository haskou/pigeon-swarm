// SPDX-License-Identifier: AGPL-3.0-only
//! The origin of a macro definition: whether it comes from the standard library of the sysroot this
//! driver was built against. The node audit of the suppression rule asks it for every macro in a
//! covered node. (Which macros a member may invoke is judged by the census,
//! `tools/guards/key-bans/census.sh`, over rustdoc JSON and cargo metadata.)

use rustc_hir::def_id::DefId;
use rustc_middle::ty::TyCtxt;
use std::path::{Path, PathBuf};

/// The sysroot this driver was built against: the standard library is trusted only below it.
const SYSROOT: &str = env!("KEYLINT_SYSROOT");

/// The crates of the standard library whose macros are trusted when they come from the sysroot.
const STANDARD_CRATES: [&str; 3] = ["core", "alloc", "std"];

/// True when the macro is defined in `core`, `alloc` or `std` of the sysroot this driver was built
/// against, by origin and never by name (the only macros a pinned node may contain).
pub fn is_sysroot_macro(tcx: TyCtxt<'_>, definition: DefId) -> bool {
    !definition.is_local()
        && STANDARD_CRATES.contains(&tcx.crate_name(definition.krate).as_str())
        && comes_from_sysroot(tcx, definition)
}

/// True when every file the crate was loaded from lies in the sysroot this driver was built against.
fn comes_from_sysroot(tcx: TyCtxt<'_>, definition: DefId) -> bool {
    let source = tcx.used_crate_source(definition.krate);
    let sysroot = Path::new(SYSROOT);
    let paths: Vec<&Path> = [&source.dylib, &source.rlib, &source.rmeta]
        .into_iter()
        .flatten()
        .map(PathBuf::as_path)
        .collect();
    !paths.is_empty() && paths.iter().all(|path| path.starts_with(sysroot))
}
