// SPDX-License-Identifier: AGPL-3.0-only
//! Where the macro behind an expansion comes from, judged by origin and never by name (PS-796
//! criterion 11, SL-PS785-rescope, criterion 16): the standard library read from the sysroot, or a
//! reviewed registry crate whose source is the locked release in the cargo registry. The key adapter
//! defines no macro at all (criterion 16), so a macro written in it is not an origin.

use crate::scope::Scope;
use pigeon_keylint_support::trust::{self, LockedRegistryPackage};
use rustc_hir::def_id::DefId;
use rustc_middle::ty::TyCtxt;
use rustc_span::FileName;
use std::path::{Path, PathBuf};

/// The sysroot this driver was built against: the standard library is trusted only below it.
const SYSROOT: &str = env!("KEYLINT_SYSROOT");

/// The crates of the standard library whose macros are trusted when they come from the sysroot.
const STANDARD_CRATES: [&str; 3] = ["core", "alloc", "std"];

/// What the origin checks read once per unit.
pub struct Trust {
    cargo_home: PathBuf,
    registry_packages: Vec<String>,
    locked: Vec<LockedRegistryPackage>,
}

/// Where a trusted macro was defined.
#[derive(Debug, PartialEq, Eq)]
pub enum Origin {
    /// A macro of `core`, `alloc` or `std` from the sysroot.
    Standard,
    /// A macro of a reviewed registry crate (package name).
    Registry(String),
}

impl Trust {
    /// Reads the reviewed list, `Cargo.lock` at `root` and the cargo home.
    ///
    /// # Errors
    /// Any of them is missing or malformed: without them nothing could be trusted, so the lint fails.
    pub fn load(root: &Path) -> Result<Self, String> {
        let registry_packages =
            trust::parse_list(trust::TRUSTED_LIST).map_err(|error| error.to_string())?;
        let locked = trust::read_lock(root).map_err(|error| error.to_string())?;
        let cargo_home = trust::cargo_home(
            std::env::var_os("CARGO_HOME").as_deref(),
            std::env::var_os("HOME").as_deref(),
        )
        .map_err(|error| error.to_string())?;
        Ok(Self {
            cargo_home,
            registry_packages,
            locked,
        })
    }

    /// Classifies the macro with this definition, or says why it is not trusted.
    ///
    /// # Errors
    /// The macro is defined in this crate (inside `src/keys`, where no macro may be written, or outside
    /// it), or in a crate that is neither the standard library of the sysroot nor a reviewed registry
    /// crate at its locked source.
    pub fn classify(
        &self,
        tcx: TyCtxt<'_>,
        scope: &Scope,
        definition: DefId,
    ) -> Result<Origin, String> {
        let name = tcx.item_name(definition);
        if definition.is_local() {
            let place = if scope.span_file_inside(tcx, tcx.def_span(definition)) {
                "in src/keys, which may define no macro"
            } else {
                "in this crate outside src/keys"
            };
            return Err(format!("the macro `{name}` is defined {place}"));
        }
        let krate = tcx.crate_name(definition.krate);
        let krate = krate.as_str();
        if STANDARD_CRATES.contains(&krate) && comes_from_sysroot(tcx, definition) {
            return Ok(Origin::Standard);
        }
        let file = match tcx
            .sess
            .source_map()
            .span_to_filename(tcx.def_span(definition))
        {
            FileName::Real(real) => real.local_path().map(Path::to_path_buf),
            _ => None,
        };
        let refused = |why: String| {
            format!(
                "the macro `{name}` comes from the crate `{krate}`, which is neither the standard library of the sysroot nor a reviewed locked registry crate ({why})"
            )
        };
        let file = file.ok_or_else(|| refused("its source file is unknown".to_owned()))?;
        let package = trust::trusted_registry_package(
            &file,
            &self.cargo_home,
            &self.registry_packages,
            &self.locked,
        )
        .map_err(|error| refused(error.to_string()))?;
        if trust::library_name(&package) == krate {
            Ok(Origin::Registry(package))
        } else {
            Err(refused(format!(
                "the library is called `{krate}`, the package `{package}`"
            )))
        }
    }
}

/// True when the macro is defined in `core`, `alloc` or `std` of the sysroot this driver was built
/// against, by origin and never by name (PS-833: the only macros a pinned node may contain).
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
