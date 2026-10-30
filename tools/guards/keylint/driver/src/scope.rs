// SPDX-License-Identifier: AGPL-3.0-only
//! Inside or outside the key adapter (SL-PS799 holder, INSIDE): decided by the module and the source
//! file of the item that owns the body, never by the span of an expression, so a macro written in the
//! adapter but invoked elsewhere is outside, and a macro written elsewhere but invoked in the adapter is
//! the adapter's reviewed code (the digest of `src/keys` covers its call site).

use crate::config::ADAPTER_MODULE;
use crate::unit::Unit;
use pigeon_keylint_support::location::{self, UnitFacts};
use rustc_hir::ItemKind;
use rustc_hir::def_id::{CRATE_DEF_ID, LocalDefId};
use rustc_middle::ty::TyCtxt;
use rustc_span::{FileName, Span};
use std::path::{Path, PathBuf};

/// Where the adapter is in the unit being compiled; absent in every crate but the adapter crate.
pub struct Scope {
    adapter: Option<Adapter>,
    base: PathBuf,
}

struct Adapter {
    module: LocalDefId,
    directory: PathBuf,
}

impl Scope {
    /// Finds the adapter module of the unit. The unit is the adapter only when it is the library of
    /// the package `pigeon-crypto` at `crates/crypto/src/lib.rs` below `root`; every other unit has no
    /// adapter, whatever its crate name or folders are called.
    ///
    /// # Errors
    /// The unit is the adapter crate and the module `keys` is missing or declared twice: the lint
    /// cannot tell inside from outside, so it fails.
    pub fn new(tcx: TyCtxt<'_>, unit: &Unit, root: &Path) -> Result<Self, String> {
        let base = unit.base.clone();
        let facts = UnitFacts {
            package: &unit.package,
            entry: &unit.entry,
            input: &unit.input,
        };
        if !location::is_adapter_unit(&facts, &base, root) {
            return Ok(Self {
                adapter: None,
                base,
            });
        }
        let mut modules = Vec::new();
        for item_id in tcx.hir_crate_items(()).free_items() {
            let item = tcx.hir_item(item_id);
            let top_level = tcx.local_parent(item_id.owner_id.def_id) == CRATE_DEF_ID;
            if matches!(item.kind, ItemKind::Mod(..))
                && top_level
                && item
                    .kind
                    .ident()
                    .is_some_and(|ident| ident.as_str() == ADAPTER_MODULE)
            {
                modules.push(item_id.owner_id.def_id);
            }
        }
        let [module] = modules.as_slice() else {
            return Err(format!(
                "the adapter crate must declare the module `{ADAPTER_MODULE}` exactly once, found {}",
                modules.len()
            ));
        };
        Ok(Self {
            adapter: Some(Adapter {
                module: *module,
                directory: location::adapter_directory(ADAPTER_MODULE, &base, root),
            }),
            base,
        })
    }

    /// The adapter folder, when this unit is the adapter crate.
    pub fn directory(&self) -> Option<&Path> {
        self.adapter
            .as_ref()
            .map(|adapter| adapter.directory.as_path())
    }

    /// True when `file` lies in the adapter folder.
    pub fn file_is_inside(&self, file: &Path) -> bool {
        self.adapter
            .as_ref()
            .is_some_and(|adapter| location::file_is_inside(file, &adapter.directory, &self.base))
    }

    /// True when the first byte of `span` is in a real file of the adapter folder (the file the
    /// tokens were written in, not the call site of the macro that produced them).
    pub fn span_file_inside(&self, tcx: TyCtxt<'_>, span: Span) -> bool {
        Self::written_file(tcx, span).is_some_and(|path| self.file_is_inside(&path))
    }

    /// The real file `span` starts in; `None` for a remapped or virtual file.
    pub fn written_file(tcx: TyCtxt<'_>, span: Span) -> Option<PathBuf> {
        match tcx.sess.source_map().span_to_filename(span) {
            FileName::Real(real) => real.local_path().map(Path::to_path_buf),
            _ => None,
        }
    }

    /// The position of the first byte of `span` as `file:offset`, the file relative to the adapter
    /// folder with `/`; `None` outside the folder. This is how the parser's invocations and the
    /// compiler's expansions are matched.
    pub fn site(&self, tcx: TyCtxt<'_>, span: Span) -> Option<String> {
        let directory = self.adapter.as_ref()?.directory.as_path();
        let file = tcx.sess.source_map().lookup_char_pos(span.lo()).file;
        let FileName::Real(real) = &file.name else {
            return None;
        };
        let path = location::normalize(real.local_path()?, &self.base);
        let relative = path.strip_prefix(directory).ok()?;
        let offset = span.lo().0 - file.start_pos.0;
        Some(format!(
            "{}:{offset}",
            relative.to_string_lossy().replace('\\', "/")
        ))
    }

    /// True when `owner` is the adapter module or lies below it (by module ancestry, whatever file
    /// its tokens were written in).
    pub fn in_adapter_module(&self, tcx: TyCtxt<'_>, owner: LocalDefId) -> bool {
        let Some(adapter) = &self.adapter else {
            return false;
        };
        let mut current = Some(owner);
        while let Some(def_id) = current {
            if def_id == adapter.module {
                return true;
            }
            current = tcx.opt_local_parent(def_id);
        }
        false
    }

    /// The adapter module, when this unit is the adapter crate.
    pub fn module(&self) -> Option<LocalDefId> {
        self.adapter.as_ref().map(|adapter| adapter.module)
    }

    /// True when the unit is the adapter crate, where the key types must resolve.
    pub fn is_adapter_crate(&self) -> bool {
        self.adapter.is_some()
    }

    /// True when the item that owns the body is in the adapter module and its source lies in the
    /// adapter directory.
    pub fn is_inside(&self, tcx: TyCtxt<'_>, owner: LocalDefId) -> bool {
        let Some(adapter) = &self.adapter else {
            return false;
        };
        self.in_adapter_module(tcx, owner) && self.source_is_in_directory(tcx, owner, adapter)
    }

    fn source_is_in_directory(
        &self,
        tcx: TyCtxt<'_>,
        owner: LocalDefId,
        adapter: &Adapter,
    ) -> bool {
        let span = tcx.def_span(owner).source_callsite();
        let FileName::Real(real) = tcx.sess.source_map().span_to_filename(span) else {
            return false;
        };
        real.local_path()
            .is_some_and(|path| location::file_is_inside(path, &adapter.directory, &self.base))
    }
}
