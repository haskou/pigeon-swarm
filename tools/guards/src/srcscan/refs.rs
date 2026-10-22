// SPDX-License-Identifier: AGPL-3.0-only
//! What [`super::scan`] reports: the references a file makes and the
//! inline modules around them.

/// How a file is pulled in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefKind {
    /// `#[path = "…"] mod name;`: compiled as Rust.
    PathModule,
    /// `mod name;`: compiled as Rust, from `name.rs` or `name/mod.rs`.
    Module,
    /// `include!`: compiled as Rust.
    Include,
    /// `include_str!`: data.
    IncludeStr,
    /// `include_bytes!`: data.
    IncludeBytes,
}

impl RefKind {
    /// Whether the referenced file is compiled as Rust (so it must exist
    /// and be scanned).
    #[must_use]
    pub fn is_code(self) -> bool {
        matches!(
            self,
            RefKind::PathModule | RefKind::Module | RefKind::Include
        )
    }

    /// The source form, for messages.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            RefKind::PathModule => "#[path] mod",
            RefKind::Module => "mod",
            RefKind::Include => "include!",
            RefKind::IncludeStr => "include_str!",
            RefKind::IncludeBytes => "include_bytes!",
        }
    }
}

/// What a reference points at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefTarget {
    /// A path as written: relative to the referencing file's directory
    /// (includes) or to the module directory (`#[path]`).
    Literal(String),
    /// The name of a `mod name;` declaration without `#[path]`.
    ModuleName(String),
    /// A path relative to the crate directory (`CARGO_MANIFEST_DIR`).
    ManifestDir(String),
    /// A file under the build script's `OUT_DIR`.
    OutDir(String),
    /// A reference the guard cannot resolve (the reason, with the source
    /// text as written).
    Unresolvable(String),
}

/// One inline module (`mod name { … }`) around a reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeSegment {
    /// What the module adds to the module directory.
    pub directory: SegmentDirectory,
    /// Opened inside a non-module block (a function body or a macro
    /// invocation), where rustc's directory rule depends on which one.
    pub opened_in_block: bool,
}

/// What an inline module adds to the module directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SegmentDirectory {
    /// `mod name { … }`: the subdirectory `name`.
    Named(String),
    /// `#[path = "dir"] mod name { … }`: `dir`, relative to the enclosing
    /// module directory.
    Path(String),
    /// A `#[path]` the guard cannot read (shown as written).
    Unresolvable(String),
}

/// The inline modules around a reference, outermost first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModuleScope {
    /// The segments, outermost first.
    pub segments: Vec<ScopeSegment>,
}

/// One file reference in a source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRef {
    /// 1-based line number.
    pub line: usize,
    /// How the file is pulled in.
    pub kind: RefKind,
    /// What it points at.
    pub target: RefTarget,
    /// The inline modules around it.
    pub scope: ModuleScope,
    /// It sits in an item under `#[cfg(test)]` (or a file under
    /// `#![cfg(test)]`), so the file it reaches is compiled only for tests
    /// ([`crate::testcode`]).
    pub test_only: bool,
}

/// An `include*` builtin named without being called.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltinNameUse {
    /// 1-based line number.
    pub line: usize,
    /// `include`, `include_str` or `include_bytes`.
    pub name: String,
}

/// Everything [`scan`] found in one file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileScan {
    /// Files pulled in, in source order.
    pub refs: Vec<FileRef>,
    /// `include*` names used without `!`, in source order.
    pub builtin_name_uses: Vec<BuiltinNameUse>,
}
