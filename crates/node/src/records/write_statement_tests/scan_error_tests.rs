// SPDX-License-Identifier: AGPL-3.0-only
//! The reasons the row-replacing scan gives up on a source.

/// Why a source could not be read. The scan stops on any of them: a file it
/// cannot read is a file it cannot vouch for.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ScanError {
    UnterminatedComment,
    UnterminatedString,
    UnterminatedCharacter,
    BadEscape(char),
    BadRawString,
    /// A `stringify!(` whose closing bracket is missing.
    UnbalancedMacro,
    /// The exempt file at this path is declared nowhere.
    ModuleNotDeclared(String),
    /// A file that is loaded through `#[path]` and also by a plain `mod`: how
    /// its own child modules are found depends on which one counts, so the scan
    /// does not guess.
    ModuleLoadedInTwoWays(String),
    /// A `#[path]` the scan cannot resolve: `cfg_attr`, a second one, or one
    /// inside an inline module.
    PathAttributeNotModelled(String),
    /// An `include_str!`/`include_bytes!`/`include!` whose argument is not one
    /// string literal.
    IncludePathNotALiteral,
    /// An included file that cannot be read, with its path as written.
    IncludedFileUnreadable(String),
    /// An included file that is not inside the crate, with its path as written.
    IncludedFileOutsideCrate(String),
    /// `include!` files that include each other in a loop, or more deeply than
    /// the cap.
    IncludeTooDeep,
}
