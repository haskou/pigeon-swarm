// SPDX-License-Identifier: AGPL-3.0-only
//! The reviewed files whose string literals name the word `clippy`, each pinned by its count and the digest of its texts.
//!
//! In every source file, a string literal that holds the word `clippy` is a finding ([`super::literals`]):
//! a procedural macro of a dependency can parse a string into tokens and print it into a type, path or
//! attribute position, so the atom can reach `cfg(not(clippy))` through text no identifier names. This
//! table is the positive list of the files where such a literal is reviewed. A row says, for one file
//! of one crate, how many literals name the word (every literal counts, even several on one line), the
//! SHA-256 of their decoded texts in file order, and what they are. The run refuses a file whose count or
//! digest differs from its row (a new literal, and an edited one, is a reviewed change of the row: a count
//! alone would let a reviewed literal be swapped for another), a file with literals and no row, and a row
//! whose file the run no longer scans.
//!
//! A row is a claim about every hit of its file: each one is text for a message, an assertion, a
//! fixture or a format string, and none stands in an argument of a macro that parses it into tokens or
//! in an attribute whose macro does so. Rows are by file, never by position, so a macro of the file's
//! own (a local `macro_rules!` that shadows a standard macro name) cannot widen a position rule. Build
//! scripts get no row: their strings are directives ([`super::scripts`]).
//!
//! The table is checked where the workspace holds `tools/guards/Cargo.toml` (this repository). The
//! hand-written fixture workspaces of the tests have files that no row describes.

use std::collections::BTreeSet;

/// One reviewed file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReviewedStrings {
    /// The package that owns the file.
    pub crate_name: &'static str,
    /// The file as the scan shows it: relative to the crate directory for a workspace member, relative
    /// to the repository root for a tooling package, with `/`.
    pub path: &'static str,
    /// How many string literals of the file hold the word `clippy` (a `concat!` of literals counts as
    /// one more when its joined text does).
    pub count: usize,
    /// SHA-256 of the decoded texts of those literals, in file order ([`digest`]), 64 lowercase hex
    /// digits: the row pins what the literals say, not only how many there are.
    pub sha256: &'static str,
    /// What the literals are and why none reaches a position a macro turns into tokens.
    pub reason: &'static str,
}

/// The digest of the texts of the literals that name the word: for each text in order, its length in
/// bytes as eight big-endian bytes, then its bytes, so no two lists of texts share a digest by where
/// the texts are cut.
#[must_use]
pub fn digest(texts: &[&str]) -> String {
    let mut bytes = Vec::new();
    for text in texts {
        bytes.extend_from_slice(&u64::try_from(text.len()).unwrap_or(u64::MAX).to_be_bytes());
        bytes.extend_from_slice(text.as_bytes());
    }
    super::scripts::hex_digest(&bytes)
}

/// The key under which a used row is recorded in `Report::approvals_used`.
#[must_use]
pub fn row_key(row: &ReviewedStrings) -> String {
    key(row.crate_name, row.path)
}

pub(super) fn key(crate_name: &str, path: &str) -> String {
    format!("atom-strings: {crate_name} {path}")
}

/// The row of `path` in `crate_name`, if the file is reviewed.
#[must_use]
pub fn row(table: &[ReviewedStrings], crate_name: &str, path: &str) -> Option<ReviewedStrings> {
    table
        .iter()
        .copied()
        .find(|row| row.crate_name == crate_name && row.path == path)
}

/// Rows that name the same file twice: the first one would win and the second would never be read.
#[must_use]
pub fn duplicate_rows(table: &[ReviewedStrings]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    table
        .iter()
        .filter(|row| !seen.insert((row.crate_name, row.path)))
        .map(|row| format!("{} {}", row.crate_name, row.path))
        .collect()
}

/// The rows of `table` whose file the run did not scan (`used` holds [`row_key`] of every row a
/// scanned file matched).
#[must_use]
pub fn stale_rows(table: &[ReviewedStrings], used: &BTreeSet<String>) -> Vec<String> {
    table
        .iter()
        .filter(|row| !used.contains(&row_key(row)))
        .map(|row| format!("{} {}", row.crate_name, row.path))
        .collect()
}

/// Every reviewed file of the repository.
pub const REVIEWED_ATOM_STRINGS: &[ReviewedStrings] = &[
    ReviewedStrings {
        crate_name: "pigeon-crypto",
        path: "tests/clippy_disallowed.rs",
        count: 27,
        sha256: "8dea7192bcbfcbd49e3cc1eba052e47943cbbf902baa278f3f5b9e63412f78d8",
        reason: "the test that runs `cargo clippy` on a probe: the subcommand name and `-D clippy::{lint}` flags as `Command` arguments, the file name `clippy.toml` in assertions and `expect` messages; no macro of a dependency, no attribute",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/keylint/support/src/pinned_sites.rs",
        count: 1,
        sha256: "182eaae80c8bdba7496445e6bdc479c07d4c3a45dd47f48a102ce8443d342c5b",
        reason: "a row text of a test input for the pinned-site reader (`clippy::all` inside a `format!` string that is parsed as data by the reader, not as Rust)",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/clippybans.rs",
        count: 3,
        sha256: "5c0e41b1dcb28223932f23430ba9aac03c11ebd839887b91faae890beeb08fd6",
        reason: "the path constant of `clippy-bans.toml` and two diagnostic format strings that say clippy would skip an entry",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/clippybans/config.rs",
        count: 1,
        sha256: "622073e19421b2a1b045eb915c3d82fd9e24712217b46afbb510e76515eb92c7",
        reason: "a diagnostic format string that names a member's `clippy.toml`",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/clippybans/diagnostics.rs",
        count: 2,
        sha256: "b1c69dc00fae3816a80b64a462b930586f96138b09af7bb2c8588dd8cbda1d69",
        reason: "the `clippy.toml` file name compared with a diagnostic span (`ends_with`) and a diagnostic format string",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/clippybans/diagnostics/tests.rs",
        count: 1,
        sha256: "1b07240b448e269f7d7465f1ebc1cc0ac01113aaec926296a1cabfe54776597a",
        reason: "a `clippy.toml` path in a planted diagnostic of a test",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/clippybans/list.rs",
        count: 2,
        sha256: "364019d9d202a9236d24b008c3ac4a61237f40cabd97792bae304abfd3182c60",
        reason: "diagnostic format strings that explain what clippy does not resolve",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/clippybans/member.rs",
        count: 8,
        sha256: "51d83aa49a01c82f4a0fc1ec0e4efd34b96c76249ee8a53fd771637b1aeb8f9b",
        reason: "the `clippy.toml` file name as a path segment and label, and diagnostic format strings about the member file",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/clippybans/member/conf_dir.rs",
        count: 3,
        sha256: "2d7d57450934ba6379384518fdf9139d36bd0721991a2b6beb1e7eda0584b5b3",
        reason: "the selftest path constant and diagnostic format strings about the clippy configuration directory variable",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/clippybans/tests.rs",
        count: 21,
        sha256: "703f7a48fadc9768359083528cac8bf31a5b3cbd0057004ad427f691e74f4ca3",
        reason: "planted repository file names (`clippy.toml`, `clippy-bans.toml`, the selftest path) written to a scratch tree and asserted diagnostic text",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/clippycfg.rs",
        count: 1,
        sha256: "6230b68444d62a31aebba9ddb63928c28cfb809c42519da41736ac8d4e9e0d58",
        reason: "the diagnostic format string of the string-row mismatch of this rule",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/clippycfg/atom.rs",
        count: 2,
        sha256: "6369f089caa5dd901f7954bf9e15ed67503d4244ddc792e1858034a221734a14",
        reason: "the comparison `token.ident() == Some(\"clippy\")` of the atom rule and its diagnostic string",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/clippycfg/atomstrings.rs",
        count: 41,
        sha256: "3537bc1390d45af09e825ac276c392f03b9ddff4bf1ac0bdcbed8e00c0554c82",
        reason: "this table: the reasons of its own rows are free text of a constant, and the row of this file counts its own reason too; no macro reads them",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/clippycfg/cargoconfig.rs",
        count: 2,
        sha256: "789fcc2d78e30b6d7f1163e3f1e9b6b2013f349d999dd189d4fab9d13d28bc82",
        reason: "diagnostic strings of the cargo config rule",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/clippycfg/features.rs",
        count: 1,
        sha256: "29c69e12a1ae35cfd3c4de94ba1b83f6be3895546a4fb476fed3f157a049a04d",
        reason: "a diagnostic string of the feature gate rule",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/clippycfg/literals.rs",
        count: 3,
        sha256: "1fa1297c66f8c9999ca4558ae76caf8a9e31c96cefef2f9b762b3829b4968093",
        reason: "the word compared by the string rule and its two diagnostic strings",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/clippycfg/manifest.rs",
        count: 3,
        sha256: "d55b4c965b965ec1574b6d91c99a2a04eb44472d883efdfd3ab0209a8727a266",
        reason: "the word compared by the manifest rule and its diagnostic strings",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/clippycfg/scripts.rs",
        count: 2,
        sha256: "a13b0504fec2e40544c5f2e5819bd40e02f7b7d4ec2fe7eab7f44c9fcaf2fa9a",
        reason: "diagnostic format strings of the build script digest rule",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/clippycfg/tests.rs",
        count: 93,
        sha256: "c4e793d89fa4e1ea4991904a1aeb3cc13911d4bd76f633e302078c45f1fb93cb",
        reason: "planted escapes: Rust, manifest and config snippets that the tests feed to the scanners as data, and assertion text; none is compiled and none is parsed by a macro",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/clippycfg/tooling.rs",
        count: 1,
        sha256: "94104ee9b5658f77e9fa701fa4c3a00f7bb81fcdbb1e7f17ade84772908d9014",
        reason: "a diagnostic format string of the tooling walk",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/generated/cli.rs",
        count: 4,
        sha256: "56f7e05b2dfa5166360e1912e64ccf1a6b55e2c3a864fcadfc6ec0cf09e4afce",
        reason: "diagnostic and usage strings of the `clippy-sets` command, including the `clippy-bans.toml` label",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/generated/dependents.rs",
        count: 1,
        sha256: "5950f542f2060e096311d02e65d94de5799374816aa2ef4cd618be6cfc09346d",
        reason: "a diagnostic format string that names the regenerate recipe",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/generated/docs.rs",
        count: 1,
        sha256: "7b8f23ebf3211b4f925129fccefbbe08765a109e3c73a720aa89df2576cd3240",
        reason: "the package name `clippy-sets-docs` of a generated manifest text written to a scratch directory",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/generated/parse.rs",
        count: 2,
        sha256: "0ac9be31345ce2415ad15b267313702ce3e3cbd0e45714799d224e67510a2ce7",
        reason: "diagnostic strings about a half generated table",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/generated/readers.rs",
        count: 1,
        sha256: "e9f73bacce6327839a5ab5a10faeacec80f4273babb2c5680743851b80a3d15b",
        reason: "the package name of a generated manifest text written to a scratch directory",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/generated/regen.rs",
        count: 2,
        sha256: "40e63e519967bbbf356101e10af200821596e1499bc609affe87397f6655b064",
        reason: "diagnostic strings and the `clippy-bans.toml` label",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/generated/select.rs",
        count: 1,
        sha256: "fbb9cee3b96400884cfd892b130901687e1773e1f8d6a84d2043495ca82311a3",
        reason: "a diagnostic format string about a type alias",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/generated/stable.rs",
        count: 3,
        sha256: "eedb12a5f75bbba6194f7bd8d1e0edbb36d107708375c93ecf44ee338ed2a516",
        reason: "diagnostic format strings that name the regenerate recipe",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/generated/stable/blocks.rs",
        count: 3,
        sha256: "e1704a6b1c54dd37889ecd68bdb41b05933ce87c7ebff74a11b306770fe2745d",
        reason: "diagnostic format strings about generated blocks",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/generated/stamp.rs",
        count: 1,
        sha256: "3b1d52940e7bf1b704d987ba538c1d5be8796f8492a5912bb38d424bfeb48d7e",
        reason: "a diagnostic format string about the stamp",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/generated/stamp/read.rs",
        count: 2,
        sha256: "a80021d6e8577becfb7d14bdf0cc16aeb259862706d6b950e8b19b24f820feaa",
        reason: "the paths of two `clippy-sets*.sh` scripts that the stamp covers",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/generated/stamp/tests.rs",
        count: 1,
        sha256: "2a3537a1524ff3bd68ce8b55e68078704c11cacd423480761f0393abd4e82896",
        reason: "an assertion on one of those script paths",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/lintcheck.rs",
        count: 3,
        sha256: "937925199d7a3babc0c85fca7b6e50bb385df61a82bec509aa7231a3b89db655",
        reason: "diagnostic strings of the lint suppression rule and the `clippy::{lint}` prefix it formats for a message",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/lintconfig.rs",
        count: 34,
        sha256: "03c48b4a7c532c5d9a21d4e160181aa832fcc60bb284683addbd7d3692bf80f8",
        reason: "planted manifest snippets (`[lints.clippy]`) and diagnostic strings, read by the manifest scanner as TOML data",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/lintflags.rs",
        count: 25,
        sha256: "b2f5169b7c19f6b6fef3a1f48e21856198a9b4067fca831894b22c743c1a5889",
        reason: "planted command lines (`cargo clippy -- -A clippy::...`) that the flag scanner reads as text",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/lintscan.rs",
        count: 25,
        sha256: "d2003b82f42a209f3ae643a0ab55827e29e3983bdd42fd8ff9cf35db206592da",
        reason: "the word `clippy` compared by the attribute scanner and planted attribute snippets that its tests parse as data",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/lockfile/pins.rs",
        count: 1,
        sha256: "a8d006c33cf1e45fcd6fc29da57b3cedfb9b6d9278f01ee8b3026da3a9100359",
        reason: "a diagnostic format string of the pin check",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/main.rs",
        count: 8,
        sha256: "f12aa904a5effa3a167e10fcde4018d6ee915cf1ac7ee1f82fba518f02af861b",
        reason: "output strings of the guard command line (`clippy-sets` mode messages and the OK line)",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/report.rs",
        count: 2,
        sha256: "02c18738b1c90f0125ab3b3e04d8f45192eb301c11a1e55bbabf7e05e0e9fbe7",
        reason: "the printed names of the clippy rules",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/rules.rs",
        count: 2,
        sha256: "d6a0ad606a02e0f522a6a5edf5b9f8c7043e15f47126ac7027e94098bb876cb1",
        reason: "the lint-table name of the two extra lints of the Win32 leaf (ADR 0004 section 11), compared with a parsed manifest key",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/unsafeleaf.rs",
        count: 1,
        sha256: "28ff19cf547487544770b297beae5f4e97f2365773891b38e0ac8f47876cfe0c",
        reason: "a diagnostic format string of the unsafe-leaf rule that names the two extra lints of the leaf",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/unsafeleaf/tests.rs",
        count: 7,
        sha256: "fb4003fbcb42c258902dac157baf27b40fd57974f69c1d2d53210886baafb738",
        reason: "planted manifest snippets of lint tables and expected diagnostic texts, read by the manifest scanner as TOML data",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/src/suppression_sites/tests.rs",
        count: 1,
        sha256: "bbf211e52cfb35f21a35c9970ccbd03e410106a5c5ce1331673a33e798496241",
        reason: "one `clippy::all` lint name in a test input",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/tests/adversarial.rs",
        count: 17,
        sha256: "d10e9f118e96fdbd955673beac84436f37f5fe406f02e98694afef391ed7d25c",
        reason: "expected violation texts of the fixture tests, and in the string-channel test the `cargo clippy` subcommand argument and its assertion message; the planted string of that fixture is in a fixture tree, not here",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/tests/clippy_bans.rs",
        count: 17,
        sha256: "964ddd588ab873d16510e90727ebaa3f40d52ac0c77fac9ded034a7cd6aef25a",
        reason: "the `cargo clippy` subcommand arguments, the `clippy.toml` file name and failure messages of the planted-use test",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/tests/clippy_cfg.rs",
        count: 7,
        sha256: "a9c52f8c07398398136ed3ab75209cd3fec803d904e5c0af22ba5f237e1f65f4",
        reason: "fixture names and expected violation text of the clippy-cfg fixture tests",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/tests/fixtures.rs",
        count: 21,
        sha256: "c79972f0e54ed13ebcb8f6f0bd7c34a9efc8ba1de0732c5d83ba16c67d369392",
        reason: "expected violation texts of the fixture tests",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/tests/generated_clippy.rs",
        count: 7,
        sha256: "9cf566b20360f8cb60792cda1f9b176c2152b83c7609abafcdd0178d079cae71",
        reason: "the `cargo clippy` subcommand arguments, the `clippy.toml` file name and failure messages of the generated-set test",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/tests/generated_sets.rs",
        count: 1,
        sha256: "e0e49ae1b0c65f60da50c728bddd98b0c43cb0b99556c8c2792b57064ff3a48a",
        reason: "the path of `clippy-bans.toml` read by a test",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/tests/unsafe_leaf.rs",
        count: 2,
        sha256: "9c2f17f7085b5e8b7f415faf18d0f5decbef660634a3aeb4f07434323fd8fca5",
        reason: "expected diagnostic texts of the unsafe-leaf rule that name a lint of the leaf table",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/tests/unsafe_leaf_lints.rs",
        count: 3,
        sha256: "4093f4185735e38cf9d3bd29adb70aa03ce63785ed8026f89c0dc312218ba106",
        reason: "the subcommand and the lint-group argument of a probe run, and the name of the configuration-directory variable it removes from the child environment",
    },
    ReviewedStrings {
        crate_name: "pigeon-guards",
        path: "tools/guards/tests/workspace_lints.rs",
        count: 6,
        sha256: "f75333fea0a5d547ce5be6b49056d44ff0b1199678d7936cab8c66af0cf8e66d",
        reason: "the `cargo clippy` subcommand arguments, flags and `clippy.toml` file names of the probe test",
    },
    ReviewedStrings {
        crate_name: "pigeon-keylint-driver",
        path: "tools/guards/keylint/driver/src/config.rs",
        count: 1,
        sha256: "25f2a5ef53f3ff55543c19aad1dd21149e94bed95e07953581ff8b478afad0a8",
        reason: "the path constant of the key rows file `crates/crypto/clippy.toml`",
    },
    ReviewedStrings {
        crate_name: "pigeon-keylint-driver",
        path: "tools/guards/keylint/driver/src/source_files.rs",
        count: 2,
        sha256: "844f859a248ed9851e56f5a317aa4603987cf03d604497701181e5f1b3575cdc",
        reason: "a fatal message that quotes the audit gate attribute and the `clippy` subcommand argument of the audit run",
    },
    ReviewedStrings {
        crate_name: "pigeon-keylint-driver",
        path: "tools/guards/keylint/driver/tests/audit.rs",
        count: 7,
        sha256: "ad6685991ae95ff301146d0827bef1f66f744057dd028b5a07ea6baa162ec6ec",
        reason: "the `cargo clippy` subcommand arguments, the `clippy.toml` file name and expect messages of the audit tests",
    },
    ReviewedStrings {
        crate_name: "pigeon-keylint-driver",
        path: "tools/guards/keylint/driver/tests/common/mod.rs",
        count: 2,
        sha256: "5819c63f4c3d033cd2b500b2fa52c068ddd8c69173d1b61c78e772094f4a7347",
        reason: "the `cargo clippy` subcommand arguments and an expect message of the shared test helper",
    },
    ReviewedStrings {
        crate_name: "pigeon-keylint-driver",
        path: "tools/guards/keylint/driver/tests/fail_closed.rs",
        count: 6,
        sha256: "0b95a72802bfbf1dd50675ade290796984ecbbf3490b204acbb57024ce7a9f7b",
        reason: "the `crates/crypto/clippy.toml` path of the fail-closed tests",
    },
    ReviewedStrings {
        crate_name: "pigeon-keylint-driver",
        path: "tools/guards/keylint/driver/tests/macro_origin.rs",
        count: 4,
        sha256: "305e92b9ec89988eebff0ff640164ce802ae2c63c875cd9d5135fb4214d21612",
        reason: "scratch folder names and assertion messages of the macro-origin tests",
    },
    ReviewedStrings {
        crate_name: "pigeon-keylint-support",
        path: "tools/guards/keylint/support/src/audit.rs",
        count: 10,
        sha256: "1d55878912274bd73704effd03d1cc29abf676c32570598125b6563cd60acd4b",
        reason: "the `clippy.toml` file name, the `cargo clippy` arguments of the audit run and its error messages",
    },
    ReviewedStrings {
        crate_name: "pigeon-keylint-support",
        path: "tools/guards/keylint/support/src/cfg_rules.rs",
        count: 11,
        sha256: "047bdcb30c8f0ecc0e08ce68049059a86401afab8995264211d39e6b5886c259",
        reason: "the two lint names of the gate (`clippy::disallowed_types`, `clippy::disallowed_methods`) and attribute snippets that its tests parse as data",
    },
    ReviewedStrings {
        crate_name: "pigeon-keylint-support",
        path: "tools/guards/keylint/support/src/main.rs",
        count: 1,
        sha256: "7d268616fb3b88179ef3a87191938b48711124dc4b5eb1101c08f02764cc3660",
        reason: "the `--clippy-toml` command-line flag name that the argument reader matches, in one `take_flag` call; no macro reads it",
    },
    ReviewedStrings {
        crate_name: "pigeon-keylint-support",
        path: "tools/guards/keylint/support/src/pinned_sites.rs",
        count: 1,
        sha256: "182eaae80c8bdba7496445e6bdc479c07d4c3a45dd47f48a102ce8443d342c5b",
        reason: "a row text of a test input for the pinned-site reader (`clippy::all` inside a `format!` string that is parsed as data by the reader, not as Rust)",
    },
    ReviewedStrings {
        crate_name: "pigeon-keylint-support",
        path: "tools/guards/keylint/support/src/rows.rs",
        count: 3,
        sha256: "facc1371cbe5cbb09bb6f5cf2b2d2e9dc6cdde8c273a60086f522aedd4c80eac",
        reason: "three `#[error(\"clippy.toml ...\")]` format strings of a `thiserror` enum (read by thiserror as a format string; text outside braces is never turned into tokens)",
    },
    ReviewedStrings {
        crate_name: "pigeon-keylint-support",
        path: "tools/guards/keylint/support/src/suppressions.rs",
        count: 1,
        sha256: "666c64686167014202c398d37845dffe554c48efbfe1a74bb69965716912816f",
        reason: "the `[\"clippy\", name]` slice pattern that reads a lint path",
    },
    ReviewedStrings {
        crate_name: "pigeon-keylint-support",
        path: "tools/guards/keylint/support/src/suppressions/tests.rs",
        count: 24,
        sha256: "8cd9f56a440e4653ec1aa3e85935d853287575f8bd9a0006b7ebbc236235bf94",
        reason: "lint names (`clippy::all`, `clippy::disallowed_methods`, ...) as the data of the suppression reader tests",
    },
    ReviewedStrings {
        crate_name: "pigeon-platform",
        path: "src/clock.rs",
        count: 1,
        sha256: "10b0c60fbc33b3fd718416f9e4b6172b7e10666b0de88f178304b628f1e6881b",
        reason: "one `reason = \"...\"` of the `#[expect(clippy::disallowed_methods)]` on the single `SystemTime::now` statement: free text of a lint attribute that only rustc reads, never parsed into tokens",
    },
];
