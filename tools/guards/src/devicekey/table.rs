// SPDX-License-Identifier: AGPL-3.0-only
//! The reviewed surface of `DeviceAuthKey` (see "The tables" in [`super`]):
//! the files that may make an unhedged key, every associated function with
//! the files that may name it through the type, and the functions of the
//! defining file that may build the key from its field.

/// The type the rule watches, by name (`pigeon_crypto::device_auth`).
pub const TYPE_NAME: &str = "DeviceAuthKey";

/// The one function that makes a key from the operating system generator
/// alone, without the client hedge key `HK` (ADR 0013 row 9).
pub const UNHEDGED_CONSTRUCTOR: &str = "generate";

/// One file of a workspace crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceFile {
    /// The workspace crate.
    pub crate_name: &'static str,
    /// The file, relative to the crate directory, with `/` separators.
    pub file: &'static str,
    /// Why the file is excused, with the ADR or card that says so.
    pub reason: &'static str,
}

/// The file that defines the type: the only file that can build it from its
/// private field (`DeviceAuthKey(…)`, `Self(…)`, `Self { 0: … }`), and only
/// inside [`FIELD_CONSTRUCTORS`].
pub const DEFINING_FILE: SourceFile = SourceFile {
    crate_name: "pigeon-crypto",
    file: "src/device_auth.rs",
    reason: "defines `DeviceAuthKey` (spec §3.2, ADR 0013 row 9)",
};

/// The functions of [`DEFINING_FILE`] that may build the key from its field:
/// the two drawing constructors and the all-zero block the wrap opens into.
pub const FIELD_CONSTRUCTORS: &[&str] = &["generate", "generate_hedged", "zeroed"];

/// The files that may call `DeviceAuthKey::generate` outside test code: each
/// makes a key while no profile is unlocked, so there is no `HK` to hedge with
/// (ADR 0013 row 9, "OS only otherwise").
pub const UNHEDGED_SITES: &[SourceFile] = &[
    SourceFile {
        crate_name: "pigeon-crypto",
        file: "src/identity_records/linking_bundle/temporary.rs",
        reason: "the temporary device key of a linking bundle, made before the new device has a profile (ADR 0025 section 2.1, ADR 0013 row 16)",
    },
    SourceFile {
        crate_name: "pigeon-crypto",
        file: "src/identity_records/device_join/stand_in.rs",
        reason: "throwaway stand-in keys of the constant-work join check, never a device's key (ADR 0013 row 9)",
    },
    SourceFile {
        crate_name: "pigeon-node",
        file: "src/intro/service.rs",
        reason: "the stand-in read key of the intro service, a node key that no profile owns (ADR 0013 row 9)",
    },
];

/// The file that opens a sealed key into a zeroed block: the one user of the
/// two functions that hand out an unfilled or writable key block.
const KEY_WRAP_FILE: &[SourceFile] = &[SourceFile {
    crate_name: "pigeon-crypto",
    file: "src/local_protection/device_key_wrap.rs",
    reason: "`DeviceAuthKey::open` decrypts straight into a zeroed key block (ADR 0013 row 23)",
}];

/// Who may name an associated function through the type
/// (`DeviceAuthKey::name`, or `Self::name` inside an `impl` of the type).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Callers {
    /// Any non-test file: the function neither makes an unhedged key nor
    /// hands out a key block to fill.
    Anywhere,
    /// Only these files.
    Only(&'static [SourceFile]),
}

/// One associated function of `DeviceAuthKey` and who may name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssociatedFunction {
    /// The function name.
    pub name: &'static str,
    /// Who may name it through the type.
    pub callers: Callers,
}

/// Every associated function of `DeviceAuthKey`, from every `impl` of the
/// type in non-test code of `pigeon-crypto`. `tests/device_key.rs` fails when
/// a function is added to or removed from the type without a row here, so a
/// new constructor cannot appear unreviewed.
pub const ASSOCIATED_FUNCTIONS: &[AssociatedFunction] = &[
    AssociatedFunction {
        name: UNHEDGED_CONSTRUCTOR,
        callers: Callers::Only(UNHEDGED_SITES),
    },
    AssociatedFunction {
        name: "generate_hedged",
        callers: Callers::Anywhere,
    },
    AssociatedFunction {
        name: "zeroed",
        callers: Callers::Only(KEY_WRAP_FILE),
    },
    AssociatedFunction {
        name: "fill_in_place",
        callers: Callers::Only(KEY_WRAP_FILE),
    },
    AssociatedFunction {
        name: "public_key",
        callers: Callers::Anywhere,
    },
    AssociatedFunction {
        name: "sign",
        callers: Callers::Anywhere,
    },
    AssociatedFunction {
        name: "expose",
        callers: Callers::Anywhere,
    },
    AssociatedFunction {
        name: "scalar",
        callers: Callers::Anywhere,
    },
    AssociatedFunction {
        name: "wrap",
        callers: Callers::Anywhere,
    },
    AssociatedFunction {
        name: "open",
        callers: Callers::Anywhere,
    },
];

/// Whether `file` of `crate_name` is one of `files`.
#[must_use]
pub fn lists(files: &[SourceFile], crate_name: &str, file: &str) -> bool {
    files
        .iter()
        .any(|listed| listed.crate_name == crate_name && listed.file == file)
}

/// The row of `name`, if the type has such an associated function.
#[must_use]
pub fn associated_function(name: &str) -> Option<&'static AssociatedFunction> {
    ASSOCIATED_FUNCTIONS.iter().find(|row| row.name == name)
}
