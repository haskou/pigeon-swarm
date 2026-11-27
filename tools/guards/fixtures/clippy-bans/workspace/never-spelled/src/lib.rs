// SPDX-License-Identifier: AGPL-3.0-only
//! Targets of a banned entry that this crate never spells (PS-748, spike G1
//! rows T04c, T20c, T26). `disallowed-types` fires on a written type, not on a
//! type that is inferred or hidden behind an alias of a dependency; the method
//! entry still fires, because it is looked up by the resolved function. The
//! test expects: the method entry once, the type entry `argon2::Argon2` never.
//! A type entry alone therefore does not hold a target that is never spelled;
//! the method entries do.
#![allow(unused, reason = "throwaway fixture")]

// Loads every locked version of the randomness crates, so the unit resolves each randomness entry.
use randomness_versions as _;

/// The target comes from a function of a dependency: no type is written.
pub fn inferred() {
    let hasher = producer::argon2_hasher();
    let mut output = [0_u8; 32];
    let _ = hasher.hash_password_into(b"password", &[0_u8; 16], &mut output);
}

/// The type is named through an alias defined in the dependency (T04c): the
/// use resolves to the alias, so the type entry stays silent.
pub fn through_a_dependency_alias(hasher: &producer::Hasher) -> usize {
    std::mem::size_of_val(hasher)
}

/// A type reached through a Cargo rename key: the entry `argon2::Params` fires
/// (one hit); an entry spelled `renamed::Params` would name nothing and say
/// nothing (spike G1, config C).
pub fn through_a_rename_key() {
    let _ = renamed::Params::default();
}
