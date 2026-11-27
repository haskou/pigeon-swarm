// SPDX-License-Identifier: AGPL-3.0-only
//! What every unit reports about the randomness rules (ADR 0013 section 3.8), and the union of
//! those reports over the workspace runs: a draw function or a generator implementation that no unit
//! saw is a stale row of `random_sites`, and the run fails (the stale rows, both directions).

use crate::random_sites::{DRAW_SITES, DrawSite, RNG_IMPL_SITES, RngImplSite};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The randomness facts of one unit: the draw functions of `DRAW_SITES` it compiled (matched by
/// package, file and owner path) and the generator trait implementations of `RNG_IMPL_SITES` it held.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RandomSection {
    /// `<package> <file> <owner path>` of each draw function the unit matched.
    pub draws: Vec<String>,
    /// `<package> <file> <trait> <self type>` of each approved implementation the unit held.
    pub impls: Vec<String>,
}

/// The key of a draw function in [`RandomSection::draws`].
#[must_use]
pub fn draw_key(package: &str, file: &str, owner: &str) -> String {
    format!("{package} {file} {owner}")
}

/// The key of an approved implementation in [`RandomSection::impls`].
#[must_use]
pub fn impl_key(package: &str, file: &str, trait_name: &str, self_type: &str) -> String {
    format!("{package} {file} {trait_name} {self_type}")
}

/// Every key the table holds: draw functions and implementations.
fn table_keys(sites: &[DrawSite], pairs: &[RngImplSite]) -> (BTreeSet<String>, BTreeSet<String>) {
    let drawn = sites
        .iter()
        .flat_map(|site| {
            site.functions
                .iter()
                .map(|function| draw_key(site.crate_name, site.file, function.owner))
        })
        .collect();
    let implemented = pairs
        .iter()
        .flat_map(|site| {
            site.impls.iter().map(|allowed| {
                impl_key(
                    site.crate_name,
                    site.file,
                    allowed.trait_name,
                    allowed.self_type,
                )
            })
        })
        .collect();
    (drawn, implemented)
}

/// The problems of the union of `sections` against the given tables: a table entry no unit saw, and
/// an entry a unit saw that the table does not hold (the driver and the table disagree).
#[must_use]
pub fn union_problems_of(
    draws: &[DrawSite],
    impls: &[RngImplSite],
    sections: &[&RandomSection],
) -> Vec<String> {
    let (table_draws, table_impls) = table_keys(draws, impls);
    let seen_draws: BTreeSet<&String> = sections.iter().flat_map(|s| s.draws.iter()).collect();
    let seen_impls: BTreeSet<&String> = sections.iter().flat_map(|s| s.impls.iter()).collect();
    let mut problems = Vec::new();
    let kinds = [
        (&table_draws, &seen_draws, "draw function", "DRAW_SITES"),
        (
            &table_impls,
            &seen_impls,
            "implementation",
            "RNG_IMPL_SITES",
        ),
    ];
    for (table, seen, kind, name) in kinds {
        for key in table.iter().filter(|key| !seen.contains(key)) {
            problems.push(format!(
                "randomness: the {kind} `{key}` of {name} was seen by no unit: the row is stale (the function moved, was renamed or its impl index shifted)"
            ));
        }
        for key in seen.iter().filter(|key| !table.contains(**key)) {
            problems.push(format!(
                "randomness: a unit reported the {kind} `{key}`, which {name} does not hold"
            ));
        }
    }
    problems
}

/// The fail-closed judgement of clause (c) for one unit: a unit that loads crates named `rand_core` but
/// finds no trait in them would forbid nothing, so it is an error. `loaded_crates` is how many crates of
/// that name the unit loads and `traits` how many traits the walk of their modules found.
#[must_use]
pub fn empty_trait_set_problem(loaded_crates: usize, traits: usize) -> Option<&'static str> {
    (loaded_crates > 0 && traits == 0).then_some(
        "randomness: the unit loads `rand_core` but no trait of it resolves, so clause (c) would forbid nothing",
    )
}

/// [`union_problems_of`] against the shipped tables.
#[must_use]
pub fn union_problems(sections: &[&RandomSection]) -> Vec<String> {
    union_problems_of(DRAW_SITES, RNG_IMPL_SITES, sections)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random_sites::{AllowedImpl, DrawFunction, GENERATOR_TYPES};

    /// The generators a draw function may list: the two operating-system generators.
    const OS_GENERATOR_TYPES: &[&str] = &["rand_core::OsRng", "getrandom::SysRng"];

    const DRAWS: &[DrawSite] = &[DrawSite {
        crate_name: "p",
        file: "src/a.rs",
        names: &["OsRng"],
        functions: &[DrawFunction {
            owner: "a::fill",
            generators: &["rand_core::OsRng"],
        }],
    }];
    const IMPLS: &[RngImplSite] = &[RngImplSite {
        crate_name: "p",
        file: "src/b.rs",
        impls: &[AllowedImpl {
            trait_name: "RngCore",
            self_type: "Mine",
        }],
        reason: "test",
    }];

    fn section(draws: &[&str], impls: &[&str]) -> RandomSection {
        RandomSection {
            draws: draws.iter().map(|s| (*s).to_owned()).collect(),
            impls: impls.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn a_union_that_saw_every_row_is_clean() {
        let seen = section(&["p src/a.rs a::fill"], &["p src/b.rs RngCore Mine"]);
        assert_eq!(union_problems_of(DRAWS, IMPLS, &[&seen]).len(), 0);
    }

    #[test]
    fn the_rows_may_be_seen_by_different_units() {
        let first = section(&["p src/a.rs a::fill"], &[]);
        let second = section(&[], &["p src/b.rs RngCore Mine"]);
        assert_eq!(union_problems_of(DRAWS, IMPLS, &[&first, &second]).len(), 0);
    }

    #[test]
    fn a_draw_row_no_unit_saw_is_stale() {
        let seen = section(&[], &["p src/b.rs RngCore Mine"]);
        let problems = union_problems_of(DRAWS, IMPLS, &[&seen]);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("a::fill") && problems[0].contains("stale"));
    }

    #[test]
    fn an_impl_row_no_unit_saw_is_stale() {
        let seen = section(&["p src/a.rs a::fill"], &[]);
        let problems = union_problems_of(DRAWS, IMPLS, &[&seen]);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("RngCore Mine") && problems[0].contains("stale"));
    }

    #[test]
    fn no_report_at_all_leaves_every_row_stale() {
        assert_eq!(union_problems_of(DRAWS, IMPLS, &[]).len(), 2);
    }

    #[test]
    fn a_reported_entry_the_table_does_not_hold_is_a_problem() {
        let seen = section(
            &["p src/a.rs a::fill", "p src/a.rs a::other"],
            &["p src/b.rs RngCore Mine", "p src/b.rs RngCore Other"],
        );
        assert_eq!(union_problems_of(DRAWS, IMPLS, &[&seen]).len(), 2);
    }

    #[test]
    fn the_shipped_tables_have_the_two_draw_functions_and_eight_implementations() {
        let draws: usize = DRAW_SITES.iter().map(|site| site.functions.len()).sum();
        let impls: usize = RNG_IMPL_SITES.iter().map(|site| site.impls.len()).sum();
        assert_eq!((draws, impls), (2, 8));
    }

    #[test]
    fn a_unit_that_loads_rand_core_and_finds_no_trait_fails_closed() {
        assert!(empty_trait_set_problem(1, 0).is_some());
        assert!(empty_trait_set_problem(3, 0).is_some());
    }

    #[test]
    fn a_unit_with_traits_or_without_rand_core_passes_the_trait_set_judgement() {
        assert_eq!(empty_trait_set_problem(0, 0), None);
        assert_eq!(empty_trait_set_problem(1, 1), None);
        assert_eq!(empty_trait_set_problem(2, 9), None);
    }

    #[test]
    fn a_draw_function_lists_only_the_operating_system_generators() {
        for site in DRAW_SITES {
            for function in site.functions {
                for generator in function.generators {
                    assert!(
                        OS_GENERATOR_TYPES.contains(generator),
                        "{} lists {generator}",
                        function.owner
                    );
                }
            }
        }
    }

    #[test]
    fn every_listed_generator_is_a_generator_type() {
        for generator in OS_GENERATOR_TYPES {
            assert!(GENERATOR_TYPES.contains(generator));
        }
    }
}
