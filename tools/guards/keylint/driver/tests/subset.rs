// SPDX-License-Identifier: AGPL-3.0-only
//! What a package-subset run of keylint judges (controls P1, P2, P4 and P5), on the `subset`
//! fixture: a clean crypto crate and its dependents, each with a leak (a suppression of a guarded lint built
//! by a crypto macro, which no row allows) that only a run over that dependent reports.
//!
//! - P1: the set of a run is the reverse dependency closure of the changed crate; that set reports a leak
//!   in an unchanged dependent, the changed crate alone does not.
//! - P2: the closure follows dev-dependencies and every feature; without either it loses a dependent and
//!   misses its leak.
//! - P4: a feature that only an unselected member turns on is off in a plain `-p` run; the unit-graph parity
//!   sees the difference, and with workspace feature unification the graphs agree and the leak is reported.
//! - P5: a subset run that cleans only the selected packages leaves a dependency member fresh; the coverage
//!   of the subset graph names it, and a clean of every member of the graph clears it. The selected member
//!   (node) is clean, so every coverage problem is a missing report.

mod common;

use common::{Run, Scratch, Setup, cargo_check_args, marked_lines, metadata};
use pigeon_keylint_support::coverage;
use pigeon_keylint_support::unit_graph::{UnitGraph, parity_problems};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

/// The fixture workspace of these tests.
const FIXTURE: &str = "subset";

/// The changed crate of every test: the crypto crate.
const CHANGED: &str = "pigeon-crypto";

/// The edges and features of the closure in the justfile's `_card-tier`.
const CLOSURE_EDGES: [&str; 5] = [
    "-e",
    "normal,build,dev",
    "--target",
    "all",
    "--all-features",
];

/// The flags that unify the features of a `-p` run over the whole workspace (`lib.sh`, `feature_unification`).
const FEATURE_UNIFICATION: [&str; 3] = [
    "-Zfeature-unification",
    "--config",
    "resolver.feature-unification=\"workspace\"",
];

fn cargo() -> Command {
    Command::new(std::env::var("CARGO").expect("cargo sets CARGO for tests"))
}

fn names<const N: usize>(list: [&str; N]) -> BTreeSet<String> {
    list.iter().map(ToString::to_string).collect()
}

/// The workspace members that `root` is in the dependency tree of, `root` included, over `edges`.
fn closure(workspace: &Path, root: &str, edges: &[&str]) -> BTreeSet<String> {
    let output = cargo()
        .current_dir(workspace)
        .args(["tree", "--locked", "--offline", "--workspace", "-i", root])
        .args(edges)
        .args(["--prefix", "none", "--format", "{p}"])
        .output()
        .expect("start cargo tree");
    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| name.starts_with("pigeon-"))
        .map(ToString::to_string)
        .collect()
}

/// The marked lines of one crate of the fixture (`crates/<folder>/`).
fn marked_in(workspace: &Path, folder: &str) -> BTreeSet<(String, usize)> {
    let prefix = format!("crates/{folder}/");
    marked_lines(workspace)
        .into_iter()
        .filter(|(file, _)| file.starts_with(&prefix))
        .collect()
}

/// The `-p` arguments of a set of packages.
fn package_arguments<'a>(packages: impl IntoIterator<Item = &'a String>) -> Vec<&'a str> {
    packages
        .into_iter()
        .flat_map(|package| ["-p", package.as_str()])
        .collect()
}

/// `cargo check -p <packages> --all-targets` with the driver, in its own target and report folders.
fn check_subset(
    scratch: &Scratch,
    workspace: &Path,
    name: &str,
    packages: &BTreeSet<String>,
    all_features: bool,
    unify: bool,
) -> Run {
    let reports = scratch.folder(&format!("{name}-reports"));
    let target = scratch.folder(&format!("{name}-target"));
    let mut arguments = vec!["check", "--all-targets"];
    arguments.extend(package_arguments(packages));
    if all_features {
        arguments.push("--all-features");
    }
    if unify {
        arguments.extend(FEATURE_UNIFICATION);
    }
    cargo_check_args(
        &Setup {
            workspace,
            reports: &reports,
            target: &target,
            all_features,
            environment: Vec::new(),
        },
        &arguments,
    )
}

/// The unit graph cargo would build for `cargo check --all-targets <arguments>` (`lib-passes.sh`, `unit_graph`).
fn unit_graph(workspace: &Path, target: &Path, arguments: &[&str]) -> UnitGraph {
    let output = cargo()
        .current_dir(workspace)
        .args([
            "check",
            "--all-targets",
            "--keep-going",
            "--locked",
            "--offline",
        ])
        .args(["--unit-graph", "-Zunstable-options"])
        .args(arguments)
        .env("CARGO_TARGET_DIR", target)
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .output()
        .expect("start cargo check --unit-graph");
    assert!(
        output.status.success(),
        "cargo check --unit-graph failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    UnitGraph::parse(&String::from_utf8_lossy(&output.stdout)).expect("a unit graph")
}

/// The whole-workspace graph and the graph of `-p <packages>`, both with or without feature unification.
fn graphs(
    scratch: &Scratch,
    workspace: &Path,
    packages: &BTreeSet<String>,
    unify: bool,
) -> (UnitGraph, UnitGraph) {
    let target = scratch.folder(if unify {
        "graph-unified"
    } else {
        "graph-plain"
    });
    let mut full = vec!["--workspace"];
    let mut subset = package_arguments(packages);
    if unify {
        full.extend(FEATURE_UNIFICATION);
        subset.extend(FEATURE_UNIFICATION);
    }
    (
        unit_graph(workspace, &target, &full),
        unit_graph(workspace, &target, &subset),
    )
}

#[test]
fn a_subset_run_of_a_changed_crate_catches_a_leak_in_its_unchanged_reverse_dependency() {
    let scratch = Scratch::new("subset-p1");
    let workspace = scratch.workspace(FIXTURE);
    let set = closure(&workspace, CHANGED, &CLOSURE_EDGES);
    assert_eq!(
        set,
        names([
            "pigeon-cli",
            "pigeon-core",
            "pigeon-crypto",
            "pigeon-node",
            "pigeon-sdk",
            "pigeon-store",
        ]),
        "the closure of the crypto crate is every member that depends on it, and not pigeon-net"
    );

    let run = check_subset(&scratch, &workspace, "closure", &set, true, true);
    assert_eq!(
        run.error_lines(),
        marked_lines(&workspace),
        "the closure run must report every marked line of the fixture and nothing else: {}",
        run.stderr
    );

    let alone = check_subset(&scratch, &workspace, "alone", &names([CHANGED]), true, true);
    let sdk = marked_in(&workspace, "sdk");
    assert!(!sdk.is_empty(), "the sdk crate carries a marked leak");
    assert!(
        alone.error_lines().is_disjoint(&sdk),
        "a run of the changed crate alone does not see the leak of its dependent, so the set must be the closure"
    );
}

#[test]
fn a_subset_run_of_the_reverse_closure_catches_leaks_in_dev_and_optional_dependents() {
    let scratch = Scratch::new("subset-p2");
    let workspace = scratch.workspace(FIXTURE);
    let full = closure(&workspace, CHANGED, &CLOSURE_EDGES);
    let core = marked_in(&workspace, "core");
    let cli = marked_in(&workspace, "cli");
    assert!(
        !core.is_empty() && !cli.is_empty(),
        "core and cli carry marked leaks"
    );

    let run = check_subset(&scratch, &workspace, "full", &full, true, true);
    let caught = run.error_lines();
    assert!(
        core.is_subset(&caught) && cli.is_subset(&caught),
        "the full closure reports the dev-dependent and the optional dependent: {}",
        run.stderr
    );

    let without_dev = closure(
        &workspace,
        CHANGED,
        &["-e", "normal,build", "--target", "all", "--all-features"],
    );
    assert!(
        !without_dev.contains("pigeon-core"),
        "without dev edges the closure loses the dev-dependent: {without_dev:?}"
    );
    let run = check_subset(&scratch, &workspace, "no-dev", &without_dev, true, true);
    assert!(
        run.error_lines().is_disjoint(&core),
        "a closure without dev edges misses the leak of the dev-dependent"
    );

    let without_features = closure(
        &workspace,
        CHANGED,
        &["-e", "normal,build,dev", "--target", "all"],
    );
    assert!(
        !without_features.contains("pigeon-cli"),
        "without every feature the closure loses the optional dependent: {without_features:?}"
    );
    let run = check_subset(
        &scratch,
        &workspace,
        "no-features",
        &without_features,
        true,
        true,
    );
    assert!(
        run.error_lines().is_disjoint(&cli),
        "a closure without every feature misses the leak of the optional dependent"
    );
}

#[test]
fn a_feature_enabled_only_by_an_unselected_member_forces_the_whole_workspace() {
    let scratch = Scratch::new("subset-p4");
    let workspace = scratch.workspace(FIXTURE);
    let set = names(["pigeon-store"]);
    let store = marked_in(&workspace, "store");
    assert!(!store.is_empty(), "the store crate carries a marked leak");

    let (full, subset) = graphs(&scratch, &workspace, &set, false);
    assert!(
        !parity_problems(&full, &subset).is_empty(),
        "without workspace feature unification the subset graph builds the crypto crate without `test-support`, \
         so parity must fail and the pass must check the whole workspace"
    );
    let plain = check_subset(&scratch, &workspace, "plain", &set, false, false);
    assert!(
        plain.error_lines().is_disjoint(&store),
        "a plain `-p` run misses the leak that only the feature of the unselected member exposes"
    );

    let (full, subset) = graphs(&scratch, &workspace, &set, true);
    assert_eq!(
        parity_problems(&full, &subset),
        Vec::<String>::new(),
        "with workspace feature unification the subset graph builds every unit as the whole workspace does"
    );
    let unified = check_subset(&scratch, &workspace, "unified", &set, false, true);
    assert!(
        store.is_subset(&unified.error_lines()),
        "with workspace feature unification the subset run reports the leak: {}",
        unified.stderr
    );
}

#[test]
fn a_fresh_dependency_member_unit_in_a_subset_run_fails_coverage() {
    let scratch = Scratch::new("subset-p5");
    let workspace = scratch.workspace(FIXTURE);
    let set = names(["pigeon-node"]);
    let target = scratch.folder("shared-target");
    let mut graph_arguments = package_arguments(&set);
    graph_arguments.extend(FEATURE_UNIFICATION);
    let graph = unit_graph(&workspace, &scratch.folder("graph"), &graph_arguments);
    let members_metadata = metadata(&workspace, false);
    let members = graph.member_names(&members_metadata).expect("member names");
    assert_eq!(
        members,
        vec!["pigeon-crypto".to_string(), "pigeon-node".to_string()],
        "the subset graph holds the selected member and the member it depends on"
    );
    let expected = graph
        .expected_units(&members_metadata)
        .expect("expected units");

    let mut check_arguments = vec!["check", "--all-targets"];
    check_arguments.extend(graph_arguments.iter().copied());
    let pass = |name: &str| {
        let reports = scratch.folder(name);
        let run = cargo_check_args(
            &Setup {
                workspace: &workspace,
                reports: &reports,
                target: &target,
                all_features: false,
                environment: Vec::new(),
            },
            &check_arguments,
        );
        coverage::problems(&expected, &run.reports)
    };
    let clean = |packages: &[&str]| {
        let output = cargo()
            .current_dir(&workspace)
            .args(["clean", "--offline"])
            .args(packages.iter().flat_map(|package| ["--package", package]))
            .env("CARGO_TARGET_DIR", &target)
            .output()
            .expect("start cargo clean");
        assert!(
            output.status.success(),
            "cargo clean failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };

    assert_eq!(
        pass("first"),
        Vec::<String>::new(),
        "a fresh target folder files a report for every unit of the graph"
    );

    clean(&["pigeon-node"]);
    let problems = pass("selected-clean");
    assert!(
        !problems.is_empty()
            && problems
                .iter()
                .all(|line| line.contains("pigeon-crypto") && !line.contains("pigeon-node")),
        "a clean of the selected package alone leaves the crypto unit fresh, and the coverage names it: {problems:?}"
    );

    clean(&["pigeon-crypto", "pigeon-node"]);
    assert_eq!(
        pass("member-clean"),
        Vec::<String>::new(),
        "a clean of every member of the graph makes every unit file again"
    );
}
