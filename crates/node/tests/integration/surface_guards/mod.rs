// SPDX-License-Identifier: AGPL-3.0-only
//! The surface guards of the linking gate (PS-615, ADR 0025 §2.6.2, SL-T610
//! E1, E3, E4, E5, E6, E7 and E8): closed allowlists over the source of
//! `crates/node/src`, and the planted fixtures that prove each rule fires.
//!
//! - **E1** only the publish handler, `IntroService::open_linking_queue` and
//!   the registry that stores the witness name `VerifiedLinkingBundle` or call
//!   a linking verify;
//! - **E3** only `open_linking_queue`, `close_linking_queue` and
//!   `IntroService::new` touch the intro state's `linking` map, and
//!   `queue_owner` only reads it. The grace sweep of PS-617 reaches the map
//!   through `close_linking_queue` and nothing else, so it needs no entry of its
//!   own: the list is unchanged and the rule still holds it closed;
//! - **E4** `close_linking_queue` is `pub(crate)` and called only through
//!   `Lifetimes::delete_queue` (`pub(super)`, in the `linking` module only),
//!   which only the `CloseLinking` handler (after its proof check) and the end
//!   of a grace (`Lifetimes::expire`: the lazy expiry of every linking request
//!   and the periodic sweep of the node) call; and the hook that puts code into
//!   that periodic sweep, `register_periodic_expiry`, is called only by
//!   `LinkingService::new`;
//! - **E5** nothing in `crates/node/src` names `TemporaryIdentity`,
//!   `sign_linking_bundle`, `sign_linking_close` or `sign_intro_read` (the node
//!   never signs), but the reviewed `#[cfg(test)]` unit-test file;
//! - **E8** `open_linking_queue` and `earmark_linking_queue` (PS-601) are each
//!   defined once and called once, by `LinkingService::publish` after the
//!   registry accepted the bundle, so no close, fetch or expiry path can bind a
//!   queue again, or earmark 256 KiB of the reserve for a closed one, from the
//!   live bundle (ADR 0025 §2.6.3, R8);
//! - **E6** the `PS-594` `linking_witness_guard` of `pigeon-crypto` is its own
//!   test, re-run by this card (`cargo test -p pigeon-crypto --test
//!   linking_witness_guard`);
//! - **E7** the request match of `MailboxV1Service::handle` names a variant in
//!   every arm (no wildcard), and the `LINKING_CLOSE` purpose is written only
//!   where the close handler redeems it and where its challenge is issued.
//!
//! The reviewed lists are in `surface_guards/rules.rs`; changing one needs a
//! security-lead review. The scanner is in `surface_guards/scanner.rs`, the
//! planted fixtures in `surface_guards/fixtures.rs`: each one must fire in the
//! tests below, so a rule that names something unreachable cannot pass.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

pub mod fixtures;
pub mod rules;
pub mod scanner;

use std::{fs, path::Path};

use self::{
    fixtures::Fixture,
    scanner::{Scan, ScanError, SourceFile, scan},
};

type Rule = fn(&Scan) -> Vec<String>;

/// Every `.rs` file of `crates/node/src`, as `src/...`, sorted.
fn real_sources() -> Vec<SourceFile> {
    fn walk(directory: &Path, root: &Path, out: &mut Vec<SourceFile>) {
        let mut entries: Vec<_> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(&path, root, out);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let relative = path.strip_prefix(root).unwrap();
                out.push(SourceFile {
                    path: format!("src/{}", relative.to_str().unwrap().replace('\\', "/")),
                    text: fs::read_to_string(&path).unwrap(),
                });
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&root, &root, &mut files);
    files
}

fn real_scan() -> Scan {
    scan(&real_sources()).unwrap_or_else(|error| panic!("the real tree cannot be scanned: {error}"))
}

fn planted_scan(files: &[(&str, &str)]) -> Scan {
    let sources: Vec<SourceFile> = files
        .iter()
        .map(|(path, text)| SourceFile {
            path: (*path).to_owned(),
            text: (*text).to_owned(),
        })
        .collect();
    scan(&sources).unwrap()
}

fn assert_clean(rule: &str, findings: &[String]) {
    assert!(
        findings.is_empty(),
        "{rule} findings:\n{}",
        findings.join("\n")
    );
}

/// Every fixture of `fixtures` makes `rule` produce a finding with its
/// `expect` text.
fn assert_each_fires(rule_name: &str, rule: Rule, fixtures: &[Fixture]) {
    assert!(!fixtures.is_empty(), "{rule_name} has no planted fixture");
    for fixture in fixtures {
        let findings = rule(&planted_scan(fixture.files));
        assert!(
            findings
                .iter()
                .any(|finding| finding.contains(fixture.expect)),
            "{rule_name} did not fire on the planted shape `{}` (wanted a finding with `{}`); \
             it said:\n{}",
            fixture.shape,
            fixture.expect,
            findings.join("\n"),
        );
    }
}

/// No finding of `rule` over `files` mentions the file `quiet_path`.
fn assert_silent_on(rule_name: &str, rule: Rule, quiet_path: &str, files: &[(&str, &str)]) {
    let findings = rule(&planted_scan(files));
    let about_it: Vec<&String> = findings
        .iter()
        .filter(|finding| finding.contains(quiet_path))
        .collect();
    assert!(
        about_it.is_empty(),
        "{rule_name} fired on code that only names things in comments and strings: {about_it:?}"
    );
}

// ------------------------------------------------------- the real source --

#[test]
fn the_scan_reads_the_whole_source() {
    let scan = real_scan();
    for (file, unit) in [
        ("src/linking/publish.rs", "LinkingService::publish"),
        ("src/linking/close.rs", "LinkingService::close"),
        ("src/mailbox_v1.rs", "MailboxV1Service::handle"),
        (
            "src/intro/service/housekeeping.rs",
            "IntroService::open_linking_queue",
        ),
        (
            "src/intro/service/housekeeping.rs",
            "IntroService::earmark_linking_queue",
        ),
    ] {
        assert!(
            scan.units.iter().any(|u| u.file == file && u.name == unit),
            "{file} `{unit}` is not in the scan"
        );
    }
    assert!(scan.units.len() > 500, "{} units", scan.units.len());
}

#[test]
fn e1_only_the_publish_path_names_the_witness_or_calls_a_linking_verify() {
    assert_clean("E1", &rules::witness_surface(&real_scan()));
}

#[test]
fn e3_only_the_reviewed_functions_touch_the_linking_state() {
    assert_clean("E3", &rules::state_linking_field(&real_scan()));
}

#[test]
fn e4_the_raw_close_is_crate_private_and_reached_only_after_the_proof_check_or_the_expiry() {
    assert_clean("E4", &rules::close_gate(&real_scan()));
}

#[test]
fn e5_the_node_source_never_names_a_signing_surface() {
    assert_clean("E5", &rules::node_never_signs(&real_scan()));
}

#[test]
fn e7_the_request_match_has_no_wildcard_and_the_close_purpose_is_redeemed_only_in_the_close_handler()
 {
    assert_clean("E7", &rules::handler_and_close_purpose(&real_scan()));
}

#[test]
fn e8_only_the_publish_handler_opens_a_linking_queue() {
    assert_clean("E8", &rules::open_gate(&real_scan()));
}

// ------------------------------------------------------ planted fixtures --

#[test]
fn e1_fires_on_every_planted_way_to_name_the_witness() {
    assert_each_fires("E1", rules::witness_surface, fixtures::WITNESS);
}

#[test]
fn e3_fires_on_every_planted_way_to_touch_the_linking_state() {
    assert_each_fires("E3", rules::state_linking_field, fixtures::LINKING_FIELD);
}

#[test]
fn e4_fires_on_every_planted_way_to_reach_the_raw_close() {
    assert_each_fires("E4", rules::close_gate, fixtures::CLOSE);
}

#[test]
fn e5_fires_on_every_planted_way_to_name_a_signing_surface() {
    assert_each_fires("E5", rules::node_never_signs, fixtures::SIGNING);
}

#[test]
fn e8_fires_on_every_planted_way_to_open_a_queue_outside_the_publish_handler() {
    assert_each_fires("E8", rules::open_gate, fixtures::OPEN);
}

#[test]
fn e8_fires_on_every_planted_way_to_earmark_a_queue_outside_the_publish_handler() {
    assert_each_fires("E8", rules::open_gate, fixtures::EARMARK);
}

#[test]
fn e7_fires_on_every_planted_wildcard_or_unreviewed_close_purpose() {
    assert_each_fires(
        "E7 handler",
        rules::handler_is_exhaustive,
        fixtures::HANDLER_MATCH,
    );
    assert_each_fires(
        "E7 purpose",
        rules::handler_and_close_purpose,
        fixtures::LINKING_CLOSE,
    );
}

#[test]
fn the_scanner_refuses_a_path_attribute_and_an_include_wherever_they_hide() {
    assert!(!fixtures::UNSCANNABLE.is_empty());
    for fixture in fixtures::UNSCANNABLE {
        let sources: Vec<SourceFile> = fixture
            .files
            .iter()
            .map(|(path, text)| SourceFile {
                path: (*path).to_owned(),
                text: (*text).to_owned(),
            })
            .collect();
        match scan(&sources) {
            Err(error @ ScanError::Unsupported { .. }) => assert!(
                error.to_string().contains(fixture.expect),
                "`{}` was refused for another reason: {error}",
                fixture.shape
            ),
            Err(error) => panic!("`{}` failed with {error:?}", fixture.shape),
            Ok(_) => panic!("the scanner read the planted shape `{}`", fixture.shape),
        }
    }
}

#[test]
fn include_str_include_bytes_and_plain_names_are_not_refused_by_the_scanner() {
    let sources = [SourceFile {
        path: "src/lookalikes.rs".to_owned(),
        text: fixtures::SCANNABLE_LOOKALIKES.to_owned(),
    }];
    assert!(scan(&sources).is_ok());
}

/// The real tree with `insertion` spliced in right after `anchor` in `file`.
fn real_scan_with(file: &str, anchor: &str, insertion: &str) -> Scan {
    let mut sources = real_sources();
    let source = sources
        .iter_mut()
        .find(|source| source.path == file)
        .unwrap_or_else(|| panic!("{file} is not in the real tree"));
    assert_eq!(source.text.matches(anchor).count(), 1, "{file}: `{anchor}`");
    source.text = source.text.replace(anchor, &format!("{anchor}{insertion}"));
    scan(&sources).unwrap()
}

#[test]
fn e8_fires_on_a_rebind_spliced_into_the_real_close_expiry_and_fetch_paths() {
    let rebind = " self.intro.open_linking_queue(&bundle); ";
    for (file, anchor, insertion, unit) in [
        (
            "src/linking/close.rs",
            "self.lifetimes.delete_queue(&close.account_id);",
            rebind,
            "LinkingService::close",
        ),
        (
            "src/linking/lifetimes.rs",
            "self.delete_queue(&account);",
            " self.intro.open_linking_queue(&bundle); ",
            "Lifetimes::expire",
        ),
        (
            "src/linking/fetch.rs",
            "self.lifetimes.expire(now_ms);",
            " self.intro.open_linking_queue(&bundle); ",
            "LinkingService::fetch",
        ),
    ] {
        let findings = rules::open_gate(&real_scan_with(file, anchor, insertion));
        let wanted = format!("{file} `{unit}` names `open_linking_queue`");
        assert!(
            findings.iter().any(|finding| finding.contains(&wanted)),
            "E8 did not fire on a rebind in {unit}:\n{}",
            findings.join("\n")
        );
    }
}

#[test]
fn e8_fires_on_an_earmark_spliced_into_the_real_close_expiry_and_fetch_paths() {
    let regrab = " let _ = self.intro.earmark_linking_queue(&bundle); ";
    for (file, anchor, unit) in [
        (
            "src/linking/close.rs",
            "self.lifetimes.delete_queue(&close.account_id);",
            "LinkingService::close",
        ),
        (
            "src/linking/lifetimes.rs",
            "self.delete_queue(&account);",
            "Lifetimes::expire",
        ),
        (
            "src/linking/fetch.rs",
            "self.lifetimes.expire(now_ms);",
            "LinkingService::fetch",
        ),
    ] {
        let findings = rules::open_gate(&real_scan_with(file, anchor, regrab));
        let wanted = format!("{file} `{unit}` names `earmark_linking_queue`");
        assert!(
            findings.iter().any(|finding| finding.contains(&wanted)),
            "E8 did not fire on an earmark in {unit}:\n{}",
            findings.join("\n")
        );
    }
}

// -------------------------------------------------- no false positives --

#[test]
fn names_in_comments_documentation_and_strings_fire_no_rule() {
    for (rule_name, rule) in [
        ("E1", rules::witness_surface as Rule),
        ("E4", rules::close_gate),
        ("E5", rules::node_never_signs),
        ("E7", rules::handler_and_close_purpose),
        ("E8", rules::open_gate),
    ] {
        assert_silent_on(
            rule_name,
            rule,
            "src/planted.rs",
            &[("src/planted.rs", fixtures::QUIET)],
        );
    }
    assert_silent_on(
        "E3",
        rules::state_linking_field,
        "src/intro/service/planted.rs",
        &[("src/intro/service/planted.rs", fixtures::QUIET)],
    );
}

#[test]
fn the_linking_field_of_another_struct_outside_the_intro_module_is_not_e3() {
    assert_silent_on(
        "E3",
        rules::state_linking_field,
        "src/mailbox_v1.rs",
        &[("src/mailbox_v1.rs", fixtures::LINKING_FIELD_OUTSIDE)],
    );
}

#[test]
fn a_test_only_file_declared_exactly_cfg_test_may_sign_and_name_the_witness() {
    assert_silent_on(
        "E5",
        rules::node_never_signs,
        "src/linking/tests.rs",
        fixtures::GATED_TEST_FILE,
    );
    assert_silent_on(
        "E1",
        rules::witness_surface,
        "src/linking/tests.rs",
        fixtures::GATED_TEST_FILE,
    );
}

#[test]
fn an_exhaustive_request_match_passes_the_handler_rule() {
    let findings = rules::handler_is_exhaustive(&planted_scan(fixtures::HANDLER_OK));
    assert_clean("E7 handler", &findings);
}

// ----------------------------------------------- silent-pass of the rules --

#[test]
fn a_scan_of_nothing_or_of_unparseable_source_is_an_error() {
    assert!(matches!(scan(&[]), Err(ScanError::NoSources)));
    let broken = SourceFile {
        path: "src/broken.rs".to_owned(),
        text: "fn (".to_owned(),
    };
    assert!(matches!(scan(&[broken]), Err(ScanError::Parse { .. })));
}

#[test]
fn every_rule_fails_on_an_empty_source_because_its_reviewed_entries_are_gone() {
    let empty = planted_scan(&[("src/empty.rs", "")]);
    for (rule_name, rule) in [
        ("E1", rules::witness_surface as Rule),
        ("E3", rules::state_linking_field),
        ("E4", rules::close_gate),
        ("E5", rules::node_never_signs),
        ("E7", rules::handler_and_close_purpose),
        ("E8", rules::open_gate),
    ] {
        assert!(
            !rule(&empty).is_empty(),
            "{rule_name} passed over a source with no unit at all"
        );
    }
}
