// SPDX-License-Identifier: AGPL-3.0-only
//! Every fetch of an own `DeviceList` goes through the observation step
//! (ADR 0027 section 2.2, "Paths that must call the step"; review SL-PS804
//! M1). The set of fetches is derived from the product code: every
//! `.fetch_record(` and `fetch_if_held(` call whose kind is
//! `RecordKind::DeviceList` must sit in a function that calls
//! `observe_received_own_list` after the fetch and before it verifies the
//! bytes, or be on the allowlist below with its reason. A fetch whose kind is
//! not a literal must be on the allowlist too. Both directions: an allowlist
//! entry that names no such fetch fails as well.

use super::source::{SourceFile, calls, enclosing, functions, source_files};

/// The fetches that do not observe, with why (file, function, reason).
const NOT_OBSERVED: &[(&str, &str, &str)] = &[
    (
        "peer.rs",
        "resolve_peer",
        "a contact's records (spec section 4.7); no own-device send exists yet; PS-923 removes this entry",
    ),
    (
        "profile/device_send/confirmation.rs",
        "fetch_device_list",
        "rule R3 of a send: the DeviceList of the peer of the send, fetched on the same directory as the bundle fetch of resolve_peer in the same send path (a contact's records, spec section 4.7); no own-device send exists yet; PS-923 removes this entry",
    ),
    (
        "recovery/candidate.rs",
        "begin_recovery",
        "recovery before any profile exists: there is no observed set to observe into",
    ),
    (
        "recovery/listing.rs",
        "served_after_stale",
        "recovery before its listing is confirmed: no anchor, so nothing is observed (ADR 0027 2.6); a served list that confirms is observed by confirm_listing after the baseline",
    ),
    (
        "recovery/listing.rs",
        "read_back",
        "the served bytes equal the bytes just kept, and confirm_listing observes them after the baseline it writes",
    ),
    (
        "recovery/finish/rounds.rs",
        "fetch_served",
        "recovery rounds before the listing is confirmed: no anchor (ADR 0027 2.6); the list that confirms is observed by confirm_listing after the baseline",
    ),
    (
        "linking/new_device/listing.rs",
        "fetch_list",
        "the new device's wait before its activation (ADR 0025 2.8.5): no profile anchor exists until the activation writes the baseline from these lists",
    ),
    (
        "recovery/fetch.rs",
        "fetch_if_held",
        "the recovery's fetch helper takes the kind from its caller: each call with RecordKind::DeviceList is a site of this rule on its own",
    ),
    (
        "identity.rs",
        "publish_through",
        "account creation reads its two first records back (kind is a loop variable): bytes other than the first list just kept are refused as NotServedBack, and those bytes carry no evidence over the baseline written from them",
    ),
];

/// The verifications a fetched list may go through; the observation must come
/// before the first of them.
const VERIFICATIONS: &[&str] = &[
    "verify_device_list(",
    "VerifiedDeviceList::verify(",
    "ServedOwnList::verify(",
];

/// A fetch that is not observed: (file, function).
type Site = (String, String);

/// The fetches of `files` that are not observed before they are verified, and
/// those whose kind is not a literal.
fn unobserved_fetches(files: &[SourceFile]) -> Vec<Site> {
    let mut found = Vec::new();
    for (path, code) in files {
        let functions = functions(code);
        let sites = calls(code, ".fetch_record")
            .into_iter()
            .chain(calls(code, "fetch_if_held"));
        for (offset, arguments) in sites {
            let own_list = arguments.contains("RecordKind::DeviceList");
            let literal_kind = arguments.contains("RecordKind::");
            if literal_kind && !own_list {
                continue;
            }
            let function = enclosing(&functions, offset);
            let name = function.map_or_else(String::new, |function| function.name.clone());
            let rest = function.map_or("", |function| &code[offset..function.body.end]);
            let verified_at = VERIFICATIONS
                .iter()
                .filter_map(|verification| rest.find(verification))
                .min()
                .unwrap_or(rest.len());
            let observed = rest[..verified_at].contains("observe_received_own_list(");
            if !(own_list && observed) {
                found.push((path.clone(), name));
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// The unobserved fetches that the allowlist does not name, and the allowlist
/// entries that name no unobserved fetch.
fn rule_violations(files: &[SourceFile], allowed: &[(&str, &str, &str)]) -> Vec<String> {
    let sites = unobserved_fetches(files);
    let mut violations: Vec<String> = sites
        .iter()
        .filter(|(path, name)| {
            !allowed
                .iter()
                .any(|(file, function, _)| path == file && name == function)
        })
        .map(|(path, name)| format!("unobserved own-list fetch: {path} fn {name}"))
        .collect();
    violations.extend(
        allowed
            .iter()
            .filter(|(file, function, _)| {
                !sites
                    .iter()
                    .any(|(path, name)| path == file && name == function)
            })
            .map(|(file, function, _)| format!("stale allowlist entry: {file} fn {function}")),
    );
    violations
}

fn fixture(code: &str) -> Vec<SourceFile> {
    vec![("fixture.rs".to_owned(), super::source::product_code(code))]
}

#[test]
fn every_own_device_list_fetch_is_observed_or_allowlisted_and_every_entry_still_exists() {
    assert_eq!(
        rule_violations(&source_files(), NOT_OBSERVED),
        Vec::<String>::new()
    );
}

#[test]
fn every_allowlist_entry_gives_its_reason() {
    assert!(NOT_OBSERVED.iter().all(|(_, _, reason)| reason.len() > 40));
}

#[test]
fn the_rule_flags_a_fetch_split_over_lines_that_verifies_without_observing() {
    let files = fixture(
        "async fn sneaky() {\n    let bytes = directory\n        .fetch_record(\n            RecordKind::DeviceList,\n            id,\n        )\n        .await?;\n    verify_device_list(&bytes, keys, None)\n}\n",
    );

    assert_eq!(
        rule_violations(&files, &[]),
        vec!["unobserved own-list fetch: fixture.rs fn sneaky".to_owned()]
    );
}

#[test]
fn the_rule_flags_an_observation_that_comes_after_the_verification() {
    let files = fixture(
        "async fn late() { let bytes = d.fetch_record(RecordKind::DeviceList, id).await?; let list = VerifiedDeviceList::verify(&bytes, keys, None)?; profile.observe_received_own_list(a, keys, &bytes)?; }",
    );

    assert_eq!(rule_violations(&files, &[]).len(), 1);
}

#[test]
fn the_rule_flags_fetch_if_held_and_a_kind_that_is_not_a_literal() {
    let files = fixture(
        "async fn held() { let b = fetch_if_held(d, RecordKind::DeviceList, id).await?; }\nasync fn any(kind: RecordKind) { d.fetch_record(kind, id).await?; }",
    );

    assert_eq!(
        rule_violations(&files, &[]),
        vec![
            "unobserved own-list fetch: fixture.rs fn any".to_owned(),
            "unobserved own-list fetch: fixture.rs fn held".to_owned(),
        ]
    );
}

#[test]
fn the_rule_accepts_an_observed_fetch_and_ignores_other_record_kinds() {
    let files = fixture(
        "async fn good() { let b = d.fetch_record(RecordKind::DeviceList, id).await?; profile.observe_received_own_list(a, k, &b)?; verify_device_list(&b, k, None) }\nasync fn doc() { d.fetch_record(RecordKind::IdentityDoc, id).await?; }",
    );

    assert_eq!(rule_violations(&files, &[]), Vec::<String>::new());
}

#[test]
fn the_rule_flags_a_stale_allowlist_entry() {
    let files = fixture("fn nothing() {}");

    assert_eq!(
        rule_violations(&files, &[("fixture.rs", "gone", "a reason")]),
        vec!["stale allowlist entry: fixture.rs fn gone".to_owned()]
    );
}

#[test]
fn the_served_list_that_confirms_a_recovery_is_observed_after_its_baseline() {
    let files = source_files();
    let code = super::source::code_of(&files, "profile/own_records/listing.rs");
    let body = super::source::body_of(code, "confirm_listing");
    let baseline = body.find("write_recovery_baseline(").unwrap();
    let replaced = body.find("replace_in(").unwrap();
    let observed = body.find("observe_received_own_list_in(").unwrap();

    assert!(baseline < replaced && replaced < observed);
}
