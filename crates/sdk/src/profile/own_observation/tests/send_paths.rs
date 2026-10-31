// SPDX-License-Identifier: AGPL-3.0-only
//! A removed device sends nothing for the account (ADR 0027 section 2.4;
//! review SL-PS804 M2). The one refusal is `Profile::refuse_sending_when_removed`
//! (and `MailboxVault::refuse_when_removed`, which a profile answers with it).
//! The set of sends is derived from the product code: every call of a send of
//! the transport (the directory client's publications, the mailbox
//! registration and `Put` of the node ports, the linking requests) must sit in
//! a function that calls the refusal before it, or be on the allowlist below
//! with its reason. Both directions: an allowlist entry that names no
//! unrefused send fails as well.

use super::source::{SourceFile, arity, calls, enclosing, functions, source_files};

/// The sends that do not refuse, with why (file, function, reason).
const NOT_REFUSED: &[(&str, &str, &str)] = &[
    (
        "linking/publish.rs",
        "publish_with_one_correction",
        "the new device publishes its linking bundle before it is a device of the account (ADR 0025 2.8.3): it has no profile and no observed set",
    ),
    (
        "linking/invitation.rs",
        "close_live",
        "the new device withdraws its own linking invitation before it is a device of the account: no profile, no observed set",
    ),
    (
        "linking/new_device/reply_step.rs",
        "put_reply",
        "the new device puts its linking reply before its activation (ADR 0025 2.8.4): no profile anchor exists yet",
    ),
];

/// The transport sends: a method name, and the number of arguments a call of
/// the send has (`None`: any). `register` and `put` need the arity, because
/// the database has methods of those names too.
const SENDS: &[(&str, Option<usize>)] = &[
    (".publish_record", None),
    (".publish_bundle", None),
    (".publish_prekeys", None),
    (".publish_linking_bundle", None),
    (".reserve_linking_intro", None),
    (".put_linking_intro", None),
    (".close_linking", None),
    (".register", Some(1)),
    (".put", Some(4)),
];

/// The calls that refuse for a removed device.
const REFUSALS: &[&str] = &["refuse_sending_when_removed()", "refuse_when_removed()"];

/// The sends of `files` that no refusal precedes in their function: (file,
/// function).
fn unrefused_sends(files: &[SourceFile]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for (path, code) in files {
        let functions = functions(code);
        for (method, wanted_arity) in SENDS {
            for (offset, arguments) in calls(code, method) {
                if wanted_arity.is_some_and(|wanted| arity(arguments) != wanted) {
                    continue;
                }
                let function = enclosing(&functions, offset);
                let before = function.map_or("", |function| &code[function.body.start..offset]);
                let refused = REFUSALS.iter().any(|refusal| before.contains(refusal));
                if !refused {
                    let name = function.map_or_else(String::new, |function| function.name.clone());
                    found.push((path.clone(), name));
                }
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

fn rule_violations(files: &[SourceFile], allowed: &[(&str, &str, &str)]) -> Vec<String> {
    let sites = unrefused_sends(files);
    let mut violations: Vec<String> = sites
        .iter()
        .filter(|(path, name)| {
            !allowed
                .iter()
                .any(|(file, function, _)| path == file && name == function)
        })
        .map(|(path, name)| format!("send without the removed-state refusal: {path} fn {name}"))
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
fn every_send_path_refuses_a_removed_device() {
    assert_eq!(
        rule_violations(&source_files(), NOT_REFUSED),
        Vec::<String>::new()
    );
}

#[test]
fn every_allowlist_entry_gives_its_reason() {
    assert!(NOT_REFUSED.iter().all(|(_, _, reason)| reason.len() > 40));
}

#[test]
fn the_rule_flags_each_kind_of_send_without_a_refusal() {
    let files = fixture(
        "async fn a() { directory\n .publish_bundle(b).await?; }\nasync fn b() { node.register(&record).await?; }\nasync fn c() { node.put(id, blob, key, at).await?; }\nasync fn d() { node.put_linking_intro(&b, t, blob).await?; }",
    );

    assert_eq!(
        rule_violations(&files, &[]),
        vec![
            "send without the removed-state refusal: fixture.rs fn a".to_owned(),
            "send without the removed-state refusal: fixture.rs fn b".to_owned(),
            "send without the removed-state refusal: fixture.rs fn c".to_owned(),
            "send without the removed-state refusal: fixture.rs fn d".to_owned(),
        ]
    );
}

#[test]
fn the_rule_flags_a_refusal_that_comes_after_the_send() {
    let files = fixture(
        "async fn late() { d.publish_record(RecordKind::DeviceList, bytes).await?; profile.refuse_sending_when_removed()?; }",
    );

    assert_eq!(rule_violations(&files, &[]).len(), 1);
}

#[test]
fn the_rule_accepts_a_refused_send_and_ignores_database_writes() {
    let files = fixture(
        "async fn good() { vault.refuse_when_removed()?; node.put(id, blob, key, at).await?; }\nfn store() { database.put(NAME, &value)?; self.register(connector, &profile, n, clock); }",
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
