// SPDX-License-Identifier: AGPL-3.0-only
//! With the real binary: `pigeon-node admission-token` issues, lists and revokes
//! tokens on the registry a node made, and refuses on a data directory where no
//! node ran, where the node made no node secret, or where a node serves (ADR
//! 0021 section 2.3.1, ADR 0013 row 45). `issue` reads the operator key file and
//! opens the node secret that the first start sealed; it never makes one.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{fs, process::Output};

use pigeon_platform::data_dir::prepare_locked;

use crate::node_identity::fixture::{
    IDENTITY_FILE, NODE_SECRET_FILE, Place, bare, serve, served_once, write_key_file,
};

/// The registry file name of a node's data directory.
const REGISTRY_FILE: &str = "mailboxes.db";

fn admission_token(place: &Place, arguments: &[&str]) -> Output {
    admission_token_in_mode(place, "token", arguments)
}

fn admission_token_in_mode(place: &Place, mode: &str, arguments: &[&str]) -> Output {
    bare(place, "info")
        .arg("--operator-key-file")
        .arg(&place.key_file)
        .args(["--mailbox-admission", mode, "--max-mailboxes", "4"])
        .arg("admission-token")
        .args(arguments)
        .output()
        .expect("cannot run pigeon-node")
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The value after `label` on its line of `text`.
fn value_of<'text>(text: &'text str, label: &str) -> &'text str {
    text.lines()
        .find_map(|line| line.strip_prefix(label)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("no `{label}` line in {text:?}"))
}

/// A place whose node ran once: it holds the registry, the sealed node secret
/// and the sealed identity.
fn started_place() -> Place {
    let place = Place::new();
    served_once(&place);
    place
}

#[test]
fn a_token_is_issued_listed_and_revoked_through_the_binary() {
    let place = started_place();

    let issued = admission_token(&place, &["issue", "--ttl", "2h"]);
    assert!(issued.status.success(), "{issued:?}");
    let text = stdout_of(&issued);
    let token = value_of(&text, "token");
    let id = value_of(&text, "id");
    assert_eq!(token.len(), 64);
    assert!(token.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(id.len(), 16);
    assert!(!token.starts_with(id));

    let listed = admission_token(&place, &["list"]);
    assert!(listed.status.success(), "{listed:?}");
    let list = stdout_of(&listed);
    assert!(list.starts_with(&format!("{id} expires_at_ms ")), "{list}");
    assert!(!list.contains(token), "list never shows the token");

    let revoked = admission_token(&place, &["revoke", id]);
    assert!(revoked.status.success(), "{revoked:?}");
    assert_eq!(stdout_of(&revoked), format!("revoked {id}\n"));
    let after = admission_token(&place, &["list"]);
    assert!(after.status.success(), "{after:?}");
    assert_eq!(stdout_of(&after), "");

    let again = admission_token(&place, &["revoke", id]);
    assert!(!again.status.success(), "{again:?}");
}

#[test]
fn two_issues_print_two_different_tokens() {
    let place = started_place();
    let first = admission_token(&place, &["issue"]);
    let second = admission_token(&place, &["issue"]);
    assert!(first.status.success() && second.status.success());
    assert_ne!(
        value_of(&stdout_of(&first), "token"),
        value_of(&stdout_of(&second), "token")
    );
}

#[test]
fn issue_on_a_data_dir_no_node_ran_on_fails_and_creates_no_registry() {
    let place = Place::empty();
    // A data directory the node accepts, with no file in it.
    drop(prepare_locked(&place.data_dir).unwrap());

    let output = admission_token(&place, &["issue"]);

    assert!(!output.status.success(), "{output:?}");
    let stderr = stderr_of(&output);
    assert!(stderr.contains("no mailbox registry"), "{stderr}");
    assert_eq!(stdout_of(&output), "");
    assert!(!place.file(REGISTRY_FILE).exists());
    assert!(!place.file(NODE_SECRET_FILE).exists(), "no key file made");
}

/// ADR 0013 row 45: with a registry and no node secret file, `issue` is
/// refused with the typed error and prints nothing; it makes no key file (it
/// never falls back to the generator alone and never makes a node secret) and
/// stores no token.
#[test]
fn issue_without_a_sealed_node_secret_is_refused_and_makes_no_key_file() {
    let place = started_place();
    fs::remove_file(place.file(NODE_SECRET_FILE)).unwrap();
    let identity = fs::read(place.file(IDENTITY_FILE)).unwrap();

    let output = admission_token(&place, &["issue"]);

    assert!(!output.status.success(), "{output:?}");
    assert_eq!(stdout_of(&output), "");
    let stderr = stderr_of(&output);
    assert!(stderr.contains(NODE_SECRET_FILE), "{stderr}");
    assert!(
        !place.file(NODE_SECRET_FILE).exists(),
        "no node secret was made"
    );
    assert_eq!(fs::read(place.file(IDENTITY_FILE)).unwrap(), identity);
    assert_eq!(stdout_of(&admission_token(&place, &["list"])), "");
}

#[test]
fn issue_with_another_operator_key_is_refused_and_stores_no_token() {
    let place = started_place();
    write_key_file(&place.key_file, &[0x77; 32]);

    let output = admission_token(&place, &["issue"]);

    assert!(!output.status.success(), "{output:?}");
    assert_eq!(stdout_of(&output), "");
    assert_eq!(stdout_of(&admission_token(&place, &["list"])), "");
}

#[test]
fn issue_without_an_operator_key_setting_is_refused() {
    let place = started_place();

    let output = bare(&place, "info")
        .args(["--mailbox-admission", "token", "--max-mailboxes", "4"])
        .args(["admission-token", "issue"])
        .output()
        .unwrap();

    assert!(!output.status.success(), "{output:?}");
    assert_eq!(stdout_of(&output), "");
    let stderr = stderr_of(&output);
    assert!(stderr.contains("--operator-key-file"), "{stderr}");
}

/// ADR 0031 section 5.3 rule 1: `issue` reads a key file, so it refuses while a
/// node serves the data directory, and prints nothing.
#[test]
fn issue_refuses_while_a_node_serves() {
    let place = started_place();
    let _node = serve(place.node());

    let output = admission_token(&place, &["issue"]);

    assert!(!output.status.success(), "{output:?}");
    assert_eq!(stdout_of(&output), "");
    let stderr = stderr_of(&output);
    assert!(stderr.contains("data directory"), "{stderr}");
    assert!(stderr.contains("in use"), "{stderr}");
}

/// `list` and `revoke` read no key file, so they take no lock and run beside a
/// serving node: a token that was issued before the node started is listed and
/// revoked while it serves, and `issue` stays refused.
#[test]
fn list_and_revoke_run_beside_a_serving_node() {
    let place = started_place();
    let issued = admission_token(&place, &["issue"]);
    assert!(issued.status.success(), "{issued:?}");
    let issued = stdout_of(&issued);
    let id = value_of(&issued, "id");
    let mut command = place.node();
    command.args(["--mailbox-admission", "token", "--max-mailboxes", "4"]);
    let _node = serve(command);

    let started = std::time::Instant::now();
    let listed = admission_token(&place, &["list"]);
    let list_took = started.elapsed();
    assert!(listed.status.success(), "{listed:?}");
    assert!(stdout_of(&listed).starts_with(&format!("{id} expires_at_ms ")));
    assert!(!admission_token(&place, &["issue"]).status.success());
    let revoked = admission_token(&place, &["revoke", id]);
    assert!(revoked.status.success(), "{revoked:?}");
    assert_eq!(stdout_of(&revoked), format!("revoked {id}\n"));
    assert_eq!(stdout_of(&admission_token(&place, &["list"])), "");
    assert!(
        list_took < pigeon_node::store::REGISTRY_BUSY_TIMEOUT + std::time::Duration::from_secs(1),
        "list beside a node took {list_took:?}"
    );
}

#[test]
fn issue_on_an_open_node_is_refused_and_stores_no_token() {
    let place = started_place();

    let output = admission_token_in_mode(&place, "open", &["issue"]);

    assert!(!output.status.success(), "{output:?}");
    assert_eq!(stdout_of(&output), "");
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("issue needs --mailbox-admission token"),
        "{stderr}"
    );
    assert_eq!(stdout_of(&admission_token(&place, &["list"])), "");
}
