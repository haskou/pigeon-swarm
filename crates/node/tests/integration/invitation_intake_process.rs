// SPDX-License-Identifier: AGPL-3.0-only
//! With the real binary: a node takes a public invitation in from an
//! owner-only file or from the standard input, never from an argument or a
//! variable. It parses the
//! whole invitation, keeps only the addresses and drops the rest: the canary of
//! the token and of the text must reach no log line, no status and no file of
//! the data directory; a refused invitation is refused with one text that shows
//! nothing of it, and makes no file.

use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use pigeon_node::status::STATUS_FILE;
use pigeon_proto::invitation::Invitation;

use crate::common::WAIT;
use crate::node_identity::fixture::{Place, bare, file_set, node, refuse, serve, served_once};

const TCP: &str = "/ip4/192.0.2.7/tcp/4001";
const GARBAGE: &str = "PIGEON://INVITE/CANARYCANARYCANARYCANARY\n";

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// A place whose node ran once, and an invitation with a token made for it by
/// the command, in an owner-only file.
fn place_with_invitation() -> (Place, PathBuf, Invitation) {
    let place = Place::new();
    served_once(&place);
    let file = place.root.join("invitation");
    let made = bare(&place, "info")
        .arg("--operator-key-file")
        .arg(&place.key_file)
        .args(["--mailbox-admission", "token", "--max-mailboxes", "4"])
        .args(["invitation", "create", "--token", "--address", TCP, "--out"])
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    let invitation =
        Invitation::parse(&fs::read(&file).unwrap(), now_ms()).expect("the invitation reads");
    assert!(invitation.admission_token().is_some());
    (place, file, invitation)
}

fn owner_only_file(directory: &Path, name: &str, text: &str) -> PathBuf {
    let path = directory.join(name);
    fs::write(&path, text).unwrap();
    assert!(pigeon_platform::data_dir::set_permission_bits(&path, 0o600).unwrap());
    path
}

/// Every form of `value` that a log, a status or a file could print it in:
/// raw, hexadecimal in both cases and standard and URL base64.
fn forms(value: &[u8]) -> Vec<Vec<u8>> {
    let hex = pigeon_crypto::hex::encode(value);
    let mut forms = vec![
        value.to_vec(),
        hex.to_ascii_uppercase().into_bytes(),
        hex.into_bytes(),
    ];
    for alphabet in [
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
    ] {
        let whole = value.len() / 3 * 3;
        let mut text = Vec::new();
        for group in value[..whole].chunks(3) {
            let joined =
                (u32::from(group[0]) << 16) | (u32::from(group[1]) << 8) | u32::from(group[2]);
            for shift in [18, 12, 6, 0] {
                text.push(alphabet[usize::try_from((joined >> shift) & 0x3f).unwrap()]);
            }
        }
        forms.push(text);
    }
    forms
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Every file below `directory`, with its bytes.
fn files_below(directory: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files = Vec::new();
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(files_below(&path));
        } else if let Ok(bytes) = fs::read(&path) {
            files.push((path, bytes));
        }
    }
    files
}

fn wait_for(path: &Path) {
    let deadline = Instant::now() + WAIT;
    while !path.exists() {
        assert!(Instant::now() < deadline, "no {}", path.display());
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn the_token_and_the_text_of_an_invitation_reach_no_log_status_or_file() {
    let (place, file, invitation) = place_with_invitation();
    let token = invitation
        .admission_token()
        .unwrap()
        .as_wire_bytes()
        .to_vec();
    let text = fs::read_to_string(&file).unwrap();
    // The middle of the text: a window that is neither the prefix nor the end.
    let window = text.as_bytes()[40..72].to_vec();
    let mut command = node(&place, Some(&place.key_file), "trace");
    command.arg("--invitation-file").arg(&file);

    let mut running = serve(command);
    wait_for(&place.file(STATUS_FILE));
    let status = fs::read(place.file(STATUS_FILE)).unwrap();
    let printed = running.stop();

    assert!(
        printed.contains("the invitation was read"),
        "the node says it read one, and how many addresses: {printed}"
    );
    let mut watched = forms(&token);
    watched.push(window);
    for form in &watched {
        assert!(
            !holds(printed.as_bytes(), form),
            "a log line holds a form of the token or the text"
        );
        assert!(!holds(&status, form), "the status holds a form of it");
        for (path, bytes) in files_below(&place.data_dir) {
            assert!(
                !holds(&bytes, form),
                "{} holds a form of it",
                path.display()
            );
        }
    }
}

#[test]
fn a_file_open_to_others_is_refused_before_it_is_read_and_changes_nothing() {
    let (place, file, _) = place_with_invitation();
    assert!(pigeon_platform::data_dir::set_permission_bits(&file, 0o644).unwrap());
    let before = file_set(&place.data_dir);
    let mut command = place.node();
    command.arg("--invitation-file").arg(&file);

    let refusal = refuse(command);

    assert!(
        refusal.reason().contains("invitation file"),
        "{}",
        refusal.stderr
    );
    assert!(
        refusal.stderr.contains("has mode 0644"),
        "{}",
        refusal.stderr
    );
    assert!(
        !refusal.stderr.contains("PIGEON://INVITE/"),
        "{}",
        refusal.stderr
    );
    assert_eq!(file_set(&place.data_dir), before);
}

#[test]
fn a_bad_invitation_is_refused_with_one_text_and_makes_no_data_directory() {
    let place = Place::empty();
    let file = owner_only_file(&place.root, "invitation", GARBAGE);
    let mut command = place.node();
    command.arg("--invitation-file").arg(&file);

    let refusal = refuse(command);

    assert!(
        refusal.reason().ends_with("not a valid invitation"),
        "{}",
        refusal.stderr
    );
    assert!(!refusal.stderr.contains("CANARY"), "{}", refusal.stderr);
    assert!(
        !place.data_dir.exists(),
        "a refused invitation makes nothing"
    );
}

#[test]
fn an_invitation_given_as_the_value_is_refused_and_never_shown() {
    let (place, file, _) = place_with_invitation();
    let text = fs::read_to_string(&file).unwrap();
    let text = text.trim_end();

    let mut by_argument = place.node();
    by_argument.arg("--invitation-file").arg(text);
    let mut by_variable = place.node();
    by_variable.env("PIGEON_INVITATION_FILE", text);

    for command in [by_argument, by_variable] {
        let refusal = refuse(command);

        assert!(
            refusal.reason().contains("takes the path of a file"),
            "{}",
            refusal.stderr
        );
        assert!(
            !refusal.stderr.contains(&text[16..48]),
            "the refusal shows the invitation"
        );
    }
}

fn with_stdin(mut command: Command, path: &Path) -> Command {
    command.stdin(Stdio::from(File::open(path).unwrap()));
    command
}

#[test]
fn the_standard_input_is_the_invitation_when_the_value_is_a_dash() {
    let (place, file, _) = place_with_invitation();
    let mut command = place.node();
    command.args(["--invitation-file", "-"]);

    let mut running = serve(with_stdin(command, &file));
    let printed = running.stop();

    assert!(printed.contains("the invitation was read"), "{printed}");
}

#[test]
fn a_bad_standard_input_is_refused_like_a_bad_file() {
    let place = Place::empty();
    let input = owner_only_file(&place.root, "input", GARBAGE);
    let mut command = place.node();
    command.args(["--invitation-file", "-"]);

    let refusal = refuse(with_stdin(command, &input));

    assert!(
        refusal.reason().ends_with("not a valid invitation"),
        "{}",
        refusal.stderr
    );
    assert!(!refusal.stderr.contains("CANARY"));
    assert!(!place.data_dir.exists());
}

#[test]
fn a_standard_input_over_the_cap_is_refused_after_one_byte_past_it() {
    let place = Place::empty();
    let input = owner_only_file(&place.root, "input", &"C".repeat(5_000));
    let mut command = place.node();
    command.args(["--invitation-file", "-"]);

    let refusal = refuse(with_stdin(command, &input));

    assert!(refusal.stderr.contains("longer than"), "{}", refusal.stderr);
    assert!(!place.data_dir.exists());
}
