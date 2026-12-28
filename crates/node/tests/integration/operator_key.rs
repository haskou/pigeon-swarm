// SPDX-License-Identifier: AGPL-3.0-only
//! The operator key file with the real binary (ADR 0031 sections 5.1, 5.3 rule
//! 4 and 5.4): one start per refusal of the file, each leaving the data
//! directory unchanged; the setting `--operator-key-file`
//! (`PIGEON_OPERATOR_KEY_FILE`) is a path, required, with no default; no
//! setting of the node takes key bytes; and the host command
//! `pigeon-node operator-key create` makes an owner-only file outside the data
//! directory and never replaces one.
//!
//! The reasons the start prints are the messages of
//! `pigeon_platform::key_files::OperatorKeyFileError`; each test checks the
//! words that tell its refusal apart.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    any::TypeId,
    collections::BTreeMap,
    ffi::OsString,
    fs,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    process::Output,
};

use clap::{CommandFactory as _, Parser as _};
use pigeon_crypto::log_forms::{self, Watched};
use pigeon_node::config::Config;
use pigeon_platform::{data_dir::set_permission_bits, key_files::permission_bits};

use crate::node_identity::fixture::{
    self, IDENTITY_FILE, OPERATOR_KEY, Place, Refusal, bare, file_set, made_file_under, node,
    refuse, serve, served_once, write_key_file,
};

/// The setting that names the operator key file, and its variable.
const FLAG: &str = "--operator-key-file";
const VARIABLE: &str = "PIGEON_OPERATOR_KEY_FILE";
/// The host command that makes an operator key file.
const HOST_COMMAND: [&str; 2] = ["operator-key", "create"];

/// A place whose node served once; then the start with the operator key file
/// that `setup` returns must refuse, leave the data directory unchanged, and
/// name the file and every text of `reason_has`.
fn refused_with_key_file(setup: impl FnOnce(&Place) -> PathBuf, reason_has: &[&str]) -> Refusal {
    let place = Place::new();
    served_once(&place);
    let key_file = setup(&place);
    let before = file_set(&place.data_dir);
    let refusal = refuse(node(&place, Some(&key_file), "info"));
    assert_eq!(
        file_set(&place.data_dir),
        before,
        "the data directory changed"
    );
    let name = key_file.file_name().unwrap().to_string_lossy().into_owned();
    for text in std::iter::once(name.as_str()).chain(reason_has.iter().copied()) {
        assert!(
            refusal.reason().contains(text),
            "no {text:?} in:\n{}",
            refusal.stderr
        );
    }
    refusal
}

/// A new key file `name` in the key directory of `place` holding `bytes`.
fn key_file_with(place: &Place, name: &str, bytes: &[u8]) -> PathBuf {
    let path = place.key_dir.join(name);
    write_key_file(&path, bytes);
    path
}

/// A regular file of one link whose owner is not the user of this test: a
/// file of root under `/etc` for any other user, and for root a file it hands
/// to the user `nobody`.
fn file_of_another_user(place: &Place) -> PathBuf {
    let user = fs::metadata(&place.key_file).unwrap().uid();
    if user == 0 {
        let path = key_file_with(place, "foreign-key", &OPERATOR_KEY);
        std::os::unix::fs::chown(&path, Some(65534), Some(65534)).unwrap();
        return path;
    }
    ["/etc/passwd", "/etc/group", "/etc/hostname"]
        .into_iter()
        .map(PathBuf::from)
        .find(|path| {
            fs::symlink_metadata(path)
                .is_ok_and(|metadata| metadata.is_file() && metadata.uid() != user)
        })
        .expect("a file of another user under /etc")
}

// The refusals of ADR 0031 section 5.3 rule 4, in the order of section 5.1
// rule 4.

#[test]
fn a_missing_operator_key_file_refuses_the_start() {
    refused_with_key_file(
        |place| place.key_dir.join("absent-key"),
        &["does not exist"],
    );
}

#[test]
fn an_operator_key_file_open_to_the_group_refuses_the_start() {
    refused_with_key_file(
        |place| {
            let path = key_file_with(place, "group-key", &OPERATOR_KEY);
            assert!(set_permission_bits(&path, 0o640).unwrap());
            path
        },
        &["0640"],
    );
}

#[test]
fn an_operator_key_file_open_to_others_refuses_the_start() {
    refused_with_key_file(
        |place| {
            let path = key_file_with(place, "other-key", &OPERATOR_KEY);
            assert!(set_permission_bits(&path, 0o604).unwrap());
            path
        },
        &["0604"],
    );
}

#[test]
fn an_operator_key_file_of_another_user_refuses_the_start() {
    refused_with_key_file(file_of_another_user, &["owned by uid"]);
}

#[test]
fn an_operator_key_file_that_is_a_symbolic_link_refuses_the_start() {
    refused_with_key_file(
        |place| {
            let link = place.key_dir.join("linked-key");
            std::os::unix::fs::symlink(&place.key_file, &link).unwrap();
            link
        },
        &["symbolic link"],
    );
}

#[test]
fn an_operator_key_file_inside_the_data_directory_refuses_the_start() {
    refused_with_key_file(
        |place| key_file_with_path(&place.file("inside-key")),
        &["inside the data directory"],
    );
}

#[test]
fn an_operator_key_file_inside_the_data_directory_through_a_link_refuses_the_start() {
    refused_with_key_file(
        |place| {
            key_file_with_path(&place.file("aliased-key"));
            let alias = place.root.join("alias");
            std::os::unix::fs::symlink(&place.data_dir, &alias).unwrap();
            alias.join("aliased-key")
        },
        &["inside the data directory"],
    );
}

/// Writes [`OPERATOR_KEY`] to `path` owner-only and returns the path.
fn key_file_with_path(path: &Path) -> PathBuf {
    write_key_file(path, &OPERATOR_KEY);
    path.to_owned()
}

#[test]
fn an_operator_key_file_of_31_or_33_bytes_refuses_the_start() {
    refused_with_key_file(
        |place| key_file_with(place, "short-key", &OPERATOR_KEY[..31]),
        &["31 bytes"],
    );
    refused_with_key_file(
        |place| key_file_with(place, "long-key", &[&OPERATOR_KEY[..], &[0x00]].concat()),
        &["33 bytes"],
    );
}

#[test]
fn an_all_zero_operator_key_refuses_the_start() {
    let refusal = refused_with_key_file(|place| key_file_with(place, "zero-key", &[0; 32]), &[]);
    assert!(
        !refusal.reason().contains("bytes long"),
        "{}",
        refusal.stderr
    );
}

#[test]
fn an_operator_key_file_with_a_second_name_refuses_the_start() {
    refused_with_key_file(
        |place| {
            let path = key_file_with(place, "linked-twice-key", &OPERATOR_KEY);
            fs::hard_link(&path, place.key_dir.join("second-name")).unwrap();
            path
        },
        &["2 hard links"],
    );
}

#[test]
fn an_operator_key_file_below_a_writable_directory_without_the_sticky_bit_refuses_the_start() {
    refused_with_key_file(
        |place| {
            assert!(set_permission_bits(&place.key_dir, 0o777).unwrap());
            place.key_file.clone()
        },
        &["0777", "can be changed by a user other than root"],
    );
}

#[test]
fn an_operator_key_file_below_a_sticky_writable_directory_is_accepted() {
    // The control of the test above: the same directory with the sticky bit.
    let place = Place::new();
    assert!(set_permission_bits(&place.key_dir, 0o1777).unwrap());
    serve(place.node());
}

#[test]
fn an_operator_key_file_that_is_a_directory_refuses_the_start() {
    refused_with_key_file(
        |place| {
            let path = place.key_dir.join("directory-key");
            fs::create_dir(&path).unwrap();
            path
        },
        &["not a regular file"],
    );
}

#[test]
fn a_refused_operator_key_creates_no_data_directory() {
    let place = Place::empty();
    write_key_file(&place.key_file, &OPERATOR_KEY[..31]);
    refuse(place.node());
    assert!(
        !place.data_dir.exists(),
        "the key is checked before the data directory"
    );
}

// The setting, ADR 0031 sections 5.1 rule 2 and 5.4.

#[test]
fn a_serving_start_without_the_operator_key_setting_refuses_naming_it_and_the_host_command() {
    let place = Place::empty();
    let refusal = refuse(node(&place, None, "info"));
    for text in [FLAG, VARIABLE, &HOST_COMMAND.join(" ")] {
        assert!(
            refusal.reason().contains(text),
            "no {text:?} in:\n{}",
            refusal.stderr
        );
    }
    assert!(!place.data_dir.exists(), "nothing is made without the key");
}

#[test]
fn the_operator_key_variable_names_the_file() {
    let place = Place::new();
    let mut command = node(&place, None, "info");
    command.env(VARIABLE, &place.key_file);
    serve(command);
}

#[test]
fn an_operator_key_setting_that_looks_like_key_bytes_is_read_as_a_path() {
    let place = Place::new();
    let as_hex = pigeon_crypto::hex::encode(&OPERATOR_KEY);
    let refusal = refuse(node(&place, Some(Path::new(&as_hex)), "info"));
    assert!(
        refusal.reason().contains("does not exist"),
        "{}",
        refusal.stderr
    );
    assert!(refusal.reason().contains(&as_hex), "{}", refusal.stderr);
}

#[test]
fn the_operator_key_setting_parses_to_a_path_and_has_no_default() {
    let path = "/run/secrets/pigeon-operator-key";
    let config = Config::try_parse_from(["pigeon-node", FLAG, path]).unwrap();
    assert_eq!(config.operator_key_file, Some(PathBuf::from(path)));
    let config = Config::try_parse_from(["pigeon-node"]).unwrap();
    assert_eq!(config.operator_key_file, None);
}

/// One setting of the definition: its variable, and whether its value is free
/// text (a string or a path) and a path.
#[derive(Debug)]
struct Setting {
    variable: Option<String>,
    text: bool,
    path: bool,
}

/// Every argument of the node and of each of its commands, by long flag.
fn every_setting() -> BTreeMap<String, Setting> {
    fn visit(command: &clap::Command, settings: &mut BTreeMap<String, Setting>) {
        for argument in command.get_arguments() {
            if matches!(argument.get_id().as_str(), "help" | "version") {
                continue;
            }
            let name = argument
                .get_long()
                .map_or_else(|| argument.get_id().to_string(), |long| format!("--{long}"));
            let parser = argument.get_value_parser().type_id();
            let path = parser == TypeId::of::<PathBuf>();
            let text =
                path || parser == TypeId::of::<String>() || parser == TypeId::of::<OsString>();
            let variable = argument
                .get_env()
                .map(|name| name.to_string_lossy().into_owned());
            settings.insert(
                name,
                Setting {
                    variable,
                    text,
                    path,
                },
            );
        }
        for command in command.get_subcommands() {
            visit(command, settings);
        }
    }
    let mut root = Config::command();
    root.build();
    let mut settings = BTreeMap::new();
    visit(&root, &mut settings);
    settings
}

#[test]
fn no_flag_or_pigeon_variable_takes_key_bytes() {
    let settings = every_setting();
    let names = |keep: &dyn Fn(&Setting) -> bool| -> Vec<&str> {
        settings
            .iter()
            .filter(|(_, setting)| keep(setting))
            .map(|(name, _)| name.as_str())
            .collect()
    };
    // Free text could carry a key: only these take it, and none is one.
    // `--reserved-handle-name` is a username; the four of the private networks name
    // a network by its public id, with an address or a number, and no refusal of
    // theirs repeats the value; the four paths name a directory, the operator key
    // file, the file that `invitation create` makes and the public records that
    // `network-member add` reads. `--invitation-file` names a
    // file by its own parser and has its own refusal of an invitation as a value.
    assert_eq!(
        names(&|setting| setting.text),
        [
            "--data-dir",
            "--operator-key-file",
            "--out",
            "--private-listen",
            "--private-max-mailboxes",
            "--private-network",
            "--private-peer",
            "--reserved-handle-name",
            "file"
        ],
        "every setting: {settings:#?}"
    );
    assert_eq!(
        names(&|setting| setting.path),
        ["--data-dir", "--operator-key-file", "--out", "file"]
    );
    assert_eq!(settings[FLAG].variable.as_deref(), Some(VARIABLE));
    for (name, setting) in &settings {
        let variable = setting.variable.as_deref().unwrap_or("PIGEON_");
        assert!(variable.starts_with("PIGEON_"), "{name}: {variable}");
        for word in name.trim_start_matches("--").split('-') {
            assert!(
                !["secret", "seed", "pnet", "psk", "password", "keypair"].contains(&word),
                "{name} names a secret"
            );
        }
    }
}

// The host command, ADR 0031 section 5.1 rule 3.

/// Runs `pigeon-node --operator-key-file key_file operator-key create` on
/// `place` (no flag when `key_file` is `None`).
fn create(place: &Place, key_file: Option<&Path>) -> Output {
    let mut command = bare(place, "trace");
    if let Some(key_file) = key_file {
        command.arg(FLAG).arg(key_file);
    }
    command
        .args(HOST_COMMAND)
        .output()
        .expect("cannot run pigeon-node")
}

fn output_text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn operator_key_create_makes_an_owner_only_key_that_a_node_starts_with() {
    let place = Place::empty();
    let new_key = place.key_dir.join("new-key");
    let output = create(&place, Some(&new_key));
    assert!(output.status.success(), "{}", output_text(&output));
    let key: [u8; 32] = fs::read(&new_key).unwrap().try_into().expect("32 bytes");
    assert_ne!(key, [0; 32]);
    assert_eq!(permission_bits(&new_key).unwrap(), 0o600);
    assert_eq!(fs::metadata(&new_key).unwrap().nlink(), 1);
    assert!(
        !place.data_dir.exists(),
        "the host command made the data directory"
    );
    log_forms::assert_no_leaks(
        &output_text(&output),
        &[Watched::bytes("new operator key", &key)],
    );
    // The first start under the new key makes its sealed files; the proof of
    // work that follows is not waited for.
    made_file_under(&place, &new_key, IDENTITY_FILE);
    // The seed file opens under the new key.
    let _peer = fixture::peer_of_identity_file(&place, &key);
}

#[test]
fn two_creates_make_two_different_keys() {
    let place = Place::new();
    let [first, second] = ["first-key", "second-key"].map(|name| place.key_dir.join(name));
    for path in [&first, &second] {
        assert!(create(&place, Some(path)).status.success());
    }
    assert_ne!(fs::read(first).unwrap(), fs::read(second).unwrap());
}

#[test]
fn operator_key_create_refuses_an_existing_file_and_leaves_it_unchanged() {
    let place = Place::new();
    let output = create(&place, Some(&place.key_file));
    assert_eq!(output.status.code(), Some(1), "{}", output_text(&output));
    assert!(output_text(&output).contains("already exists"));
    assert_eq!(fs::read(&place.key_file).unwrap(), OPERATOR_KEY);
}

#[test]
fn operator_key_create_refuses_a_dangling_link_and_creates_nothing_through_it() {
    let place = Place::new();
    let target = place.key_dir.join("target");
    let link = place.key_dir.join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let output = create(&place, Some(&link));
    assert_eq!(output.status.code(), Some(1), "{}", output_text(&output));
    assert!(!target.exists());
}

#[test]
fn operator_key_create_refuses_a_path_inside_the_data_directory() {
    let place = Place::new();
    served_once(&place);
    let alias = place.root.join("alias");
    std::os::unix::fs::symlink(&place.data_dir, &alias).unwrap();
    for path in [place.file("new-key"), alias.join("new-key")] {
        let before = file_set(&place.data_dir);
        let output = create(&place, Some(&path));
        assert_eq!(output.status.code(), Some(1), "{}", output_text(&output));
        assert!(output_text(&output).contains("inside the data directory"));
        assert_eq!(file_set(&place.data_dir), before);
    }
}

#[test]
fn operator_key_create_without_the_setting_refuses_naming_it() {
    let place = Place::new();
    let output = create(&place, None);
    assert_eq!(output.status.code(), Some(1), "{}", output_text(&output));
    assert!(
        output_text(&output).contains(FLAG),
        "{}",
        output_text(&output)
    );
}
