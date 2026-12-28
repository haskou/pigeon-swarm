// SPDX-License-Identifier: AGPL-3.0-only
//! The settings file against a real file system: the owner-only and no-link
//! judgement, the size limit, the round trip and the refusals that leave the
//! file as it was.
#![cfg(unix)]

use std::cell::Cell;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use pigeon_fsio::test_files;
use pigeon_test_support::files;

use super::{
    SETTINGS_FILE_MAX_LEN, SETTINGS_FILE_NAME, SettingsFileError, SettingsUpdateError, read_as,
    read_settings_file, update_settings_file,
};
use crate::AclRefusal;
use crate::data_dir::{DataDirError, set_permission_bits};
use crate::key_files::test_places::{
    Places, make_fifo, names, places, plant, returns_without_blocking,
};
use crate::place_check::effective_user;

const SPANISH: &[u8] = b"language = \"es\"\n";

fn file_in(places: &Places) -> PathBuf {
    places.data_dir.join(SETTINGS_FILE_NAME)
}

fn error_of(result: Result<Option<Vec<u8>>, SettingsFileError>) -> SettingsFileError {
    result.expect_err("the settings file must be refused")
}

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// Composes `bytes` and counts the calls.
fn composing<'a>(
    bytes: &'a [u8],
    calls: &'a Cell<u32>,
) -> impl FnOnce(Option<&[u8]>) -> Result<Vec<u8>, ()> + 'a {
    move |_current| {
        calls.set(calls.get() + 1);
        Ok(bytes.to_vec())
    }
}

// ---- the name and the limit ----

#[test]
fn the_file_is_settings_toml_and_the_limit_is_sixteen_kibibytes() {
    assert_eq!(SETTINGS_FILE_NAME, "settings.toml");
    assert_eq!(SETTINGS_FILE_MAX_LEN, 16_384);
}

// ---- absent ----

#[test]
fn a_folder_with_no_file_reads_as_absent() {
    let places = places();

    assert_eq!(read_settings_file(&places.data_dir).unwrap(), None);
}

#[test]
fn a_missing_folder_reads_as_absent_and_an_update_there_fails_and_creates_nothing() {
    let places = places();
    let missing = places.root.join("no-such-profile");
    let before = names(&places.root);
    let calls = Cell::new(0);

    let read = read_settings_file(&missing).unwrap();
    let update = update_settings_file(&missing, composing(SPANISH, &calls));

    assert_eq!(read, None);
    assert!(
        matches!(
            update,
            Err(SettingsUpdateError::File(SettingsFileError::Folder(
                DataDirError::Missing { .. }
            )))
        ),
        "{update:?}"
    );
    assert_eq!(calls.get(), 0);
    assert_eq!(names(&places.root), before);
}

#[test]
fn a_file_nobody_may_read_is_an_error_and_not_absent() {
    let places = places();
    plant(&file_in(&places), SPANISH, 0o000);

    let error = error_of(read_settings_file(&places.data_dir));

    assert!(matches!(error, SettingsFileError::Open(_)), "{error:?}");
}

// ---- owner-only ----

#[test]
fn a_file_with_a_group_or_other_bit_is_refused() {
    let places = places();
    for mode in [0o640, 0o604, 0o644] {
        plant(&file_in(&places), SPANISH, mode);

        let error = error_of(read_settings_file(&places.data_dir));

        assert!(
            matches!(error, SettingsFileError::OpenToOthers { mode: found } if found == mode),
            "{mode:o}: {error:?}"
        );
    }
}

#[test]
fn an_owner_only_file_is_read_whole() {
    let places = places();
    for mode in [0o600, 0o400] {
        plant(&file_in(&places), SPANISH, mode);

        assert_eq!(
            read_settings_file(&places.data_dir).unwrap(),
            Some(SPANISH.to_vec()),
            "{mode:o}"
        );
    }
}

#[test]
fn a_file_of_another_user_is_refused() {
    let places = places();
    let path = file_in(&places);
    plant(&path, SPANISH, 0o600);

    let error = error_of(read_as(&path, effective_user() + 1));

    assert!(
        matches!(error, SettingsFileError::NotOwned { owner, user }
            if owner == effective_user() && user == effective_user() + 1),
        "{error:?}"
    );
}

#[test]
fn a_folder_open_to_others_is_refused_with_no_file_in_it_and_with_one() {
    let places = places();
    assert!(set_permission_bits(&places.data_dir, 0o755).unwrap());
    let empty = error_of(read_settings_file(&places.data_dir));
    plant(&file_in(&places), SPANISH, 0o600);
    let with_file = error_of(read_settings_file(&places.data_dir));

    for error in [empty, with_file] {
        assert!(
            matches!(
                error,
                SettingsFileError::Folder(DataDirError::OpenToOthers { .. })
            ),
            "{error:?}"
        );
    }
}

#[test]
fn a_folder_given_as_a_symlink_is_refused() {
    let places = places();
    let link = places.root.join("profile-link");
    test_files::symlink(&places.data_dir, &link).unwrap();

    let error = error_of(read_settings_file(&link));

    assert!(
        matches!(
            error,
            SettingsFileError::Folder(DataDirError::Symlink { .. })
        ),
        "{error:?}"
    );
}

// ---- no link ----

#[test]
fn a_second_hard_link_is_refused() {
    let places = places();
    let path = file_in(&places);
    plant(&path, SPANISH, 0o600);
    files::hard_link(&path, places.root.join("second")).unwrap();

    let at_the_file = error_of(read_as(&path, effective_user()));
    let at_the_folder = error_of(read_settings_file(&places.data_dir));

    assert!(
        matches!(at_the_file, SettingsFileError::HardLinked { links: 2 }),
        "{at_the_file:?}"
    );
    assert!(
        matches!(
            at_the_folder,
            SettingsFileError::Folder(DataDirError::HardLinked { links: 2, .. })
        ),
        "{at_the_folder:?}"
    );
}

#[test]
fn a_symlink_to_a_valid_file_is_a_link_error() {
    let places = places();
    plant(&places.root.join("real"), SPANISH, 0o600);
    test_files::symlink(places.root.join("real"), file_in(&places)).unwrap();

    let error = error_of(read_settings_file(&places.data_dir));

    assert!(matches!(error, SettingsFileError::Link), "{error:?}");
}

#[test]
fn a_dangling_symlink_is_a_link_error_and_never_absent() {
    let places = places();
    test_files::symlink(places.root.join("nothing"), file_in(&places)).unwrap();

    let error = error_of(read_settings_file(&places.data_dir));

    assert!(matches!(error, SettingsFileError::Link), "{error:?}");
}

// ---- not regular ----

#[test]
fn a_pipe_is_refused_without_blocking() {
    let places = places();
    make_fifo(&file_in(&places));
    let folder = places.data_dir.clone();

    let result = returns_without_blocking(move || read_settings_file(&folder));

    let error = error_of(result);
    assert!(matches!(error, SettingsFileError::NotRegular), "{error:?}");
}

#[test]
fn a_directory_named_like_the_file_is_refused() {
    let places = places();
    files::create_dir(file_in(&places)).unwrap();

    let error = error_of(read_settings_file(&places.data_dir));

    assert!(matches!(error, SettingsFileError::NotRegular), "{error:?}");
}

// ---- the size limit ----

#[test]
fn a_file_of_exactly_the_limit_is_read_and_one_byte_more_is_too_large() {
    let places = places();
    let path = file_in(&places);
    plant(&path, &vec![b'#'; SETTINGS_FILE_MAX_LEN], 0o600);
    let at_limit = read_settings_file(&places.data_dir).unwrap().unwrap();
    plant(&path, &vec![b'#'; SETTINGS_FILE_MAX_LEN - 1], 0o600);
    let below = read_settings_file(&places.data_dir).unwrap().unwrap();
    plant(&path, &vec![b'#'; SETTINGS_FILE_MAX_LEN + 1], 0o600);
    let over = error_of(read_settings_file(&places.data_dir));
    plant(&path, &vec![b'#'; 1_000_000], 0o600);
    let huge = error_of(read_settings_file(&places.data_dir));

    assert_eq!(at_limit.len(), SETTINGS_FILE_MAX_LEN);
    assert_eq!(below.len(), SETTINGS_FILE_MAX_LEN - 1);
    assert!(matches!(over, SettingsFileError::TooLarge), "{over:?}");
    assert!(matches!(huge, SettingsFileError::TooLarge), "{huge:?}");
}

#[test]
fn a_file_over_the_limit_is_refused_by_an_update_before_compose_runs() {
    let places = places();
    let path = file_in(&places);
    plant(&path, &vec![b'#'; SETTINGS_FILE_MAX_LEN + 1], 0o600);
    let calls = Cell::new(0);

    let update = update_settings_file(&places.data_dir, composing(SPANISH, &calls));

    assert!(
        matches!(
            update,
            Err(SettingsUpdateError::File(SettingsFileError::TooLarge))
        ),
        "{update:?}"
    );
    assert_eq!(calls.get(), 0);
    assert_eq!(names(&places.data_dir), [SETTINGS_FILE_NAME]);
}

#[test]
fn new_bytes_over_the_limit_are_refused_and_create_nothing() {
    let places = places();
    let path = file_in(&places);
    plant(&path, SPANISH, 0o600);
    let over = vec![b'#'; SETTINGS_FILE_MAX_LEN + 1];
    let calls = Cell::new(0);

    let update = update_settings_file(&places.data_dir, composing(&over, &calls));

    assert!(
        matches!(update, Err(SettingsUpdateError::TooLarge)),
        "{update:?}"
    );
    assert_eq!(calls.get(), 1);
    assert_eq!(names(&places.data_dir), [SETTINGS_FILE_NAME]);
    assert_eq!(fs::read(&path).unwrap(), SPANISH);
}

#[test]
fn new_bytes_of_exactly_the_limit_are_written() {
    let places = places();
    let at_limit = vec![b'#'; SETTINGS_FILE_MAX_LEN];
    let calls = Cell::new(0);

    update_settings_file(&places.data_dir, composing(&at_limit, &calls)).unwrap();

    assert_eq!(fs::read(file_in(&places)).unwrap(), at_limit);
}

// ---- the round trip ----

#[test]
fn an_update_writes_the_bytes_owner_only_and_leaves_no_temporary() {
    let places = places();
    let calls = Cell::new(0);

    update_settings_file(&places.data_dir, composing(SPANISH, &calls)).unwrap();

    assert_eq!(
        read_settings_file(&places.data_dir).unwrap(),
        Some(SPANISH.to_vec())
    );
    assert_eq!(mode_of(&file_in(&places)), 0o600);
    assert_eq!(names(&places.data_dir), [SETTINGS_FILE_NAME]);
    assert_eq!(calls.get(), 1);
}

#[test]
fn compose_sees_no_file_first_and_the_old_bytes_after() {
    let places = places();
    let seen: Cell<Option<bool>> = Cell::new(None);
    update_settings_file(&places.data_dir, |current: Option<&[u8]>| {
        seen.set(Some(current.is_none()));
        Ok::<_, ()>(SPANISH.to_vec())
    })
    .unwrap();
    let first = seen.get();
    let mut old = None;

    update_settings_file(&places.data_dir, |current: Option<&[u8]>| {
        old = current.map(<[u8]>::to_vec);
        Ok::<_, ()>(b"language = \"en\"\n".to_vec())
    })
    .unwrap();

    assert_eq!(first, Some(true));
    assert_eq!(old, Some(SPANISH.to_vec()));
    assert_eq!(
        fs::read(file_in(&places)).unwrap(),
        b"language = \"en\"\n".to_vec()
    );
}

#[test]
fn an_update_replaces_a_read_only_owner_file_and_the_new_one_is_0600() {
    let places = places();
    let path = file_in(&places);
    plant(&path, b"history_page_size = 7\n", 0o400);
    let calls = Cell::new(0);

    update_settings_file(&places.data_dir, composing(SPANISH, &calls)).unwrap();

    assert_eq!(fs::read(&path).unwrap(), SPANISH);
    assert_eq!(mode_of(&path), 0o600);
}

// ---- refused, never repaired ----

#[test]
fn a_refused_current_file_is_not_composed_over_and_stays_as_it_was() {
    let places = places();
    let path = file_in(&places);
    plant(&path, b"history_page_size = 7\n", 0o644);
    let calls = Cell::new(0);

    let update = update_settings_file(&places.data_dir, composing(SPANISH, &calls));

    assert!(
        matches!(
            update,
            Err(SettingsUpdateError::File(SettingsFileError::OpenToOthers {
                mode: 0o644
            }))
        ),
        "{update:?}"
    );
    assert_eq!(calls.get(), 0);
    assert_eq!(fs::read(&path).unwrap(), b"history_page_size = 7\n");
    assert_eq!(mode_of(&path), 0o644);
    assert_eq!(names(&places.data_dir), [SETTINGS_FILE_NAME]);
}

#[test]
fn a_symlink_at_the_file_is_not_composed_over() {
    let places = places();
    test_files::symlink(places.root.join("nothing"), file_in(&places)).unwrap();
    let calls = Cell::new(0);

    let update = update_settings_file(&places.data_dir, composing(SPANISH, &calls));

    assert!(
        matches!(
            update,
            Err(SettingsUpdateError::File(SettingsFileError::Link))
        ),
        "{update:?}"
    );
    assert_eq!(calls.get(), 0);
    assert!(!places.root.join("nothing").exists());
}

#[test]
fn an_update_in_a_folder_open_to_others_writes_nothing() {
    let places = places();
    assert!(set_permission_bits(&places.data_dir, 0o755).unwrap());
    let calls = Cell::new(0);

    let update = update_settings_file(&places.data_dir, composing(SPANISH, &calls));

    assert!(
        matches!(
            update,
            Err(SettingsUpdateError::File(SettingsFileError::Folder(
                DataDirError::OpenToOthers { .. }
            )))
        ),
        "{update:?}"
    );
    assert_eq!(calls.get(), 0);
    assert_eq!(names(&places.data_dir), Vec::<String>::new());
}

#[test]
fn a_compose_error_writes_nothing_and_comes_back_as_it_was() {
    let places = places();
    let path = file_in(&places);
    plant(&path, b"history_page_size = 7\n", 0o600);

    let update = update_settings_file(&places.data_dir, |_current| Err::<Vec<u8>, _>("refused"));

    assert!(
        matches!(update, Err(SettingsUpdateError::Compose("refused"))),
        "{update:?}"
    );
    assert_eq!(fs::read(&path).unwrap(), b"history_page_size = 7\n");
    assert_eq!(names(&places.data_dir), [SETTINGS_FILE_NAME]);
}

#[test]
fn the_errors_hold_no_bytes_of_the_file() {
    let places = places();
    plant(
        &file_in(&places),
        b"node_addresses = [\"SECRET-WORD\"]\n",
        0o644,
    );
    let calls = Cell::new(0);

    let read = format!("{:?}", error_of(read_settings_file(&places.data_dir)));
    let update = format!(
        "{:?}",
        update_settings_file(&places.data_dir, composing(SPANISH, &calls)).unwrap_err()
    );

    assert!(!read.contains("SECRET-WORD"), "{read}");
    assert!(!update.contains("SECRET-WORD"), "{update}");
}

#[test]
fn a_settings_file_whose_access_list_grants_access_is_told_with_that_reason() {
    let refused = SettingsFileError::ExtendedAcl {
        reason: AclRefusal::GrantsAccess,
    };
    assert_eq!(
        refused.to_string(),
        "the settings file has an access list (extended ACL) that may give access to others, \
         whatever its mode says; use a private folder of your own, or ask the administrator of \
         this computer"
    );
}

#[test]
fn a_settings_file_whose_access_list_cannot_be_read_is_told_with_that_reason() {
    let refused = SettingsFileError::ExtendedAcl {
        reason: AclRefusal::Unreadable,
    };
    assert_eq!(
        refused.to_string(),
        "the access list (extended ACL) of the settings file could not be read, so nothing shows \
         that others have no access; use a private folder of your own, or ask the administrator \
         of this computer"
    );
}

/// The read judges the extended ACL on the descriptor it opened as well, so an allow entry that
/// came after the folder check is refused all the same (real ACLs: run on the Mac with
/// `--run-ignored only`).
#[cfg(target_os = "macos")]
#[test]
#[ignore = "reads real ACLs; run on the Mac only"]
fn a_settings_file_with_an_allow_entry_is_refused_on_its_open_descriptor() {
    let folder = crate::data_dir::private_tempdir().expect("a private temporary folder");
    let path = folder.path().join(SETTINGS_FILE_NAME);
    files::write(&path, SPANISH).expect("the settings file is written");
    files::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("mode 0600");
    assert_eq!(
        read_as(&path, effective_user()).expect("the read without an ACL"),
        Some(SPANISH.to_vec())
    );
    let added = files::command("/bin/chmod")
        .arg("+a")
        .arg("everyone allow read")
        .arg(&path)
        .status()
        .expect("chmod runs");
    assert!(added.success(), "chmod +a");
    let refused = read_as(&path, effective_user());
    let _cleared = files::command("/bin/chmod").arg("-N").arg(&path).status();
    assert!(
        matches!(
            refused,
            Err(SettingsFileError::ExtendedAcl {
                reason: AclRefusal::GrantsAccess
            })
        ),
        "{refused:?}"
    );
}
