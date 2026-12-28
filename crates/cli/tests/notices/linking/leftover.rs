// SPDX-License-Identifier: AGPL-3.0-only
//! Test L12 (ADR 0025 R19): the files of an earlier device activation that cannot be removed
//! make the activation of `link-device` fail with `Leftover`; the command wipes the draft, tells
//! the user in one line which directory holds the files and which files to remove, and ends with
//! the refusal. The line tells the names the wipe of the binary reports
//! (`LeftoverFiles::file_names`); this test spells them, so a renamed file of the profile
//! fails it. The leftover is planted at the profile path: a key file beside its staging
//! database, and a non-empty directory where the staging journal goes, which no clearing can
//! remove.

use super::{NEW_PASSWORD, Scene, memory_slot, shown_code, up_to_the_account_numbers};
use pigeon_test_support::{files, login_keychain};

#[test]
fn a_link_whose_activation_cannot_remove_old_files_tells_the_user_which_files_remain() {
    if login_keychain::is_the_key_store_of(std::env::consts::OS) {
        eprintln!("{}", login_keychain::NOT_RUN);
        return;
    }
    let scene = Scene::new();
    let profile = &scene.new_profile;
    let directory = profile.parent().unwrap();
    let database_name = profile.file_name().unwrap().to_str().unwrap();
    let key_file_name = format!("{database_name}.rootkey");
    let staging_name = format!("{database_name}.creating");
    let journal_name = format!("{database_name}.creating-journal");
    let key_file = directory.join(&key_file_name);
    let staging = directory.join(&staging_name);
    let journal = directory.join(&journal_name);
    files::write(
        &key_file,
        b"the key file of an activation that did not finish",
    )
    .unwrap();
    files::write(&staging, b"its staging database").unwrap();
    files::create_dir_all(&journal).unwrap();
    files::write(journal.join("inside"), b"x").unwrap();
    let _slot = memory_slot();

    let mut new = scene.link_device("warn");
    let (code, _) = shown_code(&mut new);
    let mut existing = scene.approve_link("warn");
    up_to_the_account_numbers(&mut new, &mut existing, &code);
    new.write_line("yes");
    existing.write_line("yes");
    existing.finish().expect_code(0);
    let run = new.finish();

    run.expect_code(1).expect_no_password();
    // The told directory is the canonical parent of the profile path, as the code names it.
    let told_directory = std::fs::canonicalize(directory).unwrap();
    let told = format!(
        "the files of a device activation that did not finish could not all be removed from {}: \
         remove {}, {} and {} there, or link this device again with the same --profile path, \
         which removes them first",
        told_directory.display(),
        key_file_name,
        staging_name,
        journal_name,
    );
    assert_eq!(
        run.stderr.lines().filter(|line| *line == told).count(),
        1,
        "{}",
        run.stderr
    );
    assert!(
        run.stderr
            .lines()
            .last()
            .unwrap()
            .starts_with("pigeon-cli: the account lists this device as device "),
        "{}",
        run.stderr
    );
    assert!(!run.stderr.contains(NEW_PASSWORD));
    assert!(
        !key_file.exists() && !staging.exists(),
        "the removable files went"
    );
    assert!(
        journal.join("inside").is_file(),
        "the one it cannot remove stayed"
    );
    assert!(!profile.exists(), "no profile was written");
}
