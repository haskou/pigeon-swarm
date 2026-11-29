// SPDX-License-Identifier: AGPL-3.0-only
//! Test L12 (ADR 0025 R19): the files of an earlier device activation that cannot be removed
//! make the activation of `link-device` fail with `Leftover`; the command wipes the draft, tells
//! the user in one line which directory holds the files and which three files to remove, and
//! ends with the refusal. The leftover is planted at the profile path: a key file beside its
//! staging database, and a non-empty directory where the staging journal goes, which no clearing
//! can remove.

use super::{NEW_PASSWORD, Scene, memory_slot, shown_code, up_to_the_account_numbers};
use crate::test_files;

#[test]
fn a_link_whose_activation_cannot_remove_old_files_tells_the_user_which_files_remain() {
    let scene = Scene::new();
    let profile = &scene.new_profile;
    let directory = profile.parent().unwrap();
    let key_file = directory.join("new.db.rootkey");
    let staging = directory.join("new.db.creating");
    let journal = directory.join("new.db.creating-journal");
    test_files::write(
        &key_file,
        b"the key file of an activation that did not finish",
    )
    .unwrap();
    test_files::write(&staging, b"its staging database").unwrap();
    test_files::create_dir_all(&journal).unwrap();
    test_files::write(journal.join("inside"), b"x").unwrap();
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
    let told = format!(
        "the files of a device activation that did not finish could not all be removed from {}: \
         remove new.db.rootkey, new.db.creating and new.db.creating-journal there, or link this \
         device again with the same --profile path, which removes them first",
        directory.display()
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
