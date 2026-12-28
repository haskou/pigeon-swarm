// SPDX-License-Identifier: AGPL-3.0-only
//! The file that was opened is the one that its path named.

use pigeon_platform::data_dir::private_tempdir;

use super::*;

/// What the open finds after the name got another file, or a link to one.
#[test]
fn another_file_under_the_name_is_not_the_same_file() {
    let place = private_tempdir().unwrap();
    let [named, other] = ["named", "other"].map(|name| {
        let path = place.path().join(name);
        fs::write(&path, "same bytes").unwrap();
        path
    });
    let look = |path: &Path| fs::symlink_metadata(path).unwrap();
    let opened = |path: &Path| File::open(path).unwrap().metadata().unwrap();
    assert!(is_same_file(&look(&named), &opened(&named)));
    assert!(!is_same_file(&look(&named), &opened(&other)));

    let before = look(&named);
    fs::remove_file(&named).unwrap();
    std::os::unix::fs::symlink(&other, &named).unwrap();
    assert!(!is_same_file(&before, &opened(&named)));
}
