// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the directory judgement: every clause of the pure judge on every host, then the real
//! walk on real directories (the owner clause needs a directory of another user: `/`, owned by
//! root, stands in when the tests do not run as root). Each refusal has a control that passes
//! first, so a judge that always refuses fails too. The private bodies are called directly, so
//! these run with the target gate closed.

use std::io;

use super::{
    ANCESTOR_GRANTS, ANCESTOR_WRITABLE, DIRECTORY_NOT_OWNED, DIRECTORY_WRITABLE, ENTRY_PLANTED,
    Place, judge, judge_entry,
};
use crate::key_files::acl::GRANTING_DIRECTORY;

const USER: u32 = 501;
const OTHER: u32 = 502;
const ROOT: u32 = 0;

fn refusal_text(result: io::Result<()>) -> String {
    let error = result.expect_err("refused");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    error.to_string()
}

#[test]
fn the_directory_of_the_user_closed_to_writers_passes() {
    for mode in [0o40700, 0o40755, 0o40750, 0o40711] {
        judge(Place::Directory, USER, mode, USER, false).expect("the user's own directory");
    }
}

/// F5: a directory of another user is refused, root's included (its owner may add an
/// inheritable entry after the check), even with no write bit and no entry.
#[test]
fn a_directory_of_another_owner_is_refused() {
    for owner in [OTHER, ROOT] {
        assert_eq!(
            refusal_text(judge(Place::Directory, owner, 0o40700, USER, false)),
            DIRECTORY_NOT_OWNED
        );
    }
}

/// Whoever may write the directory may plant a file there before `SQLite` creates it; the sticky
/// bit does not keep a new name out.
#[test]
fn a_directory_others_may_write_is_refused_sticky_or_not() {
    for mode in [0o40770, 0o40707, 0o40777, 0o41777, 0o40720, 0o40702] {
        assert_eq!(
            refusal_text(judge(Place::Directory, USER, mode, USER, false)),
            DIRECTORY_WRITABLE,
            "mode {mode:o}"
        );
    }
}

#[test]
fn a_directory_whose_list_grants_access_is_refused() {
    assert_eq!(
        refusal_text(judge(Place::Directory, USER, 0o40700, USER, true)),
        GRANTING_DIRECTORY
    );
}

#[test]
fn an_ancestor_of_root_or_the_user_closed_to_writers_passes() {
    for owner in [ROOT, USER] {
        for mode in [0o40755, 0o40700, 0o41777, 0o41770] {
            judge(Place::Ancestor, owner, mode, USER, false).expect("a safe ancestor");
        }
    }
}

/// F6: an ancestor of another user, or one that the group or others may write without the
/// sticky bit, lets that user rename the profile directory away and put another in its place.
#[test]
fn an_ancestor_another_user_may_change_is_refused() {
    assert_eq!(
        refusal_text(judge(Place::Ancestor, OTHER, 0o40755, USER, false)),
        ANCESTOR_WRITABLE
    );
    for mode in [0o40775, 0o40757, 0o40777, 0o40722] {
        assert_eq!(
            refusal_text(judge(Place::Ancestor, ROOT, mode, USER, false)),
            ANCESTOR_WRITABLE,
            "mode {mode:o}"
        );
    }
}

/// macOS: an "allow" entry on an ancestor may hand another user the rename of the profile
/// directory (`delete_child`, `add_subdirectory`), whatever the bits say.
#[test]
fn an_ancestor_whose_list_grants_access_is_refused() {
    assert_eq!(
        refusal_text(judge(Place::Ancestor, ROOT, 0o40755, USER, true)),
        ANCESTOR_GRANTS
    );
}

/// The refusals name no path, no user id and no mode.
#[test]
fn the_refusals_are_fixed_lines() {
    assert_eq!(
        DIRECTORY_NOT_OWNED,
        "the profile directory belongs to another user, who could give others access to the files in it"
    );
    assert_eq!(
        DIRECTORY_WRITABLE,
        "other users can write to the profile directory (`chmod go-w` on it removes that)"
    );
    assert_eq!(
        ANCESTOR_WRITABLE,
        "a directory above the profile directory can be changed by another user, who could replace the profile directory"
    );
    assert_eq!(
        ANCESTOR_GRANTS,
        "a directory above the profile directory gives another user access through an access control entry (`ls -led` shows it)"
    );
}

/// The user's own regular file with one name on the directory's device passes, whether it is
/// opened in place or not; a file only replaced may have a second name (a key file is linked
/// into place); an entry of the user's own that is no regular file (a link, a directory with its
/// link count above one) is left to its reader.
#[test]
fn an_entry_of_the_user_on_the_volume_with_one_name_passes() {
    for in_place in [true, false] {
        judge_entry(USER, true, 1, 7, 7, USER, in_place).expect("the user's own file");
        judge_entry(USER, false, 1, 7, 7, USER, in_place).expect("the user's own link");
        judge_entry(USER, false, 2, 7, 7, USER, in_place).expect("the user's own directory");
    }
    judge_entry(USER, true, 2, 7, 7, USER, false).expect("a key file linked into place");
}

/// Every clause refuses on its own, with the one fixed line.
#[test]
fn a_planted_entry_is_refused_by_each_clause() {
    for (owner, regular, links, device, in_place) in [
        (OTHER, true, 1, 7, true),
        (OTHER, true, 1, 7, false),
        (OTHER, false, 1, 7, true),
        (OTHER, false, 1, 7, false),
        (ROOT, true, 1, 7, true),
        (USER, true, 1, 8, true),
        (USER, true, 1, 8, false),
        (USER, false, 2, 8, false),
        (USER, true, 2, 7, true),
        (USER, true, 0, 7, true),
    ] {
        let refusal = judge_entry(owner, regular, links, device, 7, USER, in_place);
        assert_eq!(
            refusal_text(refusal),
            ENTRY_PLANTED,
            "{owner} {regular} {links} {device} {in_place}"
        );
    }
}

/// Off unix nothing is judged and every directory has the one identity: the answer is the same
/// for any path. Run on every host.
#[test]
fn off_unix_every_directory_has_the_one_identity() {
    let first = super::off_unix::judge_directory_of(std::path::Path::new("a")).expect("no judge");
    let second = super::off_unix::judge_directory_of(std::path::Path::new("b")).expect("no judge");
    assert_eq!(first, second);
    assert_eq!(
        first,
        super::DirectoryIdentity {
            device: 0,
            inode: 0
        }
    );
    super::off_unix::judge_entries_of(std::path::Path::new("a"), first).expect("no entry judged");
}

#[cfg(unix)]
pub(crate) mod on_unix {
    use std::io;
    use std::path::Path;

    use crate::data_dir::set_permission_bits;
    use crate::key_files::check_profile_directory;
    use crate::key_files::directory::{
        ANCESTOR_WRITABLE, DIRECTORY_NOT_OWNED, DIRECTORY_WRITABLE, ENTRY_PLANTED,
        judge_directory_of, judge_entries_of,
    };

    /// Renames `from` to `to` with `/bin/mv`, as another process would.
    pub(crate) fn move_aside(from: &Path, to: &Path) {
        let status = crate::test_files::command("/bin/mv")
            .arg(from)
            .arg(to)
            .status()
            .expect("run mv");
        assert!(status.success(), "mv");
    }

    fn private_tempdir() -> tempfile::TempDir {
        crate::data_dir::private_tempdir().expect("a 0700 tempdir")
    }

    fn refusal_of(database: &Path) -> String {
        let error = check_profile_directory(database).expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        error.to_string()
    }

    /// F5, the reviewers' case: a directory owned by another account is refused (root's `/` when
    /// the tests do not run as root; as root the clause is the pure test's alone). Asked of the
    /// directory rule itself: `/` can be on a volume the volume gate refuses first (the overlay of
    /// a container).
    #[test]
    fn a_directory_of_another_account_is_refused() {
        if rustix::process::geteuid().is_root() {
            eprintln!("note: running as root, `/` is the user's own directory; pure test only");
            return;
        }
        let error = judge_directory_of(Path::new("/profile.db")).expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        assert_eq!(error.to_string(), DIRECTORY_NOT_OWNED);
    }

    /// The control first: the user's own 0700 directory passes; the same one opened to others'
    /// writes is refused.
    #[test]
    fn a_profile_directory_others_may_write_is_refused() {
        let directory = private_tempdir();
        let database = directory.path().join("profile.db");
        check_profile_directory(&database).expect("control: a 0700 directory passes");

        set_permission_bits(directory.path(), 0o777).expect("chmod 777");
        assert_eq!(refusal_of(&database), DIRECTORY_WRITABLE);
        set_permission_bits(directory.path(), 0o1777).expect("chmod 1777");
        assert_eq!(refusal_of(&database), DIRECTORY_WRITABLE);
    }

    /// A `-journal` planted while the directory was open to others survives a later
    /// `chmod go-w`, and `SQLite` writes the pages it journals into it: a journal with a second
    /// name (here a hard link from outside the profile directory) is refused, at the check and at
    /// the lock, and so is the lock sidecar with a second name. The control: the user's own
    /// journal and sidecar with one name pass. (A file of another owner needs a second account:
    /// the pure test covers that clause.)
    #[test]
    fn a_planted_profile_file_survives_no_chmod() {
        let outside = private_tempdir();
        let directory = private_tempdir();
        let database = directory.path().join("profile.db");
        let journal = directory.path().join("profile.db-journal");
        let sidecar = directory.path().join("profile.db.lock");
        crate::test_files::write(&journal, b"").expect("journal");
        crate::test_files::write(&sidecar, b"").expect("sidecar");
        check_profile_directory(&database).expect("control: the user's own files, one name each");

        let kept = outside.path().join("kept");
        crate::test_files::hard_link(&journal, &kept).expect("a second name");
        assert_eq!(refusal_of(&database), ENTRY_PLANTED);
        let refusal = crate::profile_lock::ProfileLock::acquire(&database)
            .expect_err("no lock beside a planted journal");
        assert!(
            matches!(&refusal, crate::profile_lock::LockError::Io(error)
                if error.to_string() == ENTRY_PLANTED),
            "{refusal:?}"
        );
        crate::test_files::remove_file(&kept).expect("remove the second name");
        check_profile_directory(&database).expect("one name again");

        crate::test_files::hard_link(&sidecar, &kept).expect("a second name of the sidecar");
        assert_eq!(refusal_of(&database), ENTRY_PLANTED);
        crate::test_files::remove_file(&kept).expect("remove it");
        check_profile_directory(&database).expect("one name again");
    }

    /// Only a missing entry passes unread: any other `lstat` error is the answer. A database
    /// name of 250 bytes fits, but with the `-journal` suffix the entry name passes `NAME_MAX`
    /// (255 on Linux and macOS), so its `lstat` fails with `ENAMETOOLONG`, never a pass. The
    /// control: a short name in the same directory passes.
    #[test]
    fn an_entry_that_cannot_be_read_is_refused_and_only_a_missing_one_passes() {
        let directory = private_tempdir();
        let short = directory.path().join("profile.db");
        let identity = judge_directory_of(&short).expect("judged");
        judge_entries_of(&short, identity).expect("control: no entry there passes");

        let long = directory.path().join("a".repeat(250));
        let error = judge_entries_of(&long, identity).expect_err("an unreadable entry");
        assert_ne!(error.kind(), io::ErrorKind::NotFound, "{error}");
        assert_eq!(
            error.raw_os_error(),
            Some(rustix::io::Errno::NAMETOOLONG.raw_os_error()),
            "{error}"
        );
    }

    /// F6: an ancestor others may write without the sticky bit is refused; with the sticky bit
    /// (the case of `/tmp`) it passes.
    #[test]
    fn an_ancestor_others_may_write_is_refused_unless_sticky() {
        let parent = private_tempdir();
        let profile = parent.path().join("profile");
        crate::test_files::create_dir(&profile).expect("profile directory");
        set_permission_bits(&profile, 0o700).expect("chmod 700");
        let database = profile.join("profile.db");
        check_profile_directory(&database).expect("control: safe ancestors pass");

        set_permission_bits(parent.path(), 0o777).expect("chmod 777");
        assert_eq!(refusal_of(&database), ANCESTOR_WRITABLE);
        set_permission_bits(parent.path(), 0o1777).expect("chmod 1777");
        check_profile_directory(&database).expect("a sticky ancestor passes");
        set_permission_bits(parent.path(), 0o700).expect("chmod 700");
    }

    /// The identity is the one of the directory judged: a directory put in the place of the
    /// first gets another one.
    #[test]
    fn a_directory_put_in_the_place_of_another_has_another_identity() {
        let parent = private_tempdir();
        let profile = parent.path().join("profile");
        crate::test_files::create_dir(&profile).expect("profile directory");
        set_permission_bits(&profile, 0o700).expect("chmod 700");
        let database = profile.join("profile.db");
        let first = judge_directory_of(&database).expect("judged");
        assert_eq!(
            judge_directory_of(&database).expect("again"),
            first,
            "control: the same directory has the same identity"
        );

        move_aside(&profile, &parent.path().join("profile.old"));
        crate::test_files::create_dir(&profile).expect("a new directory");
        set_permission_bits(&profile, 0o700).expect("chmod 700");
        assert_ne!(judge_directory_of(&database).expect("judged"), first);
    }

    /// A link in the path is resolved once, before the walk; the walk itself refuses a name that
    /// is not a directory.
    #[test]
    fn a_profile_directory_through_a_link_is_judged_where_it_points() {
        let parent = private_tempdir();
        let real = parent.path().join("real");
        crate::test_files::create_dir(&real).expect("real directory");
        set_permission_bits(&real, 0o777).expect("chmod 777");
        crate::test_files::symlink(&real, parent.path().join("link")).expect("symlink");
        assert_eq!(
            refusal_of(&parent.path().join("link").join("profile.db")),
            DIRECTORY_WRITABLE
        );
    }
}

#[cfg(target_os = "macos")]
mod on_macos {
    use std::io;

    use crate::key_files::acl::GRANTING_DIRECTORY;
    use crate::key_files::acl::tests::on_macos::plant;
    use crate::key_files::check_profile_directory;
    use crate::key_files::directory::ANCESTOR_GRANTS;

    /// F6 on macOS: an ancestor with an "allow" entry that hands out the rename of what is in it
    /// is refused; the control without the entry passes. A "deny" entry (the one of the home
    /// directory) passes.
    #[test]
    fn an_ancestor_with_an_allow_entry_is_refused() {
        let parent = crate::data_dir::private_tempdir().expect("tempdir");
        let profile = parent.path().join("profile");
        crate::test_files::create_dir(&profile).expect("profile directory");
        crate::data_dir::set_permission_bits(&profile, 0o700).expect("chmod 700");
        let database = profile.join("profile.db");
        check_profile_directory(&database).expect("control: no entry");

        plant(parent.path(), "everyone deny delete");
        check_profile_directory(&database).expect("a deny entry passes");

        plant(
            parent.path(),
            "everyone allow delete_child,add_subdirectory",
        );
        let error = check_profile_directory(&database).expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), ANCESTOR_GRANTS);
    }

    /// The directory's own entry is still refused through the walk.
    #[test]
    fn a_profile_directory_with_an_allow_entry_is_refused_through_the_walk() {
        let directory = crate::data_dir::private_tempdir().expect("tempdir");
        let database = directory.path().join("profile.db");
        check_profile_directory(&database).expect("control: no entry");
        plant(directory.path(), "everyone allow read,file_inherit");
        let error = check_profile_directory(&database).expect_err("refused");
        assert_eq!(error.to_string(), GRANTING_DIRECTORY);
    }
}
