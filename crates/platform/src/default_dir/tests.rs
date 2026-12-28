// SPDX-License-Identifier: AGPL-3.0-only
//! The wiring of `default_profile_dir` to the environment, in a child process
//! whose home is a temporary directory, and the texts of the refusals. The
//! real home is never the home of a test.

use super::DefaultDirError;

#[test]
fn a_refusal_prints_its_path_and_an_error_number_and_no_system_text() {
    let refusal = |os_error| {
        DefaultDirError::ParentNotMade {
            parent: "/home/ana/.local".into(),
            os_error,
        }
        .to_string()
    };
    assert_eq!(
        refusal(Some(13)),
        "the default profile folder: cannot make its parent /home/ana/.local (error number 13)"
    );
    assert_eq!(
        refusal(None),
        "the default profile folder: cannot make its parent /home/ana/.local (error number unknown)"
    );
}

/// macOS reads its home from the user database, so a child there would reach
/// the real one.
#[cfg(target_os = "linux")]
mod linux {
    use std::path::Path;

    use pigeon_test_support::child_test::run_child_test;

    use crate::data_dir::private_tempdir;
    use crate::default_dir::default_profile_dir;

    /// Set only in the children of these tests: without it the child test
    /// returns before it asks for the folder.
    const CHILD_MARKER: &str = "PIGEON_DEFAULT_DIR_CHILD";
    const CHILD_TEST: &str = "default_dir::tests::linux::child_reports_the_default_folder";
    const REPORT: &str = "DEFAULT-DIR=";

    #[test]
    fn child_reports_the_default_folder() {
        if std::env::var_os(CHILD_MARKER).is_none() {
            return;
        }
        println!("{REPORT}{:?}", default_profile_dir());
    }

    /// What the child answered with this home and this `XDG_DATA_HOME`.
    fn answer(home: &Path, data_home: Option<&Path>) -> String {
        let marker = Path::new("1");
        let mut variables = vec![(CHILD_MARKER, marker), ("HOME", home)];
        variables.extend(data_home.map(|data_home| ("XDG_DATA_HOME", data_home)));
        let removed: &[&str] = if data_home.is_some() {
            &[]
        } else {
            &["XDG_DATA_HOME"]
        };
        let output = run_child_test(CHILD_TEST, &variables, removed);
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .find_map(|line| Some(line.split_once(REPORT)?.1.to_owned()))
            .unwrap_or_else(|| panic!("the child printed no answer: {output:?}"))
    }

    #[test]
    fn the_folder_comes_from_xdg_data_home_and_nothing_is_made() {
        let home = private_tempdir().unwrap();
        let data_home = private_tempdir().unwrap();
        let expected = data_home.path().join("pigeon-swarm");
        assert_eq!(
            answer(home.path(), Some(data_home.path())),
            format!("Ok({expected:?})")
        );
        assert!(!home.path().join(".local").exists());
        assert!(!expected.exists());
    }

    #[test]
    fn the_folder_comes_from_the_home_without_xdg_data_home_and_its_parents_are_made() {
        let home = private_tempdir().unwrap();
        let expected = home.path().join(".local/share/pigeon-swarm");
        assert_eq!(answer(home.path(), None), format!("Ok({expected:?})"));
        assert!(home.path().join(".local/share").is_dir());
        assert!(!expected.exists());
    }
}
