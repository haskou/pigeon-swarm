// SPDX-License-Identifier: AGPL-3.0-only
//! The judgements, portable, on the flag words measured on macOS 27.2; the real reads of macOS,
//! the signing ones in copies of this test binary signed by the test (`/usr/bin/codesign`, ad
//! hoc, no identity, no dialog).

use super::*;

/// The flag words `csops` reported for one binary on macOS 27.2: ad hoc (linker) signed, signed
/// `-o runtime`, and signed `-o runtime` with `get-task-allow`.
const PLAIN: u32 = 0x2202_0201;
const RUNTIME: u32 = 0x2201_1311;
const RUNTIME_WITH_GET_TASK_ALLOW: u32 = 0x2201_1315;

#[test]
fn only_a_valid_hardened_signature_without_get_task_allow_is_hardened() {
    assert!(!CodeSigning::from_flags(PLAIN).is_hardened());
    assert!(CodeSigning::from_flags(RUNTIME).is_hardened());
    assert!(!CodeSigning::from_flags(RUNTIME_WITH_GET_TASK_ALLOW).is_hardened());
    assert!(!CodeSigning::from_flags(RUNTIME & !CS_VALID).is_hardened());
    assert!(!CodeSigning::from_flags(0).is_hardened());
    assert!(CodeSigning::from_flags(CS_VALID | CS_RUNTIME).is_hardened());
    assert_eq!(CodeSigning::from_flags(RUNTIME).flags(), RUNTIME);
}

#[test]
fn only_the_default_integrity_configuration_restricts_debugging() {
    assert!(Integrity::from_config(0).restricts_debugging());
    for config in [1 << 2, 1 << 3, 1 << 6, 1, 0x7f, u32::MAX] {
        assert!(
            !Integrity::from_config(config).restricts_debugging(),
            "{config:#x}"
        );
    }
    assert_eq!(Integrity::from_config(0x7f).config(), 0x7f);
}

#[cfg(target_os = "macos")]
mod on_macos {
    use super::super::{integrity_of_this_machine, of_this_process};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    const CHILD_MARKER: &str = "PIGEON_DARWIN_TEST_SIGNING_CHILD";
    const CHILD_TEST: &str = "signing::tests::on_macos::child_reports_its_signing";

    /// The body of the children: prints whether this process is hardened.
    #[test]
    fn child_reports_its_signing() {
        if std::env::var_os(CHILD_MARKER).is_none() {
            return;
        }
        let signing = of_this_process().expect("csops");
        println!("HARDENED={}", signing.is_hardened());
    }

    /// A copy of this test binary in `directory`, signed ad hoc with `arguments`.
    fn signed_copy(directory: &Path, arguments: &[&str]) -> PathBuf {
        let copy = directory.join("signed-test-binary");
        std::fs::copy(std::env::current_exe().expect("test binary"), &copy).expect("copy");
        let status = Command::new("/usr/bin/codesign")
            .args(["--force", "-s", "-"])
            .args(arguments)
            .arg(&copy)
            .status()
            .expect("run codesign");
        assert!(status.success(), "codesign {arguments:?}");
        copy
    }

    fn hardened_answer_of(binary: &Path) -> String {
        let output = Command::new(binary)
            .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
            .env(CHILD_MARKER, "1")
            .output()
            .expect("run the child");
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        stdout
            .lines()
            .find_map(|line| line.split_once("HARDENED=").map(|(_, rest)| rest))
            .and_then(|rest| rest.split_whitespace().next())
            .unwrap_or_else(|| panic!("no answer: {stdout}"))
            .to_owned()
    }

    #[test]
    fn this_test_binary_is_not_hardened() {
        assert!(!of_this_process().expect("csops").is_hardened());
    }

    #[test]
    fn a_copy_signed_with_the_hardened_runtime_is_hardened() {
        let directory = tempfile::tempdir().expect("tempdir");
        let copy = signed_copy(directory.path(), &["-o", "runtime"]);
        assert_eq!(hardened_answer_of(&copy), "true");
    }

    #[test]
    fn a_hardened_copy_with_get_task_allow_is_not_hardened() {
        let directory = tempfile::tempdir().expect("tempdir");
        let entitlements = directory.path().join("get-task-allow.plist");
        std::fs::write(
            &entitlements,
            concat!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
                "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" ",
                "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
                "<plist version=\"1.0\"><dict>",
                "<key>com.apple.security.get-task-allow</key><true/>",
                "</dict></plist>\n"
            ),
        )
        .expect("entitlements");
        let entitlements = entitlements.to_str().expect("utf-8 path");
        let copy = signed_copy(
            directory.path(),
            &["-o", "runtime", "--entitlements", entitlements],
        );
        assert_eq!(hardened_answer_of(&copy), "false");
    }

    /// The configuration is read, and it agrees with what `csrutil` prints: "enabled." exactly
    /// when no relaxation bit is set. The value itself is the machine's, not asserted.
    #[test]
    fn the_integrity_configuration_agrees_with_csrutil() {
        let integrity = integrity_of_this_machine().expect("csr_get_active_config");
        let output = Command::new("/usr/bin/csrutil")
            .arg("status")
            .output()
            .expect("run csrutil");
        let text = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            integrity.restricts_debugging(),
            text.contains("status: enabled."),
            "{text} {:#x}",
            integrity.config()
        );
    }
}
