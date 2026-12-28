// SPDX-License-Identifier: AGPL-3.0-only
//! The canary scan of `e2e/harness/canary.sh` over the places a run of two apps
//! left something in. Each place is scanned clean first, and then again with a
//! file of each secret put in it, which the scan has to find.

use std::io::Write as _;
use std::path::Path;
use std::process::Stdio;

use pigeon_test_support::files;

/// The scan. `$1` is the harness file, `$2` a folder for the patterns and the
/// planted files, then the name and the folder of each place. The secrets come
/// on standard input, one on each line, so none is in an argument of a program.
const SCAN: &str = r#"
set -u
. "$1" || exit 2
work=$2
shift 2
count=0
mkdir "$work/planted" || exit 2
while IFS= read -r secret; do
    count=$((count + 1))
    canary_patterns_file "$work/one" "$secret" || exit 2
    cat "$work/one" >>"$work/patterns" || exit 2
    printf '%s' "$secret" >"$work/planted/canary-$count" || exit 2
done
[ "$count" -gt 0 ] && [ $# -gt 0 ] || { echo "canary: nothing to scan"; exit 2; }
while [ $# -gt 0 ]; do
    name=$1 place=$2
    shift 2
    [ -n "$(find "$place" -type f -size +0c)" ] || { echo "canary: $name is empty"; exit 2; }
    canary_scan "$work/patterns" "$place" >/dev/null
    code=$?
    [ "$code" -eq 0 ] || { echo "canary HIT: $name, exit $code"; exit 1; }
    cp "$work"/planted/* "$place" || exit 2
    found=$(canary_scan "$work/patterns" "$place" | grep -c '/canary-[0-9]*$')
    [ "$found" -eq "$count" ] || { echo "canary control FAILED: $name, $found of $count"; exit 1; }
    echo "canary PASS: $name, control: $found of $count planted secrets found"
done
"#;

/// Scans each of `places`, a name and a folder, for each of `secrets`, and gives
/// the lines the scan wrote. It panics on a hit and on a planted secret that the
/// scan does not find; it names the place and never a secret.
pub fn scan(places: &[(&str, &Path)], secrets: &[&str]) -> String {
    let harness = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../e2e/harness/canary.sh");
    let work = crate::support::folder();
    let mut command = files::command("sh");
    command
        .args(["-c", SCAN, "canary"])
        .arg(harness)
        .arg(work.path());
    for (name, place) in places {
        command.arg(name).arg(place);
    }
    let started = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let Ok(mut scan) = started else {
        panic!("the canary scan does not start");
    };
    if let Some(mut input) = scan.stdin.take() {
        let written = secrets
            .iter()
            .try_for_each(|secret| writeln!(input, "{secret}"));
        assert!(written.is_ok(), "the canary scan did not take the secrets");
    }
    let Ok(output) = scan.wait_with_output() else {
        panic!("the canary scan has no end");
    };
    let said = String::from_utf8_lossy(&output.stdout).into_owned();
    let wrong = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{said}{wrong}");
    said
}

#[test]
fn a_secret_that_is_in_a_place_is_found_and_its_name_is_said() {
    let secret = "a canary of more than 16 bytes";
    let (clean, dirty) = (crate::support::folder(), crate::support::folder());
    for (place, text) in [(&clean, "nothing"), (&dirty, secret)] {
        files::write(place.path().join("file"), text).expect("the file is written");
    }
    let said = scan(&[("clean", clean.path())], &[secret]);
    assert_eq!(
        said,
        "canary PASS: clean, control: 1 of 1 planted secrets found\n"
    );
    let refused = std::panic::catch_unwind(|| scan(&[("dirty", dirty.path())], &[secret]));
    let said = refused.expect_err("the scan passes over a secret");
    let said = said.downcast_ref::<String>().map(String::as_str);
    assert_eq!(said, Some("canary HIT: dirty, exit 1\n"));
}
