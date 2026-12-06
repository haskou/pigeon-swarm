// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::version_window::VersionWindow;

// Control of the `version_window_*` compile-fail files: a window whose floor is
// at least 1 and at most the newest version compiles, with the same call.
const ONE_VERSION: VersionWindow = VersionWindow::new::<1, 1>();
const TWO_VERSIONS: VersionWindow = VersionWindow::new::<2, 3>();

fn main() {
    assert_eq!(ONE_VERSION.check(1, "below", "unknown"), Ok(()));
    assert_eq!(TWO_VERSIONS.check(1, "below", "unknown"), Err("below"));
}
