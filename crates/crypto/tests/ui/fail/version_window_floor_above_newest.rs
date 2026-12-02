// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::version_window::VersionWindow;

// A floor above the newest version would refuse what the writer writes: the
// window does not compile.
const WINDOW: VersionWindow = VersionWindow::new::<3, 2>();

fn main() {
    let _ = WINDOW;
}
