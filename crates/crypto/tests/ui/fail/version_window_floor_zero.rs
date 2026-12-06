// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::version_window::VersionWindow;

// A floor of 0 would accept the reserved version 0: the window does not
// compile.
const WINDOW: VersionWindow = VersionWindow::new::<0, 1>();

fn main() {
    let _ = WINDOW;
}
