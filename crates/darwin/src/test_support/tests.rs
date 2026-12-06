// SPDX-License-Identifier: AGPL-3.0-only
//! The attach of [`super::try_attach`] against a child of this test process.

use std::sync::mpsc;
use std::time::Duration;

/// A refused attach answers at once, at the attach: against a running child of this process
/// (`/bin/sleep`, a platform binary that no process without the debugging entitlement may
/// attach to) the answer is `EPERM` within seconds. Nothing waits for the child to stop: a wait
/// after a refused attach would block until the child ends.
#[test]
fn a_refused_attach_to_a_child_answers_at_once_without_waiting() {
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep");
    let pid = child.id();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(super::try_attach(pid).map_err(|error| error.raw_os_error()));
    });

    let answer = receiver.recv_timeout(Duration::from_secs(5));

    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(answer, Ok(Err(Some(libc::EPERM))));
}
