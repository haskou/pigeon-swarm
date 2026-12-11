// SPDX-License-Identifier: AGPL-3.0-only
//! The call seam of the daemon tests (feature `test-support` only; no product
//! build compiles it): a test installs two hooks, and [`crate::Bus::call`] runs
//! the first right before each send, [`crate::Bus::call_first`] the second right
//! before each repeat, on the worker thread of the operation. The hooks act on
//! the store or record the method; they see the method name only.

use std::sync::OnceLock;

/// A hook of the seam: it gets the method name of the call.
type Hook = fn(&str);

/// The hooks installed for this process: before a send, before a repeat.
static HOOKS: OnceLock<(Hook, Hook)> = OnceLock::new();

/// Installs `before` and `before_a_repeat` for the life of the process; the
/// first install wins and a later one changes nothing.
#[inline(never)]
pub fn install_for_a_test(before: Hook, before_a_repeat: Hook) {
    // A second install keeps the first hooks: the tests of one process share them.
    HOOKS.get_or_init(|| (before, before_a_repeat));
}

/// Runs the installed hook of a send of `method`, if any.
#[inline(never)]
pub(crate) fn before(method: &str) {
    if let Some((hook, _)) = HOOKS.get() {
        hook(method);
    }
}

/// Runs the installed hook of a repeat of `method`, if any.
#[inline(never)]
pub(crate) fn before_a_repeat(method: &str) {
    if let Some((_, hook)) = HOOKS.get() {
        hook(method);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

    fn record_send(method: &str) {
        SEEN.lock()
            .expect("the record lock")
            .push(format!("send {method}"));
    }

    fn record_repeat(method: &str) {
        SEEN.lock()
            .expect("the record lock")
            .push(format!("repeat {method}"));
    }

    fn ignore(_method: &str) {}

    #[test]
    fn each_hook_runs_with_the_method_and_a_later_install_changes_nothing() {
        before("NotYetInstalled");
        install_for_a_test(record_send, record_repeat);
        install_for_a_test(ignore, ignore);

        before("SearchItems");
        before_a_repeat("ReadAlias");

        assert_eq!(
            *SEEN.lock().expect("the record lock"),
            ["send SearchItems", "repeat ReadAlias"]
        );
    }
}
