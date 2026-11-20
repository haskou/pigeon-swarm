// SPDX-License-Identifier: AGPL-3.0-only
//! What `devices` writes for rows, and when its password can be typed. The rows
//! come from the SDK over a real profile in `tests/notices/device_commands`.

use super::{keys, listed, rows_of};
use crate::commands::{
    CommandError,
    devices::{row_line, write_rows},
};

/// One line per row, in row order, each the one text of the row and a line feed.
/// Kills: a writer that writes nothing, a line left out or in another order.
#[test]
fn every_row_is_one_line_in_row_order() {
    let [first, second, third] = keys();
    let rows = rows_of(&listed(&[(1, first), (2, second), (3, third)]), &second);
    assert_eq!(rows.len(), 3, "premise: three rows");

    let mut out = Vec::new();
    write_rows(&mut out, &rows).unwrap();

    let mut expected = String::new();
    for row in &rows {
        expected.push_str(&row_line(row));
        expected.push('\n');
    }
    assert_eq!(String::from_utf8(out).unwrap(), expected);
    assert!(expected.contains("(this device)"), "premise: the own mark");
    assert_eq!(expected.lines().count(), 3);
}

/// Only a terminal that cannot hide what is typed is refused. Kills: a refusal
/// for a pipe, a terminal that can hide it refused, a terminal that cannot hide
/// it let through.
#[test]
fn only_a_terminal_that_cannot_hide_the_password_is_refused() {
    use crate::commands::check_password_can_be_hidden as check;

    assert!(matches!(
        check(true, false),
        Err(CommandError::HiddenPasswordUnsupported)
    ));
    check(true, true).unwrap();
    check(false, false).unwrap();
    check(false, true).unwrap();
}
