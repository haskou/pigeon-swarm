// SPDX-License-Identifier: AGPL-3.0-only
//! The `<T>::now` spelling (case 13).

pub fn plant() {
    let _ = <std::time::Instant>::now();
}
