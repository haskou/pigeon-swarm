// SPDX-License-Identifier: AGPL-3.0-only
// Planted package of the census fixture: it exports a declarative macro through a conditional attribute, which the
// plain attribute spelling would not show.
#[cfg_attr(all(), macro_export)]
macro_rules! hidden {
    () => {};
}
