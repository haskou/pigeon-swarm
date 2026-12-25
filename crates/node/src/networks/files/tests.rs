// SPDX-License-Identifier: AGPL-3.0-only
//! Which folder is made new. The other states of the files of a set are tested at the
//! start of a whole node.

use super::*;
use crate::store::tests::LIMITS;

/// The node may not search the folder of the sets, so it cannot tell whether the set is
/// there.
#[test]
fn a_folder_that_cannot_be_looked_at_is_not_taken_for_a_missing_one() {
    let root = data_dir::private_tempdir().unwrap();
    let tables = FreshTables::make().unwrap();
    let may = |bits| data_dir::set_permission_bits(root.path(), bits).unwrap();

    assert!(may(0o600));
    let found = tables.folder(root.path(), "01ba", LIMITS);
    assert!(may(0o700));

    assert!(matches!(found, Err(FolderError::Folder(_))), "{found:?}");
}
