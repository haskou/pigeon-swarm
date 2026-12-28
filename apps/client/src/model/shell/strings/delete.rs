// SPDX-License-Identifier: AGPL-3.0-only
//! The words of the deletion of a contact: the reason a deletion failed. Each
//! is picked by the variant of a typed fault; no text is built in code.

use super::CLOSED;
use crate::model::first_run::strings::Notice;
use crate::port::chat::DeleteFault;
use crate::text::shell::delete;

/// Why a contact was not deleted: nothing was removed.
#[must_use]
pub const fn delete_fault(fault: DeleteFault) -> Notice {
    match fault {
        DeleteFault::Closed => CLOSED,
        DeleteFault::NotAContact => {
            Notice::danger(delete::FAILED_TITLE, delete::NOT_A_CONTACT_TEXT)
        }
        DeleteFault::Store | DeleteFault::Unclassified => {
            Notice::danger(delete::FAILED_TITLE, delete::FAILED_TEXT)
        }
    }
}
