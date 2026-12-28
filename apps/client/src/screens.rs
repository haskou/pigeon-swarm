// SPDX-License-Identifier: AGPL-3.0-only
//! The screens of the client. A screen only draws: it holds no logic of its
//! own, and every control is a form whose handler is one call.

mod account_question;
pub mod first_run;
pub mod locking;
pub mod node_copy;
pub mod notices;
pub mod reached_node;
pub mod removed;
pub mod shell;
pub mod start_refusal;
