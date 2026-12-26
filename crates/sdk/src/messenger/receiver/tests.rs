// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the receiver: the class of every refusal, what is confirmed and
//! when, and what the cursors remember. A real profile and real inbox where a
//! blob has to open or to be refused by the product's own rules; the nodes are
//! stand-ins that keep a queue, serve the first page of it the way the real node
//! does, and delete only what a confirm names.

mod after_open;
mod classes;
mod confirm;
mod contact_list_fetch;
mod doubles;
mod duplicate;
mod expiry;
mod handout;
mod held_reads;
mod hold;
mod intro_answer;
mod intro_answer_counter;
mod linking_only;
mod log_chain;
mod look;
mod notice;
mod own_grant_keep;
mod own_list_fetch;
mod prekey_wipe;
mod prekeys;
mod reads;
mod refusal;
mod restart;
mod retention;
mod slow_line;
mod window;
