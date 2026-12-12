// SPDX-License-Identifier: AGPL-3.0-only
//! Specification of the notify stream layer: the subscribe read, the node's
//! frame time and, over two real swarms, the count of streams per connection.

mod behaviour;
mod frames;
mod handler;
mod slots;
mod subscribe;
