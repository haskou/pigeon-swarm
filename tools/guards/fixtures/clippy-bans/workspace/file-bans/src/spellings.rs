// SPDX-License-Identifier: AGPL-3.0-only
//! One file per spelling of a banned call (case 2 of SL-HOLD-PS868); each file holds
//! exactly one hit, which the test names by the file.

pub mod async_block;
pub mod closure;
pub mod file_options_open;
pub mod let_binding;
pub mod local_macro;
pub mod open_options_open_by_path;
pub mod platform_use_rename;
pub mod qualified_path;
pub mod static_function_pointer;
pub mod store_type_alias;
pub mod test_module;
pub mod type_alias;
pub mod use_function_rename;
pub mod use_module_rename;
pub mod value_in_a_map;
