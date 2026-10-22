// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture: renamed `include!`.

use std::include as pull;

pull!("../../../outside.rs");
