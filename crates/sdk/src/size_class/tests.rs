// SPDX-License-Identifier: AGPL-3.0-only
//! Every class becomes the class of the same name below; the padding each class decides is tested
//! in `pigeon-core`.

use super::*;

#[test]
fn every_class_becomes_the_lower_class_of_the_same_name() {
    for class in [SizeClass::MailboxPut, SizeClass::IntroQueue] {
        assert_eq!(format!("{:?}", class.to_core()), format!("{class:?}"));
    }
}
