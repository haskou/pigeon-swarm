// Copyright 2022-2022 Tauri Programme within The Commons Conservancy
// SPDX-License-Identifier: Apache-2.0
// SPDX-License-Identifier: MIT

use objc2::{rc::Retained, AllocAnyThread};
use objc2_app_kit::NSImage;
use objc2_core_foundation::CGFloat;
use objc2_foundation::NSSize;

use crate::icon::{BadIcon, RgbaIcon};

#[derive(Debug, Clone)]
pub struct PlatformIcon(RgbaIcon);

impl PlatformIcon {
    pub fn from_rgba(rgba: Vec<u8>, width: u32, height: u32) -> Result<Self, BadIcon> {
        Ok(PlatformIcon(RgbaIcon::from_rgba(rgba, width, height)?))
    }

    pub fn get_size(&self) -> (u32, u32) {
        (self.0.width, self.0.height)
    }

    pub fn to_nsimage(&self, fixed_height: Option<f64>) -> Retained<NSImage> {
        let (width, height) = self.get_size();

        let (icon_width, icon_height) = match fixed_height {
            Some(fixed_height) => {
                let icon_height: CGFloat = fixed_height as CGFloat;
                let icon_width: CGFloat = (width as CGFloat) / (height as CGFloat / icon_height);

                (icon_width, icon_height)
            }

            None => (width as CGFloat, height as CGFloat),
        };

        // PIGEON-PATCH: no PNG encoder (see PIGEON-PATCH.md). The icon is an empty image
        // of the asked size; its pixels are never drawn. No part of Pigeon Swarm builds a
        // menu icon.
        NSImage::initWithSize(NSImage::alloc(), NSSize::new(icon_width, icon_height))
    }
}
