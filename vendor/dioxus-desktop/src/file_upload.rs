#![allow(unused)]

use std::{any::Any, collections::HashMap};

use dioxus_html::{
    geometry::{ClientPoint, Coordinates, ElementPoint, PagePoint, ScreenPoint},
    input_data::{MouseButton, MouseButtonSet},
    point_interaction::{
        InteractionElementOffset, InteractionLocation, ModifiersInteraction, PointerInteraction,
    },
    FileData, FormValue, HasDataTransferData, HasDragData, HasFileData, HasFormData, HasMouseData,
    NativeFileData, SerializedDataTransfer, SerializedFormData, SerializedFormObject,
    SerializedMouseData, SerializedPointInteraction,
};

use serde::{Deserialize, Serialize};
use std::{
    cell::{Cell, RefCell},
    path::PathBuf,
    rc::Rc,
    str::FromStr,
    sync::Arc,
};
use wry::DragDropEvent;

#[derive(Clone)]
pub(crate) struct DesktopFormData {
    pub value: String,
    pub valid: bool,
    pub values: Vec<(String, FormValue)>,
}

impl DesktopFormData {
    /// Zeroes and clears every text this form data holds: the value, each name and each text
    /// value. The buffers stay allocated until the strings are dropped.
    pub(crate) fn wipe(&mut self) {
        use zeroize::Zeroize;
        self.value.zeroize();
        for (key, value) in &mut self.values {
            key.zeroize();
            if let FormValue::Text(text) = value {
                text.zeroize();
            }
        }
    }

    pub fn new(values: Vec<(String, FormValue)>) -> Self {
        Self {
            value: String::new(),
            valid: true,
            values,
        }
    }
}

/// The values can hold what the user typed: they are wiped when the event is dropped. What
/// `values()` hands out is a copy that the caller owns and wipes.
impl Drop for DesktopFormData {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl HasFileData for DesktopFormData {
    fn files(&self) -> Vec<FileData> {
        self.values
            .iter()
            .filter_map(|(_, v)| {
                if let FormValue::File(Some(f)) = v {
                    Some(f.clone())
                } else {
                    None
                }
            })
            .collect()
    }
}

impl HasFormData for DesktopFormData {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn value(&self) -> String {
        self.value.clone()
    }

    fn valid(&self) -> bool {
        self.valid
    }

    fn values(&self) -> Vec<(String, FormValue)> {
        self.values.clone()
    }
}

#[derive(Default, Clone)]
pub struct NativeFileHover {
    event: Rc<RefCell<Option<DragDropEvent>>>,
    paths: Rc<RefCell<Vec<PathBuf>>>,
}
impl NativeFileHover {
    pub fn set(&self, event: DragDropEvent) {
        match event {
            DragDropEvent::Enter { ref paths, .. } => self.paths.borrow_mut().clone_from(paths),
            DragDropEvent::Drop { ref paths, .. } => self.paths.borrow_mut().clone_from(paths),
            _ => {}
        }
        self.event.borrow_mut().replace(event);
    }

    pub fn current(&self) -> Option<DragDropEvent> {
        self.event.borrow_mut().clone()
    }

    pub fn current_paths(&self) -> Vec<PathBuf> {
        self.paths.borrow_mut().clone()
    }
}

#[derive(Clone)]
pub(crate) struct DesktopFileDragEvent {
    pub mouse: SerializedPointInteraction,
    pub data_transfer: SerializedDataTransfer,
    pub files: Vec<PathBuf>,
}

impl HasFileData for DesktopFileDragEvent {
    fn files(&self) -> Vec<FileData> {
        self.files
            .iter()
            .cloned()
            .map(|f| FileData::new(DesktopFileData(f)))
            .collect()
    }
}

impl HasDataTransferData for DesktopFileDragEvent {
    fn data_transfer(&self) -> dioxus_html::DataTransfer {
        dioxus_html::DataTransfer::new(self.data_transfer.clone())
    }
}

impl HasDragData for DesktopFileDragEvent {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl HasMouseData for DesktopFileDragEvent {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl InteractionLocation for DesktopFileDragEvent {
    fn client_coordinates(&self) -> ClientPoint {
        self.mouse.client_coordinates()
    }

    fn page_coordinates(&self) -> PagePoint {
        self.mouse.page_coordinates()
    }

    fn screen_coordinates(&self) -> ScreenPoint {
        self.mouse.screen_coordinates()
    }
}

impl InteractionElementOffset for DesktopFileDragEvent {
    fn element_coordinates(&self) -> ElementPoint {
        self.mouse.element_coordinates()
    }

    fn coordinates(&self) -> Coordinates {
        self.mouse.coordinates()
    }
}

impl ModifiersInteraction for DesktopFileDragEvent {
    fn modifiers(&self) -> dioxus_html::Modifiers {
        self.mouse.modifiers()
    }
}

impl PointerInteraction for DesktopFileDragEvent {
    fn held_buttons(&self) -> MouseButtonSet {
        self.mouse.held_buttons()
    }

    fn trigger_button(&self) -> Option<MouseButton> {
        self.mouse.trigger_button()
    }
}

#[derive(Clone)]
pub struct DesktopFileData(pub(crate) PathBuf);

impl NativeFileData for DesktopFileData {
    fn name(&self) -> String {
        self.0.file_name().unwrap().to_string_lossy().into_owned()
    }

    fn size(&self) -> u64 {
        std::fs::metadata(&self.0).map(|m| m.len()).unwrap_or(0)
    }

    fn last_modified(&self) -> u64 {
        std::fs::metadata(&self.0)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs())
            .unwrap_or(0)
    }

    fn read_bytes(
        &self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<bytes::Bytes, dioxus_core::CapturedError>>
                + 'static,
        >,
    > {
        let path = self.0.clone();
        Box::pin(async move { Ok(bytes::Bytes::from(std::fs::read(&path)?)) })
    }

    fn read_string(
        &self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<String, dioxus_core::CapturedError>> + 'static>,
    > {
        let path = self.0.clone();
        Box::pin(async move { Ok(std::fs::read_to_string(&path)?) })
    }

    fn inner(&self) -> &dyn std::any::Any {
        &self.0
    }

    fn path(&self) -> PathBuf {
        self.0.clone()
    }

    fn byte_stream(
        &self,
    ) -> std::pin::Pin<
        Box<
            dyn futures_util::Stream<Item = Result<bytes::Bytes, dioxus_core::CapturedError>>
                + 'static
                + Send,
        >,
    > {
        let path = self.0.clone();
        Box::pin(futures_util::stream::once(async move {
            Ok(bytes::Bytes::from(std::fs::read(&path)?))
        }))
    }

    fn content_type(&self) -> Option<String> {
        // The type of a dropped file is not guessed.
        None
    }
}

pub struct DesktopDataTransfer {}
