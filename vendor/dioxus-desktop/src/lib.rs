#![doc = include_str!("readme.md")]
#![doc(html_logo_url = "https://avatars.githubusercontent.com/u/79236386")]
#![doc(html_favicon_url = "https://avatars.githubusercontent.com/u/79236386")]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![allow(unexpected_cfgs)]

mod android_sync_lock;
mod app;
mod assets;
mod config;
mod desktop_context;
mod document;
mod edits;
mod element;
mod event_handlers;
mod events;
mod file_upload;
mod hooks;
mod input_defaults;
mod ipc;
mod malloc_scribble;
mod menubar;
mod mobile;
mod own_page;
mod protocol;
mod query;
#[cfg(test)]
mod source_rules;
mod waker;
mod webkit_env;
mod webkit_sandbox;
#[cfg(target_os = "macos")]
mod webkit_features;
mod webview;
mod wiping_alloc;

/// The main entrypoint for this crate
pub mod launch;

// Reexport tao and wry, might want to re-export other important things
pub use tao;
pub use tao::dpi::{LogicalPosition, LogicalSize};
pub use tao::event::WindowEvent;
pub use tao::window::WindowBuilder;
pub use wry;
// Reexport muda only if we are on desktop platforms that support menus
#[cfg(not(any(target_os = "ios", target_os = "android")))]
pub use muda;

// Public exports
pub use assets::AssetRequest;
pub use config::{Config, EmbeddedAsset, WindowCloseBehaviour};
pub use menubar::MenuTexts;
pub use protocol::DEFAULT_CONTENT_SECURITY_POLICY;
pub use desktop_context::{
    window, DesktopContext, DesktopService, PendingDesktopContext, WeakDesktopContext,
};
pub use event_handlers::WryEventHandler;
pub use hooks::*;
pub use malloc_scribble::scribble_freed_memory;
pub use webkit_env::prepare_webkit_environment;
pub use webkit_sandbox::{check_webkit_sandbox, show_plain_message, SandboxUnavailable};
pub use wiping_alloc::WipeOnFree;
pub use wry::RequestAsyncResponder;
