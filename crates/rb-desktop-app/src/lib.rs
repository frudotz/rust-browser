//! Shared controller for the GPUI companion and the headless command driver.
#[cfg(any(test, all(feature = "gpui-window", target_os = "macos")))]
mod blocking;
pub mod cef_host;
pub mod controller;
pub mod downloads;
pub mod driver;
pub mod ephemeral;
pub mod suggest;
pub mod tab_strip;
pub mod theme;
pub mod ui_state;
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[cfg(all(feature = "gpui-window", target_os = "macos"))]
pub mod gpui_view;
mod lifecycle;
