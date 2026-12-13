//! Shared controller for the GPUI companion and the headless command driver.
pub mod cef_host;
pub mod controller;
pub mod downloads;
pub mod driver;
pub mod ui_state;
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
