#[path = "../../poc/stage-d-chrome-style/build_bridge.rs"]
mod build_bridge;

fn main() {
    if cfg!(feature = "gpui-window")
        && std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos")
    {
        println!("cargo:rerun-if-changed=../../poc/stage-d-chrome-style/gpui_cef_common.h");
        println!("cargo:rerun-if-changed=download_survival.inc");
        build_bridge::build_bridge();
    }
}
