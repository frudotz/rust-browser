# WP-5a Linux Feasibility Spike Result (`desktop/` CPU OSR on X11 + Wayland)

**Date:** 2026-12-26  
**Scope:** WP-5a Linux feasibility spike for the GPL-3.0 Orbit desktop shell (`desktop/`) following Strategy B1 (`RenderHandler::on_paint` BGRA -> `gpui::RenderImage`) in [desktop-windows-linux-port.md](desktop-windows-linux-port.md).  
**Security Invariant:** `Settings::no_sandbox = 0` unconditionally; zero `--no-sandbox`, `--disable-gpu-sandbox`, or `--disable-site-isolation-trials` switches; no new `PermissionHandler` types registered.

---

## 1. GO / NO-GO Recommendation

**Verdict: CONDITIONAL GO — proceed with Strategy B1 (CPU OSR -> `gpui::RenderImage`) for the Linux MVP (X11 + Wayland), gated on green execution of [desktop-linux.yml](../../.github/workflows/desktop-linux.yml) on `ubuntu-latest` and follow-up interactive Wayland CJK IME / HiDPI profiling.**

### Key Technical Findings from the Spike

1. **Zero GPUI vendor patches are needed for Linux rendering, and `gpui_linux` at Zed `ef075910` uses `gpui_wgpu` (not `blade-graphics`):**
   - Inspecting vendored Zed `ef075910` (`vendor/zed/crates/gpui_linux` + `gpui_wgpu`) revealed that upstream GPUI has already migrated Linux from `blade-graphics` to `gpui_wgpu` (`wgpu 29.0.4` over Vulkan/GLES).
   - `gpui::RenderImage` uses **BGRA** byte order across all GPUI platforms (`WgpuAtlas`), matching CEF's `RenderHandler::on_paint` `BGRA_8888` buffer directly without per-frame channel swizzling during rendering.
   - `WgpuContext::new` allows software Vulkan adapters (`reject_software = false`), so Mesa Lavapipe (`mesa-vulkan-drivers`) can render real GPUI X11 windows headlessly under `xvfb-run` in CI.
2. **Event loop & external message pump fit cleanly without FFI hooks into `calloop`:**
   - Unlike `gpui_macos`, `gpui_linux`'s `LinuxDispatcher` runs `BackgroundExecutor::timer` on a dedicated `"Timer"` `calloop` thread and wakes `ForegroundExecutor` on the main `calloop` loop via an `eventfd`-backed `calloop::ping::Ping`.
   - `desktop/crates/gpui-cef/src/platform/linux/pump.rs` drives `cef::do_message_loop_work()` on the main thread outside any GPUI `App` or `Window` borrow, with instant cross-thread `std::task::Waker` wakeups from `on_schedule_message_pump_work(0)` and automatic cadence scaling (8ms resize catch-up, 16ms active, 33ms idle).
3. **`gpui_linux` keyboard & IME contract nuances resolved in `linux/input.rs` and `linux/ime.rs`:**
   - Both `wayland/window.rs` and `x11/window.rs` forward `key_char` to `EntityInputHandler::replace_text_in_range` **only** when `modifiers.is_subset_of(&Modifiers::shift())` (unlike macOS AppKit, `Alt` chords do not enter `replace_text_in_range`), and `keystroke_from_xkb` emits shifted symbol names (`"+"`, `"_"`, `"{"`, etc.) as `Keystroke.key` while omitting `key_char` for `Enter`.
   - `linux/input.rs` aligns `should_wait_for_text_input`, Windows `VK_*` key codes, Linux XKB hardware keycodes (`evdev + 8`), and `Enter` `CHAR('\r')` emission with `gpui_linux`'s exact behavior.
   - Focusing a `Webview` triggers `cx.notify()` so `WebviewSurface::paint` immediately registers `ElementInputHandler` on `PlatformWindow` (`window.handle_input` only registers while `focus_handle.is_focused(window)` during `paint`).
4. **Linux CEF C API ABI differences verified against `cef 158` Linux bindings:**
   - `DisplayHandler::on_cursor_change` takes `cursor: c_ulong` on Linux (vs `*mut u8` on macOS).
   - `KeyboardHandler::on_pre_key_event` takes `os_event: Option<&mut XEvent>` on Linux (vs `*mut u8` on macOS and `Option<&mut MSG>` on Windows).
   - `desktop/.cargo/config.toml` sets `-Wl,-rpath,$ORIGIN` on Linux so both `orbit-browser` and `orbit-browser_helper` resolve `libcef.so` beside the executable even across `AT_SECURE=1` (`chrome-sandbox`) boundaries where `LD_LIBRARY_PATH` is stripped.

---

## 2. What Exists in This Spike

- **Linux OSR Backend (`cfg(target_os = "linux")`):**
  - [mod.rs](../../desktop/crates/gpui-cef/src/platform/linux/mod.rs): `Runtime`, `init`, `execute_linux_subprocess`, `Webview` (`windowless_rendering_enabled = 1`, `RuntimeStyle::ALLOY`, mouse/middle/right/wheel/keyboard forwarding, focus tracking, `RenderImage` + `<select>` popup layer compositing, cursor style sync, `LinuxSmokeState`, and `capture_linux_frame_rgba`).
  - [handlers.rs](../../desktop/crates/gpui-cef/src/platform/linux/handlers.rs): `GpuiCefLinuxApp`, `GpuiCefLinuxBrowserProcessHandler`, `GpuiCefLinuxRenderHandler` (`view_rect`, `screen_info`, `on_ime_composition_range_changed`, `on_popup_show`, `on_popup_size`, `on_paint`), `DisplayHandler`, `LoadHandler`, `LifeSpanHandler`, `RequestHandler` (including opt-in `crate::blocking` subresource filter and external-scheme blocking), `KeyboardHandler`, `FocusHandler`, `FindHandler`, `PdfPrintCallback`, and `GpuiCefLinuxClient` (no new permission handler types registered).
  - [shared.rs](../../desktop/crates/gpui-cef/src/platform/linux/shared.rs): UI-thread frame/popup slots with stale `RenderImage` disposal (`cx.drop_image` to prevent `WgpuAtlas` leaks), single-in-flight resize pacing + 50ms `invalidate` capture-refresh workaround, deferred focus/visibility flushing, and shortcut reservation lists.
  - [input.rs](../../desktop/crates/gpui-cef/src/platform/linux/input.rs) & [ime.rs](../../desktop/crates/gpui-cef/src/platform/linux/ime.rs): Mouse/wheel/XKB key mapping and UTF-16 `EntityInputHandler` bridge to CEF OSR IME (`ime_set_composition`, `ime_commit_text`, `ime_finish_composing_text`, `ime_cancel_composition`).
  - [pump.rs](../../desktop/crates/gpui-cef/src/platform/linux/pump.rs): Main-thread external message pump and bounded 3s clean `cef::shutdown()`.
- **Subprocess Helper & Smoke Harness:**
  - [helper.rs](../../desktop/app/src/bin/helper.rs): Linux `orbit-browser_helper` entry point (`cef::api_hash` + `cef::execute_process`).
  - [lib.rs](../../desktop/app/src/lib.rs): Self-reexec guard (`execute_linux_subprocess()`), close-on-last-window behavior, and bounded `--linux-smoke` harness verifying GPUI frame rendering, sandboxed page load, solid `#ff00ff` `on_paint` beacon pixels + PNG capture, keyboard/text forwarding (`"orbit"` + `ArrowLeft`), and multi-tab close survival.
- **Linux CI Workflow:**
  - [desktop-linux.yml](../../.github/workflows/desktop-linux.yml): Installs Wayland/X11/XKB/Vulkan-Mesa/Fontconfig/SQLite/CEF/Xvfb packages on `ubuntu-latest`, vendors patched `gpui`, runs `cargo check --locked --workspace --all-targets`, runs unit tests, verifies `$ORIGIN` `RUNPATH` and `libcef.so` linkage, and executes the headless `xvfb-run` smoke test without `--no-sandbox`.

---

## 3. Gaps & What Is Untested Locally

1. **Untested locally on Linux kernel/toolchain:** All code was authored on macOS (verifying `cargo check --locked --workspace --all-targets` and unit tests on macOS plus direct inspection of `cef 158` `x86_64_unknown_linux_gnu` bindings and `gpui_linux` source). Linux compilation and Xvfb smoke execution rely on CI ([desktop-linux.yml](../../.github/workflows/desktop-linux.yml)).
2. **Interactive Wayland & X11 desktop validation:**
   - Live CJK IME (`fcitx5` / `ibus`) preedit underline and candidate window placement under GNOME Mutter, KDE KWin, and Sway (`zwp_text_input_v3` and X11 `XIM`).
   - Fractional Wayland scaling (`125%`, `150%`, `175%`) and interactive drag-resize frame pacing.
3. **Live Stage L3 sandbox & OOPIF audit:** Running `poc/stage-l3-renderer-sandbox/verify_renderer_sandbox.py` against live Linux `orbit-browser_helper` renderer PIDs (`NoNewPrivs=1`, `CapEff=0`, seccomp-BPF mode `2`, distinct user/PID/net namespaces) and cross-origin iframe process split.
4. **Feature parity gaps in `platform/linux/` and `desktop/app/`:**
   - **DevTools pipe & extensions (`devtools_pipe.rs`):** POSIX FDs 3 & 4 pipe (`--remote-debugging-pipe`) and unpacked extension loading are still gated to `cfg(target_os = "macos")`.
   - **Profiles, dialogs, context menus & downloads:** Per-space `RequestContext` (`profile_ready`), private-window `EphemeralStore`, custom GPUI/CEF context menus, JS dialogs / HTTP auth `PageRequest` handlers, and `user.xdg.origin.url` download xattr tagging are stubbed in the spike.
   - **Linux shortcuts, CSD chrome & XDG paths:** `desktop/app/src/actions.rs` and `text_input.rs` still gate `ctrl-*` shortcuts to `cfg(target_os = "windows")` (falling back to `cmd-*` on non-Windows); `window_chrome.rs` lacks Linux CSD caption buttons; `brand.rs` still uses `~/Library/...` on non-Windows instead of `$XDG_CONFIG_HOME` / `$XDG_DATA_HOME` / `$XDG_STATE_HOME`; `rusqlite` links system `libsqlite3` instead of `bundled`.
   - **OS integrations & packaging:** D-Bus notifications (`org.freedesktop.Notifications`), `xdg-settings` default browser, XDG autostart, PipeWire/`xdg-desktop-portal` screen-capture integration, and Linux packaging (`.deb` / AppImage / Flatpak + Ubuntu 24.04 AppArmor profile for unprivileged userns).
   - **GPU-accelerated OSR (Strategy B2):** CPU `on_paint` copies ~3.9 MB/frame at 1200x820 (~33 MB/frame at 4K). Hardware-accelerated DMA-BUF import (`on_accelerated_paint` -> `wgpu`/Vulkan `VK_EXT_external_memory_dma_buf` in `gpui_wgpu`) remains future optimization work if 4K/60fps CPU bandwidth proves too high.

---

## 4. Estimated Remaining Work

| Work Package | Scope | Estimated Effort |
|---|---|---|
| **WP-5b: Interactive Wayland/X11 & Stage L3 Sandbox Proof** | Run `verify_renderer_sandbox.py` + OOPIF check in `desktop-linux.yml`; test interactive Wayland fractional HiDPI + `fcitx5`/`ibus` CJK IME; profile 1080p/4K CPU OSR frame times | **2–3 engineer-days** |
| **WP-1/2 (Linux slice): Shared `platform/cef` Core & Parity** | Unify POSIX `devtools_pipe.rs` (extensions), `RequestContext` profiles/`EphemeralStore`, JS/auth `PageRequest` dialogs, custom context menu, DevTools window, and `user.xdg.origin.url` download xattrs across macOS & Linux | **4–5 engineer-days** |
| **WP-3/4 (Linux slice): XDG Paths, `Ctrl` Shortcuts & CSD Chrome** | Enable `ctrl-*`/`alt-*`/`f11` bindings on Linux (`actions.rs`, `text_input.rs`), Linux CSD titlebar buttons (`window_chrome.rs`), XDG base dirs (`brand.rs`), pure-Rust `zip` extension unpack, and `rusqlite` `bundled` | **3–4 engineer-days** |
| **WP-5 (Linux slice): Desktop OS Integrations** | D-Bus notifications, `xdg-settings` default browser, `~/.config/autostart` login item, Secret Service keystore integration (`rb-storage`), and PipeWire portal screen share | **4–5 engineer-days** |
| **WP-6 (Linux slice): Linux Packaging & AppArmor Profile** | `xtask` / packaging script for portable `.tar.xz`, `.deb` (including `/etc/apparmor.d/` userns profile for Ubuntu 24.04+ and `chrome-sandbox` fallback), and AppImage/Flatpak | **3–5 engineer-days** |
| **WP-7 (Optional): Accelerated DMA-BUF OSR (`gpui_wgpu`)** | Import CEF `on_accelerated_paint` DMA-BUF FDs + DRM modifiers into `gpui_wgpu`'s raw Vulkan device (`VK_EXT_external_memory_dma_buf`) with automatic CPU B1 fallback | **7–10 engineer-days** *(only if B1 4K perf requires it)* |

**Total estimated remaining effort to Linux MVP parity (excluding optional WP-7):** ~**16–22 engineer-days (~3–4.5 weeks)**.
