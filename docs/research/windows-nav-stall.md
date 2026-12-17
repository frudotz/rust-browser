# Windows CEF 158 First-Navigation ~50 s Stall — Investigation & Experiment Matrix

## Problem Statement & Observed CI Fact Pattern

On `windows-latest` CI (`.github/workflows/desktop-windows.yml`), the packaged Windows `desktop/` app (CEF `158.0.7+g8900448+chromium-158.0.8127.108`, Alloy child-`HWND` backend in `desktop/crates/gpui-cef/src/platform/win/*`, sandbox ON via `bootstrap.exe` -> `RunWinMain` -> `<Name> Helper.exe`) normally starts its first navigation to the local smoke server (`http://127.0.0.1:<port>/index.html`) in `<100 ms`.

Three separate Windows changes all exhibited the same signature in CI logs: `on_loading_state_change(is_loading=true)` fires immediately at `T`, then `on_load_start` is delayed until `T + ~51 s`, causing the 45 s smoke check to time out:

1. **(a) Adding `CefPermissionHandler`** (`Client::permission_handler` returning `Some(...)`):
   - `a9ee9c957` (pointer-lock `PermissionHandler`) stalled ~50 s.
   - `448826588` (answered every prompt immediately and logged all invocations) still stalled ~50 s — and `on_show_permission_prompt` was **never invoked** in logs.
   - `9d96dfa08` reverted `PermissionHandler` and smoke returned to `<100 ms`.
2. **(b) Wiring `RequestHandler::resource_request_handler` returning `None`** (opt-in subresource blocking, `RB_CEF_FILTER_LIST` unset):
   - `a240f3a05` added `crate::blocking::initialize()` + `GpuiCefWinRequestHandler::resource_request_handler` (returning `None` immediately via `FILTER.get()?`) and stalled ~50 s.
   - `dd4449dcd` removed those 22 lines on Windows and smoke returned to `<100 ms`.
3. **(c) Switching child `HWND` to `RuntimeStyle::CHROME`**:
   - `cce10a87e` (`desktop-win-wp1f`) switched `window_info.runtime_style = RuntimeStyle::CHROME` and stalled ~50 s.

## Hypotheses

- **H1 (Loopback / Local Network Access permission stall):** Chromium 158's Local Network Access (LNA) / Private Network Access (PNA) path stalls loopback (`127.0.0.1`) navigations waiting on a permission prompt or check with no Alloy UI; real public websites (`https://example.org/`) are unaffected, and disabling LNA/PNA features removes the stall on `127.0.0.1`.
- **H2 (Handler-set / runtime-style init-ordering stall):** Registering additional client/request handlers or Chrome runtime alters `RequestContext` / Network Service initialization ordering so the first navigation blocks on a background startup task (e.g. Safe Browsing, Component Updater, proxy/WPAD, DNS) that times out after ~50 s regardless of target URL.
- **H3 (Non-deterministic runner / external stall or pump interaction):** The ~50 s stall is intermittent or environmental on `windows-latest` (e.g. WinHTTP WPAD auto-discovery timeout, Windows Defender cold-scanning a newly built unsigned DLL/cache, or a cold Network Service / sandboxed utility launch race) rather than deterministically caused by `(b)` alone.

## Experiment Matrix Design

Implemented inside the single `windows` job in `.github/workflows/desktop-windows.yml` (step `Run Windows navigation stall experiment matrix`), reusing the exact packaged default build (`smoke/$name/$name.exe`, sandbox ON, zero default/product behaviour change).

Test-only startup toggles (read only when `RuntimeOptions::dev_switches` is true — never in signed releases — and all default to OFF):

| Env variable | Default | Effect when set |
|---|---|---|
| `ORBIT_DEV_WIN_EXP_PERMISSION_HANDLER` | off | Returns `Some(GpuiCefWinExpPermissionHandler)` from `Client::permission_handler()` (mirrors `448826588`, logs + counts calls) |
| `ORBIT_DEV_WIN_EXP_RESOURCE_REQUEST_HANDLER` | off | Calls `crate::blocking::initialize_from(None)` (unless `ORBIT_DEV_WIN_EXP_FILTER_LIST` is set) and instantiates `GpuiCefWinRequestHandlerWithHook` (mirrors `a240f3a05`, counts IO-thread calls) |
| `ORBIT_DEV_WIN_EXP_FILTER_LIST` | off | Loads the given adblock-format filter list into `crate::blocking` and wires `GpuiCefWinRequestHandlerWithHook` so matching subresources return `CancelResource` (`ReturnValue::CANCEL`) on CEF's IO thread |
| `ORBIT_DEV_WIN_EXP_DISABLE_LNA` | off | Appends `--disable-features=LocalNetworkAccessChecks,PrivateNetworkAccessSendPreflights` in the browser process (test-only; never enabled in product) |
| `ORBIT_DEV_WINDOWS_SMOKE_NAV_ONLY` | off | Lightweight smoke probe measuring `ttfl_ms` (elapsed ms from `on_after_created` to first non-blank, non-`chrome-error://` `on_load_start`) |

Each cell launches sequentially with an isolated fresh `%LOCALAPPDATA%` directory on two targets: local `http://127.0.0.1:<port>/index.html` (70 s timeout so a ~51 s stall completes and reports exact `ttfl_ms`) and public `https://example.org/` (60 s timeout; unreachable public targets log `ok=false reason=...` without failing the job).

### Chromium 158 LNA/PNA Feature Verification

- In the pinned CEF 158 Windows bindings (`cef-dll-sys-158.0.0+158.0.6/src/bindings/x86_64_pc_windows_msvc.rs:22616-22618`), CEF exposes Chromium 158's split Local Network Access permission bits:
  - `CEF_PERMISSION_TYPE_LOCAL_NETWORK_ACCESS_DEPRECATED = 33554432` (`1 << 25`)
  - `CEF_PERMISSION_TYPE_LOCAL_NETWORK = 67108864` (`1 << 26`)
  - `CEF_PERMISSION_TYPE_LOOPBACK_NETWORK = 134217728` (`1 << 27`)
- The corresponding Chromium `services/network/public/cpp/features.cc` feature flags are `LocalNetworkAccessChecks` (primary LNA gate) and `PrivateNetworkAccessSendPreflights` (legacy PNA preflight gate). Both are passed in the `disable-lna` local-only experiment cells via `--disable-features=LocalNetworkAccessChecks,PrivateNetworkAccessSendPreflights`.

## CI Run Results (Placeholder — Orchestrator to Fill from CI Log)

> Populate from the `=== MATRIX SUMMARY ===` and `MATRIX_DETAIL` output of the `Run Windows navigation stall experiment matrix` step in `.github/workflows/desktop-windows.yml`.

| Cell | Target | `ttfl_ms` | `load_end_ms` | `ok` | `perm_calls` | `rr_calls` | Notes / Reason |
|---|---|---:|---:|:---:|---:|---:|---|
| `baseline/local` | `http://127.0.0.1:PORT/index.html` | 173 | _TBD_ | true | _TBD_ | _TBD_ | |
| `baseline/public` | `https://example.org/` | 145 | _TBD_ | true | _TBD_ | _TBD_ | |
| `+permission-handler/local` | `http://127.0.0.1:PORT/index.html` | none | _TBD_ | false (timeout) | _TBD_ | _TBD_ | |
| `+permission-handler/public` | `https://example.org/` | none | _TBD_ | false (timeout) | _TBD_ | _TBD_ | |
| `+resource-request-handler(None)/local` | `http://127.0.0.1:PORT/index.html` | 145 | _TBD_ | true | _TBD_ | _TBD_ | |
| `+resource-request-handler(None)/public` | `https://example.org/` | 75 | _TBD_ | true | _TBD_ | _TBD_ | |
| `both/local` | `http://127.0.0.1:PORT/index.html` | 131 | _TBD_ | true | _TBD_ | _TBD_ | |
| `both/public` | `https://example.org/` | 299 | _TBD_ | true | _TBD_ | _TBD_ | |
| `+permission-handler+disable-lna/local` | `http://127.0.0.1:PORT/index.html` | 160 | _TBD_ | true | _TBD_ | _TBD_ | `--disable-features=LocalNetworkAccessChecks,PrivateNetworkAccessSendPreflights` |
| `both+disable-lna/local` | `http://127.0.0.1:PORT/index.html` | 79 | _TBD_ | true | _TBD_ | _TBD_ | `--disable-features=LocalNetworkAccessChecks,PrivateNetworkAccessSendPreflights` |

## Code-Reading Analysis

### 1. Critical C-ABI Finding on `(b) +resource-request-handler(None)`

Inspecting the generated `cef-rs` Windows trampoline in `cef-158.0.0+158.0.6/src/bindings/x86_64_pc_windows_msvc.rs:27819-27834`:

```rust
mod impl_cef_request_handler_t {
    pub fn init_methods<I: ImplRequestHandler, R: Rc>(object: &mut _cef_request_handler_t) {
        object.on_before_browse = Some(on_before_browse::<I, R>);
        object.on_open_urlfrom_tab = Some(on_open_urlfrom_tab::<I, R>);
        object.get_resource_request_handler = Some(get_resource_request_handler::<I, R>);
        ...
    }
}
```

`cef-rs` **unconditionally** sets `object.get_resource_request_handler = Some(...)` on every `_cef_request_handler_t` vtable — including the baseline `GpuiCefWinRequestHandler` in `desktop/crates/gpui-cef/src/platform/win/handlers.rs`:

- In **baseline**, `ImplRequestHandler::resource_request_handler` runs its default body (`Default::default()` -> `None`), so the C trampoline returns `nullptr`.
- In **commit `a240f3a05`** with `RB_CEF_FILTER_LIST` unset, `crate::blocking::initialize()` checks `std::env::var_os("RB_CEF_FILTER_LIST")` (`None`) and returns immediately; `crate::blocking::resource_request_handler` executes `let filter = FILTER.get()?;` (`None`), so the C trampoline **also returns `nullptr`**.

**Implication:** Across the `libcef.dll` C ABI, baseline and `+resource-request-handler(None)` expose an identical vtable layout and identical return values (`nullptr`). If `+resource-request-handler(None)` does **not** stall in the sequential matrix (same binary, same runner), then the stall observed on `a240f3a05` was not caused by the `RequestHandler` hook itself, pointing strongly to **H3** (intermittent runner/WPAD/Defender/cold-start stall). Conversely, if `+resource-request-handler(None)` *does* stall deterministically in the matrix while `baseline` does not, that would implicate something inside the hook path itself (e.g. `OnceLock` / `blocking::initialize` interaction or IO-thread behavior) that can be isolated immediately from `rr_calls` and the lifecycle timestamps.

### 2. Arguments for and against H1 (Local Network Access / Loopback Permission)

- **For H1:**
  - CEF 158 explicitly includes `CEF_PERMISSION_TYPE_LOCAL_NETWORK` and `CEF_PERMISSION_TYPE_LOOPBACK_NETWORK`, and the CI smoke target is `http://127.0.0.1:<port>/index.html`.
  - Unlike `get_resource_request_handler`, `impl_cef_client_t::get_permission_handler` (`x86_64_pc_windows_msvc.rs:28877`) returns `nullptr` in baseline and a **non-null `_cef_permission_handler_t*`** when `PermissionHandler` is wired. CEF's `AlloyBrowserHostImpl` / permission controller therefore genuinely takes a different C++ branch when `(a)` is present, and `RuntimeStyle::CHROME` `(c)` enables Chrome's full permission-request manager.
- **Against H1:**
  - LNA checks target *cross-address-space* fetches/subresources (public -> local/loopback), not a top-level browser-initiated navigation from an initial empty tab directly to `http://127.0.0.1:PORT/index.html`.
  - Commit `448826588` logged and immediately resolved every `on_show_permission_prompt` call (`ACCEPT`/`DENY`), yet `on_show_permission_prompt` was **never called** while the ~50 s stall still occurred.
  - H1 cannot explain `(b) +resource-request-handler(None)` stalling when `Client::permission_handler` still returned `nullptr`.
- **Decisive matrix test:** H1 is supported iff `local` stalls while `public` (`https://example.org/`) does not, **and** the `disable-lna/local` cells drop `ttfl_ms` back to `<500 ms`.

### 3. Arguments for and against H2 (Startup / NetworkService / Proxy / SafeBrowsing Ordering)

- **For H2:**
  - The stall occurs strictly between `on_loading_state_change(is_loading=true)` (navigation created on UI thread) and `on_load_start` (response committed), matching the window where Chromium waits on Network Service startup (`<Name> Helper.exe` under Win32k/AppContainer sandbox), WinHTTP WPAD proxy auto-detection (classic ~20–50 s Windows timeout when DHCP/DNS WPAD fails slowly), Safe Browsing / URL loader throttles, or profile service initialization.
  - `RuntimeStyle::CHROME` `(c)` initializes significantly more Chrome-layer profile services than Alloy (`ChromeBrowserMainParts`, Safe Browsing, Component Updater, `ChromePermissionContext`), and on macOS (`desktop/crates/gpui-cef/src/platform/cef/`) both `PermissionHandler` and `resource_request_handler` are already wired with no stall, implicating Windows-specific startup/network/sandbox behavior.
  - The Windows message pump (`desktop/crates/gpui-cef/src/platform/win/pump.rs`) maintains an unconditional 16 ms `SetTimer` (`TIMER_PERIODIC`) heartbeat alongside `WM_APP_SCHEDULE`, so `do_message_loop_work()` keeps pumping even if an immediate wakeup is coalesced (`pump_ticks` in `WINDOWS_SMOKE_NAV` confirms pump liveness).
- **Against pure deterministic H2:**
  - Because `(b)` is C-ABI identical to baseline, deterministic handler-set ordering cannot explain `(b)` unless `(b)`'s CI timeout was an instance of **H3** (intermittent Windows CI stall) rather than a deterministic regression.
- **Decisive matrix test:** H2 is supported iff both `local` and `public` stall in the same handler cells (`+permission-handler`, `both`, and/or `+resource-request-handler(None)`) **and** `disable-lna/local` does *not* remove the stall. If `baseline` itself stalls intermittently or stalls appear uncorrelated with handler flags, H3 (runner/WPAD/Defender/cold-start nondeterminism) is confirmed and follow-up should test `--no-proxy-server` / Defender exclusion / Network Service startup logging.

### Result (CI run 50039651247, single run, not repeated)
- The permission handler alone stalls navigation to BOTH the local and the public page, so H1 (loopback-only / LNA) is refuted for this handler. Disabling LNA checks makes the stall disappear, so LNA-related network checks still take part.
- The resource-request handler returning `None` does not stall in any cell. "both" did not stall either, so the effect depends on the handler combination (H2-like), not on a single handler.
- Caveat: one run per cell; the earlier ad-block stall used a real blocking handler, which this matrix did not exercise. Treat as a lead and repeat before acting.

## WP-1h Extended 3x Matrix (Real Blocking Handler + Flakiness Check)

Extends `.github/workflows/desktop-windows.yml` with 4 real-blocking cells (`+blocking-handler/{local,public}` and `+blocking-handler+permission-handler/{local,public}`) using `ORBIT_DEV_WIN_EXP_FILTER_LIST` with a tiny adblock rule list (`/rb-ad.js$script`, `/rb-ad.png$image`, `/rb-ws$websocket`, `||ads.example.invalid^`) and synchronous allowed+blocked subresource `<script>` tags on the local fixture so `CancelResource` (`ReturnValue::CANCEL`) is verified before `on_load_end`. All 14 cells run 3 interleaved rounds (`rep=1/3..3/3`, 42 isolated runs total). Product/default Windows builds keep `RB_CEF_FILTER_LIST` unwired until a 3/3 reliable combo is confirmed by CI.

> Populate from `=== MATRIX SUMMARY ===` (`MATRIX_CELL` lines):

| Cell | Target | `pass` | `verdict` | `ttfl_ms` `[r1,r2,r3]` | `filter_on` | `blocked` | `allowed` | Notes / Reasons |
|---|---|:---:|:---:|---|:---:|---|---|---|
| `baseline/local` | local | _TBD_ | _TBD_ | _TBD_ | false | _TBD_ | _TBD_ | |
| `baseline/public` | public | _TBD_ | _TBD_ | _TBD_ | false | _TBD_ | _TBD_ | |
| `+permission-handler/local` | local | _TBD_ | _TBD_ | _TBD_ | false | _TBD_ | _TBD_ | |
| `+permission-handler/public` | public | _TBD_ | _TBD_ | _TBD_ | false | _TBD_ | _TBD_ | |
| `+resource-request-handler(None)/local` | local | _TBD_ | _TBD_ | _TBD_ | false | _TBD_ | _TBD_ | |
| `+resource-request-handler(None)/public` | public | _TBD_ | _TBD_ | _TBD_ | false | _TBD_ | _TBD_ | |
| `both/local` | local | _TBD_ | _TBD_ | _TBD_ | false | _TBD_ | _TBD_ | |
| `both/public` | public | _TBD_ | _TBD_ | _TBD_ | false | _TBD_ | _TBD_ | |
| `+blocking-handler/local` | local | _TBD_ | _TBD_ | _TBD_ | true | _TBD_ | _TBD_ | Real `crate::blocking` (`CancelResource` on `/rb-ad.js`) |
| `+blocking-handler/public` | public | _TBD_ | _TBD_ | _TBD_ | true | _TBD_ | _TBD_ | Real `crate::blocking` |
| `+blocking-handler+permission-handler/local` | local | _TBD_ | _TBD_ | _TBD_ | true | _TBD_ | _TBD_ | Real `crate::blocking` + `PermissionHandler` |
| `+blocking-handler+permission-handler/public` | public | _TBD_ | _TBD_ | _TBD_ | true | _TBD_ | _TBD_ | Real `crate::blocking` + `PermissionHandler` |
| `+permission-handler+disable-lna/local` | local | _TBD_ | _TBD_ | _TBD_ | false | _TBD_ | _TBD_ | |
| `both+disable-lna/local` | local | _TBD_ | _TBD_ | _TBD_ | false | _TBD_ | _TBD_ | |
