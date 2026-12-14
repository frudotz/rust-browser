# N3.5 — CEF 158 `CefResourceRequestHandler` in-process blocking: doc-only feasibility spike

14 December 2026 · research note · **proposed**. Question (from
[n3-native-content-blocking.md](n3-native-content-blocking.md) §5 task N3.5,
option (a) in its §2 table): can our CEF 158.0.7 Chrome-style host
(`rb-desktop-app`) install a `CefResourceRequestHandler`
(`OnBeforeResourceLoad` / `GetResourceRequestHandler`) to run the
`adblock-rust` engine on every renderer subresource request in-process, as an
alternative to routing traffic through `rb-net-proxy`? **Doc-only: no code, no
builds, no web fetches.** This note closes N3 unknown #1 ("CEF 158 hook
surface … not on our 158 fork") by reading the vendored SDK.

**Labels.** [V] verified from a cited file:line in this repository or in the
vendored CEF 158.0.7 SDK headers at
`/Users/frudotz/.t3/projects/rust-browser/.cache/cef-158.0.7/include/`
(hereafter "SDK include root"; cited as `include/…:line`). [H] hypothesis.
**No performance numbers. No gate is weakened or proposed to be weakened.**

## 0. Answer in one paragraph

Yes at the API-surface level: both hooks exist in our vendored CEF 158.0.7 SDK
and in its C API, the Chrome-style runtime has no documented restriction on
them, and our bridge already registers a `cef_request_handler_t` through
`cef_client_t::get_request_handler` — the new hook is one more struct member
to populate. `OnBeforeResourceLoad` runs on the **browser-process IO thread**
and is documented to fire for renderer subresource loads including main-frame
navigations, sub-frames, downloads, worker/service-worker requests and
`CefURLRequest`s. What the headers do **not** settle: which net error the
renderer observes when we return `RV_CANCEL` (`ERR_BLOCKED_BY_CLIENT` exists
in the SDK error list but no header ties it to `RV_CANCEL`), whether
WebSocket handshakes and extension-initiated fetches surface as resource
requests, and the IO-thread safety of calling our Rust FFI entry point there.
Verdict: **feasible with runtime-verification gates** — the top unknowns in §8
must be settled by running code before any commitment.

## 1. Hook surface in our vendored CEF 158.0.7 SDK [V]

### 1.1 `CefClient` → `CefRequestHandler`

- `CefClient::GetRequestHandler()` — "Return the handler for browser request
  events" — `include/cef_client.h:189-192`. No runtime-style restriction in
  its comment, in contrast to `GetAudioHandler` ("Only supported with Alloy
  style", `include/cef_client.h:70-72`) and `GetDownloadHandler` (Alloy
  cancels / Chrome proceeds, `include/cef_client.h:107-109`).
- `CefRequestHandler` methods, threading as documented in
  `include/cef_request_handler.h`: `OnBeforeBrowse` (UI thread, :80-98),
  `OnOpenURLFromTab` (UI, :101-123), `GetResourceRequestHandler`
  (**browser-process IO thread**, :126-150), `GetAuthCredentials` (IO,
  :153-174), `OnCertificateError` (UI, :177-191), `OnSelectClientCertificate`
  (UI, :194-218), `OnRenderViewReady`/`OnRenderProcessUnresponsive`/
  `OnRenderProcessResponsive`/`OnRenderProcessTerminated`/
  `OnDocumentAvailableInMainFrame` (all UI, :226-280).
- `GetResourceRequestHandler` contract (`include/cef_request_handler.h:126-150`):
  called before a resource request is initiated on the browser-process IO
  thread; params carry `is_navigation`, `is_download`, and
  `request_initiator` ("the origin (scheme + domain) of the page that
  initiated the request", :131-132); return a `CefResourceRequestHandler`, or
  NULL for default handling — and if NULL, "the same method will be called on
  the associated `CefRequestContextHandler`, if any" (:137-138). A parallel
  per-request-context hook exists at
  `include/cef_request_context_handler.h:65-95`, with the precedence rule
  "will not be called if the client associated with |browser| returns a
  non-NULL value" (:77-79).
- The header comments do call out Alloy-vs-Chrome differences where they
  exist (e.g. `OnRenderProcessUnresponsive`, `include/cef_request_handler.h:232-236`)
  and say nothing style-specific for the resource-request path — absence of a
  stated restriction is the strongest statement the headers offer [V for
  absence; that Chrome style actually invokes it is a runtime question, §8].

### 1.2 `CefResourceRequestHandler`

Class contract: "The methods of this class will be called on the IO thread
unless otherwise indicated" — `include/cef_resource_request_handler.h:53-58`.
Methods (all IO thread):

| Method | Lines | Relevant to blocking |
| --- | --- | --- |
| `GetCookieAccessFilter` | :63-76 | per-request cookie send/save veto |
| `OnBeforeResourceLoad` | :78-96 | **the blocking point**; may modify the request (URL change = redirect, :82-83); return `RV_CONTINUE`/`RV_CONTINUE_ASYNC`/`RV_CANCEL` (:84-87) |
| `GetResourceHandler` | :98-112 | full custom response (redirect-to-data etc.) |
| `OnResourceRedirect` | :115-129 | redirect observation/mutation |
| `OnResourceResponse` | :131-150 | deprecated for redirects (:141-142) |
| `GetResourceResponseFilter` | :152-166 | response-body filtering |
| `OnResourceLoadComplete` | :168-190 | "called for all requests" (:175-176); may arrive after `OnBeforeClose` (:177-179) |
| `OnProtocolExecution` | :193-206 | unknown-protocol gate with a security warning in-comment |

Return values: `RV_CANCEL = 0`, `RV_CONTINUE`, `RV_CONTINUE_ASYNC` —
`include/internal/cef_types.h:770-781`. `RV_CANCEL` "cancel the request
immediately" — `include/cef_resource_request_handler.h:86-87`.

C API (what our bridge actually uses): `cef_request_handler_t` with
`get_resource_request_handler` at
`include/capi/cef_request_handler_capi.h:139-163` (IO-thread comment :139) and
`cef_resource_request_handler_t` with `on_before_resource_load`,
`get_resource_handler`, `get_cookie_access_filter`, `on_resource_redirect`,
`on_resource_response`, `get_resource_response_filter`,
`on_resource_load_complete`, `on_protocol_execution` at
`include/capi/cef_resource_request_handler_capi.h:83-209`. The per-request
data the engine needs is all reachable via `cef_request_t`: `get_url`
(`include/capi/cef_request_capi.h:77`), `get_method` (:90), `get_referrer_url`
(:111), `get_first_party_for_cookies` (:192), `get_resource_type` (:206),
`get_identifier` (:223) — plus `request_initiator` handed to
`GetResourceRequestHandler` directly [V].

## 2. Chrome-style (not Alloy) support [V by header text]

`GetRequestHandler` carries no Alloy-only caveat
(`include/cef_client.h:189-192`); our bridge already runs a
`cef_request_handler_t` under `CEF_RUNTIME_STYLE_CHROME`
([chrome_style_bridge.mm:374](../../crates/rb-desktop-app/chrome_style_bridge.mm) with
runtime style asserted at :377, :380, :462-463), and its `on_before_browse`
member demonstrably fires in that configuration (the file's own header comment
and code, :1-2, :264-270) [V for the wiring; firing is by construction of the
shipped bridge]. No header text restricts `GetResourceRequestHandler` /
`OnBeforeResourceLoad` to Alloy. Note the SDK headers document style
differences explicitly when they exist (audio handler, download handler,
unresponsive-renderer dialog), which is why absence here is meaningful but
still not proof [V absence / H runtime].

## 3. Request types and contexts covered (documented) [V]

- **Main-frame navigations**: `is_navigation` is true for navigation resource
  requests (`include/cef_request_handler.h:129-130`), so navigations pass
  through `GetResourceRequestHandler` too — this path is *additional* to, not
  a replacement for, the existing `OnBeforeBrowse` gate
  ([chrome_style_bridge.mm:264-270](../../crates/rb-desktop-app/chrome_style_bridge.mm)).
- **Sub-resources**: the request's `resource_type` exposes the full
  `cef_resource_type_t` enum — main frame, sub-frame, stylesheet, script,
  image, font, sub-resource, object, media, dedicated worker, shared worker,
  prefetch, favicon, XHR, ping, service worker, CSP report, plugin resource,
  navigation preloads — `include/internal/cef_types.h:1393-1492`, readable via
  `cef_request_t::get_resource_type`
  (`include/capi/cef_request_capi.h:206`). Enum value 18 is unassigned and
  `fetch()` has no distinct value; how `fetch()` loads are typed (XHR vs
  sub-resource) is a runtime question [H].
- **Workers / service workers**: every `CefResourceRequestHandler` method
  documents "|browser| and |frame| … may be NULL for requests originating
  from service workers or CefURLRequest" (e.g.
  `include/cef_resource_request_handler.h:64-66`); for worker requests
  without an associated frame or process handler, "an arbitrary non-NULL
  handler from the contexts sharing the same storage will be used"
  (`include/cef_request_context_handler.h:80-82`) — i.e. worker traffic is
  documented to reach *some* handler even without a browser [V].
- **`CefURLRequest`s**: browser-process-created URL requests "may be
  intercepted by the client via CefResourceRequestHandler or
  CefSchemeHandlerFactory" — `include/cef_urlrequest.h` (class comment and
  `Create` docs, :49-58 area).
- **Downloads**: `is_download` param (`include/cef_request_handler.h:130`);
  our bridge separately gates downloads via `can_download` /
  `rb_allowed` ([chrome_style_bridge.mm:298-302](../../crates/rb-desktop-app/chrome_style_bridge.mm)) [V].
- **Initiator context**: `request_initiator` (origin, scheme+domain) is
  handed to `GetResourceRequestHandler`
  (`include/cef_request_handler.h:131-132`), which is the natural source-url
  input for `adblock-rust`'s `check_network_request(url, source_url,
  request_type)` contract as used in `rb-net-proxy` (cited
  [n3-native-content-blocking.md §1.2](n3-native-content-blocking.md)) [V].

## 4. What is NOT interceptable / undocumented [H unless noted]

- **WebSocket**: no `RT_*` value exists for WebSocket
  (`include/internal/cef_types.h:1393-1492` — complete enum read) and the
  words "websocket"/"extension" appear nowhere in
  `cef_request_handler.h`, `cef_resource_request_handler.h`,
  `cef_request_context_handler.h`, or `cef_request.h` (grep, zero matches)
  [V for absence]. Whether WS handshakes surface as resource requests is
  unstated and must be tested at runtime [H].
- **Extension-initiated fetches**: same grep, same absence [V for absence /
  H runtime]. The n3 doc records that extensions run in Human profiles
  (`rb-extensions` `CefChromeStyleNative`, n3 §1.4/§2) but nothing in these
  headers documents whether extension-process requests traverse
  `CefResourceRequestHandler` [H].
- **Browser-process-internal traffic** (component updater, safe-browsing
  lists, crash uploads, DevTools frontend): not associated with a
  `CefClient`; `CefURLRequest` docs say "URL requests are not associated with
  a browser instance so no CefClient callbacks will be executed"
  (`include/cef_urlrequest.h`, class comment) while still being interceptable
  via the global request context — but nothing in these headers enumerates
  non-URLLoader browser traffic at all [H; runtime/Chromium-source question].
- **Renderer-internal loads not driven by the network service** (e.g.
  `data:`/`blob:`/`about:` URLs served without a network request): no header
  statement; expected not to appear as resource requests [H].

## 5. How a block result is reported

- `OnBeforeResourceLoad` returning `RV_CANCEL` "cancel the request
  immediately" — `include/cef_resource_request_handler.h:86-87` [V].
- The SDK error list contains `ERR_BLOCKED_BY_CLIENT = -20`
  (`include/base/internal/cef_net_error_list.h:91`) and `ERR_ABORTED = -3`
  (:38), imported into `cef_errorcode_t`
  (`include/internal/cef_types.h:1046-1060`) [V that the codes exist].
- **No vendored header states which error code the renderer receives for an
  `RV_CANCEL`** [V for absence]. The only documented cancel mapping is for
  the UI-thread `OnBeforeBrowse`: canceled navigations produce
  `OnLoadError` with `ERR_ABORTED`
  (`include/cef_request_handler.h:83-87`) [V]. `ERR_BLOCKED_BY_CLIENT` is
  what Chromium's network service uses for client-initiated blocks (e.g.
  extension webRequest), but tying it to CEF's `RV_CANCEL` is [H] and a
  runtime question (§8).
- Observability of outcomes: `OnResourceLoadComplete` receives a
  `cef_urlrequest_status_t` (`UR_CANCELED` etc.,
  `include/internal/cef_types.h:1725-1753`) and fires "for all requests"
  (`include/cef_resource_request_handler.h:175-176`), so the host can count
  its own cancels [V].

## 6. Threading and the FFI boundary (notes only, no unsafe design)

- All `CefResourceRequestHandler` methods run on the **browser-process IO
  thread** (`include/cef_resource_request_handler.h:53-55`) [V]. Our bridge
  today runs "only proxy auth … on the IO thread" — its own header comment
  and `get_auth_credentials`
  ([chrome_style_bridge.mm:1-2](../../crates/rb-desktop-app/chrome_style_bridge.mm),
  :271-277) [V]. An `OnBeforeResourceLoad` implementation would be the second
  IO-thread citizen.
- The bridge's state (`tabs`, `active_downloads`, …) is main-thread state by
  the same comment (:1-2) [V]; an IO-thread callback must not touch it, and
  cannot reuse helpers like `lookup(browser)` (:172-179) without
  synchronization [V constraint from :1-2 / H for any specific plan].
- Existing FFI pattern: `extern "C" int rb_allowed(const char* url);`
  ([chrome_style_bridge.mm:15](../../crates/rb-desktop-app/chrome_style_bridge.mm)),
  already called from `on_before_browse` (:266), `on_address_change` (:245)
  and `can_download` (:299) — all currently main-thread call sites [V]. A new
  entry point for the IO thread needs the same C-string-in/int-out shape;
  whether the *existing* `rb_allowed` implementation is IO-thread-safe is not
  verifiable from the files in scope [H].
- The `adblock` engine in our workspace is built `default-features = false`
  (no `single-thread`), hence `Send + Sync` per
  [n3-native-content-blocking.md §1.1](n3-native-content-blocking.md) [V,
  repo claim cited there]. `check_network_request` is synchronous
  (rb-net-proxy's `is_blocked` calls it inline, n3 §1.2) [V], so an
  `OnBeforeResourceLoad` decision would be a synchronous call on the IO
  thread [H for acceptability of that latency; no numbers claimed].
- General Rust FFI semantics that any shim must respect (not from these
  files): a Rust panic must not unwind across `extern "C"`; UTF-8 validity of
  `const char*` inputs must be validated before `str` conversion; the CEF C
  API passes ref-counted structs whose ownership the callback must honor
  [H/general knowledge — flagged, not designed here].
- Cost of calling Rust from the IO thread: an FFI call per subresource
  request, plus string conversion (UTF-16 `cef_string_t` → UTF-8, the
  bridge's `utf8()` helper pattern at
  [chrome_style_bridge.mm:78-85](../../crates/rb-desktop-app/chrome_style_bridge.mm))
  [V for the conversion step's existence; cost unmeasured and not claimed].

## 7. What it would take to hook into our bridge (no code, no gate changes)

1. **New static handler struct**: add a file-scope
   `cef_resource_request_handler_t` beside the existing statics
   ([chrome_style_bridge.mm:32-39](../../crates/rb-desktop-app/chrome_style_bridge.mm)),
   initialize it with the existing `init_base` no-op ref-counting helper
   (`gpui_cef_common.h:58-64`, included via bridge :3), and populate
   `on_before_resource_load` (optionally `on_resource_load_complete` for
   counters) [V pattern at :264-277].
2. **Wire the factory**: set `request.get_resource_request_handler` in
   `init_handlers()` to return that struct — exactly the pattern of
   `client.get_request_handler` → `&request` (:369-375). Unset C-API members
   are already left NULL throughout the bridge's partially-populated
   `cef_request_handler_t` [V by construction].
3. **Rust entry point**: a new `extern "C"` function in the established
   `rb_allowed` shape (:14-20) carrying URL + `request_initiator` (+ resource
   type), returning block/allow, backed by the existing `adblock-rust`
   engine with its documented fail-closed semantics (n3 §1.2) [V pattern /
   H for the function body, out of scope].
4. **Threading audit**: the callback runs on the IO thread (§6); no
   `tabs`/AppKit access, no `rb_event` from IO thread without a proven-safe
   posting path [V constraint / H for mechanism].
5. **Ownership discipline**: CEF "transfers one reference for each
   ref-counted callback argument" (bridge comment :181-183); the new
   callbacks must `release()` `browser`/`frame`/`request` args the same way,
   and tolerate `browser`/`frame` being NULL (§3) and late
   `on_resource_load_complete` after `OnBeforeClose` [V header contract /
   V bridge pattern].
6. **No gate weakening**: the existing UI-thread gates (`on_before_browse`
   main-frame allowlist, `on_address_change`, `can_download`,
   proxy-enforcement argv) stay untouched; the new hook only *adds*
   subresource coverage inside the same process [V statement of intent].

## 8. Could only be settled by running code

1. **Error surfacing**: does `RV_CANCEL` from `OnBeforeResourceLoad` reach
   the renderer/page as `ERR_BLOCKED_BY_CLIENT` (-20), `ERR_ABORTED` (-3), or
   something else — for scripts, XHR/fetch, images, and main-frame
   navigations — and what DevTools shows. (Headers silent, §5.)
2. **Coverage matrix**: whether WebSocket handshakes, WebRTC-related loads,
   `fetch()` typing (value 18 gap, §3), extension-process requests, and
   service-worker fetch events actually appear in
   `GetResourceRequestHandler`/`OnBeforeResourceLoad` in our Chrome-style,
   extension-enabled configuration.
3. **Chrome-style invocation in practice**: confirmation that both hooks fire
   under `CEF_RUNTIME_STYLE_CHROME` in our fork (headers imply yes, §2).
4. **IO-thread FFI behavior**: thread-safety of the Rust entry point under
   concurrent IO-thread callbacks, absence of cross-thread state races with
   the bridge's main-thread maps, and whether the synchronous engine call
   keeps the IO thread healthy under load.
5. **Ref-count/lifecycle edge cases**: callbacks arriving after
   `OnBeforeClose` (documented, `cef_resource_request_handler_capi.h:183-185`
   area) against our static-lifetime structs with no-op ref-counting
   (`gpui_cef_common.h:58-64`).

## 9. Sources

Read-only, 2026-12-14: vendored SDK headers
`/Users/frudotz/.t3/projects/rust-browser/.cache/cef-158.0.7/include/` —
`cef_client.h`, `cef_request_handler.h`, `cef_resource_request_handler.h`,
`cef_request_context_handler.h`, `cef_urlrequest.h`,
`capi/cef_request_handler_capi.h`,
`capi/cef_resource_request_handler_capi.h`, `capi/cef_request_capi.h`,
`internal/cef_types.h`, `base/internal/cef_net_error_list.h`. Repository:
[crates/rb-desktop-app/chrome_style_bridge.mm](../../crates/rb-desktop-app/chrome_style_bridge.mm)
(plus its included `gpui_cef_common.h` for `init_base`),
[poc/stage-d-chrome-style/gpui_cef_common.h:58-64](../../poc/stage-d-chrome-style/gpui_cef_common.h),
[docs/research/n3-native-content-blocking.md](n3-native-content-blocking.md)
(option (a) rows §1.4, §2, §4, task N3.5 §5, unknowns §6). No web sources
were fetched for this note; the n3 doc's upstream-master citation at its
§1.4 line 57 is now superseded by the vendored-158 verification above.
