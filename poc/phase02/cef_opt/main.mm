#import <Cocoa/Cocoa.h>
#import <dlfcn.h>
#import <signal.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <map>
#import <set>
#import <string>
#import <vector>

#include "include/cef_api_hash.h"
#include "include/capi/cef_app_capi.h"
#include "include/capi/cef_browser_capi.h"
#include "include/capi/cef_client_capi.h"
#include "include/capi/cef_frame_capi.h"
#include "include/capi/cef_life_span_handler_capi.h"
#include "include/capi/cef_load_handler_capi.h"
#include "include/wrapper/cef_library_loader.h"

@protocol CefAppProtocol
- (BOOL)isHandlingSendEvent;
- (void)setHandlingSendEvent:(BOOL)handlingSendEvent;
@end

@interface CefOptApplication : NSApplication <CefAppProtocol> {
 @private
  BOOL handlingSendEvent_;
}
@end

@implementation CefOptApplication
- (BOOL)isHandlingSendEvent { return handlingSendEvent_; }
- (void)setHandlingSendEvent:(BOOL)handlingSendEvent { handlingSendEvent_ = handlingSendEvent; }
- (void)sendEvent:(NSEvent*)event {
  BOOL old = handlingSendEvent_;
  handlingSendEvent_ = YES;
  [super sendEvent:event];
  handlingSendEvent_ = old;
}
@end

using fn_api_hash_t = const char* (*)(int, int);
using fn_init_t = int (*)(const cef_main_args_t*, const cef_settings_t*, cef_app_t*, void*);
using fn_run_t = void (*)(void);
using fn_quit_t = void (*)(void);
using fn_shutdown_t = void (*)(void);
using fn_create_browser_t = int (*)(const cef_window_info_t*, cef_client_t*, const cef_string_t*,
                                    const cef_browser_settings_t*, cef_dictionary_value_t*,
                                    cef_request_context_t*);
using fn_str_set_t = int (*)(const char*, size_t, cef_string_utf16_t*);
using fn_str_clear_t = void (*)(cef_string_utf16_t*);

static fn_quit_t g_quit = nullptr;
static fn_create_browser_t g_create_browser = nullptr;
static fn_str_set_t g_str_set = nullptr;
static fn_str_clear_t g_str_clear = nullptr;

static NSWindow* g_win = nil;
static std::string g_mode = "naive";  // naive | detached | hotpool | tls_check
static int g_keep_live = 1;
static int g_cycles = 1;
static int g_current_cycle = 0;
static std::vector<std::string> g_urls;

static std::map<int, cef_browser_t*> g_browsers;  // browser_id -> retained cef_browser_t*
static std::set<int> g_loaded_ids;                // unique browser IDs that completed main-frame load
static std::set<int> g_load_error_ids;
static int g_expected_loads = 0;
static int g_pending_closes = 0;
static int g_closed_confirmed = 0;
static bool g_stage_done = false;

static cef_life_span_handler_t g_life_span;
static cef_load_handler_t g_load_handler;
static cef_client_t g_client;

static void CEF_CALLBACK noop_add_ref(cef_base_ref_counted_t*) {}
static int CEF_CALLBACK noop_release(cef_base_ref_counted_t*) { return 0; }
static int CEF_CALLBACK noop_has_one_ref(cef_base_ref_counted_t*) { return 1; }
static int CEF_CALLBACK noop_has_at_least_one_ref(cef_base_ref_counted_t*) { return 1; }

static void init_base(cef_base_ref_counted_t* b, size_t sz) {
  b->size = sz;
  b->add_ref = noop_add_ref;
  b->release = noop_release;
  b->has_one_ref = noop_has_one_ref;
  b->has_at_least_one_ref = noop_has_at_least_one_ref;
}

static void spawn_url_batch(const std::vector<std::string>& urls, bool first_visible) {
  cef_browser_settings_t bsettings;
  memset(&bsettings, 0, sizeof(bsettings));
  bsettings.size = sizeof(bsettings);

  for (size_t i = 0; i < urls.size(); i++) {
    cef_window_info_t winfo;
    memset(&winfo, 0, sizeof(winfo));
    winfo.size = sizeof(winfo);
    winfo.parent_view = (__bridge void*)[g_win contentView];
    winfo.bounds.x = 0;
    winfo.bounds.y = 0;
    winfo.bounds.width = 1280;
    winfo.bounds.height = 800;
    winfo.hidden = (first_visible && i == 0) ? 0 : 1;
    winfo.runtime_style = CEF_RUNTIME_STYLE_ALLOY;

    cef_string_t cef_url = {};
    g_str_set(urls[i].c_str(), urls[i].size(), &cef_url);
    g_create_browser(&winfo, &g_client, &cef_url, &bsettings, nullptr, nullptr);
    g_str_clear(&cef_url);
  }
}

static void trigger_eviction_cycle() {
  // Keep the lowest g_keep_live browser IDs alive; properly close the rest!
  std::vector<int> ids;
  for (auto& kv : g_browsers) ids.push_back(kv.first);
  if ((int)ids.size() <= g_keep_live) return;

  g_pending_closes = (int)ids.size() - g_keep_live;
  g_closed_confirmed = 0;
  for (size_t i = (size_t)g_keep_live; i < ids.size(); i++) {
    cef_browser_t* b = g_browsers[ids[i]];
    cef_browser_host_t* host = b->get_host(b);
    if (host) {
      // Remove child NSView BEFORE/DURING close so parent NSWindow does not retain it
      // and do_close returns 1 (handled) without closing our NSWindow!
      NSView* v = (__bridge NSView*)host->get_window_handle(host);
      if (v) [v removeFromSuperview];
      host->close_browser(host, 1);
      host->base.release(&host->base);
    }
  }
  printf("CEF_EVICT_REQUESTED cycle=%d count=%d\n", g_current_cycle, g_pending_closes);
  fflush(stdout);
}

static void CEF_CALLBACK on_after_created(cef_life_span_handler_t*, cef_browser_t* browser) {
  if (!browser) return;
  int bid = browser->get_identifier(browser);
  // CEF C API passes an owned +1 reference into callback; transfer into g_browsers.
  g_browsers[bid] = browser;
}

static int CEF_CALLBACK do_close(cef_life_span_handler_t*, cef_browser_t* browser) {
  if (browser) {
    cef_browser_host_t* host = browser->get_host(browser);
    if (host) {
      NSView* v = (__bridge NSView*)host->get_window_handle(host);
      if (v && [v superview]) [v removeFromSuperview];
      host->base.release(&host->base);
    }
    browser->base.release(&browser->base);
  }
  return 0;
}

static void CEF_CALLBACK on_before_close(cef_life_span_handler_t*, cef_browser_t* browser) {
  if (!browser) return;
  int bid = browser->get_identifier(browser);
  auto it = g_browsers.find(bid);
  if (it != g_browsers.end()) {
    it->second->base.release(&it->second->base);
    g_browsers.erase(it);
  }
  browser->base.release(&browser->base);
  g_loaded_ids.erase(bid);
  if (g_pending_closes > 0) {
    g_closed_confirmed++;
    if (g_closed_confirmed == g_pending_closes) {
      int confirmed = g_closed_confirmed;
      g_pending_closes = 0;
      printf("CEF_EVICT_CONFIRMED cycle=%d closed=%d remaining=%zu\n",
             g_current_cycle, confirmed, g_browsers.size());
      fflush(stdout);
      // If more cycles requested, wait 5s (allowing Python harness to sample!) then reopen evicted tabs
      if (g_current_cycle + 1 < g_cycles) {
        g_current_cycle++;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)5 * NSEC_PER_SEC),
                       dispatch_get_main_queue(), ^{
                         g_stage_done = false;
                         std::vector<std::string> reopen(g_urls.begin() + g_keep_live, g_urls.end());
                         g_expected_loads = (int)g_urls.size();
                         spawn_url_batch(reopen, false);
                       });
      }
    }
  }
}

static void CEF_CALLBACK on_loading_state_change(cef_load_handler_t*, cef_browser_t* browser,
                                                 int, int, int) {
  if (browser) browser->base.release(&browser->base);
}

static void CEF_CALLBACK on_load_end(cef_load_handler_t*, cef_browser_t* browser,
                                     cef_frame_t* frame, int httpStatusCode) {
  if (browser && frame) {
    int is_main = frame->is_main(frame);
    int bid = browser->get_identifier(browser);
    if (is_main) {
      if (httpStatusCode == 200) {
        g_loaded_ids.insert(bid);
      }
      if (!g_stage_done && (int)g_loaded_ids.size() == g_expected_loads) {
        g_stage_done = true;
        if (g_mode == "hidden_alive") {
          int first_id = g_browsers.begin()->first;
          int hidden_n = 0;
          for (auto& kv : g_browsers) {
            if (kv.first == first_id) continue;
            cef_browser_host_t* host = kv.second->get_host(kv.second);
            if (host) {
              NSView* v = (__bridge NSView*)host->get_window_handle(host);
              if (v) [v setHidden:YES];
              host->was_hidden(host, 1);
              host->base.release(&host->base);
              hidden_n++;
            }
          }
          printf("CEF_ALL_LOADED cycle=%d unique_ok=%zu hidden_alive=%d browsers=%zu pid=%d\n",
                 g_current_cycle, g_loaded_ids.size(), hidden_n, g_browsers.size(), (int)getpid());
          fflush(stdout);
        } else if (g_mode == "detached") {
          int first_id = g_browsers.begin()->first;
          int detached_n = 0;
          for (auto& kv : g_browsers) {
            if (kv.first == first_id) continue;
            cef_browser_host_t* host = kv.second->get_host(kv.second);
            if (host) {
              host->was_hidden(host, 1);
              NSView* v = (__bridge NSView*)host->get_window_handle(host);
              if (v && [v superview]) [v removeFromSuperview];
              host->base.release(&host->base);
              detached_n++;
            }
          }
          printf("CEF_ALL_LOADED cycle=%d unique_ok=%zu detached=%d pid=%d\n",
                 g_current_cycle, g_loaded_ids.size(), detached_n, (int)getpid());
          fflush(stdout);
        } else {
          printf("CEF_ALL_LOADED cycle=%d unique_ok=%zu total_browsers=%zu pid=%d\n",
                 g_current_cycle, g_loaded_ids.size(), g_browsers.size(), (int)getpid());
          fflush(stdout);
          if (g_mode == "hotpool") {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)4 * NSEC_PER_SEC),
                           dispatch_get_main_queue(), ^{
                             trigger_eviction_cycle();
                           });
          }
        }
      }
    }
  }
  if (frame) frame->base.release(&frame->base);
  if (browser) browser->base.release(&browser->base);
}

static void CEF_CALLBACK on_load_error(cef_load_handler_t*, cef_browser_t* browser,
                                       cef_frame_t* frame, cef_errorcode_t errorCode,
                                       const cef_string_t*, const cef_string_t*) {
  if (browser && frame && frame->is_main(frame)) {
    int bid = browser->get_identifier(browser);
    g_load_error_ids.insert(bid);
    printf("CEF_LOAD_ERROR bid=%d code=%d\n", bid, (int)errorCode);
    fflush(stdout);
  }
  if (frame) frame->base.release(&frame->base);
  if (browser) browser->base.release(&browser->base);
}

static cef_life_span_handler_t* CEF_CALLBACK get_life_span_handler(cef_client_t*) { return &g_life_span; }
static cef_load_handler_t* CEF_CALLBACK get_load_handler(cef_client_t*) { return &g_load_handler; }

static void handle_sigterm(int) {
  dispatch_async(dispatch_get_main_queue(), ^{
    if (g_quit) g_quit();
  });
}

int main(int argc, char* argv[]) {
  @autoreleasepool {
    [CefOptApplication sharedApplication];
    [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];

    CefScopedLibraryLoader loader;
    if (!loader.LoadInMain()) {
      fprintf(stderr, "CEF_MAIN_LOAD_FAIL\n");
      return 1;
    }

    auto fn_api_hash = (fn_api_hash_t)dlsym(RTLD_DEFAULT, "cef_api_hash");
    auto fn_init = (fn_init_t)dlsym(RTLD_DEFAULT, "cef_initialize");
    auto fn_run = (fn_run_t)dlsym(RTLD_DEFAULT, "cef_run_message_loop");
    g_quit = (fn_quit_t)dlsym(RTLD_DEFAULT, "cef_quit_message_loop");
    auto fn_shutdown = (fn_shutdown_t)dlsym(RTLD_DEFAULT, "cef_shutdown");
    g_create_browser = (fn_create_browser_t)dlsym(RTLD_DEFAULT, "cef_browser_host_create_browser");
    g_str_set = (fn_str_set_t)dlsym(RTLD_DEFAULT, "cef_string_utf8_to_utf16");
    g_str_clear = (fn_str_clear_t)dlsym(RTLD_DEFAULT, "cef_string_utf16_clear");
    if (!fn_api_hash || !fn_init || !fn_run || !g_quit || !fn_shutdown || !g_create_browser || !g_str_set) {
      fprintf(stderr, "CEF_MAIN_DLSYM_FAIL\n");
      return 2;
    }

    fn_api_hash(CEF_API_VERSION, 0);

    std::string cache_dir;
    for (int i = 1; i < argc; i++) {
      if (strncmp(argv[i], "--cache-dir=", 12) == 0) cache_dir = argv[i] + 12;
      else if (strncmp(argv[i], "--mode=", 7) == 0) g_mode = argv[i] + 7;
      else if (strncmp(argv[i], "--keep=", 7) == 0) g_keep_live = atoi(argv[i] + 7);
      else if (strncmp(argv[i], "--cycles=", 9) == 0) g_cycles = atoi(argv[i] + 9);
      else if (argv[i][0] != '-') g_urls.push_back(argv[i]);
    }
    if (g_urls.empty()) g_urls.push_back("about:blank");
    g_expected_loads = (int)g_urls.size();

    cef_main_args_t main_args = {argc, argv};
    cef_settings_t settings;
    memset(&settings, 0, sizeof(settings));
    settings.size = sizeof(settings);
    settings.no_sandbox = 0;  // SANDBOX STRICTLY ENABLED (multi-process architecture intact)
    settings.log_severity = LOGSEVERITY_WARNING;
    if (!cache_dir.empty()) {
      g_str_set(cache_dir.c_str(), cache_dir.size(), &settings.root_cache_path);
    }

    if (!fn_init(&main_args, &settings, nullptr, nullptr)) {
      fprintf(stderr, "CEF_INIT_FAIL\n");
      return 3;
    }

    memset(&g_life_span, 0, sizeof(g_life_span));
    init_base(&g_life_span.base, sizeof(g_life_span));
    g_life_span.on_after_created = on_after_created;
    g_life_span.do_close = do_close;
    g_life_span.on_before_close = on_before_close;

    memset(&g_load_handler, 0, sizeof(g_load_handler));
    init_base(&g_load_handler.base, sizeof(g_load_handler));
    g_load_handler.on_loading_state_change = on_loading_state_change;
    g_load_handler.on_load_end = on_load_end;
    g_load_handler.on_load_error = on_load_error;

    memset(&g_client, 0, sizeof(g_client));
    init_base(&g_client.base, sizeof(g_client));
    g_client.get_life_span_handler = get_life_span_handler;
    g_client.get_load_handler = get_load_handler;

    NSRect frame = NSMakeRect(100, 100, 1280, 800);
    g_win = [[NSWindow alloc]
        initWithContentRect:frame
                  styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable)
                    backing:NSBackingStoreBuffered
                      defer:NO];
    [g_win setTitle:@"CEF 158.0.7 Alloy Optimization Lab"];
    [g_win makeKeyAndOrderFront:nil];

    spawn_url_batch(g_urls, true);

    signal(SIGTERM, handle_sigterm);
    signal(SIGINT, handle_sigterm);
    fn_run();

    for (auto& kv : g_browsers) kv.second->base.release(&kv.second->base);
    g_browsers.clear();
    fn_shutdown();
    if (!cache_dir.empty()) g_str_clear(&settings.root_cache_path);
    return 0;
  }
}
