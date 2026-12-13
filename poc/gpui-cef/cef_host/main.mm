#import <Cocoa/Cocoa.h>
#import <dlfcn.h>
#import <signal.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <vector>
#import <string>

#include "include/cef_api_hash.h"
#include "include/capi/cef_app_capi.h"
#include "include/capi/cef_browser_capi.h"
#include "include/capi/cef_client_capi.h"
#include "include/capi/cef_life_span_handler_capi.h"
#include "include/capi/cef_load_handler_capi.h"
#include "include/wrapper/cef_library_loader.h"

// Conform NSApplication to CefAppProtocol so CEF's macOS checks pass cleanly.
@protocol CefAppProtocol
- (BOOL)isHandlingSendEvent;
- (void)setHandlingSendEvent:(BOOL)handlingSendEvent;
@end

@interface CefBenchApplication : NSApplication <CefAppProtocol> {
 @private
  BOOL handlingSendEvent_;
}
@end

@implementation CefBenchApplication
- (BOOL)isHandlingSendEvent {
  return handlingSendEvent_;
}
- (void)setHandlingSendEvent:(BOOL)handlingSendEvent {
  handlingSendEvent_ = handlingSendEvent;
}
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
static fn_str_set_t g_str_set = nullptr;
static fn_str_clear_t g_str_clear = nullptr;
static std::vector<cef_browser_t*> g_browsers;
static int g_loaded_count = 0;
static int g_target_count = 0;
static int g_evict_after_sec = 0;
static bool g_evicted = false;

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

static void CEF_CALLBACK on_after_created(cef_life_span_handler_t*, cef_browser_t* browser) {
  if (browser) {
    browser->base.add_ref(&browser->base);
    g_browsers.push_back(browser);
  }
}

static void CEF_CALLBACK on_before_close(cef_life_span_handler_t*, cef_browser_t* browser) {
  for (auto it = g_browsers.begin(); it != g_browsers.end(); ++it) {
    if ((*it)->is_same(*it, browser)) {
      (*it)->base.release(&(*it)->base);
      g_browsers.erase(it);
      break;
    }
  }
}

static void CEF_CALLBACK on_loading_state_change(cef_load_handler_t*, cef_browser_t* browser,
                                                 int isLoading, int, int) {
  if (!isLoading) {
    g_loaded_count++;
    // Hide background tabs AFTER initial load completes so Chromium releases hidden compositor tiles
    if (browser && !g_browsers.empty() && !browser->is_same(browser, g_browsers[0])) {
      cef_browser_host_t* host = browser->get_host(browser);
      if (host) {
        NSView* v = (__bridge NSView*)host->get_window_handle(host);
        if (v) [v setHidden:YES];
        host->base.release(&host->base);
      }
    }
    if (g_loaded_count == g_target_count) {
      printf("CEF_ALL_LOADED count=%d pid=%d\n", g_loaded_count, (int)getpid());
      fflush(stdout);
      if (g_evict_after_sec > 0 && !g_evicted) {
        g_evicted = true;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)g_evict_after_sec * NSEC_PER_SEC),
                       dispatch_get_main_queue(), ^{
                         int closed = 0;
                         std::vector<cef_browser_t*> to_close;
                         for (size_t i = 1; i < g_browsers.size(); i++) to_close.push_back(g_browsers[i]);
                         for (auto* b : to_close) {
                           cef_browser_host_t* host = b->get_host(b);
                           if (host) {
                             NSView* v = (__bridge NSView*)host->get_window_handle(host);
                             host->try_close_browser(host);
                             host->close_browser(host, 1);
                             if (v) [v removeFromSuperview];
                             host->base.release(&host->base);
                             closed++;
                           }
                         }
                         printf("CEF_EVICTED closed=%d\n", closed);
                         fflush(stdout);
                       });
      }
    }
  }
}

static cef_life_span_handler_t g_life_span;
static cef_load_handler_t g_load_handler;
static cef_client_t g_client;

static cef_life_span_handler_t* CEF_CALLBACK get_life_span_handler(cef_client_t*) {
  return &g_life_span;
}
static cef_load_handler_t* CEF_CALLBACK get_load_handler(cef_client_t*) {
  return &g_load_handler;
}

static void handle_sigterm(int) {
  dispatch_async(dispatch_get_main_queue(), ^{
    if (g_quit) g_quit();
  });
}

int main(int argc, char* argv[]) {
  @autoreleasepool {
    [CefBenchApplication sharedApplication];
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
    auto fn_create_browser = (fn_create_browser_t)dlsym(RTLD_DEFAULT, "cef_browser_host_create_browser");
    g_str_set = (fn_str_set_t)dlsym(RTLD_DEFAULT, "cef_string_utf8_to_utf16");
    g_str_clear = (fn_str_clear_t)dlsym(RTLD_DEFAULT, "cef_string_utf16_clear");

    if (!fn_api_hash || !fn_init || !fn_run || !g_quit || !fn_shutdown || !fn_create_browser || !g_str_set) {
      fprintf(stderr, "CEF_MAIN_DLSYM_FAIL\n");
      return 2;
    }

    fn_api_hash(CEF_API_VERSION, 0);

    // Parse args: --cache-dir=<path> --evict-after=<sec> url1 url2 ...
    std::string cache_dir;
    std::vector<std::string> urls;
    for (int i = 1; i < argc; i++) {
      if (strncmp(argv[i], "--cache-dir=", 12) == 0) {
        cache_dir = argv[i] + 12;
      } else if (strncmp(argv[i], "--evict-after=", 14) == 0) {
        g_evict_after_sec = atoi(argv[i] + 14);
      } else if (argv[i][0] != '-') {
        urls.push_back(argv[i]);
      }
    }
    if (urls.empty()) urls.push_back("about:blank");
    g_target_count = (int)urls.size();

    cef_main_args_t main_args = {argc, argv};
    cef_settings_t settings;
    memset(&settings, 0, sizeof(settings));
    settings.size = sizeof(settings);
    settings.no_sandbox = 0;  // SANDBOX STRICTLY ENABLED!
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
    g_life_span.on_before_close = on_before_close;

    memset(&g_load_handler, 0, sizeof(g_load_handler));
    init_base(&g_load_handler.base, sizeof(g_load_handler));
    g_load_handler.on_loading_state_change = on_loading_state_change;

    memset(&g_client, 0, sizeof(g_client));
    init_base(&g_client.base, sizeof(g_client));
    g_client.get_life_span_handler = get_life_span_handler;
    g_client.get_load_handler = get_load_handler;

    NSRect frame = NSMakeRect(100, 100, 1280, 800);
    NSWindow* win = [[NSWindow alloc]
        initWithContentRect:frame
                  styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                             NSWindowStyleMaskResizable)
                    backing:NSBackingStoreBuffered
                      defer:NO];
    [win setTitle:@"CEF 158.0.7 Alloy Sandboxed Benchmark"];
    [win makeKeyAndOrderFront:nil];

    cef_browser_settings_t bsettings;
    memset(&bsettings, 0, sizeof(bsettings));
    bsettings.size = sizeof(bsettings);

    for (size_t i = 0; i < urls.size(); i++) {
      cef_window_info_t winfo;
      memset(&winfo, 0, sizeof(winfo));
      winfo.size = sizeof(winfo);
      winfo.parent_view = (__bridge void*)[win contentView];
      winfo.bounds.x = 0;
      winfo.bounds.y = 0;
      winfo.bounds.width = 1280;
      winfo.bounds.height = 800;
      winfo.hidden = (i == 0) ? 0 : 1;  // tab 0 visible, tabs 1..N-1 hidden
      winfo.runtime_style = CEF_RUNTIME_STYLE_ALLOY;

      cef_string_t cef_url = {};
      g_str_set(urls[i].c_str(), urls[i].size(), &cef_url);
      fn_create_browser(&winfo, &g_client, &cef_url, &bsettings, nullptr, nullptr);
      g_str_clear(&cef_url);
    }

    signal(SIGTERM, handle_sigterm);
    signal(SIGINT, handle_sigterm);
    fn_run();

    for (auto* b : g_browsers) b->base.release(&b->base);
    g_browsers.clear();
    fn_shutdown();
    if (!cache_dir.empty()) g_str_clear(&settings.root_cache_path);
    return 0;
  }
}
