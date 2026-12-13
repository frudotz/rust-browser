#import <Cocoa/Cocoa.h>
#import <objc/runtime.h>
#import <dlfcn.h>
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

static BOOL g_handling_send_event = NO;
static IMP g_orig_send_event = NULL;

static BOOL cef_is_handling_send_event(id, SEL) { return g_handling_send_event; }
static void cef_set_handling_send_event(id, SEL, BOOL val) { g_handling_send_event = val; }
static void cef_swizzled_send_event(id self, SEL _cmd, NSEvent* event) {
  BOOL old = g_handling_send_event;
  g_handling_send_event = YES;
  ((void (*)(id, SEL, NSEvent*))g_orig_send_event)(self, _cmd, event);
  g_handling_send_event = old;
}

static void attach_cef_protocol_to_gpui_nsapp() {
  Class cls = [NSApp class];
  class_addProtocol(cls, @protocol(CefAppProtocol));
  class_addMethod(cls, @selector(isHandlingSendEvent), (IMP)cef_is_handling_send_event, "B@:");
  class_addMethod(cls, @selector(setHandlingSendEvent:), (IMP)cef_set_handling_send_event, "v@:B");
  Method m = class_getInstanceMethod(cls, @selector(sendEvent:));
  if (m && !g_orig_send_event) {
    g_orig_send_event = method_setImplementation(m, (IMP)cef_swizzled_send_event);
  }
}

static CefScopedLibraryLoader* g_loader = nullptr;
static NSTimer* g_pump_timer = nil;

static std::map<int, cef_browser_t*> g_browsers;
static std::set<int> g_loaded_ids;
static int g_expected = 0;
static int g_keep_live = 0;
static int g_pending_closes = 0;
static int g_closed_confirmed = 0;
static bool g_loaded_printed = false;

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

static void CEF_CALLBACK on_after_created(cef_life_span_handler_t*, cef_browser_t* browser) {
  if (!browser) return;
  g_browsers[browser->get_identifier(browser)] = browser;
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
      int done = g_closed_confirmed;
      g_pending_closes = 0;
      printf("GPUI_CEF_EVICT_CONFIRMED closed=%d remaining=%zu pid=%d\n", done, g_browsers.size(), (int)getpid());
      fflush(stdout);
    }
  }
}

static void trigger_evict() {
  std::vector<int> ids;
  for (auto& kv : g_browsers) ids.push_back(kv.first);
  if (g_keep_live <= 0 || (int)ids.size() <= g_keep_live) return;
  g_pending_closes = (int)ids.size() - g_keep_live;
  g_closed_confirmed = 0;
  for (size_t i = (size_t)g_keep_live; i < ids.size(); i++) {
    cef_browser_t* b = g_browsers[ids[i]];
    cef_browser_host_t* host = b->get_host(b);
    if (host) {
      NSView* v = (__bridge NSView*)host->get_window_handle(host);
      if (v && [v superview]) [v removeFromSuperview];
      host->close_browser(host, 1);
      host->base.release(&host->base);
    }
  }
}

static void CEF_CALLBACK on_load_end(cef_load_handler_t*, cef_browser_t* browser,
                                     cef_frame_t* frame, int httpStatusCode) {
  if (browser && frame && frame->is_main(frame)) {
    int bid = browser->get_identifier(browser);
    if (httpStatusCode == 200) g_loaded_ids.insert(bid);
    if (!g_loaded_printed && (int)g_loaded_ids.size() == g_expected) {
      g_loaded_printed = true;
      // Hide background browsers properly (without detaching yet)
      int first_id = g_browsers.begin()->first;
      for (auto& kv : g_browsers) {
        if (kv.first == first_id) continue;
        cef_browser_host_t* host = kv.second->get_host(kv.second);
        if (host) {
          NSView* v = (__bridge NSView*)host->get_window_handle(host);
          if (v) [v setHidden:YES];
          host->was_hidden(host, 1);
          host->base.release(&host->base);
        }
      }
      printf("GPUI_CEF_LOADED unique_ok=%zu browsers=%zu pid=%d\n",
             g_loaded_ids.size(), g_browsers.size(), (int)getpid());
      fflush(stdout);
      if (g_keep_live > 0 && g_keep_live < (int)g_browsers.size()) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)4 * NSEC_PER_SEC),
                       dispatch_get_main_queue(), ^{ trigger_evict(); });
      }
    }
  }
  if (frame) frame->base.release(&frame->base);
  if (browser) browser->base.release(&browser->base);
}

static cef_life_span_handler_t* CEF_CALLBACK get_life_span_handler(cef_client_t*) { return &g_life_span; }
static cef_load_handler_t* CEF_CALLBACK get_load_handler(cef_client_t*) { return &g_load_handler; }

extern "C" int cef_bridge_init(int argc, char** argv, const char* cache_dir, int keep_live) {
  @autoreleasepool {
    attach_cef_protocol_to_gpui_nsapp();
    g_keep_live = keep_live;

    g_loader = new CefScopedLibraryLoader();
    if (!g_loader->LoadInMain()) {
      fprintf(stderr, "GPUI_CEF_LOAD_FAIL\n");
      return 1;
    }

    cef_api_hash(CEF_API_VERSION, 0);

    cef_main_args_t main_args = {argc, argv};
    cef_settings_t settings;
    memset(&settings, 0, sizeof(settings));
    settings.size = sizeof(settings);
    settings.no_sandbox = 0;  // Keep full Chromium multi-process sandboxed helpers!
    settings.external_message_pump = 1;  // Share GPUI's native macOS NSApplication RunLoop!
    settings.log_severity = LOGSEVERITY_WARNING;
    if (cache_dir && cache_dir[0]) {
      cef_string_utf8_to_utf16(cache_dir, strlen(cache_dir), &settings.root_cache_path);
    }

    if (!cef_initialize(&main_args, &settings, nullptr, nullptr)) {
      fprintf(stderr, "GPUI_CEF_INIT_FAIL\n");
      return 3;
    }

    memset(&g_life_span, 0, sizeof(g_life_span));
    init_base(&g_life_span.base, sizeof(g_life_span));
    g_life_span.on_after_created = on_after_created;
    g_life_span.do_close = do_close;
    g_life_span.on_before_close = on_before_close;

    memset(&g_load_handler, 0, sizeof(g_load_handler));
    init_base(&g_load_handler.base, sizeof(g_load_handler));
    g_load_handler.on_load_end = on_load_end;

    memset(&g_client, 0, sizeof(g_client));
    init_base(&g_client.base, sizeof(g_client));
    g_client.get_life_span_handler = get_life_span_handler;
    g_client.get_load_handler = get_load_handler;

    if (cache_dir && cache_dir[0]) cef_string_utf16_clear(&settings.root_cache_path);
    return 0;
  }
}

extern "C" void cef_bridge_attach_to_key_window(const char** urls, int count) {
  @autoreleasepool {
    g_expected = count;
    // Pump CEF external message loop cooperatively on GPUI's main macOS RunLoop
    g_pump_timer = [NSTimer scheduledTimerWithTimeInterval:0.016
                                                   repeats:YES
                                                     block:^(NSTimer*) {
                                                       cef_do_message_loop_work();
                                                     }];

    // Wait briefly until GPUI's NSWindow is present in [NSApp windows], then attach CEF child NSViews
    // directly beneath GPUI's 76px native chrome bar!
    std::vector<std::string> url_vec;
    for (int i = 0; i < count; i++) url_vec.emplace_back(urls[i]);

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(300 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
                     NSWindow* win = [NSApp keyWindow];
                     if (!win && [[NSApp windows] count] > 0) win = [[NSApp windows] objectAtIndex:0];
                     if (!win) {
                       fprintf(stderr, "GPUI_CEF_NO_WINDOW\n");
                       return;
                     }
                     NSView* content = [win contentView];
                     cef_browser_settings_t bsettings;
                     memset(&bsettings, 0, sizeof(bsettings));
                     bsettings.size = sizeof(bsettings);

                     for (size_t i = 0; i < url_vec.size(); i++) {
                       cef_window_info_t winfo;
                       memset(&winfo, 0, sizeof(winfo));
                       winfo.size = sizeof(winfo);
                       winfo.parent_view = (__bridge void*)content;
                       winfo.bounds.x = 0;
                       winfo.bounds.y = 0;
                       winfo.bounds.width = 1280;
                       winfo.bounds.height = 724;  // Leaves top 76px for GPUI Metal tab + nav bar!
                       winfo.hidden = (i == 0) ? 0 : 1;
                       winfo.runtime_style = CEF_RUNTIME_STYLE_ALLOY;

                       cef_string_t cef_url = {};
                       cef_string_utf8_to_utf16(url_vec[i].c_str(), url_vec[i].size(), &cef_url);
                       cef_browser_host_create_browser(&winfo, &g_client, &cef_url, &bsettings, nullptr, nullptr);
                       cef_string_utf16_clear(&cef_url);
                     }
                   });
  }
}

extern "C" void cef_bridge_shutdown(void) {
  if (g_pump_timer) {
    [g_pump_timer invalidate];
    g_pump_timer = nil;
  }
  for (auto& kv : g_browsers) kv.second->base.release(&kv.second->base);
  g_browsers.clear();
  cef_shutdown();
  delete g_loader;
  g_loader = nullptr;
}
