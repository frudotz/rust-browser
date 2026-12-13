#import <Cocoa/Cocoa.h>
#import <objc/runtime.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <unistd.h>
#import <string>

#include "include/cef_api_hash.h"
#include "include/cef_version_info.h"
#include "include/capi/cef_app_capi.h"
#include "include/capi/cef_browser_capi.h"
#include "include/capi/cef_client_capi.h"
#include "include/capi/cef_display_handler_capi.h"
#include "include/capi/cef_frame_capi.h"
#include "include/capi/cef_life_span_handler_capi.h"
#include "include/capi/cef_load_handler_capi.h"
#include "include/capi/views/cef_browser_view_capi.h"
#include "include/capi/views/cef_browser_view_delegate_capi.h"
#include "include/capi/views/cef_window_capi.h"
#include "include/capi/views/cef_window_delegate_capi.h"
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
static cef_browser_view_t* g_browser_view = nullptr;
static cef_window_t* g_cef_window = nullptr;
static cef_browser_t* g_browser = nullptr;

static cef_life_span_handler_t g_life_span;
static cef_load_handler_t g_load_handler;
static cef_display_handler_t g_display_handler;
static cef_client_t g_client;
static cef_browser_view_delegate_t g_bv_delegate;
static cef_window_delegate_t g_win_delegate;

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

static const char* style_name(cef_runtime_style_t s) {
  switch (s) {
    case CEF_RUNTIME_STYLE_DEFAULT: return "DEFAULT";
    case CEF_RUNTIME_STYLE_CHROME: return "CHROME";
    case CEF_RUNTIME_STYLE_ALLOY: return "ALLOY";
    default: return "UNKNOWN";
  }
}

static void CEF_CALLBACK on_after_created(cef_life_span_handler_t*, cef_browser_t* browser) {
  if (!browser) return;
  g_browser = browser;
  cef_browser_host_t* host = browser->get_host(browser);
  cef_runtime_style_t host_style = host ? host->get_runtime_style(host) : CEF_RUNTIME_STYLE_DEFAULT;
  if (host) host->base.release(&host->base);
  printf("STAGE_D_BROWSER_CREATED id=%d host_runtime_style=%d(%s) pid=%d\n",
         browser->get_identifier(browser), (int)host_style, style_name(host_style), (int)getpid());
  fflush(stdout);
}

static int CEF_CALLBACK do_close(cef_life_span_handler_t*, cef_browser_t* browser) {
  if (browser) browser->base.release(&browser->base);
  return 0;
}

static void CEF_CALLBACK on_before_close(cef_life_span_handler_t*, cef_browser_t* browser) {
  if (browser) browser->base.release(&browser->base);
  if (g_browser) {
    g_browser->base.release(&g_browser->base);
    g_browser = nullptr;
  }
}

static void CEF_CALLBACK on_load_end(cef_load_handler_t*, cef_browser_t* browser,
                                     cef_frame_t* frame, int httpStatusCode) {
  if (browser && frame && frame->is_main(frame)) {
    cef_string_userfree_t u = frame->get_url(frame);
    std::string url_s;
    if (u && u->str) {
      cef_string_utf8_t u8 = {};
      cef_string_utf16_to_utf8(u->str, u->length, &u8);
      if (u8.str) url_s.assign(u8.str, u8.length);
      cef_string_utf8_clear(&u8);
    }
    if (u) cef_string_userfree_free(u);
    printf("STAGE_D_LOAD_END status=%d url=%s pid=%d\n", httpStatusCode, url_s.c_str(), (int)getpid());
    fflush(stdout);
  }
  if (frame) frame->base.release(&frame->base);
  if (browser) browser->base.release(&browser->base);
}

static int CEF_CALLBACK on_console_message(cef_display_handler_t*, cef_browser_t* browser,
                                           cef_log_severity_t, const cef_string_t* message,
                                           const cef_string_t*, int) {
  if (message && message->str) {
    cef_string_utf8_t u8 = {};
    cef_string_utf16_to_utf8(message->str, message->length, &u8);
    if (u8.str) {
      printf("STAGE_D_CONSOLE %.*s\n", (int)u8.length, u8.str);
      fflush(stdout);
    }
    cef_string_utf8_clear(&u8);
  }
  if (browser) browser->base.release(&browser->base);
  return 0;
}

static cef_life_span_handler_t* CEF_CALLBACK get_life_span_handler(cef_client_t*) { return &g_life_span; }
static cef_load_handler_t* CEF_CALLBACK get_load_handler(cef_client_t*) { return &g_load_handler; }
static cef_display_handler_t* CEF_CALLBACK get_display_handler(cef_client_t*) { return &g_display_handler; }

static cef_runtime_style_t CEF_CALLBACK bv_get_runtime_style(cef_browser_view_delegate_t*) {
  return CEF_RUNTIME_STYLE_CHROME;
}

static cef_chrome_toolbar_type_t CEF_CALLBACK bv_get_chrome_toolbar_type(cef_browser_view_delegate_t*,
                                                                         cef_browser_view_t* bv) {
  if (bv) bv->base.base.release(&bv->base.base);
  return CEF_CTT_NORMAL;
}

static cef_runtime_style_t CEF_CALLBACK win_get_runtime_style(cef_window_delegate_t*) {
  return CEF_RUNTIME_STYLE_CHROME;
}

static cef_rect_t CEF_CALLBACK win_get_initial_bounds(cef_window_delegate_t*, cef_window_t* win) {
  if (win) win->base.base.base.release(&win->base.base.base);
  cef_rect_t r = {420, 120, 960, 700};
  return r;
}

static void CEF_CALLBACK win_on_window_created(cef_window_delegate_t*, cef_window_t* win) {
  if (!win) return;
  g_cef_window = win;
  if (g_browser_view) {
    g_browser_view->base.base.add_ref(&g_browser_view->base.base);
    win->base.add_child_view(&win->base, &g_browser_view->base);
  }
  win->show(win);

  cef_runtime_style_t win_style = win->get_runtime_style(win);
  cef_runtime_style_t bv_style = g_browser_view ? g_browser_view->get_runtime_style(g_browser_view) : CEF_RUNTIME_STYLE_DEFAULT;
  cef_view_t* toolbar = g_browser_view ? g_browser_view->get_chrome_toolbar(g_browser_view) : nullptr;
  int has_toolbar = toolbar ? 1 : 0;
  if (toolbar) toolbar->base.release(&toolbar->base);

  void* nswin = win->get_window_handle(win);
  printf("STAGE_D_WINDOW_CREATED win_style=%d(%s) bv_style=%d(%s) chrome_toolbar=%d has_nswindow=%d nsapp_total_windows=%lu pid=%d\n",
         (int)win_style, style_name(win_style),
         (int)bv_style, style_name(bv_style),
         has_toolbar, nswin ? 1 : 0,
         (unsigned long)[[NSApp windows] count], (int)getpid());
  fflush(stdout);
}

static void CEF_CALLBACK win_on_window_destroyed(cef_window_delegate_t*, cef_window_t* win) {
  if (win) win->base.base.base.release(&win->base.base.base);
  if (g_browser_view) {
    g_browser_view->base.base.release(&g_browser_view->base.base);
    g_browser_view = nullptr;
  }
  if (g_cef_window) {
    g_cef_window->base.base.base.release(&g_cef_window->base.base.base);
    g_cef_window = nullptr;
  }
}

static int CEF_CALLBACK win_can_close(cef_window_delegate_t*, cef_window_t* win) {
  if (win) win->base.base.base.release(&win->base.base.base);
  return 1;
}

extern "C" int stage_d_cef_init(int argc, char** argv, const char* cache_dir) {
  @autoreleasepool {
    attach_cef_protocol_to_gpui_nsapp();

    g_loader = new CefScopedLibraryLoader();
    if (!g_loader->LoadInMain()) {
      fprintf(stderr, "STAGE_D_LOAD_FAIL\n");
      return 1;
    }

    cef_api_hash(CEF_API_VERSION, 0);
    printf("STAGE_D_CEF_VERSION cef=%d.%d.%d chrome=%d.%d.%d.%d\n",
           cef_version_info(0), cef_version_info(1), cef_version_info(2),
           cef_version_info(4), cef_version_info(5), cef_version_info(6), cef_version_info(7));
    fflush(stdout);

    cef_main_args_t main_args = {argc, argv};
    cef_settings_t settings;
    memset(&settings, 0, sizeof(settings));
    settings.size = sizeof(settings);
    settings.no_sandbox = 0;  // Mandatory 100% Seatbelt sandbox!
    settings.external_message_pump = 1;  // Share GPUI's native NSApplication RunLoop!
    settings.log_severity = LOGSEVERITY_WARNING;
    if (cache_dir && cache_dir[0]) {
      cef_string_utf8_to_utf16(cache_dir, strlen(cache_dir), &settings.root_cache_path);
    }

    if (!cef_initialize(&main_args, &settings, nullptr, nullptr)) {
      fprintf(stderr, "STAGE_D_INIT_FAIL\n");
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

    memset(&g_display_handler, 0, sizeof(g_display_handler));
    init_base(&g_display_handler.base, sizeof(g_display_handler));
    g_display_handler.on_console_message = on_console_message;

    memset(&g_client, 0, sizeof(g_client));
    init_base(&g_client.base, sizeof(g_client));
    g_client.get_life_span_handler = get_life_span_handler;
    g_client.get_load_handler = get_load_handler;
    g_client.get_display_handler = get_display_handler;

    memset(&g_bv_delegate, 0, sizeof(g_bv_delegate));
    init_base(&g_bv_delegate.base.base, sizeof(g_bv_delegate));
    g_bv_delegate.get_browser_runtime_style = bv_get_runtime_style;
    g_bv_delegate.get_chrome_toolbar_type = bv_get_chrome_toolbar_type;

    memset(&g_win_delegate, 0, sizeof(g_win_delegate));
    init_base(&g_win_delegate.base.base.base, sizeof(g_win_delegate));
    g_win_delegate.get_window_runtime_style = win_get_runtime_style;
    g_win_delegate.get_initial_bounds = win_get_initial_bounds;
    g_win_delegate.on_window_created = win_on_window_created;
    g_win_delegate.on_window_destroyed = win_on_window_destroyed;
    g_win_delegate.can_close = win_can_close;

    if (cache_dir && cache_dir[0]) cef_string_utf16_clear(&settings.root_cache_path);
    return 0;
  }
}

extern "C" void stage_d_open_browser(const char* url, int use_chrome_style_views) {
  @autoreleasepool {
    g_pump_timer = [NSTimer scheduledTimerWithTimeInterval:0.016
                                                   repeats:YES
                                                     block:^(NSTimer*) {
                                                       cef_do_message_loop_work();
                                                     }];
    std::string url_str(url ? url : "about:blank");

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(250 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
                     cef_browser_settings_t bsettings;
                     memset(&bsettings, 0, sizeof(bsettings));
                     bsettings.size = sizeof(bsettings);

                     cef_string_t cef_url = {};
                     cef_string_utf8_to_utf16(url_str.c_str(), url_str.size(), &cef_url);

                     if (use_chrome_style_views) {
                       // Mode 1: Real CEF 158 Chrome Style via Views (CefBrowserView + CefWindow + CEF_CTT_NORMAL)
                       g_browser_view = cef_browser_view_create(&g_client, &cef_url, &bsettings,
                                                                nullptr, nullptr, &g_bv_delegate);
                       cef_window_t* created_win = cef_window_create_top_level(&g_win_delegate);
                       if (created_win) {
                         created_win->base.base.base.release(&created_win->base.base.base);
                       }
                     } else {
                       // Mode 2: Parent-View embedding into GPUI NSWindow requesting CHROME style
                       // (experimentally proves CEF 158 forces ALLOY when parent_view != NULL!)
                       NSWindow* win = [NSApp keyWindow];
                       if (!win && [[NSApp windows] count] > 0) win = [[NSApp windows] objectAtIndex:0];
                       NSView* content = win ? [win contentView] : nil;

                       cef_window_info_t winfo;
                       memset(&winfo, 0, sizeof(winfo));
                       winfo.size = sizeof(winfo);
                       winfo.parent_view = (__bridge void*)content;
                       winfo.bounds.x = 0;
                       winfo.bounds.y = 0;
                       winfo.bounds.width = 800;
                       winfo.bounds.height = 500;
                       winfo.runtime_style = CEF_RUNTIME_STYLE_CHROME;  // Explicitly requested!
                       cef_browser_host_create_browser(&winfo, &g_client, &cef_url, &bsettings, nullptr, nullptr);
                     }
                     cef_string_utf16_clear(&cef_url);
                   });
  }
}

extern "C" void stage_d_cef_shutdown() {
  if (g_pump_timer) {
    [g_pump_timer invalidate];
    g_pump_timer = nil;
  }
  cef_shutdown();
  if (g_loader) {
    delete g_loader;
    g_loader = nullptr;
  }
}
