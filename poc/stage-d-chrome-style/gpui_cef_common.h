#pragma once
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
