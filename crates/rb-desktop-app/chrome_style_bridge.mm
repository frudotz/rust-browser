// CEF 158 Chrome Style Views share GPUI's NSApplication. All tab operations and
// event callbacks are on the main thread. Proxy auth and content filtering run on the IO thread.
#include "../../poc/stage-d-chrome-style/gpui_cef_common.h"
#include "include/capi/cef_command_handler_capi.h"
#include "include/capi/cef_download_handler_capi.h"
#include "include/capi/cef_request_handler_capi.h"
#include "include/capi/cef_resource_request_handler_capi.h"
#include "include/capi/cef_find_handler_capi.h"
#include <cstring>
#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <map>
#include <string_view>
#include <vector>
#include <cstdio>

extern "C" void rb_event(uint64_t tab, int kind, const char* text, int flags);
extern "C" int rb_filter_enabled();
extern "C" int rb_permit_frame_read();
extern "C" int rb_filter_request(const char16_t*, size_t, const char16_t*, size_t,
                                 const char16_t*, size_t, int);
extern "C" int rb_allowed(const char* url);
extern "C" void rb_download(uint64_t tab, unsigned id, const char* name, const char* url);

extern "C" int rb_shutdown();
extern "C" size_t rb_list_open_tabs(uint64_t* out, size_t capacity);

namespace {
struct Tab {
  cef_browser_view_t* view = nullptr;
  cef_window_t* window = nullptr;
  cef_browser_t* browser = nullptr;
  int zoom = 0;
  bool pending_close_for_download = false;
};
std::map<uint64_t, Tab> tabs;
std::map<int, cef_browser_t*> unassigned_browsers;
std::map<int, cef_browser_t*> closing_browsers;
uint64_t creating = 0;
cef_client_t client;
cef_display_handler_t display;
cef_life_span_handler_t life;
cef_load_handler_t load;
cef_request_handler_t request;
cef_resource_request_handler_t cancel_resource;
cef_find_handler_t finder;
cef_command_handler_t commands;
cef_download_handler_t downloads;
cef_browser_view_delegate_t views;
cef_window_delegate_t windows;
CefScopedLibraryLoader loader;
NSTimer* timer;
IMP original_terminate;
bool terminating = false;
bool stopped = false;

// GPUI queues terminate: on the main dispatch queue. Chromium needs that queue
// available during its shutdown loop. Return to AppKit before delivering quit.
void defer_terminate(id self, SEL selector, id sender) {
  if (terminating) return;
  terminating = true;
  [NSTimer scheduledTimerWithTimeInterval:0.001 repeats:NO block:^(NSTimer*) {
    // Finish CEF while GPUI is still able to service reentrant AppKit events.
    if (!rb_shutdown()) { fprintf(stderr, "CEF shutdown failed\n"); _exit(1); }
    ((void (*)(id, SEL, id))original_terminate)(self, selector, sender);
  }];
}
std::string staging, username, password;
int proxy_port;
struct ActiveDownload {
  uint64_t tab = 0;
  std::string name, path, source;
  cef_download_item_callback_t* callback = nullptr;
  bool cancel_requested = false;
  int64_t received = 0;
};
std::map<unsigned, ActiveDownload> active_downloads;
int64_t staged_bytes = 0;
constexpr int64_t kDownloadLimit = 64LL * 1024 * 1024;
constexpr int64_t kSessionStagingLimit = 256LL * 1024 * 1024;

template<class T> void release(T* obj) {
  if (obj) {
    auto* base = reinterpret_cast<cef_base_ref_counted_t*>(obj);
    base->release(base);
  }
}
std::string utf8(const cef_string_t* str) {
  if (!str || !str->str) return {};
  cef_string_utf8_t result{};
  cef_string_utf16_to_utf8(str->str, str->length, &result);
  std::string copy(result.str ? result.str : "", result.length);
  cef_string_utf8_clear(&result);
  return copy;
}
std::string take(cef_string_userfree_t str) {
  auto copy = utf8(str);
  if (str) cef_string_userfree_free(str);
  return copy;
}
// IO thread only until cef_shutdown joins it.
uint64_t padded_reads = 0, denied_reads = 0;

// Opaque initiators carry no site information. Check the CEF frame chain
// without borrowing a parent URL as the request source. Reject privileged
// schemes anywhere in the chain and require a web main frame.
bool opaque_web_frame(cef_frame_t* frame) {
  constexpr unsigned kMaxFrames = 64;
  auto* current = frame;
  for (unsigned depth = 0; current && depth < kMaxFrames; ++depth) {
    // CEF copies the entire URL before we can inspect its prefix.
    if (!rb_permit_frame_read()) {
      ++denied_reads;
      if (depth) release(current);
      return false;
    }
    auto* url = current->get_url(current);
    if (url && url->length >= 1024 * 1024) ++padded_reads;
    std::u16string_view prefix;
    if (url && url->str)
      prefix = {url->str, std::min<size_t>(url->length, 8)};
    auto starts = [prefix](std::u16string_view scheme) {
      return prefix.substr(0, scheme.size()) == scheme;
    };
    bool web = starts(u"https://") || starts(u"http://");
    bool child = web || prefix.empty() || starts(u"about:") ||
                 starts(u"data:") || starts(u"blob:");
    if (url) cef_string_userfree_free(url);
    bool main = current->is_main(current);
    auto* parent = !main && child && depth + 1 < kMaxFrames
                       ? current->get_parent(current) : nullptr;
    if (depth) release(current);  // Only the initial frame is borrowed.
    if (main) return web;
    current = parent;
  }
  return false;
}

void discard_download(std::map<unsigned, ActiveDownload>::iterator it, bool remove_file = true) {
  auto download = it->second;
  staged_bytes = std::max<int64_t>(0, staged_bytes - download.received);
  if (remove_file) std::remove(download.path.c_str());
  if (download.callback) release(download.callback);
  active_downloads.erase(it);
}
struct Text {
  cef_string_t value{};
  explicit Text(const std::string& s) { cef_string_utf8_to_utf16(s.data(), s.size(), &value); }
  ~Text() { cef_string_utf16_clear(&value); }
};
#ifdef RB_DOWNLOAD_SURVIVAL
#include "download_survival.inc"
#endif
bool has_download_waiting_for_first_update(uint64_t tab) {
  return std::any_of(active_downloads.begin(), active_downloads.end(),
      [tab](const auto& entry) {
        return entry.second.tab == tab && !entry.second.callback;
      });
}
void maybe_close_pending_tab(uint64_t tab_id) {
  auto it = tabs.find(tab_id);
  if (it == tabs.end() || !it->second.pending_close_for_download ||
      has_download_waiting_for_first_update(tab_id)) return;
  it->second.pending_close_for_download = false;
  auto* host = it->second.browser ? it->second.browser->get_host(it->second.browser) : nullptr;
  if (host) {
    host->close_browser(host, 1);
    release(host);
  }
}
void cancel_tab_downloads(uint64_t tab) {
  std::vector<unsigned> ids;
  for (const auto& [id, download] : active_downloads)
    if (download.tab == tab) ids.push_back(id);
  for (auto id : ids) {
    auto it = active_downloads.find(id);
    if (it == active_downloads.end()) continue;
    it->second.cancel_requested = true;
    if (!it->second.callback) continue;
    auto* cb = it->second.callback;
    it->second.callback = nullptr;  // Transfer our reference across reentrant cancel.
    discard_download(it);
    cb->cancel(cb);
    release(cb);
  }
}
// Chrome Style can bypass LifeSpanHandler::DoClose on native window close.
// Keep the owner alive until the first update supplies a cancellation handle.
bool defer_download_close(uint64_t id) {
#ifdef RB_DOWNLOAD_SURVIVAL
  if (probe_requested && id == probe_target) return false;
#endif
  auto it = tabs.find(id);
  if (it == tabs.end() || !has_download_waiting_for_first_update(id)) return false;
  if (!it->second.pending_close_for_download) {
    it->second.pending_close_for_download = true;
    auto* window = it->second.window;
    if (window) window->hide(window);
  }
  cancel_tab_downloads(id);
  return true;
}
bool accepts_download(uint64_t id) {
  auto it = tabs.find(id);
  return !terminating && it != tabs.end() && !it->second.pending_close_for_download;
}
void cleanup_staging() {
  if (staging.empty()) return;
  std::error_code ec;
  for (std::filesystem::directory_iterator it(staging, ec), end; !ec && it != end; it.increment(ec)) {
    std::filesystem::remove_all(it->path(), ec);
    if (ec) {
      fprintf(stderr, "Could not remove CEF download staging entry: %s\n", ec.message().c_str());
      ec.clear();
    }
  }
  if (ec) fprintf(stderr, "Could not enumerate CEF download staging: %s\n", ec.message().c_str());
}

uint64_t lookup(cef_browser_t* browser) {
  if (browser) {
    int id = browser->get_identifier(browser);
    for (auto& [key,t] : tabs)
      if (t.browser && t.browser->get_identifier(t.browser) == id) return key;
  }
  return 0;
}

// Chromium shares host zoom within the in-memory request context. Restore
// the visible tab's level on activation and after cross-site navigation.
void apply_zoom(cef_browser_t* b, int level) {
  auto* host = b->get_host(b);
  if (!host) return;
  if (host->get_zoom_level(host) != level) host->set_zoom_level(host, level);
  release(host);
}

void init_handlers() {
  init_base(&finder.base, sizeof(finder));
  finder.on_find_result = [](auto*, cef_browser_t* b, int, int count, const cef_rect_t*,
                             int ordinal, int final_update) {
    if (final_update && count >= 0) {
      char label[32];
      if (ordinal > 0 && ordinal <= count)
        snprintf(label, sizeof(label), "%d/%d", ordinal, count);
      else
        snprintf(label, sizeof(label), "%s", count ? "found" : "not found");
      rb_event(lookup(b), 7, label, 0);
    }
    release(b);
  };
  // The handler tables have static lifetime. CEF transfers one reference for
  // each ref-counted callback argument. Retain the creation refs until close.
  init_base(&life.base, sizeof(life));
  life.on_after_created = [](auto*, cef_browser_t* b) {
    auto tab = tabs.find(creating);
    if (creating && tab != tabs.end() && !tab->second.browser) {
      tab->second.browser = b;
    } else {
      int browser_id = b->get_identifier(b);
      unassigned_browsers[browser_id] = b;
      auto* host = b->get_host(b);
      if (host) { host->close_browser(host, 1); release(host); }
    }
  };
  life.do_close = [](auto*, cef_browser_t* b) {
    auto id = lookup(b);
    bool waiting_for_download = defer_download_close(id);
    release(b);
    return int(waiting_for_download);
  };
  life.on_before_close = [](auto*, cef_browser_t* b) {
    auto id = lookup(b);
    if (id) {
      auto t = tabs.at(id);
      tabs.erase(id);
#ifdef RB_DOWNLOAD_SURVIVAL
      if (probe_requested && id == probe_target) {
        printf("RB_CLOSED %llu %zu\n", id, tabs.size());
        fflush(stdout);
      } else
#endif
      {
        cancel_tab_downloads(id);
      }
      release(t.browser);
      release(t.window);
      release(t.view);
      rb_event(id, 3, "", 0);
    } else {
      auto browser_id = b->get_identifier(b);
      auto unassigned = unassigned_browsers.find(browser_id);
      if (unassigned != unassigned_browsers.end()) {
        release(unassigned->second);
        unassigned_browsers.erase(unassigned);
      } else {
        auto closing = closing_browsers.find(browser_id);
        if (closing != closing_browsers.end()) {
          release(closing->second);
          closing_browsers.erase(closing);
        }
      }
    }
    release(b);
  };
  life.on_before_popup = [](auto*, cef_browser_t* b, cef_frame_t* f, int, const cef_string_t*,
      const cef_string_t*, cef_window_open_disposition_t, int, const cef_popup_features_t*,
      cef_window_info_t*, cef_client_t**, cef_browser_settings_t*, cef_dictionary_value_t**, int*) {
    release(f); release(b); return 1;
  };
  init_base(&display.base, sizeof(display));
  display.on_address_change = [](auto*, cef_browser_t* b, cef_frame_t* f, const cef_string_t* url) {
    if (f && f->is_main(f)) {
      auto address = utf8(url);
      if (!rb_allowed(address.c_str())) {
        rb_event(lookup(b), 5, "", 0);
        Text blank("about:blank");
        f->load_url(f, &blank.value);
      } else {
        rb_event(lookup(b), 0, address.c_str(), 0);
      }
    }
    release(f); release(b);
  };
  display.on_title_change = [](auto*, cef_browser_t* b, const cef_string_t* title) {
    rb_event(lookup(b), 1, utf8(title).c_str(), 0);
    release(b);
  };
  init_base(&load.base, sizeof(load));
  load.on_loading_state_change = [](auto*, cef_browser_t* b, int busy, int back, int forward) {
    auto it = tabs.find(lookup(b));
    if (!busy && it != tabs.end() && it->second.window &&
        it->second.window->base.base.is_visible(&it->second.window->base.base))
      apply_zoom(b, it->second.zoom);
    rb_event(lookup(b), 2, "", busy | (back << 1) | (forward << 2));
    release(b);
  };
  init_base(&request.base, sizeof(request));
  if (rb_filter_enabled()) {
    // Decide while the initiator is available. Only matches receive this
    // immutable, process-lifetime handler. No request map or tab access on IO.
    init_base(&cancel_resource.base, sizeof(cancel_resource));
    cancel_resource.on_before_resource_load = [](auto*, cef_browser_t* b, cef_frame_t* f,
                                                 cef_request_t* req, cef_callback_t* cb) {
      release(cb); release(req); release(f); release(b);
      return RV_CANCEL;
    };
    request.get_resource_request_handler = [](auto*, cef_browser_t* b, cef_frame_t* f,
        cef_request_t* req, int navigation, int, const cef_string_t* origin, int*) {
      bool block = false;
      bool opaque = !origin || !origin->length ||
                    (origin->length == 4 && utf8(origin) == "null");
      if (req && (!navigation || (f && !f->is_main(f))) &&
          (!opaque || opaque_web_frame(f))) {
        auto url = req->get_url(req);
        auto method = req->get_method(req);
        block = rb_filter_request(url ? url->str : nullptr, url ? url->length : 0,
                                  opaque ? u"" : origin->str, opaque ? 0 : origin->length,
                                  method ? method->str : nullptr, method ? method->length : 0,
                                  req->get_resource_type(req));
        if (method) cef_string_userfree_free(method);
        if (url) cef_string_userfree_free(url);
      }
      release(req); release(f); release(b);
      return block ? &cancel_resource : nullptr;
    };
  }
  request.on_before_browse = [](auto*, cef_browser_t* b, cef_frame_t* f, cef_request_t* req, int, int) {
    bool block = f && f->is_main(f) && !rb_allowed(take(req->get_url(req)).c_str());
    if (block) rb_event(lookup(b), 4, "", 0);
    release(req); release(f); release(b);
    return int(block);
  };
  request.get_auth_credentials = [](auto*, cef_browser_t* b, const cef_string_t*, int proxy,
      const cef_string_t* host, int port, const cef_string_t*, const cef_string_t*, cef_auth_callback_t* cb) {
    bool trusted = proxy && proxy_port && port == proxy_port && utf8(host) == "127.0.0.1";
    if (trusted) { Text u(username), p(password); cb->cont(cb, &u.value, &p.value); }
    release(cb); release(b);
    return int(trusted);
  };
  init_base(&commands.base, sizeof(commands));
  commands.on_chrome_command = [](auto*, cef_browser_t* b, int, cef_window_open_disposition_t) {
    release(b);
    return 1;
  };
  commands.is_chrome_app_menu_item_visible = [](auto*, cef_browser_t* b, int) {
    release(b);
    return 0;
  };
  commands.is_chrome_app_menu_item_enabled = [](auto*, cef_browser_t* b, int) {
    release(b);
    return 0;
  };
  commands.is_chrome_page_action_icon_visible = [](auto*, cef_chrome_page_action_icon_type_t) {
    return 0;
  };
  commands.is_chrome_toolbar_button_visible = [](auto*, cef_chrome_toolbar_button_type_t) {
    return 0;
  };
  init_base(&downloads.base, sizeof(downloads));
  downloads.can_download = [](auto*, cef_browser_t* b, const cef_string_t* url, const cef_string_t*) {
    int allow = accepts_download(lookup(b)) && rb_allowed(utf8(url).c_str());
    release(b);
    return allow;
  };
  downloads.on_before_download = [](auto*, cef_browser_t* b, cef_download_item_t* item,
      const cef_string_t* name, cef_before_download_callback_t* cb) {
    auto download_id = item->get_id(item);
    auto owner_tab = lookup(b);
    auto source = take(item->get_url(item));
    if (accepts_download(owner_tab) && rb_allowed(source.c_str())) {
      auto path = staging + "/" + std::to_string(download_id);
      active_downloads[download_id] =
          ActiveDownload{owner_tab, utf8(name), path, source, nullptr, false, 0};
      Text target(path);
#ifdef RB_DOWNLOAD_SURVIVAL
      if (probe_owner && owner_tab == probe_owner) {
        probe_item = download_id;
        printf("RB_ITEM %llu %u\n", owner_tab, download_id);
      }
#endif
      cb->cont(cb, &target.value, 0);
#ifdef RB_DOWNLOAD_SURVIVAL
      if (probe_immediate && item->is_in_progress(item)) probe_close(download_id, 0);
#endif
    }
    release(cb); release(item); release(b);
    return 1;
  };
  downloads.on_download_updated = [](auto*, cef_browser_t* b, cef_download_item_t* item,
      cef_download_item_callback_t* cb) {
    auto id = item->get_id(item);
    auto it = active_downloads.find(id);
    if (it != active_downloads.end()) {
      auto& download = it->second;
      auto owner_tab = download.tab;
      if (download.cancel_requested) {
        discard_download(it);
        cb->cancel(cb);
        maybe_close_pending_tab(owner_tab);
      } else {
        auto received = std::max<int64_t>(0, item->get_received_bytes(item));
        auto next_total = staged_bytes - download.received + received;
        if (received > kDownloadLimit || next_total > kSessionStagingLimit) {
          discard_download(it);
          cb->cancel(cb);
          maybe_close_pending_tab(owner_tab);
        } else {
          if (!download.callback) {
            cb->base.add_ref(&cb->base);
            download.callback = cb;
          }
          staged_bytes = next_total;
          download.received = received;
#ifdef RB_DOWNLOAD_SURVIVAL
          if (probe_owner && !probe_immediate && received > 0 && item->is_in_progress(item))
            probe_close(id, received);
#endif
          if (item->is_complete(item)) {
            rb_download(download.tab, id, download.name.c_str(), download.source.c_str());
          }
          if (!item->is_in_progress(item)) {
            bool complete = item->is_complete(item);
            discard_download(it, !complete);
            maybe_close_pending_tab(owner_tab);
          }
        }
      }
    }
    release(cb); release(item); release(b);
  };
  init_base(&client.base, sizeof(client));
  client.get_find_handler = [](auto*) { return &finder; };
  client.get_command_handler = [](auto*) { return &commands; };
  client.get_display_handler = [](auto*) { return &display; };
  client.get_load_handler = [](auto*) { return &load; };
  client.get_life_span_handler = [](auto*) { return &life; };
  client.get_request_handler = [](auto*) { return &request; };
  client.get_download_handler = [](auto*) { return &downloads; };
  init_base(&views.base.base, sizeof(views));
  views.get_browser_runtime_style = [](auto*) { return CEF_RUNTIME_STYLE_CHROME; };
  views.get_chrome_toolbar_type = [](auto*, cef_browser_view_t* view) { release(view); return CEF_CTT_NONE; };
  init_base(&windows.base.base.base, sizeof(windows));
  windows.get_window_runtime_style = [](auto*) { return CEF_RUNTIME_STYLE_CHROME; };
  windows.get_initial_bounds = [](auto*, cef_window_t* w) {
    release(w); return cef_rect_t{480, 120, 900, 700};
  };
  windows.on_window_created = [](auto*, cef_window_t* w) {
    auto& tab = tabs.at(creating);
    tab.window = w;
    tab.view->base.base.add_ref(&tab.view->base.base);
    w->base.add_child_view(&w->base, &tab.view->base);
  };
  windows.can_close = [](auto*, cef_window_t* w) {
    uint64_t owner = 0;
    auto* incoming = &w->base.base;
    for (const auto& [id, tab] : tabs) {
      if (!tab.window) continue;
      auto* candidate = &tab.window->base.base;
      incoming->base.add_ref(&incoming->base);
      if (candidate->is_same(candidate, incoming)) { owner = id; break; }
    }
    bool defer = defer_download_close(owner);
    release(w);
    return defer ? 0 : 1;
  };
}
} // namespace

extern "C" int rb_start(int argc, char** argv, const char* cache, const char* temp,
                         int port, const char* user, const char* pass) {
  attach_cef_protocol_to_gpui_nsapp();
  if (!loader.LoadInMain()) return 0;
  cef_api_hash(CEF_API_VERSION, 0);
  if (cef_version_info(0) != 158) return 0;
  proxy_port = port; username = user; password = pass; staging = temp;
  cef_main_args_t args{argc, argv};
  cef_settings_t settings{};
  settings.size = sizeof(settings);
  settings.no_sandbox = 0;
  settings.external_message_pump = 1;
  settings.log_severity = LOGSEVERITY_WARNING;
  Text root(cache);
  settings.root_cache_path = root.value;
  // Keep web caches and cookies in memory, even in the Human developer shell.
  if (!cef_initialize(&args, &settings, nullptr, nullptr)) return 0;
  init_handlers();
  SEL selector = @selector(terminate:);
  Method method = class_getInstanceMethod([NSApp class], selector);
  original_terminate = method_getImplementation(method);
  class_replaceMethod([NSApp class], selector, (IMP)defer_terminate, method_getTypeEncoding(method));
  timer = [NSTimer scheduledTimerWithTimeInterval:0.016 repeats:YES block:^(NSTimer*) {
    cef_do_message_loop_work();
  }];
  return 1;
}

extern "C" int rb_pending_download(uint64_t id) {
  auto it = tabs.find(id);
  return it == tabs.end() || it->second.pending_close_for_download ||
      std::any_of(active_downloads.begin(), active_downloads.end(),
                  [id](const auto& entry) { return entry.second.tab == id; });
}

extern "C" int rb_command(uint64_t id, int op, const char* url, int level) {
  if (stopped || (terminating && op != 3)) return 0;
  if (op == 0) {
    if (tabs.count(id)) return 0;
    cef_browser_settings_t settings{};
    settings.size = sizeof(settings);
    Text address(url);
    creating = id;
    auto& t = tabs[id];
    t.view = cef_browser_view_create(&client, &address.value, &settings, nullptr, nullptr, &views);
    if (!t.view) {
      tabs.erase(id);
      creating = 0;
      return 0;
    }
    auto* created_window = cef_window_create_top_level(&windows);
    release(created_window);
    creating = 0;
    auto opened = tabs.find(id);
    if (opened == tabs.end()) return 0;
    auto failed = opened->second;
    if (!failed.window || !failed.browser ||
        failed.view->get_runtime_style(failed.view) != CEF_RUNTIME_STYLE_CHROME) {
      if (defer_download_close(id)) return 0;
      // OnBeforeClose may run synchronously. Transfer ownership before close.
      tabs.erase(id);
      auto* browser = failed.browser;
      int key = browser ? browser->get_identifier(browser) : 0;
      if (browser) closing_browsers[key] = browser;
      cancel_tab_downloads(id);
      if (failed.window) failed.window->close(failed.window);
      if (browser && closing_browsers.count(key)) {
        auto* host = browser->get_host(browser);
        if (host) { host->close_browser(host, 1); release(host); }
      }
      release(failed.window);
      release(failed.view);
      return 0;
    }
    op = 2;
  }
  if (!tabs.count(id)) return 0;
  auto& t = tabs.at(id);
  auto* b = t.browser;
  if (!b) return 0;
  switch (op) {
    case 1: {
      auto* frame = b->get_main_frame(b);
      if (!frame) return 0;
      Text address(url);
      frame->load_url(frame, &address.value);
      release(frame);
      break;
    }
    case 2:
      for (auto& [key,other] : tabs)
        if (key != id && other.window) other.window->hide(other.window);
      apply_zoom(b, t.zoom);
      t.window->show(t.window);
      break;
    case 8:
      // CanClose is the last veto point. A download can still start before
      // OnBeforeClose, where teardown is irreversible. Until CEF provides
      // an atomic discard, decline without touching the window or downloads.
      rb_event(id, 6, "", 0);
      break;
    case 3: {
      if (defer_download_close(id)) break;
      cancel_tab_downloads(id);
      auto it = tabs.find(id);
      if (it != tabs.end() && it->second.window)
        it->second.window->close(it->second.window);
      break;
    }
    case 4: b->go_back(b); break;
    case 5: b->go_forward(b); break;
    case 6: b->reload(b); break;
    case 7: b->stop_load(b); break;
    case 9: case 10: case 11: case 12: {
      if (op != 12 && (!url || !*url || strnlen(url, 257) > 256)) return 0;
      auto* host = b->get_host(b);
      if (!host) return 0;
      if (op == 12) {
        host->stop_finding(host, 1);
      } else {
        Text query(url);
        host->find(host, &query.value, op != 11, 0, op != 9);
      }
      release(host);
      break;
    }
    case 13:
      if (level < -3 || level > 5) return 0;
      t.zoom = level;
      apply_zoom(b, level);
      break;
    default: return 0;
  }
  return 1;
}

extern "C" int rb_shutdown() {
  if (stopped) return 1;
  [timer invalidate];
  timer = nil;
  terminating = true;
  std::vector<uint64_t> ids;
  for (const auto& [id, tab] : tabs) ids.push_back(id);
  // Snapshot identifiers only. A close may remove other entries synchronously.
  for (auto* group : {&unassigned_browsers, &closing_browsers}) {
    std::vector<int> detached;
    for (const auto& [id, browser] : *group) detached.push_back(id);
    for (int id : detached) {
      auto it = group->find(id);
      if (it == group->end()) continue;
      auto* host = it->second->get_host(it->second);
      if (host) { host->close_browser(host, 1); release(host); }
    }
  }
  for (auto id : ids) {
    if (defer_download_close(id)) continue;
    cancel_tab_downloads(id);
    auto it = tabs.find(id);
    if (it == tabs.end()) continue;
    auto* b = it->second.browser;
    if (!b) return 0;
    auto* host = b->get_host(b);
    if (host) { host->close_browser(host, 1); release(host); }
  }
  auto pending = [] {
    return !tabs.empty() || !unassigned_browsers.empty() ||
           !closing_browsers.empty() || !active_downloads.empty();
  };
  for (int i = 0; pending() && i < 200; ++i) {
    cef_do_message_loop_work();
    usleep(1000);
  }
  if (pending()) return 0;
  cef_shutdown();
  if (std::getenv("RB_FILTER_SMOKE"))
    fprintf(stderr, "RB_FRAME_READS %llu %llu\n", padded_reads, denied_reads);
  cleanup_staging();
  stopped = true;
  return 1;
}
extern "C" int rb_terminating() { return terminating; }
extern "C" size_t rb_list_open_tabs(uint64_t* out, size_t capacity) {
  if (!out || capacity == 0) return tabs.size();
  size_t written = 0;
  for (const auto& [id, _] : tabs) {
    if (written == capacity) break;
    out[written++] = id;
  }
  return written;
}
