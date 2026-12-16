// Loaded by the distribution's bootstrap.exe, including in CEF subprocesses.
#include "include/cef_app.h"
#include "include/cef_client.h"
#include "include/cef_sandbox_win.h"

#ifndef CEF_USE_BOOTSTRAP
#error Sandbox bootstrap required
#endif

namespace {
class Probe final : public CefClient,
                    public CefLifeSpanHandler,
                    public CefRequestHandler,
                    public CefLoadHandler {
 public:
  CefRefPtr<CefLifeSpanHandler> GetLifeSpanHandler() override { return this; }
  // Smoke mode keeps the strict probe; normal mode is the real browser.
  CefRefPtr<CefRequestHandler> GetRequestHandler() override {
    return smoke ? this : nullptr;
  }
  CefRefPtr<CefLoadHandler> GetLoadHandler() override {
    return smoke ? this : nullptr;
  }

  explicit Probe(bool smoke_mode) : smoke(smoke_mode) {}

  void OnAfterCreated(CefRefPtr<CefBrowser>) override { ++open_browsers; }

  bool OnBeforeBrowse(CefRefPtr<CefBrowser>, CefRefPtr<CefFrame>,
                      CefRefPtr<CefRequest> request, bool, bool) override {
    return request->GetURL() != "about:blank";
  }

  void OnLoadEnd(CefRefPtr<CefBrowser> browser, CefRefPtr<CefFrame> frame,
                 int) override {
    if (smoke && frame->IsMain()) {
      passed = frame->GetURL() == "about:blank" &&
               browser->GetHost()->GetRuntimeStyle() == CEF_RUNTIME_STYLE_CHROME;
      browser->GetHost()->CloseBrowser(true);
    }
  }

  void OnBeforeClose(CefRefPtr<CefBrowser>) override {
    if (--open_browsers <= 0) CefQuitMessageLoop();
  }

  bool smoke;
  int open_browsers = 0;
  bool passed = false;
  IMPLEMENT_REFCOUNTING(Probe);
};
}  // namespace

CEF_BOOTSTRAP_EXPORT int RunWinMain(HINSTANCE instance, LPWSTR, int,
                                    void* sandbox, cef_version_info_t*) {
  if (!sandbox) return 1;
  CefMainArgs args(instance);
  const int exit_code = CefExecuteProcess(args, nullptr, sandbox);
  if (exit_code >= 0) return exit_code;

  wchar_t profile[32768], title[128];
  const DWORD length = GetEnvironmentVariableW(L"PROBE_PROFILE", profile, 32768);
  const DWORD size = GetEnvironmentVariableW(L"PRODUCT_NAME", title, 128);
  wchar_t url[2048], flag[8];
  const bool smoke = GetEnvironmentVariableW(L"PROBE_SMOKE", flag, 8) > 0;
  const DWORD url_len = GetEnvironmentVariableW(L"PROBE_URL", url, 2048);
  const bool has_url = url_len > 0 && url_len < 2048;
  if (!length || length >= 32768 || !size || size >= 128) return 1;
  CefSettings settings;
  CefString(&settings.root_cache_path) = profile;
  settings.no_sandbox = false;
  settings.command_line_args_disabled = true;
  if (!CefInitialize(args, settings, nullptr, sandbox)) return 2;

  CefWindowInfo window;
  window.SetAsPopup(nullptr, title);
  window.runtime_style = CEF_RUNTIME_STYLE_CHROME;
  CefRefPtr<Probe> client = new Probe(smoke);
  if (CefBrowserHost::CreateBrowser(window, client,
                                    (!smoke && has_url) ? CefString(url)
                                    : smoke ? CefString("about:blank")
                                            : CefString("chrome://newtab/"),
                                    CefBrowserSettings(), nullptr, nullptr)) {
    CefRunMessageLoop();
  }
  const bool passed = client->passed;
  client = nullptr;
  CefShutdown();
  return (passed || !smoke) ? 0 : 3;
}
