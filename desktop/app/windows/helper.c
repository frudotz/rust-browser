/* Minimal Windows CEF subprocess helper loaded by CEF's bootstrap.exe.
 *
 * Chromium launches renderer and utility subprocesses with Win32k lockdown
 * (PROCESS_CREATION_MITIGATION_POLICY_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON)
 * and AppContainer/Low integrity. Loading the full the main browser DLL (which
 * statically links GPUI, DirectX, User32, and GDI32) inside a Win32k-locked
 * subprocess fails in DllMain (STATUS_DLL_INIT_FAILED) before RunWinMain runs.
 *
 * This helper imports only KERNEL32.dll and libcef.dll so sandboxed child
 * processes start cleanly with the full Chromium sandbox intact.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "include/cef_api_hash.h"
#include "include/capi/cef_app_capi.h"

__declspec(dllexport) int RunWinMain(
    HINSTANCE hInstance,
    LPWSTR lpCmdLine,
    int nCmdShow,
    void* windows_sandbox_info,
    void* version_info) {
  cef_main_args_t main_args;
  (void)lpCmdLine;
  (void)nCmdShow;
  (void)version_info;
  if (!windows_sandbox_info) {
    return 1;
  }
  cef_api_hash(CEF_API_VERSION_LAST, 0);
  main_args.instance = hInstance;
  return cef_execute_process(&main_args, NULL, windows_sandbox_info);
}
