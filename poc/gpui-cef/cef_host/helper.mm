#import <dlfcn.h>
#import <stdio.h>
#import <stdlib.h>

#include "include/cef_api_hash.h"
#include "include/cef_sandbox_mac.h"
#include "include/capi/cef_app_capi.h"
#include "include/wrapper/cef_library_loader.h"

int main(int argc, char* argv[]) {
  // Fail-closed macOS sandbox initialization (required before loading CEF framework).
  CefScopedSandboxContext sandbox;
  if (!sandbox.Initialize(argc, argv)) {
    fprintf(stderr, "CEF_HELPER_SANDBOX_FAIL\n");
    return 101;
  }

  CefScopedLibraryLoader loader;
  if (!loader.LoadInHelper()) {
    fprintf(stderr, "CEF_HELPER_LOAD_FAIL\n");
    return 102;
  }

  auto fn_api_hash = (const char* (*)(int, int))dlsym(RTLD_DEFAULT, "cef_api_hash");
  auto fn_exec = (int (*)(const cef_main_args_t*, cef_app_t*, void*))dlsym(RTLD_DEFAULT, "cef_execute_process");
  if (!fn_api_hash || !fn_exec) {
    fprintf(stderr, "CEF_HELPER_DLSYM_FAIL\n");
    return 103;
  }

  fn_api_hash(CEF_API_VERSION, 0);
  cef_main_args_t main_args = {argc, argv};
  return fn_exec(&main_args, nullptr, nullptr);
}
