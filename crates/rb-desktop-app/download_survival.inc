// Included inside the bridge namespace only in instrumented smoke builds.
uint64_t probe_owner = 0, probe_target = 0;
bool probe_immediate = false, probe_requested = false;
unsigned probe_item = 0;

extern "C" void rb_probe_start(uint64_t owner, uint64_t target, int port, int immediate) {
  probe_owner = owner;
  probe_target = target;
  probe_immediate = immediate;
  auto* host = tabs.at(owner).browser->get_host(tabs.at(owner).browser);
  Text url("http://127.0.0.1:" + std::to_string(port) + "/download");
  host->start_download(host, &url.value);
  release(host);
}

void probe_close(unsigned item, int64_t bytes) {
  if (probe_requested || !tabs.count(probe_target) || item != probe_item) return;
  probe_requested = true;
  auto* browser = tabs.at(probe_target).browser;
  auto* host = browser->get_host(browser);
  printf("RB_CLOSE %llu %lld\n", probe_target, bytes);
  host->close_browser(host, 1);
  release(host);
}

extern "C" void rb_probe_finish() {
  // Release stale callback bookkeeping only after the filesystem snapshot.
  auto it = active_downloads.find(probe_item);
  if (it != active_downloads.end()) discard_download(it, false);
}
