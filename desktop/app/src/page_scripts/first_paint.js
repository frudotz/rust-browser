;(() => {
  // Says when the page has first painted something, to the app. A new tab's
  // page is kept out of sight until then: before it, a browser shows blank
  // white, which flashes in a dark window ahead of a dark site. Only the
  // page itself, not the frames in it, and once.
  if (window !== window.top) return;
  try {
    const debug = console.debug.bind(console);
    let said = false;
    const watcher = new PerformanceObserver(list => {
      if (said || !list.getEntries().length) return;
      said = true;
      watcher.disconnect();
      debug('gpui-cef:message:first-paint');
    });
    watcher.observe({ type: 'paint', buffered: true });
  } catch {}
})();
