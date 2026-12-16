;(() => {
  // Orbit has no word from Chromium about sound: CEF's audio handler takes the
  // sound away from the speakers to hand it over. So each frame reports for
  // itself. Media events do not bubble, but they do pass through the window on
  // their way down, whichever element they are for. The window rather than the
  // document, because a frame's first document can be swapped under it.
  const report = console.debug.bind(console);
  const setTimer = setTimeout.bind(window);
  const clearTimer = clearTimeout.bind(window);
  const frame = Math.random().toString(36).slice(2, 12);
  // An element taken out of the page stops without a word to anyone, so what
  // is playing is looked at again now and then for as long as anything is.
  const RECHECK_MS = 3000;
  const EVENTS = ['play', 'pause', 'ended', 'volumechange', 'emptied'];
  let said = '';
  let timer = 0;
  // `new Audio(url).play()` never joins the document, and its events never
  // pass through the window: such elements are found by their play() instead.
  const loose = new Set();
  const changed = () => check();
  const watch = media => {
    loose.add(media);
    for (const name of EVENTS) media.addEventListener(name, changed);
  };

  const check = gone => {
    let playing = false;
    let audible = false;
    if (gone !== true) {
      for (const media of [...document.querySelectorAll('video, audio'), ...loose]) {
        if (media.paused || media.ended) {
          loose.delete(media);
          continue;
        }
        playing = true;
        audible = audible || (!media.muted && media.volume > 0);
      }
    }
    const state = JSON.stringify({ frame, playing, audible });
    if (state !== said) {
      said = state;
      report('gpui-cef:message:orbit-audio:' + state);
    }
    clearTimer(timer);
    if (playing) timer = setTimer(check, RECHECK_MS);
  };

  for (const name of EVENTS) addEventListener(name, changed, true);
  const media = window.HTMLMediaElement?.prototype;
  const play = media?.play;
  if (play) {
    media.play = function () {
      watch(this);
      return Reflect.apply(play, this, arguments);
    };
  }
  addEventListener('pagehide', () => check(true), true);
  // A window a tab moves to has not heard what was already said. Anything in
  // the page can fire this, but it could post the report itself anyway.
  addEventListener('orbit-audio-again', () => {
    said = '';
    check();
  }, true);
})();
