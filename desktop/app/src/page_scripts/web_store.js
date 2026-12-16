;(() => {
  // The Chrome Web Store installs through `chrome.webstorePrivate`, Chromium's
  // own installer, which puts the extension in the profile behind Orbit's back:
  // without the bridge, with nothing in the sidebar to press. In the main
  // profile Chromium leaves that out of the page, and in a space's own
  // profile it puts it in. Taking it out here makes the store's button greyed
  // out everywhere alike, and the button below stands in for it.
  const store = ['https://chromewebstore.google.com', 'https://chrome.google.com'];
  if (!store.includes(location.origin)) return;
  // This runs before Chromium has put its APIs in. It adds them to the
  // `chrome` there is, if there is one, and cannot replace what is fixed.
  if (!window.chrome) window.chrome = {};
  for (const name of ['webstorePrivate', 'management']) {
    try {
      Object.defineProperty(window.chrome, name, {
        value: undefined,
        configurable: false,
        writable: false,
      });
    } catch (error) {
      // Already fixed in place: nothing to do about it from in here.
    }
  }

  // Replies from the app only reach the main frame, and the button is there.
  if (window !== window.top) return;

  // An extension's page puts a button of the app's own over the store's
  // greyed one. Pressing it asks the app for the extension the page's address
  // names, which it fetches and checks, and asks the user about over the page.
  // What the button shows is the app's word, sent back for each extension,
  // black or white by the store's page, lit in the color of the tab's space.
  try {
    const PREFIX = 'gpui-cef:message:orbit-store:';
    const debug = console.debug.bind(console);
    const stringify = JSON.stringify;
    const send = message => debug(PREFIX + stringify({ __proto__: null, ...message, token }));

    const CLICKABLE = new Set(['available', 'failed']);
    const HEX = /^#[0-9a-f]{6}$/;
    const SVG = 'http://www.w3.org/2000/svg';
    const CALM = matchMedia('(prefers-reduced-motion: reduce)');

    let token = null;
    // The extension the page shows, the one the app was told has a button,
    // the one it last spoke of, and what it said.
    let current = null;
    let announced = null;
    let told = null;
    let state = 'available';
    // The store's button, hidden, and the one in its place.
    let theirs = null;
    let host = null;
    let ours = null;
    let icon = null;
    let label = null;
    // The button's colors, as CSS custom properties, once the app has sent the
    // space's.
    let paint = null;

    /* look:start */
    // How the button looks and moves. This block stands alone but for `ours`,
    // `icon`, `label`, `SVG` and `CALM`, so it can be tried out of the page.
    const LABELS = {
      available: 'Add extension',
      adding: 'Adding',
      confirm: 'Confirm',
      added: 'Added',
      failed: 'Try again',
    };
    const STYLE = `
      :host { all: initial; display: inline-flex; vertical-align: middle; }
      /* --tone fills the button and --on-tone is its label: black and white,
         one way round or the other by the page. --glow is the space's color
         as r, g, b, from the app, and --glint the same for small lights on
         the button. These are only what shows before they arrive. */
      button {
        --tone: #111111;
        --on-tone: #ffffff;
        --glow: 120, 150, 255;
        --glint: #8aa2ff;
        --ease: cubic-bezier(.2, .8, .2, 1);
        position: relative;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        gap: 8px;
        height: var(--height, 40px);
        min-width: var(--width, 0);
        box-sizing: border-box;
        padding: 0 20px 0 16px;
        border: 0;
        border-radius: 999px;
        font: 600 14px/1 -apple-system, BlinkMacSystemFont, 'SF Pro Text', system-ui, sans-serif;
        letter-spacing: 0.01em;
        white-space: nowrap;
        color: var(--on-tone);
        background: var(--fill, var(--tone));
        box-shadow: 0 1px 2px rgba(0, 0, 0, 0.14), 0 3px 10px rgba(var(--glow), 0.16),
          inset 0 1px 0 rgba(255, 255, 255, 0.1);
        cursor: pointer;
        -webkit-tap-highlight-color: transparent;
        transition: opacity 160ms var(--ease), box-shadow 260ms var(--ease),
          background 320ms var(--ease), color 320ms var(--ease);
      }
      button:focus-visible { outline: 2px solid var(--tone); outline-offset: 3px; }
      button:disabled { cursor: default; }
      .icon { width: 18px; height: 18px; flex-shrink: 0; overflow: visible; }

      /* To press: a little lighter under the pointer and darker when down,
         as the browser's own buttons are. Nothing moves. */
      button:enabled:hover { opacity: 0.9; }
      button:enabled:active { opacity: 0.78; transition-duration: 80ms; }

      /* Adding: a fine arc in the space's color turns where the icon was.
         Nothing else moves. */
      .track { opacity: 0.22; }
      .arc { stroke: var(--glint); stroke-dasharray: 16 34.3; transform-origin: 12px 12px;
        animation: turn 900ms linear infinite, reach 1800ms ease-in-out infinite; }
      [data-state='adding'] { box-shadow: 0 1px 2px rgba(0, 0, 0, 0.14),
        0 4px 14px rgba(var(--glow), 0.24), inset 0 1px 0 rgba(255, 255, 255, 0.1); }

      /* Waiting on the prompt over the page: still, but for the glow, which
         breathes slowly so the eye goes to the prompt and comes back here. */
      [data-state='confirm'] { animation: breathe 2600ms ease-in-out infinite; }
      [data-state='confirm'] .icon { color: var(--glint); }

      /* Added: the button turns to a pale wash of the space's color, a ring
         of light fades from it, the tick draws itself, and two sparks go off. */
      [data-state='added'] { --fill: rgba(var(--glow), 0.12); color: var(--tone);
        box-shadow: inset 0 0 0 1px rgba(var(--glow), 0.4); }
      [data-state='added'].fresh { animation: settle 600ms var(--ease); }
      .tick { stroke-dasharray: 24; stroke-dashoffset: 0; }
      .fresh .tick { animation: draw 420ms 160ms var(--ease) backwards; }
      .spark { position: absolute; width: 10px; height: 10px; opacity: 0; pointer-events: none;
        background: rgb(var(--glow));
        clip-path: polygon(50% 0, 62% 38%, 100% 50%, 62% 62%, 50% 100%, 38% 62%, 0 50%, 38% 38%); }
      .spark.one { top: -7px; right: 14px; }
      .spark.two { top: 3px; right: -6px; width: 7px; height: 7px; }
      .fresh .spark.one { animation: spark 700ms 220ms var(--ease) backwards; }
      .fresh .spark.two { animation: spark 700ms 340ms var(--ease) backwards; }

      /* Failed: one small shake of the head. */
      [data-state='failed'] { animation: no 420ms var(--ease); }

      @keyframes turn { to { rotate: 360deg; } }
      @keyframes reach { 50% { stroke-dasharray: 30 20.3; } }
      @keyframes breathe {
        0%, 100% { box-shadow: 0 1px 2px rgba(0, 0, 0, 0.14),
          0 3px 10px rgba(var(--glow), 0.16), inset 0 1px 0 rgba(255, 255, 255, 0.1); }
        50% { box-shadow: 0 1px 2px rgba(0, 0, 0, 0.14),
          0 5px 16px rgba(var(--glow), 0.34), inset 0 1px 0 rgba(255, 255, 255, 0.1); } }
      @keyframes settle {
        0% { box-shadow: 0 0 0 0 rgba(var(--glow), 0.28),
          inset 0 0 0 1px rgba(var(--glow), 0.4); }
        100% { box-shadow: 0 0 0 8px rgba(var(--glow), 0),
          inset 0 0 0 1px rgba(var(--glow), 0.4); } }
      @keyframes draw { from { stroke-dashoffset: 24; } }
      @keyframes spark {
        0% { opacity: 0; transform: scale(0) rotate(-30deg); }
        40% { opacity: 1; transform: scale(1.1) rotate(0deg); }
        100% { opacity: 0; transform: scale(0.4) rotate(30deg) translateY(-4px); } }
      @keyframes no { 20% { translate: -4px 0; } 45% { translate: 3px 0; }
        70% { translate: -2px 0; } }
      @media (prefers-reduced-motion: reduce) {
        *, *::before, *::after, button { animation: none !important; transition: none !important; }
      }
    `;
    // A jigsaw piece, for something that fits into the browser.
    const PIECE =
      'M19.4 13a1.8 1.8 0 1 0 0-3.6H18V7a1 1 0 0 0-1-1h-2.4V4.6a1.8 1.8 0 1 0-3.6 0V6H8.6' +
      'a1 1 0 0 0-1 1v2.4H6.2a1.8 1.8 0 1 0 0 3.6h1.4V17a1 1 0 0 0 1 1H11v-1.4a1.8 1.8 0 1 1 3.6 0' +
      'V18H17a1 1 0 0 0 1-1v-4z';
    // What each icon is drawn from: a tag, and its attributes.
    const ICONS = {
      available: [['path', { d: PIECE }]],
      adding: [
        ['circle', { cx: 12, cy: 12, r: 8, class: 'track' }],
        ['circle', { cx: 12, cy: 12, r: 8, class: 'arc' }],
      ],
      confirm: [['path', { d: PIECE }]],
      added: [['path', { d: 'M5 12.5l4.5 4.5L19 7.5', class: 'tick' }]],
      failed: [['path', { d: 'M4 12a8 8 0 1 0 2.4-5.7M4 4v4h4' }]],
    };
    // Puts the button in `next`'s clothes: `fresh` when it has just got there
    // in front of the user, which is when arriving is worth a flourish.
    const dress = (next, fresh) => {
      // A new word and icon rise into place, so the change is not a jump.
      if (ours.dataset.state && ours.dataset.state !== next && !CALM.matches) {
        for (const piece of [icon, label]) {
          piece.animate(
            [{ opacity: 0, transform: 'translateY(4px)' }, { opacity: 1, transform: 'none' }],
            { duration: 260, easing: 'cubic-bezier(.2, .8, .2, 1)' },
          );
        }
      }
      ours.dataset.state = next;
      ours.classList.toggle('fresh', fresh);
      icon.replaceChildren(
        ...ICONS[next].map(([tag, attributes]) => {
          const part = document.createElementNS(SVG, tag);
          for (const [name, value] of Object.entries(attributes)) part.setAttribute(name, value);
          return part;
        }),
      );
      label.textContent = LABELS[next];
      for (const old of ours.querySelectorAll('.spark')) old.remove();
      if (next === 'added' && fresh) {
        for (const which of ['one', 'two']) {
          const spark = document.createElement('span');
          spark.className = 'spark ' + which;
          ours.append(spark);
        }
      }
    };
    /* look:end */

    // `/detail/<slug>/<id>` or `/webstore/detail/<id>`.
    const idOf = path => {
      const parts = path.split('/');
      if (!parts.includes('detail')) return null;
      const last = parts.filter(Boolean).pop() || '';
      return /^[a-p]{32}$/.test(last) ? last : null;
    };

    // The section the extension's title is in. Coming from another of the
    // store's pages, that page is still in the document, hidden, with a
    // title of its own before this one: so the title that shows, and is in
    // a section at all.
    const titleSection = () => {
      for (const title of document.querySelectorAll('h1')) {
        const section = title.closest('section');
        if (section && title.getClientRects().length > 0) return section;
      }
      return null;
    };

    // The store's install button: next to the title, among the buttons with
    // words on them and no label of their own. In English it names Chrome;
    // in other languages it may only say "Add" ("Lägg till"), so failing
    // that it is the one greyed out, and failing that the last, after Share.
    const findTheirs = () => {
      const scope = titleSection();
      if (!scope) return null;
      const worded = [...scope.getElementsByTagName('button')].filter(button => {
        if (button === ours || button.hasAttribute('aria-label')) return false;
        const text = button.textContent.trim();
        return text.length > 0 && text.length <= 40;
      });
      return (
        worded.find(button => /chrome/i.test(button.textContent)) ||
        worded.find(button => button.disabled) ||
        (worded.length > 1 ? worded[worded.length - 1] : null)
      );
    };

    // The strip above the title that says to switch to Chrome: beside the
    // title's section, the one piece with a button naming Chrome. It is
    // wrong here, where the button below installs.
    const hideSwitchToChrome = () => {
      const scope = titleSection();
      for (const piece of scope?.parentElement?.children || []) {
        if (piece === scope || piece.contains(scope) || piece.style.display === 'none') continue;
        const names = [...piece.getElementsByTagName('button')].some(button =>
          /chrome/i.test(button.textContent),
        );
        if (names) piece.style.setProperty('display', 'none', 'important');
      }
    };

    const build = () => {
      host = document.createElement('span');
      const root = host.attachShadow({ mode: 'closed' });
      const style = document.createElement('style');
      style.textContent = STYLE;
      ours = document.createElement('button');
      ours.type = 'button';
      // Piece by piece: the store's page refuses HTML set from a string
      // (Trusted Types), and a script that tries stops right there.
      icon = document.createElementNS(SVG, 'svg');
      icon.setAttribute('class', 'icon');
      icon.setAttribute('viewBox', '0 0 24 24');
      icon.setAttribute('fill', 'none');
      icon.setAttribute('stroke', 'currentColor');
      icon.setAttribute('stroke-width', '2');
      icon.setAttribute('stroke-linecap', 'round');
      icon.setAttribute('stroke-linejoin', 'round');
      label = document.createElement('span');
      label.className = 'label';
      ours.append(icon, label);
      ours.addEventListener('click', event => {
        event.preventDefault();
        event.stopPropagation();
        if (!event.isTrusted || !current || !CLICKABLE.has(state)) return;
        // At once: the app's word follows, and says otherwise if it must.
        show('adding');
        send({ kind: 'add', id: current });
      });
      root.append(style, ours);
    };

    // Whether the store's page is a dark one, by what it paints behind itself.
    const pageIsDark = () => {
      for (const element of [document.body, document.documentElement]) {
        const parts = element && getComputedStyle(element).backgroundColor.match(/[\d.]+/g);
        if (!parts || (parts.length > 3 && Number(parts[3]) === 0)) continue;
        const [r, g, b] = parts.map(Number);
        return 0.299 * r + 0.587 * g + 0.114 * b < 128;
      }
      return matchMedia('(prefers-color-scheme: dark)').matches;
    };

    // The custom properties for a button on this page, in a space of `color`.
    // The button itself is black, or white on a dark page, so it never looks
    // switched off whatever the space; the space's color is the light that
    // plays over it.
    const paintFor = color => {
      const [r, g, b] = [1, 3, 5].map(at => parseInt(color.slice(at, at + 2), 16));
      const dark = pageIsDark();
      // Deeper on a white button, so the shimmer shows against it.
      const deep = value => Math.round(value * 0.72);
      return {
        '--tone': dark ? '#ffffff' : '#111111',
        '--on-tone': dark ? '#111111' : '#ffffff',
        '--glow': `${r}, ${g}, ${b}`,
        '--glint': dark ? `rgb(${deep(r)}, ${deep(g)}, ${deep(b)})` : color,
      };
    };

    const show = (next, fresh = false) => {
      if (!ours) return;
      for (const [name, value] of Object.entries(paint || {})) ours.style.setProperty(name, value);
      dress(next, fresh);
      ours.disabled = !CLICKABLE.has(next);
      state = next;
    };

    const release = () => {
      if (theirs) theirs.style.removeProperty('display');
      host?.remove();
      theirs = null;
    };

    // Puts the button in place, again after the store redraws its own.
    const place = () => {
      const id = idOf(location.pathname);
      if (id !== current) {
        release();
        current = id;
      }
      if (!id || !token) return;
      hideSwitchToChrome();
      if (theirs?.isConnected && host?.isConnected) return;
      const found = findTheirs();
      if (!found) {
        release();
        // The store's page has changed under this script, and nothing here
        // can stand in for the button: it stays greyed until this is fixed.
        announced = null;
        return;
      }
      if (announced !== id) {
        announced = id;
        send({ kind: 'page', id });
      }
      // Until the app has said, the store's own greyed button stays.
      if (told !== id) return;
      if (!host) build();
      // Their size, so nothing around it moves, whatever the label says.
      const { width, height } = found.getBoundingClientRect();
      if (height >= 28 && height <= 56) ours.style.setProperty('--height', height + 'px');
      if (width >= 80 && width <= 320) ours.style.setProperty('--width', width + 'px');
      found.before(host);
      found.style.setProperty('display', 'none', 'important');
      theirs = found;
      show(state, ours.classList.contains('fresh'));
    };

    let queued = false;
    const schedule = () => {
      if (queued) return;
      queued = true;
      setTimeout(() => {
        queued = false;
        place();
      }, 30);
    };
    new MutationObserver(schedule).observe(document, { childList: true, subtree: true });

    Object.defineProperty(window, '__orbitWebStore', {
      value: reply => {
        if (typeof reply?.token === 'string') {
          const first = token === null;
          token = reply.token;
          if (first) {
            send({ kind: 'ready' });
            schedule();
          }
        }
        if (reply?.id === current && Object.hasOwn(LABELS, reply?.state)) {
          // Only a change seen here bursts, not a page opened on one added.
          const fresh = told === current && reply.state === 'added' && state !== 'added';
          told = current;
          state = reply.state;
          if (HEX.test(reply.color)) paint = paintFor(reply.color);
          show(reply.state, fresh);
          schedule();
        }
      },
    });
    debug(PREFIX + stringify({ kind: 'hello' }));
  } catch {}
})();
