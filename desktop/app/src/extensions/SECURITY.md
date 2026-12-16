# The extension bridge: what is trusted

Reviewed for the move off Arc, on the code in this folder and
`browser/extensions.rs`. Nothing here has been run against a real page yet: the
review was by reading, against unit tests and eight packages from the Web Store.

## Who is who

- **Orbit and `orbit-core`: trusted.** `orbit-core` holds `debugger` and
  `management`, so a script of anyone else's in it would own the browser. Its
  pages have a strict policy, no web-accessible files, and show what they are
  sent with `textContent`. Keep it that way in every page added to it.
- **An extension: trusted with what its manifest declares, and no more.** The
  user agreed to that list. It is hostile about anything else: other extensions,
  tabs it may not read, the browser's own pages, the Mac's files.
- **Websites: not trusted at all,** and neither are extension pages that a site
  frames, or what a content script passes on from a page.
- **Packages: trusted once verified** (below), not because of where they came
  from. A folder the user picks is trusted as far as the install prompt says.

## How a message is known to be real

A page can write anything to its own console, which is the channel the browser
listens on. So:

- Each hidden host page has its own subscription, so a tab's console reaches
  nothing here. A call is attributed by which host it came through, never by
  anything inside it.
- The engine takes a host page's messages only from the script
  `chrome-extension://<id>/orbit_bridge/host.js`, by the source it reports per
  line (`WebviewOptions::message_source`), and only while a page from that
  folder is showing. Without that a host page sent to a website could forge
  calls: any extension can reach any page with Chromium's own `tabs.update`
  and a guessed id. Such a page is also sent back home.
- `orbit-core`'s host page is bound the same way, to its own `host.js`, which is
  `core.js`. This matters most there: its lines change settings, run commands
  and open downloaded files. The check is made as each line is written, so a
  rogue page that writes lines looking like orbit-core's and then sends the
  host page back home has said nothing. The browser's own check that the page
  is home when a message is handled is a second one, not the one relied on.
- Orbit's own pages (welcome, settings, history and the rest) never write to
  the console. They post to `core.js` on a `BroadcastChannel`, which only pages
  of orbit-core's own origin can join, and `core.js` writes the line. A test
  holds every page script to that.
- `host.js` will not run framed. Popup size reports count only while the popup
  is on its own extension, and are clamped anyway.
- Bridge events reach an extension as runtime messages, which its content
  scripts can also send, and wallets relay what pages post. The shim accepts
  an event only if its sender is the host page.

## What the browser checks

The shim runs inside the extension, so it enforces nothing against the
extension. These live in `access.rs` and the hub:

- `state` and every tab event carry an address, title or icon only for
  extensions with `tabs`, a matching host permission, or an activeTab grant.
  This used to be filtered in the shim, which let any extension read every tab
  by posting to the channel itself.
- Going by the manifest as the extension shipped it, not as Orbit rewrote it.
- `tabs.create`, `tabs.update` and friends open `http(s)`, `about:blank` and
  the extension's own pages. `file:`, `chrome:`, `javascript:`, `data:`,
  `view-source:`, `orbit:` and other extensions' pages are refused.
- `contextMenus`, `identity` and `sidePanel` calls need that permission.
  `captureVisibleTab` needs `<all_urls>` or activeTab, as in Chrome.
- Popups and side panels must be pages of the extension. Tab ids must exist.
- Calls are read as hostile JSON: a missing `args` used to panic the browser.
  Badges, menu items, titles and window sizes are bounded. A window cannot be
  placed off every screen, and shows the site it is on in its title.
- Shortcuts cannot take one of the browser's own.
- The install prompt takes no yes for its first 500 ms, as the media
  permission strip does: the store page can bring it up under a keystroke or
  a click meant for the page. An Enter held from before does not count.
- A sign-in window ends only at `https://<id>.chromiumapp.org/`, and only that
  extension hears the result.

## Packages and paths

- `open_crx` checks the signature of the proof whose key hashes to the id asked
  for, so a package cannot have been changed in transit, and an update can come
  only from the key the extension already has. Keys of 1024 bits are accepted:
  Chromium does, and real ones (LastPass) still use them.
- The zip's table of contents is read before `unzip` runs: no climbing names, no
  absolute paths, no symbolic links, no zip bombs. Symbolic links and anything
  else that is not a plain file are refused again when the folder is copied.
- Paths from a manifest (service worker, icons, pages, locale) are refused if
  they leave the folder. The service worker's name also cannot break out of the
  wrapper script written from it.
- `uninstall` deletes only a folder directly in `Extensions`, and never
  `orbit-core`. An install swaps folders so a failure loses nothing.
- Only folders the browser installed are loaded. Each install records the
  folder and its manifest version in `installed.json` beside them; an
  uninstall takes it out first. A folder that is not there, or whose version
  has changed since, is ignored and logged, so one dropped in by something
  else is never passed to `--load-extension`, which would load it into every
  profile with no prompt. Adding the same extension over such a folder
  replaces it rather than keeping it. `orbit-core` is not recorded: the browser
  writes it from itself at every launch.
- **One-time trust on upgrade.** Builds before the record kept none. The first
  launch of a build that does, finding no `installed.json`, records every
  folder already there, so nobody loses their extensions to the update.
  Whatever was in the folder at that moment is trusted once; after that only
  installs are added. A damaged record with no good `.bak` counts as empty
  rather than missing, so damage cannot buy a second migration. Deleting the
  file does, but anything that can do that can also write it.
- An update that can do more than the installed version waits for the user.

## What remains

- **activeTab with `scripting` is every site.** Chromium grants activeTab only
  from its toolbar, context menu and shortcuts, and `Extensions.triggerAction`
  needs a Chrome window, so nothing can grant it on an Alloy page. The prompt
  says so. Without `scripting` the grant is real and browser-side. All the
  extensions that matter here declare broad hosts anyway.
- **An extension's real powers are Chromium's to limit.** One with `cookies` or
  `webRequest` has them in full, as in Chrome, and the prompt names them.
  `debugger` is refused at install and load. `management` is stripped from
  third-party manifests at install and refused if present on disk, so third-party
  extensions cannot disable `orbit-core` or other extensions.
- **Any extension can still navigate another's host page** with `tabs.update`,
  orbit-core's included. It gains nothing, and the page comes back, but it can
  make that extension stumble.
- **The install record is not signed.** Anything running as the user can write
  `installed.json` as easily as drop a folder, so the record keeps out stray
  folders, not a determined local attacker. Follow-up: an HMAC over the record
  with a key kept in the Keychain, which only the signed app can read, so an
  edited record is refused.
- **The publisher proof is not checked.** Packages also carry the Web Store's own
  signature. The developer's alone binds a package to its id, which is what an
  update needs, but a stolen developer key would pass.
- **A folder's `key` can claim another extension's id** and land on its folder.
  That takes the user adding the folder and accepting the prompt.
- **The DevTools pipe** drives all of Chromium, but only this process holds it.
  `ORBIT_DEBUG_PORT` opens a port as well, in dev and ad-hoc builds only: a
  signed release ignores it, every other development hook, and the Chromium
  switches on its own command line (`--remote-debugging-port`,
  `--load-extension`), so starting the app cannot open it up (`app/src/dev.rs`).
- **Native messaging** starts apps on the Mac, and only those a helper has
  registered for that extension. `nativeMessaging` left optional in a manifest
  becomes required, since nothing can ask later. The prompt says so.
- **Checked only by reading:** that CEF reports the source of a console line as
  the script's URL, and that `sender.url` is the host page. If either is wrong
  the bridge goes quiet rather than open. It is the first thing to check on a Mac.
