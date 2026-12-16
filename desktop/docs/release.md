# Releasing Orbit

Everything here runs on a Mac. Signing, notarization, the disk image, the feed
and a delta update were proven by 0.1.0 and 0.1.1, published this way and checked
live on 27 November 2026. What has not met a real run yet says so where it is
described. Read the output of each step.

| Task | What it does |
|---|---|
| `cargo run -p xtask` | Dev profile into `target/bundle/orbit-browser.app`. Not sealed, the linker's ad-hoc signature only. |
| `xtask release` | Release profile into `target/release-bundle/Orbit Browser.app`, ad-hoc signed. Runs on this Mac only. |
| `xtask release --signed` | The same, built for the real Keychain and with the updater, signed with your Developer ID. |
| `xtask sign [--ad-hoc] [APP]` | Signs a bundle that already exists, if it was built for that kind of signature. |
| `xtask notarize [APP]` | Sends it to Apple, staples the ticket, zips the result into `target/updates/`, and makes a signed, notarized and stapled disk image beside it. |
| `xtask publish [--skip-smoke] [--offline]` | The whole release, from a committed tree to files ready to upload. See [Publishing](#publishing). |
| `xtask install [APP]` | Copies it to `/Applications/Orbit Browser.app`. Orbit has to be quit. |
| `xtask sparkle` | Fetches the pinned Sparkle and prints where its tools are. |

`xtask` here means `cargo run -p xtask --`, and the `justfile` has `release`,
`release-signed`, `notarize`, `publish` and `install` recipes.

The version comes from `[workspace.package]` in `Cargo.toml`. Bump it for every
release: Sparkle compares it.

`[profile.release]` in `Cargo.toml` uses thin LTO and writes a `.dSYM` next to
each binary in `target/release/`, which the next build overwrites. `xtask publish`
keeps a copy per version, see [Crash reports](#crash-reports).

## What you have to do once

This needs an Apple Developer Program membership, which is the part that cannot
be done for you.

1. Enroll at <https://developer.apple.com/programs/>. See [Passkeys](#passkeys)
   before choosing individual or organization.
2. Install Xcode and select it with `xcode-select`.
3. In Xcode, Settings, Accounts, Manage Certificates, add a **Developer ID
   Application** certificate. It has to be that kind, Apple Development will not
   notarize.
4. Find its name:

   ```sh
   security find-identity -v -p codesigning
   ```

5. Make an app-specific password at <https://account.apple.com>, and store it,
   with your Team ID from the membership page:

   ```sh
   xcrun notarytool store-credentials orbit-notary \
     --apple-id you@example.com --team-id ABCDE12345
   ```

6. Put these in your shell profile:

   ```sh
   export ORBIT_SIGN_IDENTITY="Developer ID Application: Your Name (ABCDE12345)"
   export ORBIT_NOTARY_PROFILE=orbit-notary
   ```

CI or another unattended machine can set `ORBIT_NOTARY_APPLE_ID`,
`ORBIT_NOTARY_TEAM_ID` and `ORBIT_NOTARY_PASSWORD` instead of the profile, but that
puts the password on a command line.

Each task stops with a message naming what is missing rather than producing an
unsigned file that looks signed.

## Publishing

Read [the Keychain section](#the-keychain) before the first signed build, and
fill in `xtask/updates.json` ([Updates](#updates)) before the first release.
Then, for every release, bump `version` in `[workspace.package]`, commit, and:

```sh
cargo run -p xtask -- publish
```

0.1.0 and 0.1.1 went out this way. Each step stops the run if it fails, and says
what it was doing. The checks marked *new* below were added after 0.1.1 and have
not met a real run yet.

1. Checks, in seconds, before the long build:
   - the git tree is clean (untracked files count);
   - *new:* `vendor/zed`, which git ignores, is at the `ZED_REV` that
     `scripts/vendor-gpui.sh` pins, has every `patches/gpui-*.patch` applied
     and nothing else changed. If not, delete it and run the script;
   - *new:* `Cargo.lock` needs no change for this build (`cargo fetch --locked`);
   - the version is newer than the last release in the releases folder (its
     records and its feed), and, *new*, newer than every version the live feed
     offers, which is what users have. `--offline` skips the live feed, for when
     it cannot be reached; without it a failed fetch stops the run;
   - *new:* the signing identity is in the Keychain exactly once. A renewal
     leaves two certificates of the same name, and codesign then refuses to
     sign: delete the old one, or set `ORBIT_SIGN_IDENTITY` to the SHA-1 hash
     `security find-identity -v -p codesigning` shows for the new one;
   - *new:* Apple accepts the notary credentials (`notarytool history`);
   - *new:* the Sparkle key in the login Keychain (`generate_keys -p`) is the
     `public_key` in `xtask/updates.json`. Otherwise `generate_appcast` only
     warns and leaves the update unsigned, and every copy of the app refuses
     the feed;
   - the update feed, the Sparkle download and any provisioning profile are in
     place.
2. Builds an ad-hoc `release` of the same commit and CEF and runs
   `scripts/smoke_test.py` on it. A signed build ignores the debugging port and
   dev hooks the test drives the app through, so the test cannot run on it.
   `--skip-smoke` leaves this out, for when it has just passed on the same commit.
3. Builds and signs `release --signed`. Check that one by hand once. *New:*
   fails if the build changed `Cargo.lock`, or if any Mach-O file in the bundle
   needs a newer macOS (`minos`, as `vtool -show-build` reads it) than
   `MINIMUM_SYSTEM_VERSION` in `xtask/src/info_plist.rs` promises.
4. Notarizes and staples the app and zips it, for Sparkle.
5. Makes the disk image for people downloading by hand: the app and a link to
   /Applications, compressed, signed with the Developer ID, notarized and
   stapled.
6. Keeps the dSYMs and their UUIDs.
7. Runs Sparkle's `generate_appcast` over the releases folder's `updates/`,
   which signs the feed and makes delta updates from the older zips there, and
   embeds the release notes (`--embed-release-notes`, see below). *New:* then
   reads the feed back and fails unless this version's archive and every delta
   have a `sparkle:edSignature`, and the feed ends with its own signature
   (Sparkle 2.9's `<!-- sparkle-signatures: ... -->` comment) over exactly the
   text before it.
8. Writes `release.json`, which marks the version as released, and prints what
   to upload where, the feed last. *New:* the record also names the Zed
   revision, the `cef` crate from `Cargo.lock`, and the CEF build's
   `orbit-cef-build.json` (null for stock CEF).

**Never edit `appcast.xml` by hand after `generate_appcast`.** The feed is signed
over its exact bytes, so any change, even whitespace, breaks the signature, and
every copy of the app refuses the feed, for 20 days by default. To change it, run
`generate_appcast` again (`xtask publish` does).

### Release notes

Write them in Markdown as `Orbit Browser X.Y.Z.md` in the releases folder's
`updates/`, next to where the zip goes, before `xtask publish`. Step 1 says
whether it found them. `generate_appcast` embeds them in the version's item,
because publish passes `--embed-release-notes` (Sparkle 2.10.1's
`generate_appcast --help`: release note files for new items are embedded, and
`.md` ones are marked as Markdown). Embedded notes are covered by the feed's
signature, so there is no separate file to upload or sign. Without the file the
item has no notes.

It never uploads anything. Upload in the order it prints: a feed that is live
before its archives offers users an update that fails.

### Where the files are served from

`updates.browsewithorbit.com` is a Vercel project, `orbit-updates`, that holds
nothing but redirects to the public repository `emilnator/orbit-releases`
(checked out at `~/Developer/orbit-releases`, where `vercel.json` has them).
The address in the app never changes; where it leads can.

| Address | Leads to |
|---|---|
| `/download` | `Orbit.Browser.dmg` of the latest GitHub release |
| `/Orbit Browser X.Y.Z.zip` and `.dmg` | The same file in the release tagged `vX.Y.Z` |
| `/Orbit BrowserX.Y.Z-A.B.C.delta` | That delta, in the release tagged `vX.Y.Z` |
| `/appcast.xml` | `appcast.xml` on the repository's `main` branch |

GitHub writes a space in a file's name as a dot, which is why the files are
uploaded as `Orbit.Browser.X.Y.Z.zip`. To put a release up, after `xtask
publish`, with `R` for the releases folder:

```sh
cd ~/Developer/orbit-releases
cp "$R/X.Y.Z/Orbit Browser X.Y.Z.dmg" /tmp/Orbit.Browser.X.Y.Z.dmg
cp "$R/X.Y.Z/Orbit Browser X.Y.Z.dmg" /tmp/Orbit.Browser.dmg
cp "$R/updates/Orbit Browser X.Y.Z.zip" /tmp/Orbit.Browser.X.Y.Z.zip
# and each new delta in $R/updates, its space written as a dot too
gh release create vX.Y.Z /tmp/Orbit.Browser.X.Y.Z.dmg /tmp/Orbit.Browser.dmg \
  /tmp/Orbit.Browser.X.Y.Z.zip --title "Orbit X.Y.Z" --notes "..."
# Do not mark it a pre-release (no --prerelease, and leave the box unticked):
# GitHub's releases/latest skips pre-releases, and /download leads there.
# Check an archive through the address before the feed says it is there:
curl -sL "https://updates.browsewithorbit.com/Orbit%20Browser%20X.Y.Z.zip" | shasum -a 256
cp "$R/updates/appcast.xml" . && git commit -am "Orbit X.Y.Z" && git push
```

The delta rule worked for the first real delta, 0.1.1 from 0.1.0. Still check
each new delta through the address before pushing its feed.

### The releases folder

Everything that has to outlive `cargo clean` goes here, by default
`~/Library/Application Support/Orbit Browser Releases`. `ORBIT_RELEASES_DIR` points
it elsewhere, such as a synced or backed-up disk. It is refused inside
`target/`.

```text
updates/            generate_appcast's folder: every zip, the deltas, the feed
0.1.2/              the disk image, the zip as notarized, dSYMs/, uuids.txt,
                    release.json (commit and checksums)
```

Keep all of it. Delta updates are made from the older zips, the feed is
rewritten from them, and the dSYMs are the only way to read a crash report
from that release. A version folder without `release.json` is a run that
stopped part way; publishing the same version again overwrites it. If that run
got as far as the feed, the version check does not count it (and says so), and
the deltas to that version it made are removed first, because `generate_appcast`
would reuse them although they were made against another build.

## A signed release by hand

The same steps one at a time, for when one needs repeating or for a build to
try out before publishing. These write to `target/updates/`, keep no dSYMs and
make no feed:

```sh
cargo run -p xtask -- release
python3 scripts/smoke_test.py --bundle "target/release-bundle/Orbit Browser.app"
cargo run -p xtask -- release --signed
cargo run -p xtask -- notarize
cargo run -p xtask -- install
```

The smoke test runs on the ad-hoc build of the same source: it drives the app
through `ORBIT_DEBUG_PORT` and `ORBIT_DEV_*`, and a signed release ignores those,
along with Chromium switches on its command line (see `app/src/dev.rs`).
Otherwise anyone who can start the app could open a DevTools port into the
profile the Keychain unlocks for it.

`release --signed` stops if the bundle has stock CEF, which `CEF_PATH` falls
back to without a word. `--allow-stock-cef` lets it through, for a build that
will not go out.

Check the result by hand once. CEF's guide says to verify the installed app and
not just the build, because quarantine only applies to something downloaded:

```sh
codesign --verify --deep --strict --verbose=2 "/Applications/Orbit Browser.app"
codesign --display --entitlements :- "/Applications/Orbit Browser.app/Contents/Frameworks/orbit-browser Helper (Renderer).app"
spctl --assess --type execute --verbose=2 "/Applications/Orbit Browser.app"
```

Then upload the disk image from `target/updates/` somewhere, download it with a
browser, open it from Finder, and drag the app to Applications. Do this at
least once for the first published release too.

## What signing does

`xtask sign` walks the bundle and signs inside-out: the Mach-O files in each
framework, then the framework, each helper, and the app last, then verifies the
whole thing. It never uses `codesign --deep`, which cannot give processes
different entitlements. A release also moves CEF's flat framework to the versioned
layout, which Xcode 26 and later require and CEF's CMake macro does for its own
apps. The framework stays flat in a dev bundle.

Every process runs under the hardened runtime, with the files in
`xtask/entitlements/`:

| Process | File | Grants |
|---|---|---|
| Main app | `app.entitlements` | Camera, microphone, location, Bluetooth, USB, print |
| Renderer helper | `renderer.entitlements` | `allow-jit`, for V8 |
| GPU helper | `gpu.entitlements` | `allow-jit` |
| Generic, Plugin and Alerts helpers | `helper.entitlements` | Nothing |

These are CEF's documented starting point (`docs/code_signing.md` in CEF), which
follows Chromium's own files. Chromium's list for the main app also has the photo
library, which Orbit has no use for.

`allow-unsigned-executable-memory` and `disable-library-validation` are left out
on purpose. CEF's guide says to add them only for a demonstrated need, and they
weaken the renderer more than anything else here. Everything in the bundle
carries your Team ID, so library validation should pass. If a signed build's
renderer or GPU process dies at startup, read the crash report, add the one
entitlement it needs to that process's file, and sign again. This is the first
thing to look at if a signed build will not show a page. The smoke test cannot
drive a signed bundle, so open one by hand and load a page. `GPUI_CEF_LOG` is
ignored there; macOS's crash report in Console names the process.

## The ad-hoc path

No Apple account is needed for `cargo run -p xtask`, `xtask release` or
`xtask sign --ad-hoc`. Those builds run on this Mac, stay on the mock Keychain and
have no updater. macOS may ask for camera or microphone permission again after a
rebuild, because it has no stable identity to remember.

## The Keychain

CEF is told `--use-mock-keychain` unless `RuntimeOptions::use_keychain` is set.
With the mock, cookies on disk are encrypted with a fixed key. `main.rs` sets
`use_keychain` from `ORBIT_SIGNED_RELEASE`, which only `xtask release --signed`
passes to the compiler. Dev and ad-hoc builds never use the real Keychain, as an
unstable signature would prompt on every launch.

The secret is kept in an item of Orbit's own, "Orbit Browser Safe Storage"
(`app/src/keychain.rs`, through CEF's `keychain_service_name` setting). Chromium's
default, "Chromium Safe Storage", is shared by every unbranded Chromium on the Mac,
and where another app had made it first, macOS asked on Orbit's first launch
whether it may read that app's item. Up to 0.1.0 Orbit used the default; a profile
from then has its key copied to the new item the first time a later build starts.
Do not rename the item: the key stays behind under the old name and everyone is
signed out.

**Moving to the real Keychain makes existing cookies unreadable.** The first signed
launch creates a new secret, and everything encrypted under the old fixed key can
no longer be decrypted. You will be signed out everywhere. Site storage and
extension data are not encrypted with this key, but take the backup anyway,
wallets live there.

**Saved passwords are lost the same way.** With a CEF built with
[our patches](codecs.md#our-patches), Chromium's own password manager saves
sign-ins. In a dev or ad-hoc build those are encrypted with the mock Keychain's
fixed key, so they are not protected, and a signed build cannot read them. Use dev
builds with a throwaway profile and test sign-ins only, never real passwords. If a
profile that moves to the real Keychain has passwords worth keeping, export them
first on `chrome://password-manager/settings` and import the CSV again afterwards.

Before the first signed launch:

1. Make sure your password manager and 2FA recovery codes work without Orbit, since
   you are about to sign back in to everything.
2. Note what you only have a session for, such as sites you signed in to with a
   link in an email.
3. Quit Orbit and run `scripts/backup-profile.sh`. This is the way back.
4. Build, sign, notarize and install as above. Do not run the signed build until
   the backup has finished.
5. Launch `/Applications/Orbit Browser.app`, sign in again, and quit and relaunch
   to check that the sessions stick.

To go back, quit Orbit, restore the backup, and run the old build.

**After the switch, keep dev builds off your profile.** They share
`~/Library/Application Support/Orbit Browser` with the signed build and would read
it with the fixed key. Run them with a throwaway home:

```sh
HOME="$(mktemp -d)" target/bundle/orbit-browser.app/Contents/MacOS/orbit-browser
```

Do not try to keep the old sessions by putting the fixed key in the Keychain
yourself: that keeps the very key this change retires.

## Updates

Sparkle 2 does the updating, without any of its code being linked: `app/src/updates.rs`
loads the framework at runtime and drives `SPUStandardUpdaterController` through
`objc2`. The other option was a small checker of our own:

| | Sparkle 2 | Own checker |
|---|---|---|
| Signature checks | EdDSA on the archive, and on the feed itself | Would have to add an ed25519 dependency and write them |
| Swapping a running app | Its own installer tool, then a relaunch | Would have to be written, for a bundle of hundreds of MB with live helpers |
| Delta updates | `generate_appcast` makes them | No |
| UI | Its own AppKit windows | Would have to be written, and gpui cannot draw over a page |
| Cost | One framework to fetch and sign | All of the above, in security-sensitive code nobody else reviews |

Sparkle can be done properly here, so it won. It stays out of the build unless
`xtask/updates.json` is filled in and the release is signed by the team it names
(see [Official keys](#official-keys)). It is pinned in
`xtask/src/sparkle.rs` by version and SHA-256, and its XPC services are removed,
because they only serve sandboxed apps and Orbit is not one.

What keeps unsigned code out: `SUPublicEDKey` makes Sparkle refuse an archive your
key did not sign, `SUVerifyUpdateBeforeExtraction` checks that before anything is
unpacked, and `SURequireSignedFeed` extends it to the feed and release notes. On
top of that Sparkle checks the new app's Developer ID against the running one.

### Setting it up

Once:

1. Get the tools, and make the key. The private half goes in your login Keychain,
   and the public half is printed:

   ```sh
   SPARKLE="$(cargo run -q -p xtask -- sparkle)"
   "$SPARKLE/generate_keys"
   ```

2. Export the private key and store it somewhere safe. Losing it is close to
   final: Sparkle then only takes a new key from a Developer ID signed disk
   image, see below:

   ```sh
   "$SPARKLE/generate_keys" -x orbit-sparkle-private-key
   ```

3. Pick an https URL for the feed, and fill in `xtask/updates.json`:

   ```json
   {
     "feed_url": "https://updates.example.com/orbit/appcast.xml",
     "public_key": "the base64 string from generate_keys",
     "team_id": "your Team ID, the ABCDE12345 in your signing identity"
   }
   ```

   None of the values is secret, commit them. With the first two empty the updater is off:
   xtask says so at build time, the app logs it, and Check for Updates in the menu
   explains. A half-filled file or an http feed stops the build.

`xtask publish` then runs `generate_appcast` for each release, with
`--download-url-prefix` set to the folder the feed URL is in, so the zip and its
deltas go next to the feed. The EdDSA private key is read from the login
Keychain, where `generate_keys` put it. To run it by hand:

```sh
"$SPARKLE/generate_appcast" "$ORBIT_RELEASES_DIR/updates"
```

A build from before the updater, or an ad-hoc one, cannot update itself: install
the first updating release by hand.

By default Sparkle gives up on feed signing after 20 days of failures, and
`SUSignedFeedFailureExpirationInterval` changes the period. That alone does not
rescue a lost key: with `SUVerifyUpdateBeforeExtraction` set, Sparkle only takes a
new key from a Developer ID signed disk image. `xtask publish` makes one for every
release. To rotate, put the new public key in `xtask/updates.json`, publish, and
offer the disk image, not the zip, as that release's update. Unproven: check
Sparkle's documentation on key rotation before relying on it.

## Official keys

`xtask/telemetry.json` (the PostHog project key that usage counts and crash
reports go to) and `xtask/updates.json` (the feed and the EdDSA public key) each
name a `team_id`, the Apple team whose releases they are for: `Q2DQ63L368` for
the official ones. xtask compiles them into a release only when it is signed and
the signing identity's team is that one. The team is the bracketed part at the end
of `ORBIT_SIGN_IDENTITY`; for an identity given as a SHA-1 it is the name
`security find-identity -v -p codesigning` lists for that hash. Any other
signature, or one whose team cannot be read, gets a build without usage counts,
crash reports or the updater, and the build prints which and why:

```text
Usage counts: off, this release is signed by team ABCDE12345, and it is for team Q2DQ63L368's
Updates: off, this release is signed by team ABCDE12345, and it is for team Q2DQ63L368's
```

So a fork that signs with its own Developer ID neither reports into our PostHog
project nor takes updates signed with our key. To ship its own, it puts its own
key, feed and `team_id` in the two files.

## Third-party notices

Every bundle gets `Contents/Resources/THIRD_PARTY_NOTICES.txt`, which
`xtask/src/notices.rs` writes from `cargo metadata` for the Mac it builds on: each
crate `orbit-browser` is built from (normal dependencies, not our workspace
crates), with its version, license and the license files from its package, each
distinct text once; then Sparkle's LICENSE when Sparkle is in the bundle, Tabler
Icons, the Unicode data the emoji names come from, FFmpeg (with the CEF commit
and patches from the framework's `orbit-cef-build.json`) and gpui-cef's origin.
CEF's `CREDITS.html`, from beside the framework it was built with, goes next to
it; a signed release fails without it. The About page opens both.

## Crash reports

`scripts/symbolize-crash.sh <report.ips>` reads the UUID of the crashed binary
from the report and looks it up in every `uuids.txt` in the releases folder, so
a report from any published release gets function names without picking the
build by hand. `xtask publish` refuses a dSYM whose UUIDs differ from the binary
in the bundle. The dSYMs of 0.1.0 and 0.1.1 were kept this way; reading a real
crash report with them has not been tried yet.

## Bumping CEF

Chrome ships security fixes about weekly and the cef crate follows, so do this
often. `.github/workflows/cef-watch.yml` runs `scripts/cef_watch.py` daily: when
CEF's stable builds for Apple Silicon, the cef crate or Chrome's Mac stable is
newer than what `Cargo.lock` and `scripts/build-cef-codecs.sh` pin, it opens an
issue labelled `cef-update`, or updates and comments on the open one. A source
that is down is noted and skipped. `python3 scripts/cef_watch.py --dry-run`
prints the same report locally. The workflow has not run on GitHub yet.

Back up first: an engine upgrade can damage a profile.

1. Quit Orbit and run `scripts/backup-profile.sh`.
2. Update the crate: `cargo update -p cef -p cef-dll-sys` within a major, or
   change `cef = "158"` in `Cargo.toml` for a new one.
3. Make it build. `crates/gpui-cef/src/platform/cef/` is where the API changes
   land, and a new major can change the handlers' signatures. Typecheck, then
   `cargo test --workspace`.
4. Change the CEF version in the cache key in `.github/workflows/ci.yml`.
5. For a new major, compare `xtask/entitlements/` with Chromium's files at that
   revision, and `MINIMUM_SYSTEM_VERSION` in `xtask/src/info_plist.rs` with the
   branch's row in CEF's `branches_and_building.md`. Compare the macOS section of
   CEF's `code_signing.md` too.
6. Rebuild CEF with codecs, see [codecs.md](codecs.md). The script's three pins
   have to change first, and the Cargo.lock check stops it until they do.
7. Build a release and run the smoke test on it:

   ```sh
   export CEF_PATH="$HOME/.local/share/cef-codecs"
   cargo run -p xtask -- release
   python3 scripts/smoke_test.py --bundle "target/release-bundle/Orbit Browser.app"
   ```

   It is the guard for this routine: anything that newly fails is a regression
   from the bump.
8. Try your real profile on a copy, then bump the version and release as above.

Sparkle is bumped the same way: change `VERSION` and `SHA256` in
`xtask/src/sparkle.rs`, and take the checksum from the release's page on GitHub.

## Passkeys

Blocked, and not by code. Touch ID and iCloud passkeys need the entitlement
`com.apple.developer.web-browser.public-key-credential`, which is what lets an app
make passkey requests for any site.

- Only the **Account Holder of an organization's** Apple Developer account can
  request it, through <https://developer.apple.com/contact/request/macos-browsers-passkeys/>.
  An individual membership looks like it does not qualify, so check this before
  enrolling.
- Apple reviews each app. The criteria: the app declares the http and https
  schemes in its Info.plist, which it now does, offers a URL field, search or
  bookmarks at launch, and navigates straight to what it is given.
- Apple adds it as a managed capability, so the bundle then also needs a
  Developer ID provisioning profile for this identifier. A signature claiming
  the entitlement without the profile will not launch, so `app.entitlements`
  never has it.

Once Apple has granted it, make a Developer ID provisioning profile for
`com.browsewithorbit.app` with the capability in the developer portal, download it,
and point `ORBIT_PROVISIONING_PROFILE` at it for `xtask release --signed`,
`xtask sign` or `xtask publish`. xtask then decodes it with `security cms -D`
and refuses it unless it is a macOS Developer ID profile, unexpired, for this
bundle identifier, from the signing identity's team, and grants the passkey
entitlement. It embeds it at `Contents/embedded.provisionprofile` and signs the
main app, only, with `app.entitlements` plus three keys whose values come from
the profile: `com.apple.application-identifier` (`TEAMID.com.browsewithorbit.app`),
`com.apple.developer.team-identifier`, and
`com.apple.developer.web-browser.public-key-credential`. Without the variable
nothing changes. Unproven: no such profile exists yet, so none of this has met a
real one.
- `NSWebBrowserPublicKeyCredentialUsageDescription` is already in the Info.plist.
- Nobody has checked that the entitlement is enough for CEF's Alloy-style pages.
  Chromium's platform authenticator may need more wiring there. A password
  manager extension's passkeys may well get there first.

The smoke test's `passkey` check turns from xfail to FIXED when this works.
