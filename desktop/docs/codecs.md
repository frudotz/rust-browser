# H.264, AAC and HEVC

The CEF binaries that `cef-dll-sys` downloads are built without proprietary codecs.
H.264, AAC and HEVC report as unsupported, and sites that only serve MP4 fail. The
fix is to build CEF yourself, with Chrome-branded FFmpeg.

What that means for a public release, as we understand it (this is not legal
advice): H.264 and AAC are covered by patent pools, and a build like this decodes
them in software, with FFmpeg's decoders inside CEF. That is the patent exposure,
and Orbit carries no licence for it. Shipping it this way is common practice for
small CEF-based apps, but it is a risk taken, not one ruled out. HEVC is not
decoded by FFmpeg here: Chromium hands it to Apple's VideoToolbox, the decoder
macOS comes with. FFmpeg itself is under the LGPL-2.1. Its notice is in the
bundle (`THIRD_PARTY_NOTICES.txt` and CEF's `CREDITS.html`, both on the About
page), and everything the framework is built from, the CEF commit, the patches
and the build flags, is in this repository, in `scripts/build-cef-codecs.sh` and
`patches/cef/`, so anyone can build it again and swap it in.

```sh
scripts/build-cef-codecs.sh
```

It was run once, on 2026-11-17, on an M-series MacBook with 18GB of RAM and
Xcode 27.2: about 15 minutes to fetch and three hours to compile, and the four
codec checks of the smoke test passed on the bundle.

## What it needs

- An Apple Silicon Mac, your own or a rented cloud one.
- The Xcode that CEF's branch asks for (8127, like 8078 before it): Xcode 27.0 with the macOS 27 SDK, on
  macOS 26.6 or later. `branches_and_building.md` in CEF lists this per branch,
  and getting it wrong fails late.
- 200GB of free disk, which the script checks, and 16GB of RAM, more is better.
- `git-lfs`, with `cmake` and `ninja`: `brew install git-lfs cmake ninja`.
- The Metal toolchain, which Xcode does not come with:
  `xcodebuild -downloadComponent MetalToolchain`.
- Several hours and a good connection, again for every CEF bump. The one run so
  far used about 140GB of the disk.

## What it does

It downloads `automate-git.py` at a pinned commit and runs it for:

- branch `8127`, commit `23f1736`, which is CEF 158.0.6 (Chromium 158.0.8127.89), exactly what the `cef`
  crate binds. A build from a newer commit would not match the crate.
- `GN_DEFINES="is_official_build=true proprietary_codecs=true ffmpeg_branding=Chrome"`
- `--arm64-build --with-pgo-profiles --minimal-distrib-only --no-debug-build`

The checkout goes to `~/cef-build`, or `ORBIT_CEF_WORK`. Running the script again
continues from there.

It runs `automate-git.py` twice, with [our patches](#our-patches) going in between:
first with `--no-build --no-distrib`, which only fetches, then with
`--no-update --force-build`, which only builds and packages.

Afterwards it checks `args.gn` for the codec settings, then unpacks the
distribution the way `cef-dll-sys` unpacks a download, into:

```
~/.local/share/cef-codecs/158.0.6/cef_macos_aarch64/
```

or under `ORBIT_CEF_OUTPUT`. It writes an `archive.json`, which `cef-dll-sys` checks
the version against, and leaves `orbit-cef-build.json` in the framework's
`Resources`, which is how xtask and the smoke test tell this CEF from a stock one.
Its `patches` lists the patches that went in.

If a build finished but packaging did not, this does only that step:

```sh
scripts/build-cef-codecs.sh --package ~/cef-build/chromium/src/cef/binary_distrib/cef_binary_...minimal.tar.bz2
```

## Our patches

The build is also where the few changes to Chromium and CEF go that cannot be made
from outside. They are in `patches/cef`, apart from the gpui patch in `patches`:

| Patch | Tree | What it does |
|---|---|---|
| `chromium-save-prompt-seam.patch` | `chromium/src` | Chrome's password manager wants to show its save and update bubble in a Chrome window, which our tabs do not have. This hands that question to the embedder and takes the answer back. The password never leaves Chromium. |
| `cef-save-prompt-bridge.patch` | `chromium/src/cef` | Exports that seam from the framework as two C functions, `bark_passwords_set_handler` and `bark_passwords_answer`. They are not part of the CEF API, so the `cef` crate's bindings are unchanged: `crates/gpui-cef` finds them by name, and does without on a CEF that lacks them. |
| `cef-password-manager-pages.patch` | `chromium/src/cef` | Lets `chrome://password-manager` and `chrome://password-manager-internals` open in our tabs. |

The name says which tree a patch is for: `chromium-*.patch` or `cef-*.patch`. Each
is a `git diff` made in that tree. To change one, edit the files in the checkout,
then write the diff back over the patch.

The script applies them every time, and can be run again safely. A patch that is
in already is left alone. One that changed since it went in is taken out first, using
the copy the script keeps in `orbit-patches-applied` in the work folder. One that
does not apply stops the script before anything is built.

A build with only our patches changed is incremental: 300 build steps instead of
tens of thousands, and 38 minutes on 2026-11-20. Nearly all of that is one step,
linking the framework again, and it is not small on disk. That link wrote 62GB
before it cleaned up after itself, so have 70GB free. With 30GB free it ran for
twenty minutes and then failed with "No space left on device".

The disk check still asks for the 200GB of a first build, counting what the build
folder holds already, so say what is enough:
`ORBIT_CEF_DISK_GB=160 scripts/build-cef-codecs.sh`.

A CEF bump means checking each patch against the new sources. The line numbers
move, and Chromium's password manager UI changes often.

## Using it

The `justfile` uses the output folder by itself when it is in its default place.
Otherwise point `CEF_PATH` at the output folder, not the version inside it. `cef-dll-sys`
reruns when it changes and rebuilds its wrapper against the new CEF. The `justfile`
keeps a `CEF_PATH` you set.

```sh
export CEF_PATH="$HOME/.local/share/cef-codecs"
cargo run -p xtask -- release
```

Every bundle prints which CEF went in:

```
CEF: 158.0.6, built with proprietary codecs
CEF: stock build, without H.264, AAC or HEVC
```

## Proof

The marker only says what was asked for. The smoke test's `canPlayType` table is the
proof that it worked:

```sh
python3 scripts/smoke_test.py --bundle "target/release-bundle/Orbit Browser.app" \
  --only codec-h264,codec-aac,codec-hevc,codec-h264-mse
```

On a stock bundle those four are `xfail`. On a bundle with the marker they stop
being expected, so if they do not pass they are `FAIL` and the run exits non-zero.

## Why there is no CI workflow

It would not fit on a hosted runner. A `macos-14` runner has a fraction of the
200GB free and a few cores, a job stops after 6 hours, and it does not carry the
Xcode this branch wants. A self-hosted Mac or a rented one is the only option.

The result does not have to be rebuilt per Orbit build, only per CEF version, so
keep the output folder or the `.tar.bz2`.
