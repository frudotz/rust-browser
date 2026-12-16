# Build tasks for gpui-cef.
#
# Two environment variables have to be set on every build:
#   CEF_PATH — where the CEF binaries live. cef-dll-sys downloads them (~500MB)
#              if they are missing. Set it yourself to use another CEF, such as
#              the codec build from docs/codecs.md.
#   CXXFLAGS — a workaround for installations where the Command Line Tools libc++
#              headers are broken. A stale
#              /Library/Developer/CommandLineTools/usr/include/c++/v1 shadows the
#              complete libc++ in the SDK, and libcef_dll_wrapper then fails to
#              build with "<atomic> not found". Reinstalling the Command Line
#              Tools makes this unnecessary.

set positional-arguments

sdk := `xcrun --show-sdk-path 2>/dev/null || echo ""`

# The codec build from docs/codecs.md is used when it is there, so a rebuild
# does not quietly go back to a CEF without H.264.
default_cef := `test -d "$HOME/.local/share/cef-codecs" && echo "$HOME/.local/share/cef-codecs" || echo "$HOME/.local/share/cef"`
export CEF_PATH := env_var_or_default("CEF_PATH", default_cef)
export CXXFLAGS := "-nostdinc++ -isystem " + sdk + "/usr/include/c++/v1"

# Check that the prerequisites are in place
doctor:
    @echo "xcode-select: $(xcode-select -p)"
    @xcrun -f metal >/dev/null 2>&1 \
      && echo "metal:       ok" \
      || echo "metal:       not found (only needed without gpui's runtime_shaders feature)"
    @test -f "{{sdk}}/usr/include/c++/v1/atomic" \
      && echo "libc++:      ok ({{sdk}})" \
      || echo "libc++:      NOT FOUND in the SDK"
    @command -v ninja >/dev/null && echo "ninja:       ok" || echo "ninja:       missing — brew install ninja"
    @command -v cmake >/dev/null && echo "cmake:       ok" || echo "cmake:       missing — brew install cmake"

check:
    cargo check --workspace

build:
    cargo build -p orbit-browser

# Assemble the .app bundle. CEF finds its framework and helper processes through
# the bundle layout, so this is not optional on macOS.
bundle:
    cargo run -p xtask

# Bundle and launch
run: bundle
    open target/bundle/orbit-browser.app

# Run the app for real and drive it over CDP. Needs a bundle.
smoke *ARGS:
    python3 scripts/smoke_test.py "$@"

test:
    cargo test --workspace
    python3 -m unittest discover -s scripts -p 'test_*.py'

# A release-profile bundle in target/release-bundle, ad-hoc signed
release:
    cargo run -p xtask -- release

# The same, built for the Keychain and signed with ORBIT_SIGN_IDENTITY
release-signed:
    cargo run -p xtask -- release --signed

# Send the signed release to Apple and staple the ticket
notarize:
    cargo run -p xtask -- notarize

# The whole release into ORBIT_RELEASES_DIR, ending with what to upload
publish *ARGS:
    cargo run -p xtask -- publish "$@"

# Copy the release to /Applications
install:
    cargo run -p xtask -- install

fmt:
    cargo fmt --all

clippy:
    cargo clippy --workspace --all-targets
