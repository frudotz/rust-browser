#!/usr/bin/env bash
# Build the stock CEF Linux preview from the desktop workspace.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 022

tag=${1:?usage: package-linux.sh v0.1.0-preview.1}
version=${tag#v}
if [[ ! $version =~ ^[0-9][0-9A-Za-z.+-]*$ || $(dpkg --print-architecture) != amd64 ]]; then
  echo "Expected an amd64 host and a numeric release version, got $tag" >&2
  exit 1
fi
# Debian sorts '~preview' before the corresponding stable release.
deb_version=${version/-/\~}
dpkg --validate-version "$deb_version"
desktop-file-validate app/linux/rust-browser.desktop

export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked --release -p orbit-browser --bin orbit-browser --bin orbit-browser_helper

# download-cef flattens Release and Resources into one directory and leaves
# the original archive alongside it. Avoid SDK headers and Cargo build files.
shopt -s nullglob
# Pick distributions that carry both libcef.so and chrome-sandbox; if the build
# produced several (stale hash dirs), take the most recently written one.
libs=()
for so in target/release/build/cef-dll-sys-*/out/*/libcef.so target/release/build/cef-dll-sys-*/out/libcef.so; do
  [[ -f ${so%/*}/chrome-sandbox ]] && libs+=("$so")
done
if (( ${#libs[@]} == 0 )); then
  echo "No stock CEF distribution (libcef.so + chrome-sandbox) found under target/release/build." >&2
  find target/release/build -name libcef.so >&2 || true
  exit 1
fi
if (( ${#libs[@]} > 1 )); then
  mapfile -t libs < <(ls -t "${libs[@]}")
fi
cef=${libs[0]%/*}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/package
app=$root/opt/rust-browser
mkdir -p "$app" dist
install -m755 target/release/orbit-browser{,_helper} "$app/"
install -m755 "$cef/chrome-sandbox" "$app/"
install -m644 "$cef"/*.so "$cef"/*.so.* "$cef"/*.pak "$cef"/*.bin \
  "$cef/icudtl.dat" "$cef/vk_swiftshader_icd.json" "$cef/CREDITS.html" "$app/"
cp -R "$cef/locales" "$app/"
test -s "$app/locales/en-US.pak"
test -s "$app/resources.pak"
test -s "$app/v8_context_snapshot.bin"
cp -R LICENSE UPSTREAM.md licenses "$app/"
install -m644 app/assets/icons/LICENSE "$app/LICENSE-Tabler"
# The flattened distribution drops the CEF license, so recover it from the download.
downloads=("$cef"/../*.tar.bz2)
(( ${#downloads[@]} == 1 ))
filename=${downloads[0]##*/}
tar -xOf "${downloads[0]}" "${filename%.tar.bz2}/LICENSE.txt" > "$app/LICENSE-CEF.txt"
test -s "$app/LICENSE-CEF.txt"
install -m644 app/linux/rust-browser.desktop "$app/"
install -m644 app/assets/app-icons/ocean.svg "$app/rust-browser.svg"
ln -s orbit-browser "$app/rust-browser"

for binary in "$app"/orbit-browser{,_helper}; do
  readelf -d "$binary" | grep -F "\$ORIGIN"
  linkage=$(ldd "$binary")
  grep -F "libcef.so => $app/libcef.so" <<< "$linkage"
  if grep 'not found' <<< "$linkage"; then exit 1; fi
done

archive="dist/rust-browser-$version-linux-amd64.tar.gz"
tar -C "$root/opt" -czf "$archive" rust-browser
tar -tzf "$archive" > "$work/manifest"
grep -Fx rust-browser/orbit-browser_helper "$work/manifest"

# Only the root-owned Debian installation gets the setuid fallback.
chmod 4755 "$app/chrome-sandbox"
mkdir -p "$root/usr/bin" "$root/DEBIAN"
ln -s /opt/rust-browser/orbit-browser "$root/usr/bin/rust-browser"
install -Dm644 "$app/rust-browser.desktop" "$root/usr/share/applications/rust-browser.desktop"
install -Dm644 "$app/rust-browser.svg" "$root/usr/share/icons/hicolor/scalable/apps/rust-browser.svg"

# Resolve distribution-specific library names (including Ubuntu's t64 transition).
mkdir "$work/debian"
cat > "$work/debian/control" <<'CONTROL'
Source: rust-browser

Package: rust-browser
Architecture: amd64
CONTROL
deps=$(cd "$work" && dpkg-shlibdeps -O -l"$app" --ignore-missing-info \
  "$app"/orbit-browser{,_helper} "$app"/*.so "$app"/*.so.*)
cat > "$root/DEBIAN/control" <<CONTROL
Package: rust-browser
Version: $deb_version
Architecture: amd64
Section: web
Priority: optional
Maintainer: Rust Browser contributors <frudotz@users.noreply.github.com>
Depends: ${deps#shlibs:Depends=}, libvulkan1, libxkbcommon-x11-0, libwayland-client0
Recommends: mesa-vulkan-drivers
Description: Experimental Rust Browser desktop shell based on Orbit and CEF
CONTROL
deb="dist/rust-browser_${deb_version}_amd64.deb"
dpkg-deb --root-owner-group -Zgzip --build "$root" "$deb"
dpkg-deb --info "$deb"
dpkg-deb --contents "$deb" > "$work/contents"
grep -E '^-rwsr-xr-x root/root .* \./opt/rust-browser/chrome-sandbox$' "$work/contents"
