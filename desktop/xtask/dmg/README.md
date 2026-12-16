# The disk image's window

What someone sees on opening the downloaded image: a picture, the app on its
left and the Applications folder on its right.

| File | What it is |
|---|---|
| `background.html` | The picture, as a page. |
| `background.tiff` | The picture, at 660x400 and twice that. `sh xtask/dmg/render.sh` draws it from the page with Chrome. |
| `settings.py` | The window's size and the icons' places, for `dmgbuild`. |
| `DS_Store` | The file Finder reads those from, made once by `dmgbuild`. |

`xtask` puts `DS_Store` and `background.tiff` into every image as `.DS_Store`
and `.background.tiff` (`xtask/src/dmg.rs`). It does not run `dmgbuild`.

`DS_Store` names the bundle, `Orbit Browser.app`, and finds the picture on a
volume called `Orbit Browser`. Changing the picture alone needs only
`render.sh`. Make `DS_Store` again after changing `settings.py`, or the
name of the app:

```sh
python3 -m venv /tmp/dmgbuild && /tmp/dmgbuild/bin/pip install dmgbuild
mkdir -p "/tmp/dmgbuild/Orbit Browser.app/Contents"
/tmp/dmgbuild/bin/dmgbuild -s xtask/dmg/settings.py -D here="$PWD/xtask/dmg" \
  -D app="/tmp/dmgbuild/Orbit Browser.app" "Orbit Browser" /tmp/dmgbuild/template.dmg
hdiutil attach -nobrowse -readonly /tmp/dmgbuild/template.dmg   # says where
cp "/Volumes/Orbit Browser/.DS_Store" xtask/dmg/DS_Store
hdiutil detach "/Volumes/Orbit Browser"
```

Then make a test image and open it: Finder is the only thing that can say
whether it took.
