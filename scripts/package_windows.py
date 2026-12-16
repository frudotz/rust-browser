#!/usr/bin/env python3
"""Stage the Windows x64 GPUI executable and sandboxed CEF probe in a portable zip."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from urllib.parse import quote
from urllib.request import urlopen
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
PRODUCT_NAME = os.environ.get(
    "PRODUCT_NAME", (ROOT / "crates/rb-desktop-app/PRODUCT_NAME").read_text().strip()
)
PINS = json.loads((ROOT / "pins.json").read_text())
BUNDLE = f"cef_binary_{PINS['cef_version']}_windows64"
RUNTIME = ("libcef.dll", "chrome_elf.dll", "d3dcompiler_47.dll", "dxcompiler.dll",
           "v8_context_snapshot.bin", "vk_swiftshader.dll", "vk_swiftshader_icd.json",
           "vulkan-1.dll")


def download(directory):
    import tarfile

    directory.mkdir(parents=True, exist_ok=True)
    url = "https://cef-builds.spotifycdn.com/" + quote(BUNDLE + ".tar.bz2")
    with tempfile.TemporaryFile() as archive, urlopen(url, timeout=120) as response:
        digest = hashlib.sha256()
        while chunk := response.read(1024 * 1024):
            digest.update(chunk)
            archive.write(chunk)
        if digest.hexdigest() != PINS["cef_windows64_standard_sha256"]:
            raise ValueError("CEF SHA-256 mismatch")
        archive.seek(0)
        with tarfile.open(fileobj=archive, mode="r:bz2") as bundle:
            bundle.extractall(directory, filter="data")
    print(directory.resolve() / BUNDLE)


def package(exe, host, cef, out, name=PRODUCT_NAME):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _-]{0,99}", name) or name.endswith(" "):
        raise ValueError("Invalid product name")
    files = {f"{name}.exe": exe, f"{name} Host.dll": host,
             f"{name} Host.exe": cef / "Release/bootstrap.exe",
             "LICENSE.txt": cef / "LICENSE.txt", "CREDITS.html": cef / "CREDITS.html"}
    files.update({item: cef / "Release" / item for item in RUNTIME})
    resources = cef / "Resources"
    for item in ("resources.pak", "chrome_100_percent.pak", "chrome_200_percent.pak",
                 "icudtl.dat", "locales/en-US.pak"):
        if not (resources / item).is_file():
            raise FileNotFoundError(item)
    files.update({p.relative_to(resources).as_posix(): p
                  for p in resources.rglob("*") if p.is_file()})
    for source in files.values():
        if not source.is_file():
            raise FileNotFoundError(source)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"{name}-windows-x64.zip"
    with ZipFile(path, "w", ZIP_DEFLATED, compresslevel=5) as archive:
        for dest, source in sorted(files.items()):
            archive.write(source, f"{name}/{dest}")
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download", type=Path)
    parser.add_argument("--cef-root", type=Path, default=os.getenv("CEF_ROOT"))
    parser.add_argument("--host", type=Path)
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    if args.download:
        download(args.download)
    elif args.cef_root and args.host:
        target = Path(os.getenv("CARGO_TARGET_DIR", ROOT / "target"))
        print(package(target / "release/rb-desktop-app.exe", args.host, args.cef_root, args.out))
    else:
        parser.error("provide --download DIR or both --cef-root and --host")
