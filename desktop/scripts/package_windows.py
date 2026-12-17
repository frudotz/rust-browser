#!/usr/bin/env python3
"""Stage the Windows x64 Orbit Browser cdylib with CEF's sandbox bootstrapper in a portable zip."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tarfile
import tempfile
from urllib.parse import quote
from urllib.request import urlopen
from zipfile import ZIP_DEFLATED, ZipFile

DESKTOP_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = DESKTOP_ROOT.parent
BRAND_RS = DESKTOP_ROOT / "app/src/brand.rs"
PINS = json.loads((REPO_ROOT / "pins.json").read_text(encoding="utf-8"))
BUNDLE = f"cef_binary_{PINS['cef_version']}_windows64"
RUNTIME = (
    "libcef.dll",
    "chrome_elf.dll",
    "d3dcompiler_47.dll",
    "dxcompiler.dll",
    "v8_context_snapshot.bin",
    "vk_swiftshader.dll",
    "vk_swiftshader_icd.json",
    "vulkan-1.dll",
)
OPTIONAL_RUNTIME = ("dxil.dll", "libEGL.dll", "libGLESv2.dll")
REQUIRED_RESOURCES = (
    "resources.pak",
    "chrome_100_percent.pak",
    "chrome_200_percent.pak",
    "icudtl.dat",
    "locales/en-US.pak",
)
_BRAND_NAME_RE = re.compile(
    r'macro_rules!\s+name\s*\{\s*\(\)\s*=>\s*\{\s*"([^"]+)"\s*\};\s*\}'
)
_VALID_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _-]{0,99}")


def validate_product_name(name):
    if not _VALID_NAME_RE.fullmatch(name) or name.endswith(" "):
        raise ValueError(f"Invalid product name: {name!r}")
    return name


def product_name(brand_rs=BRAND_RS, env=None):
    source_env = os.environ if env is None else env
    override = source_env.get("PRODUCT_NAME", "").strip()
    if override:
        return validate_product_name(override)
    text = Path(brand_rs).read_text(encoding="utf-8")
    match = _BRAND_NAME_RE.search(text)
    if not match:
        raise ValueError(f"Could not extract product name macro from {brand_rs}")
    return validate_product_name(match.group(1).strip())


def _safe_extract(bundle, directory):
    if hasattr(tarfile, "data_filter"):
        bundle.extractall(directory, filter="data")
        return
    base = directory.resolve()
    members = bundle.getmembers()
    for member in members:
        if member.issym() or member.islnk():
            raise ValueError(f"Refusing link entry in archive: {member.name}")
        target = (base / member.name).resolve()
        if base != target and base not in target.parents:
            raise ValueError(f"Archive path escapes destination: {member.name}")
    bundle.extractall(directory, members=members)


def download(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    url = "https://cef-builds.spotifycdn.com/" + quote(BUNDLE + ".tar.bz2")
    with tempfile.TemporaryFile() as archive, urlopen(url, timeout=120) as response:
        digest = hashlib.sha256()
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            archive.write(chunk)
        if digest.hexdigest() != PINS["cef_windows64_standard_sha256"]:
            raise ValueError("CEF SHA-256 mismatch")
        archive.seek(0)
        with tarfile.open(fileobj=archive, mode="r:bz2") as bundle:
            _safe_extract(bundle, directory)
    extracted = directory.resolve() / BUNDLE
    print(extracted)
    return extracted


def default_dll_path():
    target = Path(os.getenv("CARGO_TARGET_DIR", DESKTOP_ROOT / "target"))
    preferred = target / "x86_64-pc-windows-msvc/release/orbit_browser.dll"
    if preferred.is_file():
        return preferred
    fallback = target / "release/orbit_browser.dll"
    return fallback if fallback.is_file() else preferred


def default_helper_dll_path(dll=None):
    if dll is not None:
        sibling = Path(dll).with_name("orbit_browser_helper.dll")
        if sibling.is_file():
            return sibling
    target = Path(os.getenv("CARGO_TARGET_DIR", DESKTOP_ROOT / "target"))
    preferred = target / "x86_64-pc-windows-msvc/release/orbit_browser_helper.dll"
    if preferred.is_file():
        return preferred
    fallback = target / "release/orbit_browser_helper.dll"
    return fallback if fallback.is_file() else None


def package(dll, cef, out, name=None, helper_dll=None):
    dll = Path(dll)
    cef = Path(cef)
    out = Path(out)
    resolved_name = validate_product_name(product_name() if name is None else name)

    files = {
        f"{resolved_name}.exe": cef / "Release/bootstrap.exe",
        f"{resolved_name}.dll": dll,
        "LICENSE.txt": cef / "LICENSE.txt",
        "CREDITS.html": cef / "CREDITS.html",
    }
    if helper_dll is not None:
        files[f"{resolved_name} Helper.exe"] = cef / "Release/bootstrap.exe"
        files[f"{resolved_name} Helper.dll"] = Path(helper_dll)
    files.update({item: cef / "Release" / item for item in RUNTIME})
    for item in OPTIONAL_RUNTIME:
        candidate = cef / "Release" / item
        if candidate.is_file():
            files[item] = candidate

    resources = cef / "Resources"
    for item in REQUIRED_RESOURCES:
        if not (resources / item).is_file():
            raise FileNotFoundError(item)
    files.update(
        {
            p.relative_to(resources).as_posix(): p
            for p in resources.rglob("*")
            if p.is_file()
        }
    )

    for source in files.values():
        if not source.is_file():
            raise FileNotFoundError(source)

    out.mkdir(parents=True, exist_ok=True)
    archive_path = out / f"{resolved_name}-windows-x64.zip"
    with ZipFile(archive_path, "w", ZIP_DEFLATED, compresslevel=5) as archive:
        for dest, source in sorted(files.items()):
            archive.write(source, f"{resolved_name}/{dest}")
    return archive_path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download", type=Path)
    parser.add_argument("--print-product-name", action="store_true")
    parser.add_argument("--cef-root", type=Path, default=os.getenv("CEF_ROOT"))
    parser.add_argument("--dll", type=Path)
    parser.add_argument("--helper-dll", type=Path)
    parser.add_argument("--out", type=Path, default=DESKTOP_ROOT / "dist")
    parser.add_argument("--name")
    args = parser.parse_args(argv)

    if args.print_product_name:
        print(product_name())
    elif args.download:
        download(args.download)
    elif args.cef_root:
        dll = args.dll or default_dll_path()
        helper_dll = args.helper_dll or default_helper_dll_path(dll)
        print(package(dll, args.cef_root, args.out, name=args.name, helper_dll=helper_dll))
    else:
        parser.error("provide --print-product-name, --download DIR, or --cef-root DIR")


if __name__ == "__main__":
    main()
