#!/usr/bin/env python3
"""Build a distributable macOS .app and .dmg for the GPUI + CEF Rust Browser.

This script reuses the development bundle layout from
``poc/stage-d-chrome-style/run_stage_d_proof.py`` (``package_bundle``) and adds
release packaging: a production Info.plist, inside-out code signing, optional
notarization, DMG creation, checksums and build metadata.

Stdlib only, Python 3.9 compatible.

Usage:
    python3 scripts/package_macos.py             # build + sign + dmg
    python3 scripts/package_macos.py --dry-run   # print planned commands
    python3 scripts/package_macos.py --verify    # verify dist/RustBrowser.app

Environment:
    CEF_ROOT            CEF binary distribution (default .cache/cef-158.0.7)
    CARGO_TARGET_DIR    Cargo target dir (default <repo>/target)
    RB_CODESIGN_IDENTITY  "Developer ID Application: ..." for a real signature.
                          Unset or "-" => ad-hoc signature.
    RB_NOTARY_PROFILE   keychain profile name for ``xcrun notarytool``.
                          When set, the DMG is submitted and stapled.
    RB_MIN_MACOS        LSMinimumSystemVersion override (default 11.0)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
APP_NAME = "RustBrowser"  # executable / bundle directory name
APP_DISPLAY_NAME = "Rust Browser"
BUNDLE_ID = "org.rustbrowser.desktop"  # same constant as crates/rb-desktop-app/run_macos.py
DEFAULT_CEF_DIR = ROOT / ".cache" / "cef-158.0.7"
DEFAULT_MIN_MACOS = "11.0"
ENTITLEMENTS = ROOT / "scripts" / "macos" / "entitlements.plist"
DEFAULT_CATEGORY = "public.app-category.productivity"

# Helper bundles created by package_bundle(), with their identifier suffixes.
HELPERS = [
    ("Helper", "helper"),
    ("Helper (GPU)", "helper.gpu"),
    ("Helper (Renderer)", "helper.renderer"),
    ("Helper (Plugin)", "helper.plugin"),
    ("Helper (Alerts)", "helper.alerts"),
]

MACHO_MAGICS = (
    b"\xcf\xfa\xed\xfe",  # 64-bit little endian
    b"\xce\xfa\xed\xfe",  # 32-bit little endian
    b"\xca\xfe\xba\xbe",  # universal / fat
    b"\xfe\xed\xfa\xcf",  # 64-bit big endian
    b"\xfe\xed\xfa\xce",  # 32-bit big endian
)


# ---------------------------------------------------------------------------
# Pure helpers (unit tested)
# ---------------------------------------------------------------------------
def read_workspace_version(cargo_toml: Path) -> str:
    """Extract ``[workspace.package] version`` from the workspace manifest."""
    text = Path(cargo_toml).read_text(encoding="utf-8")
    match = re.search(
        r"^\[workspace\.package\](.*?)(?=^\[|\Z)", text, re.MULTILINE | re.DOTALL
    )
    if not match:
        raise ValueError(f"no [workspace.package] table in {cargo_toml}")
    version = re.search(
        r'^\s*version\s*=\s*"([^"]+)"', match.group(1), re.MULTILINE
    )
    if not version:
        raise ValueError(f"no workspace version in {cargo_toml}")
    return version.group(1)


def sanitize_bundle_version(version: str) -> str:
    """CFBundleVersion must be 1-3 dot separated integers (no prerelease tags)."""
    nums = re.findall(r"\d+", version)
    if not nums:
        return "0"
    parts = nums[:3]
    while len(parts) < 3:
        parts.append("0")
    return ".".join(parts)


def resolve_arch(machine: str | None = None) -> str:
    machine = machine or platform.machine()
    return {"aarch64": "arm64", "AMD64": "x86_64"}.get(machine, machine)


def resolve_min_macos(env: dict) -> str:
    value = (env.get("RB_MIN_MACOS") or DEFAULT_MIN_MACOS).strip()
    if not re.fullmatch(r"\d+(\.\d+){0,2}", value):
        raise ValueError(f"invalid RB_MIN_MACOS: {value!r}")
    return value


def dmg_filename(version: str, arch: str) -> str:
    return f"RustBrowser-{version}-macos-{arch}.dmg"


def info_plist(version: str, bundle_id: str, min_macos: str) -> dict:
    """Production Info.plist. Deliberately no NSAppTransportSecurity exemptions."""
    return {
        "CFBundleName": APP_DISPLAY_NAME,
        "CFBundleDisplayName": APP_DISPLAY_NAME,
        "CFBundleExecutable": APP_NAME,
        "CFBundleIdentifier": bundle_id,
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": version,
        "CFBundleVersion": sanitize_bundle_version(version),
        "LSMinimumSystemVersion": min_macos,
        "LSApplicationCategoryType": DEFAULT_CATEGORY,
        "NSHighResolutionCapable": True,
    }


def detect_cef_version(cef_dir: Path, env: dict | None = None) -> str:
    """Best-effort CEF version from the distribution (env > VERSION > headers > dir name)."""
    env = env or {}
    if env.get("CEF_VERSION"):
        return env["CEF_VERSION"].strip()
    cef_dir = Path(cef_dir)
    for name in ("VERSION", "cef_version.txt", "version"):
        candidate = cef_dir / name
        if candidate.is_file():
            text = candidate.read_text(encoding="utf-8", errors="replace").strip()
            if text:
                return text.splitlines()[0].strip()
    header = cef_dir / "include" / "cef_version.h"
    if header.is_file():
        text = header.read_text(encoding="utf-8", errors="replace")

        def num(key: str) -> str | None:
            found = re.search(rf"#define\s+{key}\s+(\d+)", text)
            return found.group(1) if found else None

        parts = [
            num("CEF_VERSION_MAJOR"),
            num("CEF_VERSION_MINOR"),
            num("CEF_VERSION_PATCH"),
        ]
        if all(parts):
            return ".".join(parts)  # type: ignore[arg-type]
    match = re.search(r"cef-(\d+(?:\.\d+)+)", cef_dir.name)
    if match:
        return match.group(1)
    return "unknown"


def is_macho(path: Path) -> bool:
    try:
        with open(path, "rb") as handle:
            return handle.read(4) in MACHO_MAGICS
    except OSError:
        return False


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sums_lines(paths: list, base: Path) -> list:
    return [f"{sha256_file(Path(p))}  {Path(p).relative_to(base).as_posix()}" for p in paths]


def build_info(
    version: str,
    commit: str,
    arch: str,
    signed: bool,
    notarized: bool,
    cef_version: str,
) -> dict:
    return {
        "name": APP_DISPLAY_NAME,
        "bundle_id": BUNDLE_ID,
        "version": version,
        "git_commit": commit,
        "arch": arch,
        "signed": signed,
        "notarized": notarized,
        "cef_version": cef_version,
    }


def describe_environment(env: dict) -> str:
    """Human summary of signing config. Never includes identity or secrets."""
    identity = env.get("RB_CODESIGN_IDENTITY", "").strip()
    profile = env.get("RB_NOTARY_PROFILE", "").strip()
    if identity and identity != "-":
        signing = "Developer ID code signing (identity configured)"
    else:
        signing = "UNSIGNED/AD-HOC: Gatekeeper will warn"
    notary = "notarization enabled" if profile else "notarization disabled"
    return f"{signing}; {notary}"


def entitlement_targets(app: Path) -> list:
    """Bundles that receive the hardened-runtime entitlements (main + helpers)."""
    return [Path(app)] + helper_apps(Path(app))


def helper_apps(app: Path) -> list:
    frameworks = Path(app) / "Contents" / "Frameworks"
    return [frameworks / f"{APP_NAME} {suffix}.app" for suffix, _ in HELPERS]


def expected_sign_order(app: Path) -> list:
    """Inside-out signing order: nested framework code, framework, helpers, app."""
    app = Path(app)
    targets: list = []
    framework = app / "Contents" / "Frameworks" / "Chromium Embedded Framework.framework"
    versions = framework / "Versions" / "A"
    nested_root = versions if versions.is_dir() else framework
    if nested_root.is_dir():
        for path in sorted(nested_root.rglob("*")):
            if path.is_file() and is_macho(path):
                targets.append(path)
    targets.append(framework)
    for helper in helper_apps(app):
        targets.append(helper)
    targets.append(app)
    return targets


def codesign_command(path: Path, identity: str, entitlements: Path | None) -> list:
    adhoc = identity in ("", "-")
    cmd = ["codesign", "--force", "--sign", identity or "-"]
    if not adhoc:
        cmd += ["--options", "runtime", "--timestamp"]
    if entitlements is not None:
        cmd += ["--entitlements", str(entitlements)]
    cmd.append(str(path))
    return cmd


def plan_steps(cfg: "Config") -> list:
    """All commands/actions the real run would execute, in order."""
    app = cfg.dist / f"{APP_NAME}.app"
    dmg = cfg.dist / dmg_filename(cfg.version, cfg.arch)
    rust_bin = cfg.target_dir / "release" / "rb-desktop-app"
    steps = [
        (
            "build",
            [
                "cargo",
                "build",
                "--locked",
                "--release",
                "-p",
                "rb-desktop-app",
                "--features",
                "gpui-window",
            ],
        ),
        (
            "stage bundle (package_bundle)",
            [str(rust_bin), str(app), str(cfg.cef_dir), APP_NAME, BUNDLE_ID],
        ),
        ("write production Info.plist", [str(app / "Contents" / "Info.plist")]),
    ]
    # Dry-run shows the shape of the command, never the credentialed value.
    plan_identity = "<RB_CODESIGN_IDENTITY>" if cfg.signed else "-"
    for target in expected_sign_order(app):
        entitlements = ENTITLEMENTS if target in entitlement_targets(app) else None
        steps.append(("codesign", codesign_command(target, plan_identity, entitlements)))
    steps.append(
        (
            "create dmg",
            [
                "hdiutil",
                "create",
                "-volname",
                f"{APP_DISPLAY_NAME} {cfg.version}",
                "-srcfolder",
                "<staging>",
                "-ov",
                "-format",
                "UDZO",
                str(dmg),
            ],
        )
    )
    if cfg.notary_profile:
        steps.append(
            (
                "notarize",
                [
                    "xcrun",
                    "notarytool",
                    "submit",
                    str(dmg),
                    "--keychain-profile",
                    "<RB_NOTARY_PROFILE>",
                    "--wait",
                ],
            )
        )
        steps.append(("staple", ["xcrun", "stapler", "staple", str(dmg)]))
    steps.append(("write checksums", [str(cfg.dist / "SHA256SUMS")]))
    steps.append(("write build metadata", [str(cfg.dist / "build-info.json")]))
    return steps


def format_steps(steps: list) -> str:
    lines = []
    for index, (label, argv) in enumerate(steps, 1):
        lines.append(f"{index:02d}. {label}:")
        lines.append("    " + " ".join(_quote(part) for part in argv))
    return "\n".join(lines)


def _quote(value: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_./:=+@%-]+", value):
        return value
    return "'" + value.replace("'", "'\\''") + "'"


def verify_structure(app: Path) -> list:
    """Return a list of problems with the bundle layout / Info.plist."""
    app = Path(app)
    problems = []
    plist_path = app / "Contents" / "Info.plist"
    executable = app / "Contents" / "MacOS" / APP_NAME
    framework = app / "Contents" / "Frameworks" / "Chromium Embedded Framework.framework"
    if not plist_path.is_file():
        return [f"missing {plist_path}"]
    if not executable.is_file():
        problems.append(f"missing executable {executable}")
    if not framework.is_dir():
        problems.append(f"missing framework {framework}")
    for helper in helper_apps(app):
        name = helper.stem
        if not (helper / "Contents" / "MacOS" / name).is_file():
            problems.append(f"missing helper executable {helper}")
        if not (helper / "Contents" / "Info.plist").is_file():
            problems.append(f"missing helper Info.plist {helper}")
    try:
        data = plistlib.loads(plist_path.read_bytes())
    except Exception as exc:  # noqa: BLE001 - report any parse failure
        problems.append(f"unreadable Info.plist: {exc}")
        return problems
    expected = {
        "CFBundleName": APP_DISPLAY_NAME,
        "CFBundleIdentifier": BUNDLE_ID,
        "LSApplicationCategoryType": DEFAULT_CATEGORY,
        "NSHighResolutionCapable": True,
    }
    for key, value in expected.items():
        if data.get(key) != value:
            problems.append(f"Info.plist {key}={data.get(key)!r}, expected {value!r}")
    for key in ("CFBundleShortVersionString", "CFBundleVersion", "LSMinimumSystemVersion"):
        if not data.get(key):
            problems.append(f"Info.plist missing {key}")
    if "NSAppTransportSecurity" in data:
        problems.append("Info.plist must not contain NSAppTransportSecurity exemptions")
    return problems


# ---------------------------------------------------------------------------
# Filesystem / process helpers
# ---------------------------------------------------------------------------
class Config:
    def __init__(self, env: dict):
        self.root = ROOT
        self.dist = DIST
        self.cef_dir = Path(env.get("CEF_ROOT") or DEFAULT_CEF_DIR).resolve()
        self.target_dir = Path(env.get("CARGO_TARGET_DIR") or ROOT / "target").resolve()
        self.version = read_workspace_version(ROOT / "Cargo.toml")
        self.arch = resolve_arch()
        self.min_macos = resolve_min_macos(env)
        self.identity = (env.get("RB_CODESIGN_IDENTITY") or "").strip()
        self.notary_profile = (env.get("RB_NOTARY_PROFILE") or "").strip()
        self.cef_version = detect_cef_version(self.cef_dir, env)
        self.env = env

    @property
    def signed(self) -> bool:
        return bool(self.identity) and self.identity != "-"


def run(argv: list, env: dict | None = None) -> None:
    print("+ " + " ".join(_quote(str(part)) for part in argv), flush=True)
    subprocess.check_call([str(part) for part in argv], env=env)


def capture(argv: list, env: dict | None = None) -> tuple:
    result = subprocess.run(
        [str(part) for part in argv],
        env=env,
        capture_output=True,
        text=True,
    )
    return result.returncode, (result.stdout + result.stderr).strip()


def git_commit(root: Path) -> str:
    try:
        code, out = capture(["git", "-C", str(root), "rev-parse", "HEAD"])
        return out.splitlines()[0] if code == 0 else "unknown"
    except OSError:
        return "unknown"


def write_app_plist(app: Path, cfg: Config) -> None:
    data = info_plist(cfg.version, BUNDLE_ID, cfg.min_macos)
    (app / "Contents" / "Info.plist").write_bytes(plistlib.dumps(data))


def sign_app(app: Path, cfg: Config) -> None:
    if cfg.signed:
        if not ENTITLEMENTS.is_file():
            raise SystemExit(f"missing entitlements file: {ENTITLEMENTS}")
        print(f"Signing with Developer ID (identity configured), hardened runtime")
    else:
        print(
            "UNSIGNED/AD-HOC: Gatekeeper will warn. "
            "Set RB_CODESIGN_IDENTITY for a distributable signature.",
            flush=True,
        )
    for target in expected_sign_order(app):
        if not target.exists():
            continue
        entitlements = ENTITLEMENTS if target in entitlement_targets(app) else None
        run(codesign_command(target, cfg.identity if cfg.signed else "-", entitlements))


def create_dmg(app: Path, cfg: Config) -> Path:
    dmg = cfg.dist / dmg_filename(cfg.version, cfg.arch)
    staging = Path(tempfile.mkdtemp(prefix="rb-dmg-", dir=str(cfg.dist)))
    try:
        shutil.copytree(app, staging / f"{APP_NAME}.app", symlinks=True)
        (staging / "Applications").symlink_to("/Applications")
        run(
            [
                "hdiutil",
                "create",
                "-volname",
                f"{APP_DISPLAY_NAME} {cfg.version}",
                "-srcfolder",
                str(staging),
                "-ov",
                "-format",
                "UDZO",
                str(dmg),
            ]
        )
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    return dmg


def notarize(dmg: Path, cfg: Config) -> bool:
    if not cfg.notary_profile:
        return False
    if not cfg.signed:
        raise SystemExit(
            "RB_NOTARY_PROFILE requires RB_CODESIGN_IDENTITY (ad-hoc builds cannot be notarized)"
        )
    run(
        [
            "xcrun",
            "notarytool",
            "submit",
            str(dmg),
            "--keychain-profile",
            cfg.notary_profile,
            "--wait",
        ]
    )
    run(["xcrun", "stapler", "staple", str(dmg)])
    return True


def write_metadata(dmg: Path, cfg: Config, notarized: bool) -> None:
    info_path = cfg.dist / "build-info.json"
    info = build_info(
        cfg.version,
        git_commit(cfg.root),
        cfg.arch,
        cfg.signed,
        notarized,
        cfg.cef_version,
    )
    info_path.write_text(json.dumps(info, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    artifacts = [dmg, info_path]
    (cfg.dist / "SHA256SUMS").write_text(
        "\n".join(sums_lines(artifacts, cfg.dist)) + "\n", encoding="utf-8"
    )


def build(cfg: Config) -> None:
    print(describe_environment(cfg.env))
    if not (cfg.cef_dir / "Release" / "Chromium Embedded Framework.framework").is_dir():
        raise SystemExit(f"CEF distribution not found at {cfg.cef_dir} (set CEF_ROOT)")
    cfg.dist.mkdir(parents=True, exist_ok=True)
    cargo_env = dict(
        cfg.env,
        CEF_ROOT=str(cfg.cef_dir),
        CARGO_TARGET_DIR=str(cfg.target_dir),
    )
    run(
        [
            "cargo",
            "build",
            "--locked",
            "--release",
            "-p",
            "rb-desktop-app",
            "--features",
            "gpui-window",
        ],
        env=cargo_env,
    )
    rust_bin = cfg.target_dir / "release" / "rb-desktop-app"
    if not rust_bin.is_file():
        raise SystemExit(f"missing built binary {rust_bin}")

    sys.path.insert(0, str(cfg.root / "poc" / "stage-d-chrome-style"))
    from run_stage_d_proof import package_bundle  # imported lazily; shared dev bundle code

    app = cfg.dist / f"{APP_NAME}.app"
    os.chdir(cfg.root)  # package_bundle() uses repo-relative paths
    package_bundle(rust_bin, app, cfg.cef_dir, APP_NAME, BUNDLE_ID)
    write_app_plist(app, cfg)
    sign_app(app, cfg)
    dmg = create_dmg(app, cfg)
    notarized = notarize(dmg, cfg)
    write_metadata(dmg, cfg, notarized)
    print(f"Built {dmg}")
    print(f"CEF {cfg.cef_version}; signed={cfg.signed}; notarized={notarized}")


def verify(cfg: Config) -> int:
    app = cfg.dist / f"{APP_NAME}.app"
    if not app.is_dir():
        print(f"missing {app}", file=sys.stderr)
        return 1
    failures = 0
    code, out = capture(["codesign", "--verify", "--deep", "--strict", "--verbose=2", str(app)])
    print("codesign --verify:")
    print(out or "(no output)")
    if code != 0:
        failures += 1
    code, out = capture(["spctl", "--assess", "--type", "execute", "--verbose=4", str(app)])
    print("spctl --assess (informational, may fail for ad-hoc builds):")
    print(out or "(no output)")
    problems = verify_structure(app)
    if problems:
        failures += 1
        print("bundle structure problems:")
        for problem in problems:
            print(f"  - {problem}")
    else:
        print("bundle structure: ok")
    return 0 if failures == 0 else 1


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true", help="print planned commands, do nothing")
    parser.add_argument("--verify", action="store_true", help="verify dist/RustBrowser.app")
    args = parser.parse_args(argv)

    cfg = Config(os.environ)
    if args.dry_run:
        print(describe_environment(cfg.env))
        print(format_steps(plan_steps(cfg)))
        return 0
    if args.verify:
        return verify(cfg)
    build(cfg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
