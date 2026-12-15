import os
import plistlib
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import package_macos as pm  # noqa: E402


class ParserTests(unittest.TestCase):
    def test_workspace_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "Cargo.toml"
            manifest.write_text(
                '[workspace]\nmembers = []\n\n[workspace.package]\nversion = "1.2.3-beta.4"\n'
                'edition = "2024"\n\n[profile.release]\nlto = "thin"\n'
            )
            self.assertEqual(pm.read_workspace_version(manifest), "1.2.3-beta.4")

    def test_workspace_version_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "Cargo.toml"
            manifest.write_text('[package]\nname = "x"\n')
            with self.assertRaises(ValueError):
                pm.read_workspace_version(manifest)

    def test_sanitize_bundle_version(self):
        self.assertEqual(pm.sanitize_bundle_version("0.1.0-alpha.1"), "0.1.0")
        self.assertEqual(pm.sanitize_bundle_version("2"), "2.0.0")
        self.assertEqual(pm.sanitize_bundle_version("bad"), "0")

    def test_arch(self):
        self.assertEqual(pm.resolve_arch("arm64"), "arm64")
        self.assertEqual(pm.resolve_arch("aarch64"), "arm64")
        self.assertEqual(pm.resolve_arch("AMD64"), "x86_64")
        self.assertEqual(pm.resolve_arch("x86_64"), "x86_64")

    def test_min_macos_validation(self):
        self.assertEqual(pm.resolve_min_macos({}), "11.0")
        self.assertEqual(pm.resolve_min_macos({"RB_MIN_MACOS": "13.1"}), "13.1")
        with self.assertRaises(ValueError):
            pm.resolve_min_macos({"RB_MIN_MACOS": "13.1; rm -rf /"})

    def test_dmg_filename(self):
        self.assertEqual(
            pm.dmg_filename("0.1.0-alpha.1", "arm64"),
            "RustBrowser-0.1.0-alpha.1-macos-arm64.dmg",
        )

    def test_cef_version_from_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            include = Path(tmp) / "include"
            include.mkdir()
            (include / "cef_version.h").write_text(
                "#define CEF_VERSION_MAJOR 158\n"
                "#define CEF_VERSION_MINOR 0\n"
                "#define CEF_VERSION_PATCH 7\n"
            )
            self.assertEqual(pm.detect_cef_version(Path(tmp)), "158.0.7")

    def test_cef_version_from_version_file_and_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "VERSION").write_text("158.0.7\nchromium\n")
            self.assertEqual(pm.detect_cef_version(Path(tmp)), "158.0.7")
            self.assertEqual(
                pm.detect_cef_version(Path(tmp), {"CEF_VERSION": "999.0.0"}), "999.0.0"
            )

    def test_cef_version_from_dir_name(self):
        self.assertEqual(pm.detect_cef_version(Path("/x/cef-158.0.7")), "158.0.7")
        self.assertEqual(pm.detect_cef_version(Path("/x/other")), "unknown")


class PlistTests(unittest.TestCase):
    def test_info_plist_keys(self):
        data = pm.info_plist("0.1.0-alpha.1", pm.BUNDLE_ID, "11.0")
        self.assertEqual(data["CFBundleName"], "Rust Browser")
        self.assertEqual(data["CFBundleDisplayName"], "Rust Browser")
        self.assertEqual(data["CFBundleExecutable"], "RustBrowser")
        self.assertEqual(data["CFBundleIdentifier"], "org.rustbrowser.desktop")
        self.assertEqual(data["CFBundleShortVersionString"], "0.1.0-alpha.1")
        self.assertEqual(data["CFBundleVersion"], "0.1.0")
        self.assertEqual(data["CFBundlePackageType"], "APPL")
        self.assertEqual(data["LSMinimumSystemVersion"], "11.0")
        self.assertEqual(
            data["LSApplicationCategoryType"], "public.app-category.productivity"
        )
        self.assertIs(data["NSHighResolutionCapable"], True)
        self.assertNotIn("NSAppTransportSecurity", data)

    def test_plist_round_trips_and_has_no_ats(self):
        raw = plistlib.dumps(pm.info_plist("1.0.0", pm.BUNDLE_ID, "12.0"))
        data = plistlib.loads(raw)
        self.assertNotIn("NSAppTransportSecurity", data)
        self.assertEqual(data["CFBundleName"], "Rust Browser")

    def test_verify_structure_reports_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            problems = pm.verify_structure(Path(tmp) / "RustBrowser.app")
            self.assertTrue(any("Info.plist" in p for p in problems))

    def test_verify_structure_accepts_valid_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "RustBrowser.app"
            (app / "Contents" / "MacOS").mkdir(parents=True)
            (app / "Contents" / "MacOS" / "RustBrowser").write_bytes(b"")
            (app / "Contents" / "Frameworks" / "Chromium Embedded Framework.framework").mkdir(
                parents=True
            )
            for suffix, _ in pm.HELPERS:
                name = f"RustBrowser {suffix}"
                helper = app / "Contents" / "Frameworks" / f"{name}.app"
                (helper / "Contents" / "MacOS").mkdir(parents=True)
                (helper / "Contents" / "MacOS" / name).write_bytes(b"")
                (helper / "Contents" / "Info.plist").write_bytes(b"")
            (app / "Contents" / "Info.plist").write_bytes(
                plistlib.dumps(pm.info_plist("0.1.0", pm.BUNDLE_ID, "11.0"))
            )
            self.assertEqual(pm.verify_structure(app), [])

    def test_entitlements_file_is_minimal(self):
        data = plistlib.loads(pm.ENTITLEMENTS.read_bytes())
        self.assertIs(data["com.apple.security.cs.allow-jit"], True)
        self.assertIs(data["com.apple.security.cs.allow-unsigned-executable-memory"], True)
        self.assertNotIn("com.apple.security.cs.disable-library-validation", data)


class SigningTests(unittest.TestCase):
    def test_adhoc_sign_command(self):
        cmd = pm.codesign_command(Path("/x.app"), "", None)
        self.assertEqual(cmd[:5], ["codesign", "--force", "--sign", "-", "/x.app"])
        self.assertNotIn("--options", cmd)
        self.assertNotIn("--entitlements", cmd)

    def test_developer_id_sign_command(self):
        cmd = pm.codesign_command(Path("/x.app"), "Developer ID Application: A", Path("/e.plist"))
        self.assertIn("--options", cmd)
        self.assertIn("runtime", cmd)
        self.assertIn("--timestamp", cmd)
        self.assertIn("--entitlements", cmd)
        self.assertEqual(cmd[cmd.index("--sign") + 1], "Developer ID Application: A")

    def test_sign_order_inside_out(self):
        app = Path("/tmp/RustBrowser.app")
        order = pm.expected_sign_order(app)
        framework = app / "Contents" / "Frameworks" / "Chromium Embedded Framework.framework"
        self.assertEqual(order[-1], app)
        self.assertLess(order.index(framework), len(order) - 1)
        for helper in pm.helper_apps(app):
            self.assertLess(order.index(helper), order.index(app))
        self.assertEqual(pm.entitlement_targets(app)[0], app)
        self.assertEqual(len(pm.entitlement_targets(app)), 6)


class MetadataTests(unittest.TestCase):
    def test_build_info(self):
        info = pm.build_info("0.1.0", "abc123", "arm64", True, False, "158.0.7")
        self.assertEqual(info["version"], "0.1.0")
        self.assertEqual(info["git_commit"], "abc123")
        self.assertEqual(info["arch"], "arm64")
        self.assertIs(info["signed"], True)
        self.assertIs(info["notarized"], False)
        self.assertEqual(info["cef_version"], "158.0.7")

    def test_sums_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "a.dmg").write_bytes(b"hello")
            (base / "b.json").write_bytes(b"{}")
            lines = pm.sums_lines([base / "a.dmg", base / "b.json"], base)
            self.assertEqual(lines[0], f"{pm.sha256_file(base / 'a.dmg')}  a.dmg")
            self.assertEqual(lines[1].split("  ")[1], "b.json")


class EnvironmentTests(unittest.TestCase):
    def test_environment_summary_hides_identity(self):
        secret_identity = "Developer ID Application: Person (TEAM123)"
        summary = pm.describe_environment(
            {"RB_CODESIGN_IDENTITY": secret_identity, "RB_NOTARY_PROFILE": "profile-x"}
        )
        self.assertNotIn("Person", summary)
        self.assertNotIn("TEAM123", summary)
        self.assertIn("notarization enabled", summary)

    def test_environment_summary_adhoc(self):
        summary = pm.describe_environment({})
        self.assertIn("UNSIGNED/AD-HOC", summary)
        self.assertIn("notarization disabled", summary)
        self.assertIn("Gatekeeper", summary)

    def test_environment_summary_never_prints_secret_values(self):
        env = {
            "RB_CODESIGN_IDENTITY": "SECRET-IDENTITY",
            "RB_NOTARY_PROFILE": "SECRET-PROFILE",
            "APPLE_ID": "nobody@example.com",
            "APPLE_APP_SPECIFIC_PASSWORD": "hunter2",
        }
        summary = pm.describe_environment(env)
        for secret in env.values():
            self.assertNotIn(secret, summary)
        self.assertNotIn("hunter2", summary)


class DryRunTests(unittest.TestCase):
    def _config(self, extra_env=None):
        env = {
            "CEF_ROOT": str(pm.ROOT / ".cache" / "cef-158.0.7"),
            "CARGO_TARGET_DIR": str(pm.ROOT / "target"),
        }
        env.update(extra_env or {})
        saved = dict(os.environ)
        try:
            os.environ.update(env)
            return pm.Config(os.environ)
        finally:
            os.environ.clear()
            os.environ.update(saved)

    def test_dry_run_contains_expected_commands(self):
        cfg = self._config()
        argv = [arg for _, step in pm.plan_steps(cfg) for arg in step]
        self.assertIn("cargo", argv)
        self.assertIn("--locked", argv)
        self.assertIn("gpui-window", argv)
        self.assertIn("codesign", argv)
        self.assertIn("hdiutil", argv)
        joined = "\n".join(" ".join(step) for _, step in pm.plan_steps(cfg))
        self.assertNotIn("notarytool", joined)

    def test_dry_run_notarize_uses_placeholder_not_secret(self):
        cfg = self._config({"RB_CODESIGN_IDENTITY": "Developer ID Application: X", "RB_NOTARY_PROFILE": "secret-profile"})
        text = pm.format_steps(pm.plan_steps(cfg))
        self.assertIn("notarytool", text)
        self.assertIn("<RB_NOTARY_PROFILE>", text)
        self.assertNotIn("secret-profile", text)
        self.assertNotIn("Developer ID Application: X", text)

    def test_dry_run_adhoc_has_no_timestamp(self):
        cfg = self._config()
        steps = pm.plan_steps(cfg)
        codesign_steps = [step for label, step in steps if label == "codesign"]
        self.assertTrue(codesign_steps)
        for step in codesign_steps:
            self.assertNotIn("--timestamp", step)


if __name__ == "__main__":
    unittest.main()
