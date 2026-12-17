#!/usr/bin/env python3
"""Unit tests for desktop/scripts/package_windows.py."""
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import package_windows as pw


class DesktopWindowsPackageTests(unittest.TestCase):
    def test_product_name_from_brand_rs_and_env(self):
        from_brand = pw.product_name(env={})
        self.assertTrue(from_brand)
        self.assertEqual(from_brand, pw.validate_product_name(from_brand))
        self.assertEqual(
            pw.product_name(env={"PRODUCT_NAME": "Custom Shell"}),
            "Custom Shell",
        )
        with tempfile.TemporaryDirectory() as tmp:
            bad_brand = Path(tmp) / "brand.rs"
            bad_brand.write_text("pub const NAME: &str = \"missing macro\";", encoding="utf-8")
            with self.assertRaises(ValueError):
                pw.product_name(brand_rs=bad_brand, env={})

    def test_bootstrap_cdylib_zip_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for item in [
                "orbit_browser.dll",
                "orbit_browser_helper.dll",
                "Release/bootstrap.exe",
                "Release/libcef.lib",
                "LICENSE.txt",
                "CREDITS.html",
                "Resources/locales/en-US.pak",
                "Resources/icudtl.dat",
                "Resources/chrome_100_percent.pak",
                "Resources/chrome_200_percent.pak",
                "Resources/resources.pak",
                *("Release/" + file for file in pw.RUNTIME),
            ]:
                path = root / item
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(item, encoding="utf-8")

            args = (root / "orbit_browser.dll", root, root / "dist")
            archive = pw.package(
                *args,
                name="Sample Shell",
                helper_dll=root / "orbit_browser_helper.dll",
            )
            self.assertEqual(archive.name, "Sample Shell-windows-x64.zip")
            with ZipFile(archive) as result:
                self.assertEqual(
                    result.read("Sample Shell/Sample Shell.exe"),
                    b"Release/bootstrap.exe",
                )
                self.assertEqual(
                    result.read("Sample Shell/Sample Shell.dll"),
                    b"orbit_browser.dll",
                )
                self.assertEqual(
                    result.read("Sample Shell/Sample Shell Helper.exe"),
                    b"Release/bootstrap.exe",
                )
                self.assertEqual(
                    result.read("Sample Shell/Sample Shell Helper.dll"),
                    b"orbit_browser_helper.dll",
                )
                self.assertIn("Sample Shell/locales/en-US.pak", result.namelist())
                self.assertIn("Sample Shell/libcef.dll", result.namelist())
                self.assertNotIn("Sample Shell/libcef.lib", result.namelist())

            with self.assertRaises(FileNotFoundError):
                pw.package(
                    *args,
                    name="Sample Shell",
                    helper_dll=root / "missing_helper.dll",
                )

            with self.assertRaises(ValueError):
                pw.package(*args, name="../unsafe")
            with self.assertRaises(ValueError):
                pw.package(*args, name="TrailingSpace ")

            (root / "Release/libcef.dll").unlink()
            with self.assertRaises(FileNotFoundError):
                pw.package(*args, name="Sample Shell")

    @patch.object(pw, "urlopen", return_value=io.BytesIO(b"tampered"))
    def test_checksum_verified_before_extraction(self, _):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                pw.download(Path(tmp))
            self.assertFalse(list(Path(tmp).iterdir()))


if __name__ == "__main__":
    unittest.main()
