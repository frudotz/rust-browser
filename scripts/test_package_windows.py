import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import package_windows as pw


class WindowsPackageTests(unittest.TestCase):
    def test_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for item in ["app.exe", "probe.dll", "Release/bootstrap.exe", "LICENSE.txt",
                         "CREDITS.html", "Resources/locales/en-US.pak", "Resources/icudtl.dat",
                         "Resources/chrome_100_percent.pak", "Resources/chrome_200_percent.pak",
                         "Resources/resources.pak", "Release/libcef.lib",
                         *("Release/" + file for file in pw.RUNTIME)]:
                path = root / item
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(item)
            args = root / "app.exe", root / "probe.dll", root, root / "dist"
            archive = pw.package(*args, name="New Name")
            self.assertEqual(archive.name, "New Name-windows-x64.zip")
            with ZipFile(archive) as result:
                self.assertEqual(result.read("New Name/New Name.exe"), b"app.exe")
                self.assertEqual(result.read("New Name/New Name Host.exe"), b"Release/bootstrap.exe")
                self.assertEqual(result.read("New Name/New Name Host.dll"), b"probe.dll")
                self.assertIn("New Name/locales/en-US.pak", result.namelist())
                self.assertNotIn("New Name/libcef.lib", result.namelist())
            with self.assertRaises(ValueError):
                pw.package(*args, name="../unsafe")
            (root / "Release/libcef.dll").unlink()
            with self.assertRaises(FileNotFoundError):
                pw.package(*args)

    @patch.object(pw, "urlopen", return_value=io.BytesIO(b"tampered"))
    def test_checksum_before_extraction(self, _):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                pw.download(Path(tmp))
            self.assertFalse(list(Path(tmp).iterdir()))


if __name__ == "__main__":
    unittest.main()
