import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import zipfile

from download_hy1_cores import CORES, fetch, unpack


class VerifiedDownloadTests(unittest.TestCase):
    def test_all_artifacts_are_pinned(self):
        for cores in CORES.values():
            self.assertEqual(set(cores), {"hysteria1", "singbox", "xray"})
            for url, digest, member, filename in cores.values():
                self.assertEqual(len(bytes.fromhex(digest)), 32)
                self.assertNotIn("latest", url)
                self.assertTrue(url.startswith("https://github.com/"))

    def test_verified_download_and_rejected_mismatch(self):
        content = b"fixture bytes, not an executable"
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "fixture.download"
            with mock.patch("urllib.request.urlopen", return_value=io.BytesIO(content)):
                fetch("https://example.test/versioned", destination, hashlib.sha256(content).hexdigest())
            self.assertEqual(destination.read_bytes(), content)
            with mock.patch("urllib.request.urlopen", return_value=io.BytesIO(content)):
                with self.assertRaisesRegex(ValueError, "SHA256 mismatch"):
                    fetch("https://example.test/versioned", destination, "00" * 32)
            self.assertFalse(destination.exists())

    def test_only_exact_zip_member_is_copied(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "fixture.zip"
            output = Path(directory) / "core"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("selected/core", b"selected")
                z.writestr("../unexpected", b"must not be extracted")
            unpack(archive, "selected/core", output)
            self.assertEqual(output.read_bytes(), b"selected")
            self.assertFalse((Path(directory).parent / "unexpected").exists())


if __name__ == "__main__":
    unittest.main()
