"""Portable regression checks for the inventory census."""

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import runpy
import tempfile
import unittest


census = runpy.run_path(str(Path(__file__).with_name("inventory-scale.py")))["census"]


class InventoryScale(unittest.TestCase):
    def test_link_roots_are_skipped_and_overlapping_real_roots_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            image = root / "image"
            image.mkdir()
            sample = image / "sample.exe"
            sample.write_bytes(b"sample")
            alias = root / "alias"
            try:
                alias.symlink_to(image, target_is_directory=True)
            except OSError as exc:
                self.skipTest(f"cannot create directory symlink: {exc}")
            missing = root / "dangling"
            missing.symlink_to(root / "absent")
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(census([image, alias, missing]), 0)
            report = json.loads(output.getvalue())
            self.assertEqual(report["regular_paths"], 1)
            self.assertEqual(report["directories"], 1)
            self.assertEqual(report["skipped_links"], 2)
            with self.assertRaisesRegex(ValueError, "disjoint roots"):
                census([image, alias / sample.name])


if __name__ == "__main__":
    unittest.main()
