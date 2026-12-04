"""Reference images must be completely readable inside the selected capture filter."""

from contextlib import redirect_stderr
import io
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


builder = runpy.run_path(str(Path(__file__).with_name("build-reference-baseline.py")))
build = builder["main"]


class ReferenceBaseline(unittest.TestCase):
    def test_safe_location_requires_every_copy(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            copies = ["Windows/System32/tool.exe", "Windows/SysWOW64/tool.exe"]
            for name in copies:
                path = root / name
                path.parent.mkdir(parents=True)
                path.write_bytes(b"same contents")
            safe = {"fixed_volume": True, "user_writable": False}
            unsafe = {"fixed_volume": False, "user_writable": True}
            for left, right, expected in [
                (safe, safe, safe), (safe, unsafe, unsafe), (safe, {}, {}),
                ({}, safe, {}), ({}, unsafe, unsafe), (unsafe, {}, unsafe),
            ]:
                with self.subTest(left=left, right=right):
                    entry, = builder["collect_entries"](
                        root, "C:", True, True, False, dict(zip(copies, (left, right))),
                        "template_image",
                    )
                    location = {key: entry[key] for key in safe if key in entry}
                    self.assertEqual(location, expected)

    def test_unreadable_directory_only_blocks_included_captures(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp).resolve()
            root = work / "image"
            blocked = root / "Users" / "alice"
            blocked.mkdir(parents=True)
            (root / "sample.exe").write_bytes(b"reference fixture")
            key = work / "test.seed"
            key.write_bytes(os.urandom(32))
            out = work / "baseline.json"
            args = ["--root", str(root), "--name", "fixture", "--signing-key", str(key),
                    "--out", str(out)]

            # pathlib uses listdir or scandir depending on the Python version.
            def deny_blocked(original):
                def enumerate_directory(path):
                    if Path(path) == blocked:
                        raise PermissionError(f"access denied to {blocked.name}")
                    return original(path)
                return enumerate_directory

            with patch.object(os, "scandir", deny_blocked(os.scandir)), \
                    patch.object(os, "listdir", deny_blocked(os.listdir)):
                self.assertEqual(build(args), 0)
                self.assertEqual(len(json.loads(out.read_text())["baseline"]["entries"]), 1)
                out.unlink()
                error = io.StringIO()
                with redirect_stderr(error):
                    self.assertEqual(build([*args, "--include-user-profiles"]), 1)
                self.assertIn("access denied to alice", error.getvalue())
                self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
