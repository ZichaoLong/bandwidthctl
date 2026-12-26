"""Inject an abrupt interruption between individual package writes in a private root."""
import argparse
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


class Interrupted(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        path = Path(__file__).resolve().parents[1] / "packaging/manage.py"
        spec = importlib.util.spec_from_file_location("installer", path)
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)
        self.addCleanup(os.chdir, Path.cwd())

    def call(self, action="install", resume=False, minimal=False):
        self.m.manage(argparse.Namespace(destdir=self.root, action=action, resume=resume,
                                         purge=False, packaging_only=minimal))

    def fail(self, action):
        write = self.m.write
        count = 0

        def inject(*args):
            nonlocal count
            count += 1
            write(*args)
            if count == 3:
                raise OSError("power outage")

        with patch.object(self.m, "write", side_effect=inject), self.assertRaises(OSError):
            self.call(action)

    def test_require_exact_retry_and_preserve_edits(self):
        self.fail("install")
        with self.assertRaises(ValueError):
            self.call()
        with self.assertRaises(ValueError):
            self.call("uninstall", True)
        unit = self.root / self.m.UNIT
        data = unit.read_bytes()
        unit.write_text("manual edit")
        with self.assertRaises(RuntimeError):
            self.call(resume=True)
        self.assertEqual(unit.read_text(), "manual edit")
        unit.write_bytes(data)
        self.call(resume=True)
        self.assertFalse((self.root / "var/lib/bandwidthctl/pending.json").exists())
        self.fail("upgrade")
        with self.assertRaises(ValueError):
            self.call("upgrade", True, True)
        self.call("upgrade", True)
        self.call("uninstall")

    def test_resume_after_receipt_published(self):
        self.call()
        orig = Path.unlink

        def stop(path, *args, **kw):
            if path.name == "pending.json":
                raise OSError("power outage")
            orig(path, *args, **kw)

        with patch.object(Path, "unlink", stop), self.assertRaises(OSError):
            self.call("upgrade", minimal=True)
        with self.assertRaises(ValueError):
            self.call("upgrade", resume=True)
        self.call("upgrade", resume=True, minimal=True)
        self.assertFalse((self.root / "var/lib/bandwidthctl/pending.json").exists())

    def test_resume_partial_removal(self):
        self.call()
        orig = Path.unlink

        def stop(path, *args, **kw):
            orig(path, *args, **kw)
            if path == self.root / self.m.UNIT:
                raise OSError("power outage")

        with patch.object(Path, "unlink", stop), self.assertRaises(OSError):
            self.call("uninstall")
        self.call("uninstall", True)
        self.assertFalse((self.root / self.m.STATE).exists())
        self.assertTrue((self.root / self.m.CONFIG).exists())
