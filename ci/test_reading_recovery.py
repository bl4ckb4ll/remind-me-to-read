"""Crash and transfer controls. All data is synthetic. No device required."""
import hashlib
from contextlib import redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import sqlite3
import sys
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from reading_snapshot import capture, source_record
from test_legacy_convert import convert, produce, SAMPLE_BYTES

spec = importlib.util.spec_from_file_location("device_state", Path(__file__).with_name("device-state.py"))
device = importlib.util.module_from_spec(spec)
spec.loader.exec_module(device)


def transaction(root, mode="DELETE", commit=False, offset=9):
    root.mkdir()
    produce(root)
    writer = sqlite3.connect(root / "reading.sqlite")
    try:
        actual = writer.execute("PRAGMA journal_mode=" + mode).fetchone()[0]
        assert actual.upper() == mode
        writer.execute("PRAGMA cache_size=5")
        writer.execute("UPDATE books SET char_offset=?", (offset,))
        writer.executemany("INSERT INTO sessions VALUES (?,1,2,22,20)", [(i,) for i in range(2, 9002)])
        writer.commit()
        writer.execute("BEGIN IMMEDIATE")
        writer.execute("UPDATE books SET char_offset=24")
        writer.execute("UPDATE sessions SET seconds=19")
        if commit:
            writer.commit()
        # Freeze bytes while the writer is idle, before rollback or close.
        return {path.name: path.read_bytes() for path in root.glob("reading.sqlite*")}
    finally:
        writer.rollback()
        writer.close()


def pack(path, components):
    with tarfile.open(path, "w") as out:
        entries = [("databases/" + k, v) for k, v in components.items()]
        for name, data in entries + [("files/epubs/sample.txt", SAMPLE_BYTES)]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            out.addfile(info, io.BytesIO(data))


def fixture_capture(path, components):
    # These bytes model the device's two observations BEFORE any transport fault.
    pack(path, components)
    original = path.read_bytes()
    line = hashlib.sha256(original).hexdigest().encode() + b"\n"
    source_record(path).write_bytes(line * 2)
    return original


def position_and_edits(records):
    return records["books"][0]["char_offset"], sum(s["seconds"] == 19 for s in records["sessions"])


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "capture.tar"
        self.target = self.root / "backup.zip"

    def reject(self, reason):
        with self.assertRaisesRegex(ValueError, reason):
            device.examine(self.source, legacy=True)
        with self.assertRaisesRegex(ValueError, reason):
            convert.convert(self.source, self.target)
        self.assertFalse(self.target.exists())
        self.assertFalse(Path(str(self.target) + ".partial").exists())

    def test_interruption_and_commit(self):
        for mode in ("DELETE", "WAL", "PERSIST", "TRUNCATE"):
            for committed in (False, True):
                with self.subTest(mode=mode, committed=committed):
                    data = transaction(self.root / (mode + str(committed)), mode, committed)
                    original = fixture_capture(self.source, data)
                    if not committed and mode == "DELETE":
                        # Without rollback data this must really expose uncommitted edits.
                        raw = self.root / "stripped"
                        raw.write_bytes(data["reading.sqlite"])
                        db = sqlite3.connect(raw)
                        try:
                            self.assertGreater(db.execute("SELECT count(*) FROM sessions WHERE seconds=19").fetchone()[0], 0)
                        finally:
                            db.close()
                    expected = (24, 9001) if committed else (9, 0)
                    for legacy in (True, False):
                        rows = device.examine(self.source, legacy)["tables"]
                        self.assertEqual(position_and_edits(rows), expected)
                        self.assertEqual(len(rows["sessions"]), 9001)
                    convert.convert(self.source, self.target)
                    with zipfile.ZipFile(self.target) as archive:
                        records = json.loads(archive.read("database.json"))
                    self.assertEqual(len(records["sessions"]), 9001)
                    self.assertEqual(position_and_edits(records), expected)
                    self.assertEqual(self.source.read_bytes(), original)
                    self.target.unlink()

    def test_transfer_damage_and_wrong_history(self):
        a = transaction(self.root / "a")
        b = transaction(self.root / "b", offset=12)
        journal = "reading.sqlite-journal"
        self.assertEqual(a["reading.sqlite"], b["reading.sqlite"])
        self.assertEqual(len(a[journal]), len(b[journal]))
        self.assertNotEqual(a[journal], b[journal])
        fixture_capture(self.source, a)
        for replacement in (None, b"", a[journal][:len(a[journal]) // 2], b[journal]):
            altered = dict(a)
            if replacement is None:
                del altered[journal]
            else:
                altered[journal] = replacement
            pack(self.source, altered)
            self.reject("both source observations")
        original = fixture_capture(self.source, a)
        source_record(self.source).unlink()
        self.reject("Missing source evidence")
        with self.assertRaisesRegex(ValueError, "sidecars require"):
            device.inspect_unverified(self.source)
        self.assertEqual(self.source.read_bytes(), original)

    def test_malformed_snapshots(self):
        a = transaction(self.root / "a")
        for extra, error in [
                ({"reading.sqlite-journal": b"short"}, "journal header"),
                ({"reading.sqlite-journal": a["reading.sqlite-journal"][:512]}, "first rollback segment"),
                ({"reading.sqlite-journal": a["reading.sqlite-journal"][:20] + bytes(128)}, "sector size"),
                ({"reading.sqlite-wal": b""}, "Mixed rollback"),
                ({"reading.sqlite-extra": b""}, "Unexpected reading"),
                ({"./reading.sqlite-journal": b""}, "Noncanonical")]:
            fixture_capture(self.source, {**a, **extra})
            self.reject(error)

    def test_archive_only_does_not_qualify_device_or_hide_bad_capture(self):
        self.source = produce(self.root)
        receipt = source_record(self.source)
        original = receipt.read_bytes()
        receipt.unlink()
        self.reject("Missing source evidence")
        report = io.StringIO()
        with redirect_stdout(report):
            device.inspect_unverified(self.source)
        self.assertIn("UNVERIFIED bare archive, books=1", report.getvalue())
        self.assertFalse(self.target.exists())
        for flags in ([], ["--archive-only"]):
            run = subprocess.run([sys.executable, convert.__file__, *flags, self.source, self.target],
                                 capture_output=True, text=True, check=False)
            self.assertNotEqual(run.returncode, 0)
            self.assertIn("unrecognized arguments" if flags else "Missing source evidence", run.stderr)
            self.assertFalse(self.target.exists())
        receipt.write_bytes(original[:65] + b"f" * 64 + b"\n")
        self.reject("both source observations")
        with self.assertRaisesRegex(ValueError, "both source observations"):
            device.inspect_unverified(self.source)

    def test_capture_measures_source_twice_and_keeps_unverified_bytes(self):
        data = produce(self.root).read_bytes()
        for name, second, transferred in [("ok", data, data), ("changed", b"other", data),
                                           ("short", data, data[:1000])]:
            output = self.root / name
            observations = iter((data, second))

            def adb(argv, **kwargs):
                self.assertEqual(argv[:6], ["adb", "-s", "test", "shell", "-T", "run-as"])
                self.assertTrue(kwargs["check"])
                if argv[-2:] == ["sh", "-s"]:
                    self.assertIn(b"tar -cf - databases files shared_prefs | sha256sum", kwargs["input"])
                    line = hashlib.sha256(next(observations)).hexdigest().encode() + b"  -\n"
                    return subprocess.CompletedProcess(argv, 0, line)
                self.assertEqual(argv[-6:], ["tar", "-cf", "-", "databases", "files", "shared_prefs"])
                kwargs["stdout"].write(transferred)
                return subprocess.CompletedProcess(argv, 0)

            with patch("reading_snapshot.subprocess.run", side_effect=adb):
                if name == "ok":
                    capture("test", output, True)
                    self.assertEqual(position_and_edits(device.examine(output, True)["tables"]), (9, 0))
                else:
                    with self.assertRaisesRegex(ValueError, "transfer incomplete"):
                        capture("test", output, True)
                    self.assertFalse(source_record(output).exists())
                with self.assertRaisesRegex(ValueError, "replace"):
                    capture("test", output, True)
            self.assertEqual(output.read_bytes(), transferred)
