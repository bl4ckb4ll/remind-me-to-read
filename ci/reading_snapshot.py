"""Match a stopped reading app capture, then let SQLite recover a private copy.

The detached hashes must come from the source. Hashing an old TAR twice
cannot establish that a missing or shortened journal was complete.
"""
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import struct
import subprocess
import tarfile
import tempfile
from contextlib import contextmanager

PACKAGE = "org.isomorphisms.remindmetoread"
DB = "databases/reading.sqlite"
SUFFIXES = ("", "-journal", "-wal", "-shm")
MAX_COMPONENT = 16 * 1024 * 1024


def source_record(path):
    return Path(str(path) + ".source.sha256")


def exclusive(path):
    return os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb")


def capture(serial, destination, include_preferences):
    """Called after force-stop. Preserve a failed copy for diagnosis, never bless it."""
    output = Path(destination)
    record = source_record(output)
    if os.path.lexists(output) or os.path.lexists(record):
        raise ValueError("Refusing to replace a prior capture or source record")
    adb = ["adb", "-s", serial, "shell", "-T", "run-as", PACKAGE]
    # Fixed Android commands only. Require a remote status for both tar and sha256sum.
    command = ["tar", "-cf", "-", "databases", "files"]
    if include_preferences:
        command.append("shared_prefs")

    def measure():
        script = "set -o pipefail || exit 1\n" + " ".join(command) + " | sha256sum\n"
        line = subprocess.run(adb + ["sh", "-s"], input=script.encode(),
                              stdout=subprocess.PIPE, check=True).stdout
        match = re.fullmatch(rb"([0-9a-f]{64})[ \t]+-\r?\n", line)
        if not match:
            raise ValueError("Missing source-side TAR checksum")
        return match[1]

    before = measure()
    with exclusive(output) as target:
        subprocess.run(adb + command, stdout=target, check=True)
        target.flush()
        os.fsync(target.fileno())
    after = measure()
    with output.open("rb") as copy:
        observed = hashlib.file_digest(copy, "sha256").hexdigest().encode()
    if before != after or observed != before:
        raise ValueError("Source changed or transfer incomplete. Keep the unverified TAR and installed app")
    with exclusive(record) as target:
        target.write(before + b"\n" + after + b"\n")
        target.flush()
        os.fsync(target.fileno())


def index_members(archive, witnessed):
    indexed = {}
    for member in archive:
        name = member.name.removeprefix("./")
        path = PurePosixPath(name)
        if not name or path.is_absolute() or ".." in path.parts or str(path) != name:
            raise ValueError("Noncanonical rescue TAR path")
        if name.startswith(DB) and name not in {DB + suffix for suffix in SUFFIXES}:
            raise ValueError("Unexpected reading database component")
        if member.isdir() and not name.startswith(DB):
            continue
        if not member.isfile() or name in indexed:
            raise ValueError("Special or duplicate rescue TAR member")
        if name.startswith(DB) and member.size > MAX_COMPONENT:
            raise ValueError("Reading database component exceeds rescue limit")
        indexed[name] = member
    if DB not in indexed:
        raise ValueError("Missing private reading.sqlite")
    rollback = DB + "-journal" in indexed
    wal = DB + "-wal" in indexed
    shm = DB + "-shm" in indexed
    if (rollback or wal or shm) and not witnessed:
        raise ValueError("SQLite sidecars require source evidence")
    if rollback and (wal or shm):
        raise ValueError("Mixed rollback and WAL capture")
    if shm and not wal:
        raise ValueError("Missing write-ahead log for shared memory")
    return indexed


def check_rollback(data):
    # SQLite can ignore an unrecognizable journal. Check the first header,
    # but never use it to infer that every later segment was transferred.
    if not data or data[:28] == bytes(28):
        return  # TRUNCATE or PERSIST after commit
    if len(data) < 28 or data[:8] != bytes.fromhex("d9d505f920a163d7"):
        raise ValueError("Unrecognized rollback journal header")
    count, _, _, sector, page = struct.unpack_from(">5I", data, 8)
    sizes = {1 << exponent for exponent in range(9, 17)}
    if sector not in sizes or page not in sizes:
        raise ValueError("Invalid rollback page or sector size")
    minimum = 1 if count == 0xffffffff else count
    if not minimum or len(data) < sector + minimum * (page + 8):
        raise ValueError("Incomplete first rollback segment")


@contextmanager
def snapshot(path, *, archive_only=False):
    record = source_record(path)
    witnessed = os.path.lexists(record)
    if witnessed and (record.is_symlink() or not record.is_file()):
        raise ValueError("Source evidence must be a regular file")
    if not witnessed and not archive_only:
        raise ValueError("Missing source evidence. Preserve the original TAR and re-capture from the installed app")
    # Never reopen an unchecked path after measuring the input.
    with tempfile.TemporaryFile() as frozen:
        digest = hashlib.sha256()
        with open(path, "rb") as original:
            while block := original.read(131072):
                digest.update(block)
                frozen.write(block)
        if witnessed:
            expected = (digest.hexdigest() + "\n").encode() * 2
            with record.open("rb") as source:
                if source.read(len(expected) + 1) != expected:
                    raise ValueError("TAR does not match both source observations")
        frozen.seek(0)
        with tarfile.open(fileobj=frozen, mode="r:*") as archive:
            members = index_members(archive, witnessed)
            with tempfile.TemporaryDirectory(prefix="reading-recovery-") as directory:
                root = Path(directory)
                for suffix in ("", "-journal", "-wal"):
                    key = DB + suffix
                    if key not in members:
                        continue
                    with archive.extractfile(members[key]) as stream:
                        data = stream.read(MAX_COMPONENT + 1)
                    if len(data) != members[key].size:
                        raise ValueError("Short SQLite component")
                    if suffix == "-journal":
                        check_rollback(data)
                    (root / ("reading.sqlite" + suffix)).write_bytes(data)
                # Rebuild the WAL index. Never resurrect old locks from -shm.
                # SQLite needs write access here for hot rollback, never on the source.
                database = root / "reading.sqlite"
                connection = sqlite3.connect(database.as_uri() + "?mode=rw", uri=True)
                try:
                    if connection.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                        raise ValueError("Recovered database failed integrity check")
                    if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
                        raise ValueError("Recovered database has inconsistent references")
                    connection.execute("PRAGMA query_only=ON")
                    yield archive, members, connection
                finally:
                    connection.close()
