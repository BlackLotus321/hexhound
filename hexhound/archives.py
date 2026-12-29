# SPDX-License-Identifier: GPL-3.0-or-later
"""ZIP, RAR and 7z archives: what they contain, and the content in memory.

RAR is a closed format. Its list is read here, but the content needs a program: bsdtar, which is free
and comes with macOS, Windows and many Linux systems, or 7-Zip. They never receive the names inside as
arguments, because they are chosen by whoever made the archive.
"""
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import threading
import zipfile
import zlib
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass

TIMEOUT = 120  # seconds


@dataclass
class Entry:
    name: str
    size: int = 0
    encrypted: bool = False
    crc: int | None = None


class MissingTool(Exception):
    """No installed program can read the archive."""


class LimitReached(Exception):
    pass


def list_entries(data, kind):
    """The files in an archive. If even the names are encrypted, returns one encrypted entry without a name."""
    if kind == "zip":
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return [Entry(e.filename, e.file_size, bool(e.flag_bits & 1)) for e in archive.infolist() if not e.is_dir()]
    if kind == "rar":
        import rarfile
        with rarfile.RarFile(io.BytesIO(data)) as archive:
            entries = [Entry(e.filename, e.file_size or 0, e.needs_password(), e.CRC)
                       for e in archive.infolist() if e.is_file()]
            return entries or ([Entry("", encrypted=True)] if archive.needs_password() else [])
    import py7zr
    try:
        with py7zr.SevenZipFile(io.BytesIO(data)) as archive:
            locked = archive.needs_password()
            return [Entry(e.filename, e.uncompressed or 0, locked, e.crc32) for e in archive.list() if not e.is_directory]
    except py7zr.PasswordRequired:
        return [Entry("", encrypted=True)]


def find_embedded(data, start, end):
    """(kind, archive) at the end of a program that extracts itself, or None.

    Only near the start: a signature found much later is more likely to be a coincidence."""
    best = None
    for kind, magic in (("rar", b"Rar!\x1a\x07"), ("7z", b"7z\xbc\xaf\x27\x1c"), ("zip", b"PK\x03\x04")):
        found = data.find(magic, start, min(end, start + 65536))
        if found >= 0 and (best is None or found < best[0]):
            best = found, kind
    return (best[1], data[best[0]:end]) if best else None


def read_files(data, kind, entries, max_files, max_size):
    """Reads a RAR or 7z archive. Returns ([(name, content)], whether it is everything, what went wrong)."""
    readers = [_read_7z] if kind == "7z" else [_read_with_bsdtar_pipe]
    # BCJ2, common in 7z archives with programs, is not supported by the first reader.
    readers += [_read_with_bsdtar_file, _read_with_7zip]
    expected = Counter(e.size for e in entries if not e.encrypted)
    best, notes, available = [], [], False
    for reader in readers:
        files = []
        try:
            for item in reader(data, kind, entries, max_files, max_size):
                files.append(item)
            available = True
        except MissingTool:
            continue
        except LimitReached:
            return files, False, ""
        except Exception as e:
            available = True
            notes.append(str(e) or type(e).__name__)
        # The list and the content must agree. If not, the archive may be made to hide something.
        if Counter(len(content) for _, content in files) == expected:
            return files, True, ""
        if len(files) > len(best):
            best = files
    if not available:
        raise MissingTool
    return best, False, "; ".join(dict.fromkeys(notes))


def _read_7z(data, kind, entries, max_files, max_size):
    import py7zr
    from py7zr.io import Py7zIO, WriterFactory

    class Buffer(Py7zIO):
        def __init__(self, factory):
            self.factory, self.content = factory, io.BytesIO()

        def write(self, s):
            self.factory.left -= len(s)
            if self.factory.left < 0:
                raise LimitReached
            return self.content.write(s)

        def read(self, size=None):
            return self.content.read(size)

        def seek(self, offset, whence=0):
            return self.content.seek(offset, whence)

        def flush(self):
            pass

        def size(self):
            return self.content.getbuffer().nbytes

    class Factory(WriterFactory):
        def __init__(self):
            self.left, self.files = max_size, []

        def create(self, filename):
            if len(self.files) >= max_files:
                raise LimitReached
            self.files.append((filename, Buffer(self)))
            return self.files[-1][1]

    factory = Factory()
    with py7zr.SevenZipFile(io.BytesIO(data)) as archive:
        archive.extractall(factory=factory)
    return [(name, buffer.content.getvalue()) for name, buffer in factory.files]


def find_bsdtar():
    if os.name == "nt":  # by full path: Windows would also look in the folder being analyzed
        path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "tar.exe")
        return path if os.path.isfile(path) else None
    return shutil.which("bsdtar")


def find_7zip():
    if os.name == "nt":
        path = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "7-Zip", "7z.exe")
        return path if os.path.isfile(path) else None
    return shutil.which("7zz") or shutil.which("7z")


@contextmanager
def _temporary_copy(data, kind):
    """The archive as a file, still compressed, deleted right after use."""
    handle, path = tempfile.mkstemp(prefix="hexhound-", suffix="." + kind)
    try:
        with os.fdopen(handle, "wb") as f:
            f.write(data)
        yield path
    finally:
        os.unlink(path)


@contextmanager
def _run(command, data=b""):
    """Starts a program and gives its output. Fails with its own message if it has one."""
    with tempfile.TemporaryFile() as errors:
        process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
            env=os.environ | {"LC_ALL": "C.UTF-8"}, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))

        def feed():
            try:
                with process.stdin:
                    process.stdin.write(data)
            except OSError:  # it stopped reading, for example because the archive is damaged
                pass

        feeder = threading.Thread(target=feed, daemon=True)
        timer = threading.Timer(TIMEOUT, process.kill)
        feeder.start()
        timer.start()
        finished = False
        try:
            yield process.stdout
            finished = True
        finally:
            if finished:
                process.stdout.read(1)  # nothing should be left
                try:
                    process.wait(5)
                except subprocess.TimeoutExpired:
                    pass
            timer.cancel()
            process.kill()
            feeder.join()
            process.stdout.close()
            process.wait()
        if process.returncode:
            errors.seek(0)
            message = " ".join(errors.read(300).decode("utf-8", "replace").split())
            raise OSError(f"{os.path.basename(command[0])}: {message or f'error {process.returncode}'}")


def _read_with_bsdtar_pipe(data, kind, entries, max_files, max_size):
    # The first choice for RAR: given a file, bsdtar may prefer a ZIP hidden at the end of it.
    yield from _convert("@-", data, max_files, max_size)


def _read_with_bsdtar_file(data, kind, entries, max_files, max_size):
    if not find_bsdtar():
        raise MissingTool
    with _temporary_copy(data, kind) as path:
        yield from _convert("@" + path, b"", max_files, max_size)


def _convert(source, data, max_files, max_size):
    """Converts the archive to TAR, a simple format that Python reads by itself."""
    program = find_bsdtar()
    if not program:
        raise MissingTool
    with _run([program, "-c", "-f", "-", "--format", "pax", source], data) as output:
        try:
            with tarfile.open(fileobj=output, mode="r|") as archive:
                for member in archive:
                    if not member.isfile():
                        continue
                    if max_files <= 0 or member.size > max_size:
                        raise LimitReached
                    content = archive.extractfile(member).read()
                    max_files -= 1
                    max_size -= len(content)
                    yield member.name, content
        except tarfile.TarError:
            pass  # nothing readable, or cut in the middle: read_files compares with the list


def _read_with_7zip(data, kind, entries, max_files, max_size):
    """7-Zip writes all the files one after another, so the list says where each one ends."""
    program = find_7zip()
    if not program:
        raise MissingTool
    if any(e.encrypted or e.crc is None for e in entries):
        raise ValueError("7-Zip: the files cannot be told apart")
    if len(entries) > max_files or sum(e.size for e in entries) > max_size:
        raise LimitReached
    with _temporary_copy(data, kind) as path, _run([program, "x", "-so", "-y", "-p", path]) as output:
        for entry in entries:
            content = output.read(entry.size)
            if len(content) != entry.size or zlib.crc32(content) != entry.crc & 0xFFFFFFFF:
                raise ValueError("7-Zip: the content does not match the list")
            yield entry.name, content
