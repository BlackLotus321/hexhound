# SPDX-License-Identifier: GPL-3.0-or-later
"""ZIP, RAR and 7z archives: what they contain, and the content in memory.

RAR is a closed format. Its list is read here, but the content needs bsdtar, a free program
that comes with macOS, Windows and many Linux systems. It never receives the names inside as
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
from dataclasses import dataclass

TIMEOUT = 120  # seconds


@dataclass
class Entry:
    name: str
    size: int = 0
    encrypted: bool = False


class MissingTool(Exception):
    """bsdtar is needed and is not installed."""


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
            entries = [Entry(e.filename, e.file_size or 0, e.needs_password())
                       for e in archive.infolist() if e.is_file()]
            return entries or ([Entry("", encrypted=True)] if archive.needs_password() else [])
    import py7zr
    try:
        with py7zr.SevenZipFile(io.BytesIO(data)) as archive:
            locked = archive.needs_password()
            return [Entry(e.filename, e.uncompressed or 0, locked) for e in archive.list() if not e.is_directory]
    except py7zr.PasswordRequired:
        return [Entry("", encrypted=True)]


def read_files(data, kind, max_files, max_size):
    """Yields (name, content) of a RAR or 7z archive. Raises LimitReached if something is left out."""
    if kind == "7z":
        try:
            files = _read_7z(data, max_files, max_size)
        except LimitReached:
            raise
        except Exception:  # for example the BCJ2 filter, common in archives with programs
            files = None
        if files is not None:
            yield from files
            return
    yield from _read_with_bsdtar(data, kind, max_files, max_size)


def _read_7z(data, max_files, max_size):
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


def _read_with_bsdtar(data, kind, max_files, max_size):
    program = find_bsdtar()
    if not program:
        raise MissingTool
    if kind == "rar":
        # Through a pipe: given a file, bsdtar may prefer a ZIP hidden at the end of the RAR.
        yield from _convert(program, "@-", data, max_files, max_size)
        return
    handle, path = tempfile.mkstemp(prefix="hexhound-", suffix="." + kind)
    try:
        with os.fdopen(handle, "wb") as f:
            f.write(data)
        yield from _convert(program, "@" + path, b"", max_files, max_size)
    finally:
        os.unlink(path)


def _convert(program, source, data, max_files, max_size):
    """Converts the archive to TAR, a simple format that Python reads by itself."""
    process = subprocess.Popen(
        [program, "-c", "-f", "-", "--format", "pax", source], stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=os.environ | {"LC_ALL": "C.UTF-8"},
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))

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
    try:
        with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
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
        pass  # nothing readable, or cut in the middle: the caller compares with the list
    finally:
        timer.cancel()
        process.kill()
        feeder.join()
        process.stdout.close()
        process.wait()
