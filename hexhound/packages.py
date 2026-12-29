# SPDX-License-Identifier: GPL-3.0-or-later
"""TAR archives, compressed files (GZIP, BZIP2, XZ, ZSTD) and Linux packages (DEB and Arch).

Everything is read as a stream, one file at a time, and nothing is written to disk.
"""
import bz2
import gzip
import io
import lzma
import re
import tarfile
from dataclasses import dataclass

from .detectors import Finding, escapes, identify

try:
    from compression import zstd
except ImportError:  # before Python 3.14
    from backports import zstd

KINDS = ("tar", "gzip", "bz2", "xz", "zst", "deb")
MAX_STREAM = 4 * 1024 * 1024 * 1024  # decompressed bytes, read or skipped
MAX_MEMORY = 512 * 1024 * 1024  # a compressed file may ask for much more
MAX_SCRIPT = 1024 * 1024
BLOCK = 64 * 1024

DEBIAN_SCRIPTS = {"preinst", "postinst", "prerm", "postrm", "config"}
# Things that an honest install script does not need. It runs with full control of the system.
_SHELL = r"(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:env\s+)?(?:ba|da|z|k)?sh\b"
_GET = r"\b(?:curl|wget)\b"
DANGEROUS_COMMANDS = {
    "download | sh": rf"{_GET}[^\n|;]{{0,300}}\|\s*{_SHELL}|\b(?:sh|bash|python3?|perl|node)\s+(?:-c|<)?\s*[\"'<(]*\$?\({_GET}|"
                     rf"\b(?:sh|bash)\s+<\({_GET}",
    "download + chmod +x": rf"{_GET}[\s\S]{{0,500}}?\bchmod\s+(?:-\w+\s+)?(?:[ugoa]*\+\w*x|[0-7]?7[0-7]{{2}})\b",
    "base64 | sh": rf"\bbase64\s+(?:-d|-D|--decode)\b[^\n|]{{0,300}}\|\s*{_SHELL}",
    "/dev/tcp": r"/dev/(?:tcp|udp)/",
    "nc -e": r"\b(?:nc|ncat|netcat)\b[^\n]{0,100}\s-e\s",
    "authorized_keys": r"\bauthorized_keys\b",
    "ld.so.preload": r"\bld\.so\.preload\b",
    "NOPASSWD": r"\bNOPASSWD\b",
}


class LimitReached(Exception):
    pass


@dataclass
class Member:
    name: str
    size: int
    mode: int
    stream: object

    def read(self, limit):
        """The content, or LimitReached if it is larger."""
        content = self.stream.read(limit + 1)
        if len(content) > limit:
            raise LimitReached
        return content


class _Xz:
    """Like lzma.LZMAFile, but with a limit on the memory that the file may ask for."""

    def __init__(self, data):
        self.data, self.position, self.decoder = data, 0, None

    def read(self, size):
        output = bytearray()
        while len(output) < size:
            if self.decoder is None or self.decoder.eof:
                if self.decoder:
                    self.position -= len(self.decoder.unused_data)
                    while self.data[self.position:self.position + 4] == b"\0\0\0\0":
                        self.position += 4
                if self.position >= len(self.data):
                    break
                self.decoder = lzma.LZMADecompressor(memlimit=MAX_MEMORY)
            block = b""
            if self.decoder.needs_input:
                block = self.data[self.position:self.position + BLOCK]
                self.position += len(block)
                if not block:
                    raise EOFError("truncated file")
            output += self.decoder.decompress(block, size - len(output))
        return bytes(output)


class _Stream:
    """Lets the start be examined without losing it, and stops endless files."""

    def __init__(self, source):
        self.source, self.start, self.left = source, b"", MAX_STREAM

    def peek(self, size):
        while len(self.start) < size:
            block = self.source.read(size - len(self.start))
            if not block:
                break
            self.start += block
        return self.start

    def read(self, size=-1):
        if size is None or size < 0:
            raise ValueError("unlimited read")
        output, self.start = self.start[:size], self.start[size:]
        while len(output) < size:
            block = self.source.read(min(size - len(output), 4 * 1024 * 1024))
            if not block:
                break
            output += block
        self.left -= len(output)
        if self.left < 0:
            raise LimitReached
        return output


def _open(data, kind):
    if kind == "gzip":
        return _Stream(gzip.GzipFile(fileobj=io.BytesIO(data)))
    if kind == "bz2":
        return _Stream(bz2.BZ2File(io.BytesIO(data)))
    if kind == "xz":
        return _Stream(_Xz(data))
    if kind == "zst":
        return _Stream(zstd.ZstdFile(io.BytesIO(data)))
    return _Stream(io.BytesIO(data))


def _is_tar(start):
    return start[257:262] == b"ustar"


def _tar_members(stream, prefix=""):
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for info in archive:
            if info.isfile():
                name = info.name[2:] if info.name.startswith("./") else info.name
                yield Member(prefix + name, info.size, info.mode, archive.extractfile(info))


def _deb_members(data):
    """A DEB is an old 'ar' archive with two TAR archives: the scripts and the files."""
    position = 8
    while position + 60 <= len(data):
        header = data[position:position + 60]
        if header[58:60] != b"`\n":
            raise ValueError("damaged package")
        name, size = header[:16].decode("latin-1").strip().rstrip("/"), int(header[48:58])
        content = data[position + 60:position + 60 + size]
        if len(content) < size:
            raise EOFError("truncated package")
        position += 60 + size + size % 2
        part = name.split(".")[0]
        if part in ("control", "data") and ".tar" in name:
            yield from _tar_members(_open(content, identify(content)[0]), part + "/")
        elif name != "debian-binary":
            yield Member(name, size, 0, io.BytesIO(content))


def members(data, kind, name=""):
    """Every file inside, in order. Each one must be read before asking for the next."""
    if kind == "deb":
        yield from _deb_members(data)
        return
    stream = _open(data, kind)
    if _is_tar(stream.peek(512)):
        yield from _tar_members(stream)
    else:
        inner = re.sub(r"\.(?:gz|bz2|xz|zst|gzip)$", "", name, flags=re.I)
        yield Member(inner if inner and inner != name else "content", 0, 0, stream)


def is_system_package(data, kind):
    """DEB, or Arch: its first files describe the package."""
    if kind == "deb":
        return True
    try:
        first = next(members(data, kind), None)
        return bool(first) and first.name in (".PKGINFO", ".BUILDINFO", ".MTREE", ".INSTALL")
    except Exception:
        return False


def _description(text):
    """Name and version from the control file of a DEB or the .PKGINFO of Arch."""
    def value(*names):
        for name in names:
            match = re.search(rf"^{name}\s*[:=]\s*(.{{1,200}})$", text, re.M)
            if match:
                return match.group(1).strip()
        return "?"
    return {"name": value("Package", "pkgname"), "version": value("Version", "pkgver"),
            "author": value("Maintainer", "packager")}


def check_package(sample):
    kind, _ = identify(sample.data)
    if kind not in KINDS:
        return None
    findings, scripts, dangerous, privileged, outside, preload = [], [], [], [], [], False
    count = 0

    def add(severity, key, mitre="", **values):
        findings.append(Finding(severity, "package", key, values, mitre))

    system = is_system_package(sample.data, kind)
    try:
        for member in members(sample.data, kind, sample.name):
            count += 1
            path = member.name.removeprefix("data/") if kind == "deb" else member.name
            if escapes(path):
                outside.append(member.name)
            if member.mode & 0o6000:
                privileged.append(path)
            if path.lstrip("/") == "etc/ld.so.preload":
                preload = True
            if kind == "deb" and member.name.startswith("control/"):
                is_script = path.removeprefix("control/") in DEBIAN_SCRIPTS
                is_description = path == "control/control"
            else:
                is_script, is_description = system and path == ".INSTALL", system and path == ".PKGINFO"
            if is_script or is_description:
                text = member.read(MAX_SCRIPT).decode("utf-8", "replace")
                if is_description:
                    add("info", "package.summary", **_description(text))
                    continue
                scripts.append(path)
                code = re.sub(r"^\s*#.*$", "", text, flags=re.M)
                found = [label for label, pattern in DANGEROUS_COMMANDS.items() if re.search(pattern, code)]
                if found:
                    dangerous.append(f"{path}: {', '.join(found)}")
    except Exception:  # damaged, too large or asking for too much memory
        sample.partial = True

    if dangerous:
        add("high", "package.dangerous_script", "T1204.002", names="; ".join(dangerous))
    elif scripts:
        add("info", "package.scripts", names=", ".join(scripts))
    if preload:
        add("high", "package.preload", "T1574.006")
    if outside:
        add("high", "package.outside_path", names=", ".join(outside[:5]))
    if privileged:
        add("low", "package.privileged", "T1548.001", names=", ".join(privileged[:5]))
    add("info", "package.entries", count=count)
    return findings
