# SPDX-License-Identifier: GPL-3.0-or-later
"""Java programs (JAR and CLASS): what each class calls, read from its constant pool."""
import io
import struct
import zipfile

from .detectors import Finding, Sample, check_yara, identify

MAX_CLASSES = 50_000
MAX_CODE = 200 * 1024 * 1024
MAX_STRINGS = 50 * 1024 * 1024
# Size in bytes of each kind of constant, not counting its tag.
CONSTANT_SIZES = {3: 4, 4: 4, 5: 8, 6: 8, 7: 2, 8: 2, 9: 4, 10: 4, 11: 4, 12: 4, 15: 3, 16: 2,
                  17: 4, 18: 4, 19: 2, 20: 2}

EXECUTES = {"java/lang/Runtime.exec", "java/lang/ProcessBuilder.start"}
DOWNLOADS = {"java/net/URL.openStream", "java/net/URL.openConnection", "java/net/http/HttpClient.send",
             "java/nio/channels/Channels.newChannel"}
LOADS_CODE = {"defineClass", "defineAnonymousClass", "defineHiddenClass"}
DECRYPTS = {"javax/crypto/Cipher.doFinal", "javax/crypto/CipherInputStream.<init>"}
SCREEN = {"java/awt/Robot.createScreenCapture"}
CONNECTS = {"java/net/Socket.<init>", "java/net/Socket.connect"}


def parse_class(data):
    """Returns (called methods as 'class.method', text constants)."""
    if data[:4] != b"\xca\xfe\xba\xbe":
        raise ValueError("not a class file")
    count = struct.unpack_from(">H", data, 8)[0]
    offset, index, pool = 10, 1, {}
    while index < count:
        tag = data[offset]
        offset += 1
        if tag == 1:
            size = struct.unpack_from(">H", data, offset)[0]
            pool[index] = data[offset + 2:offset + 2 + size]
            offset += 2 + size
        else:
            size = CONSTANT_SIZES[tag]
            if tag in (7, 8):
                pool[index] = (tag, struct.unpack_from(">H", data, offset)[0])
            elif tag in (9, 10, 11, 12):
                pool[index] = (tag, *struct.unpack_from(">HH", data, offset))
            offset += size
        index += 2 if tag in (5, 6) else 1

    def text(position):
        value = pool.get(position, b"")
        return value.decode("utf-8", "replace") if isinstance(value, bytes) else ""

    methods, strings = set(), []
    for value in pool.values():
        if isinstance(value, bytes):
            continue
        if value[0] == 8:
            strings.append(pool.get(value[1], b""))
        elif value[0] in (10, 11):
            owner, name = pool.get(value[1]), pool.get(value[2])
            if isinstance(owner, tuple) and isinstance(name, tuple):
                methods.add(f"{text(owner[1])}.{text(name[1])}")
    return methods, [s for s in strings if isinstance(s, bytes)]


def _classes(sample):
    """Yields (name, content) of every class in the file."""
    if identify(sample.data)[0] == "class":
        yield sample.name, sample.data
        return
    count = size = 0
    with zipfile.ZipFile(io.BytesIO(sample.data)) as archive:
        for entry in archive.infolist():
            # Some malware ends the name with a slash so that tools take it for a folder.
            if not entry.filename.rstrip("/").endswith(".class"):
                continue
            count += 1
            if count > MAX_CLASSES or size > MAX_CODE:
                sample.partial = True
                return
            entry.flag_bits &= ~1
            try:
                with archive.open(entry) as f:
                    content = f.read(MAX_CODE - size + 1)
            except Exception:
                sample.partial = True
                continue
            size += len(content)
            yield entry.filename.rstrip("/"), content


def check_jar(sample):
    kind = identify(sample.data)[0]
    if kind != "class":
        if sample.data[:4] != b"PK\x03\x04":
            return None
        try:
            with zipfile.ZipFile(io.BytesIO(sample.data)) as archive:
                if not any(n.rstrip("/").endswith(".class") for n in archive.namelist()):
                    return None
        except zipfile.BadZipFile:
            return None

    downloads_and_runs, encrypted_code, runs = [], [], []
    used, texts, text_size, count = set(), [], 0, 0
    for name, content in _classes(sample):
        count += 1
        try:
            methods, strings = parse_class(content)
        except Exception:  # damaged class
            sample.partial = True
            continue
        used |= methods & (SCREEN | CONNECTS | EXECUTES)
        loads = any(m.rsplit(".", 1)[-1] in LOADS_CODE for m in methods)
        if methods & EXECUTES:
            runs.append(name)
            if methods & DOWNLOADS:
                downloads_and_runs.append(name)
        if loads and methods & DECRYPTS:
            encrypted_code.append(name)
        for text in strings:
            if text_size < MAX_STRINGS:
                texts.append(text)
                text_size += len(text)

    def names(items):
        return {"names": ", ".join(items[:3]) + (f" (+{len(items) - 3})" if len(items) > 3 else "")}

    findings = []
    if encrypted_code:
        findings.append(Finding("high", "jar", "jar.encrypted_code", names(encrypted_code), "T1027.013"))
    if downloads_and_runs:
        findings.append(Finding("medium", "jar", "jar.download_run", names(downloads_and_runs), "T1105"))
    elif runs:
        findings.append(Finding("low", "jar", "jar.runs_programs", names(runs), "T1059"))
    if used & SCREEN and used & CONNECTS and used & EXECUTES:
        findings.append(Finding("high", "jar", "jar.remote_control", mitre="T1219"))
    # The texts of all classes together, because clues are often spread among them.
    for finding in check_yara(Sample(sample.name, b"\n".join(texts), "")):
        finding.module = "jar"
        findings.append(finding)
    findings.append(Finding("info", "jar", "jar.classes", {"count": count}))
    return findings
