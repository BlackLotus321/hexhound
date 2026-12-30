# SPDX-License-Identifier: GPL-3.0-or-later
"""Detection modules. Each one takes a Sample and returns a list of findings,
or None if it does not apply to that kind of file. None of them runs the sample."""
import html
import io
import json
import math
import os
import re
import urllib.error
import urllib.parse
import urllib.request
import warnings
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from . import archives, i18n, keys, outlook, programs
from .i18n import HexHoundError

RULES_DIR = Path(__file__).resolve().parent / "rules"


def user_rules_dir():
    """Rules of the user, kept apart so that an update does not delete them."""
    return i18n.config_file().with_name("rules")


DECOMPRESSION_LIMIT = 20 * 1024 * 1024
MAX_PDF_STREAMS = 200_000
MAX_PDF_TEXT = 100 * 1024 * 1024
SEVERITIES = ("info", "low", "medium", "high", "critical")

EXECUTABLE_EXTENSIONS = {"exe", "scr", "com", "pif", "dll", "bat", "cmd", "ps1", "vbs", "vbe", "js",
                         "jse", "wsf", "hta", "lnk", "msi", "jar", "cpl", "apk"}
HARMLESS_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png",
                       "gif", "txt", "csv", "mp3", "mp4", "html"}
DANGEROUS_VBA = {"shell", "wscript.shell", "createobject", "powershell", "urldownloadtofile",
                 "msxml2.xmlhttp", "adodb.stream", "virtualalloc", "shellexecute", "cmd.exe"}
# LibreOffice macros can be Basic, Python, JavaScript or BeanShell.
DANGEROUS_ODF_CODE = {
    "Shell": r"\bShell\s*\(?\s*[\"'(\w]", "SystemShellExecute": r"SystemShellExecute",
    "os.system": r"\bos\.(?:system|popen|exec\w+)\b", "subprocess": r"\bsubprocess\b",
    "urllib": r"\burllib\b", "getRuntime": r"\bgetRuntime\b", "ProcessBuilder": r"\bProcessBuilder\b",
    "WScript.Shell": r"WScript\.Shell", "powershell": r"\bpowershell\b", "cmd.exe": r"\bcmd\.exe\b",
}
ODF_OPEN_EVENTS = {"dom:load", "office:load-finished", "office:new", "office:start-app", "office:view-created"}
ODF_LABELS = {"spreadsheet": "ods", "text": "odt", "presentation": "odp"}


@dataclass
class Sample:
    name: str
    data: bytes
    sha256: str
    partial: bool = False  # set by a module that could not read everything


@dataclass
class Finding:
    severity: str
    module: str
    key: str
    values: dict = field(default_factory=dict)
    mitre: str = ""
    rule_meta: dict | None = None  # YARA rules bring their own texts
    location: str = ""  # path inside the archive, empty for the file itself

    def texts(self):
        """(title, detail, advice) in the current language."""
        if self.rule_meta is None:
            return i18n.finding_texts(self.key, self.values)
        description = rule_text(self.rule_meta, "description")
        return (rule_text(self.rule_meta, "title") or self.key,
                f"{self.key}. {description}".strip(), rule_text(self.rule_meta, "advice"))


def rule_text(meta, name):
    """Text of a rule in the current language, falling back to English or to the plain name."""
    for key in (f"{name}_{i18n.get_language()}", f"{name}_en", name):
        if meta.get(key):
            return str(meta[key])
    return ""


# --------------------------------------------------------------------- helpers
def entropy(data):
    if not data:
        return 0.0
    size = len(data)
    return -sum(c / size * math.log2(c / size) for c in Counter(data).values())


def _read_member(archive, info, limit=DECOMPRESSION_LIMIT):
    """Reads a ZIP member without trusting its declared size."""
    with archive.open(info) as f:
        return f.read(limit)


def escapes(name):
    """A name made to be written outside the folder where the archive is extracted."""
    return ".." in re.split(r"[\\/]", name)


def _split_name(name):
    return name.lower().rstrip(". ").split(".")


def _looks_like_email(start):
    """Several email headers at the very beginning of a text."""
    start = start.removeprefix(b"\xef\xbb\xbf")
    if not re.match(rb"(?:From \S+[^\r\n]*\r?\n)?[A-Za-z][\w-]*:[^\r\n]*\r?\n", start):
        return False
    headers = re.split(rb"\r?\n\r?\n", start, maxsplit=1)[0]
    names = {n.lower() for n in re.findall(rb"^([A-Za-z][\w-]*):", headers, re.M)}
    return bool(names & {b"from", b"received"}) and len(names & {
        b"from", b"received", b"to", b"subject", b"date", b"message-id", b"mime-version", b"return-path",
        b"delivered-to", b"content-type", b"reply-to"}) >= 3


def identify(data):
    """Returns (kind, label) from the content, not from the extension."""
    if not data:
        return "empty", "empty"
    if data[:2] == b"MZ":
        return "pe", "pe"
    if data[:4] == b"\x7fELF":
        return "elf", "elf"
    if _looks_like_email(data[:1024 * 1024]):
        return "email", "email"
    if b"%PDF-" in data[:1024]:
        return "pdf", "pdf"
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        kind = "msg" if outlook.is_message(data) else "ole"
        return kind, kind
    if data[:21] == b"!<arch>\ndebian-binary":
        return "deb", "deb"
    if data[257:262] == b"ustar":
        return "tar", "tar"
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                names = set(archive.namelist())
                mimetype = _read_member(archive, "mimetype", 200) if "mimetype" in names else b""
            if "[Content_Types].xml" in names:
                for folder, label in (("word/", "word"), ("xl/", "excel"), ("ppt/", "powerpoint")):
                    if any(n.startswith(folder) for n in names):
                        return "ooxml", label
            match = re.match(rb"application/vnd\.oasis\.opendocument\.(\w+)", mimetype)
            if match or {"META-INF/manifest.xml", "content.xml"} <= names:
                return "odf", ODF_LABELS.get(match.group(1).decode() if match else "", "odf")
            if "AndroidManifest.xml" in names:
                return "apk", "apk"
            if "META-INF/MANIFEST.MF" in names and any(n.rstrip("/").endswith(".class") for n in names):
                return "jar", "jar"
        except Exception:  # damaged or unusual archive: the zip module deals with it
            pass
        return "zip", "zip"
    for magic, kind in (
        (b"{\\rtf", "rtf"), (b"Rar!", "rar"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"\x1f\x8b", "gzip"),
        (b"BZh", "bz2"), (b"\xfd7zXZ\x00", "xz"), (b"\x28\xb5\x2f\xfd", "zst"),
        (b"\x89PNG", "png"), (b"\xff\xd8\xff", "jpg"), (b"GIF8", "gif"),
        (b"L\x00\x00\x00\x01\x14\x02\x00", "lnk"), (b"#!", "script"), (b"dex\n", "dex"),
    ):
        if data.startswith(magic):
            return kind, kind
    if data[:4] == b"\xca\xfe\xba\xbe" and data[6:8] >= b"\x00\x2d":
        return "class", "class"
    if b"\x00" not in data[:4096] or data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "text", "text"
    return "data", "data"


# --------------------------------------------------------------------- modules
def check_type(sample):
    findings = []
    kind, _ = identify(sample.data)
    parts = _split_name(sample.name)
    ext = parts[-1].strip() if len(parts) > 1 else ""
    previous = parts[-2].strip() if len(parts) > 2 else ""

    if any(c in sample.name for c in "\u202e\u202d\u2066\u2067"):
        findings.append(Finding("high", "type", "type.bidi_name", mitre="T1036.002"))
    web_code = ext == "js" and previous in ("html", "txt", "csv")  # index.html.js is common in web projects
    if ext in EXECUTABLE_EXTENSIONS and previous in HARMLESS_EXTENSIONS and not web_code:
        findings.append(Finding("high", "type", "type.double_extension",
                                {"shown": previous, "real": ext}, "T1036.007"))
    if kind in ("pe", "elf") and ext in HARMLESS_EXTENSIONS:
        findings.append(Finding("critical", "type", "type.disguised_program", {"ext": ext}, "T1036.008"))
    if sample.sha256:  # only for the file itself, not for the ones inside
        findings.append(Finding("info", "type", "type.entropy", {"value": f"{entropy(sample.data):.2f}"}))
    return findings


@lru_cache(maxsize=1)
def _compile_rules():
    import yara_x
    files = sorted(RULES_DIR.glob("*.yar"))
    if not files:
        raise HexHoundError("error.no_rules")
    compiler = yara_x.Compiler()
    for f in files + sorted(user_rules_dir().glob("*.yar")):
        compiler.new_namespace(str(f))
        compiler.add_source(f.read_text(encoding="utf-8"), origin=f.name)
    return compiler.build()


def _rule_severity(meta):
    severity = meta.get("severity", "medium")
    return severity if severity in SEVERITIES else "medium"


def list_rules():
    """[(name, severity, meta)] for every loaded rule."""
    rules = [(r.identifier, dict(r.metadata)) for r in _compile_rules()]
    return [(name, _rule_severity(meta), meta) for name, meta in rules]


def check_yara(sample):
    import yara_x
    scanner = yara_x.Scanner(_compile_rules())
    scanner.set_timeout(30)
    findings = []
    for rule in scanner.scan(sample.data).matching_rules:
        meta = dict(rule.metadata)
        findings.append(Finding(_rule_severity(meta), "yara", rule.identifier,
                                mitre=str(meta.get("mitre", "")), rule_meta=meta))
    return findings


def _check_ooxml_parts(data):
    findings = []
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for info in archive.infolist():
            name = info.filename.lower()
            if name.endswith(".rels"):
                xml = _read_member(archive, info).decode("utf-8", "replace")
                for relation in re.findall(r"<Relationship\b[^<>]*>", xml):
                    target = re.search(r'Target\s*=\s*["\']([^"\']+)', relation)
                    external = re.search(r'TargetMode\s*=\s*["\']External', relation)
                    if target and external and re.search(r"/(attachedTemplate|oleObject|frame)[\"']", relation):
                        findings.append(Finding("high", "office", "office.remote_content",
                                                {"target": target.group(1)[:200]}, "T1221"))
            elif name.endswith(".xml") and name.startswith(("word/", "xl/")):
                if re.search(rb"\bDDEAUTO\b|<(?:\w+:)?ddeLink\b", _read_member(archive, info)):
                    findings.append(Finding("high", "office", "office.dde",
                                            {"name": info.filename}, "T1559.002"))
            elif "/embeddings/" in name and name.endswith(".bin"):
                findings.append(Finding("low", "office", "office.ole_object", {"name": info.filename}))
    return findings


def _check_macros(sample):
    from oletools.olevba import VBA_Parser
    findings = []
    parser = VBA_Parser(sample.name, data=sample.data)
    try:
        if not parser.detect_vba_macros():
            return findings
        findings.append(Finding("medium", "office", "office.macros", mitre="T1059.005"))
        keywords = {}
        for kind, keyword, _ in parser.analyze_macros() or []:
            keywords.setdefault(kind, set()).add(keyword)
        autorun = sorted(keywords.get("AutoExec", ()))
        if autorun:
            findings.append(Finding("medium", "office", "office.macro_autorun",
                                    {"names": ", ".join(autorun[:6])}, "T1204.002"))
        dangerous = sorted(k for k in keywords.get("Suspicious", ()) if k.lower() in DANGEROUS_VBA)
        if dangerous:
            findings.append(Finding("high", "office", "office.macro_dangerous",
                                    {"names": ", ".join(dangerous[:8])}, "T1059.005"))
        iocs = sorted(keywords.get("IOC", ()))
        if iocs:
            findings.append(Finding("info", "office", "office.macro_iocs", {"names": ", ".join(iocs[:8])}))
    finally:
        parser.close()
    return findings


def _check_odf(data):
    """LibreOffice documents: macros, what starts them and what they load from outside."""
    findings, code, events = [], [], set()
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for info in archive.infolist():
            name = info.filename
            if info.is_dir():
                continue
            if info.flag_bits & 1:
                findings.append(Finding("low", "office", "office.encrypted"))
                return findings
            is_basic = name.startswith("Basic/") and not name.endswith(("script-lb.xml", "script-lc.xml"))
            if is_basic or name.startswith("Scripts/"):
                code.append(html.unescape(_read_member(archive, info).decode("utf-8", "replace")))
            elif name == "META-INF/manifest.xml":
                if b"encryption-data" in _read_member(archive, info):
                    findings.append(Finding("low", "office", "office.encrypted"))
            elif name.endswith(("content.xml", "styles.xml")):
                # Without "<" inside, each search ends at the next tag, even in a file made to be slow.
                xml = _read_member(archive, info).decode("utf-8", "replace")
                for listener in map(html.unescape, re.findall(r"<(?:\w+:)?event-listener\b[^<>]*>", xml)):
                    event = re.search(r'event-name\s*=\s*["\']([^"\']+)', listener)
                    script = re.search(r'href\s*=\s*["\'](vnd\.sun\.star\.script:[^"\']+)', listener)
                    if script and ".." in urllib.parse.unquote(script.group(1)):
                        findings.append(Finding("high", "office", "office.script_path",
                                                {"target": script.group(1)[:200]}, "T1203"))
                    if script and event and event.group(1) in ODF_OPEN_EVENTS:
                        events.add(event.group(1))
                for tag, attributes in re.findall(
                        r"<(?:\w+:)?(object|object-ole|floating-frame|section-source|plugin|applet|"
                        r"table-source|cell-range-source)\b([^<>]*)>", xml):
                    link = re.search(r"href\s*=\s*[\"']"
                                     r"((?:https?|ftp|smb)://[^\"']+|file://[^/\"'][^\"']*|\\\\[^\"']+)",
                                     html.unescape(attributes))
                    if not link:
                        continue
                    target = link.group(1)
                    if tag in ("table-source", "cell-range-source"):
                        findings.append(Finding("low", "office", "office.external_data", {"target": target[:200]}))
                    else:
                        findings.append(Finding("high", "office", "office.remote_content",
                                                {"target": target[:200]}, "T1221"))
                if re.search(r"<(?:\w+:)?dde-(?:source|connection-decl)\b", xml):
                    findings.append(Finding("high", "office", "office.dde", {"name": name}, "T1559.002"))
    if code:
        findings.append(Finding("medium", "office", "office.macros", mitre="T1059"))
        joined = "\n".join(code)
        used = [label for label, pattern in DANGEROUS_ODF_CODE.items() if re.search(pattern, joined, re.I)]
        if used:
            findings.append(Finding("high", "office", "office.macro_dangerous",
                                    {"names": ", ".join(used)}, "T1059"))
    if events:
        findings.append(Finding("medium", "office", "office.macro_autorun",
                                {"names": ", ".join(sorted(events))}, "T1204.002"))
    return findings


def check_office(sample):
    kind, _ = identify(sample.data)
    if kind == "odf":
        return _check_odf(sample.data)
    # An Outlook message normally has no macros of its own, but a document may pretend to be one.
    if kind not in ("ole", "ooxml", "rtf") and not (
            kind == "msg" and "_VBA_PROJECT".encode("utf-16-le") in sample.data):
        return None
    findings = _check_ooxml_parts(sample.data) if kind == "ooxml" else []
    return findings + _check_macros(sample)


def _inflate(data, limit):
    """Decompresses what it can, up to a limit. Returns the text and the bytes produced, even if damaged."""
    decoder, output = zlib.decompressobj(), bytearray()
    try:
        # In small pieces, because zlib copies what is left of its input each time.
        for start in range(0, len(data), 65536):
            piece = data[start:start + 65536]
            while piece and len(output) < limit:
                output += decoder.decompress(piece, limit - len(output))
                piece = decoder.unconsumed_tail
            if decoder.eof or len(output) >= limit:
                break
    except zlib.error:
        pass
    return bytes(output)


def _pdf_text(sample):
    """Joins the raw PDF with its decompressed Flate streams, up to a total limit."""
    data = sample.data
    view, parts, total, end = memoryview(data), [data], 0, 0
    for count, match in enumerate(re.finditer(rb"stream\r?\n", data)):
        if total >= MAX_PDF_TEXT or count > MAX_PDF_STREAMS:
            sample.partial = True
            break
        start = match.end()
        if data[max(0, match.start() - 3):match.start()] == b"end":
            continue
        if end < start:  # searched only when needed: a hostile file has thousands of streams without an end
            end = data.find(b"endstream", start)
            end = len(data) if end < 0 else end
        block = _inflate(view[start:end], min(DECOMPRESSION_LIMIT, MAX_PDF_TEXT - total))
        # Only streams with objects or scripts matter, not image content.
        if b"/" in block:
            parts.append(block)
        total += len(block)
    # PDF allows writing /JavaScript as /J#61vaScript to get past filters.
    return re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), b"\n".join(parts))


def check_pdf(sample):
    if identify(sample.data)[0] != "pdf":
        return None
    text = _pdf_text(sample)

    def has(name):
        return re.search(rb"/" + name + rb"(?![A-Za-z0-9])", text) is not None

    findings = []
    javascript = has(b"JavaScript") or has(b"JS")
    if javascript:
        findings.append(Finding("medium", "pdf", "pdf.javascript", mitre="T1059.007"))
    if javascript and (has(b"OpenAction") or has(b"AA")):
        findings.append(Finding("medium", "pdf", "pdf.auto_javascript", mitre="T1204.002"))
    if has(b"Launch"):
        findings.append(Finding("high", "pdf", "pdf.launch", mitre="T1204.002"))
    if has(b"EmbeddedFile"):
        findings.append(Finding("low", "pdf", "pdf.attachments"))
    if has(b"Encrypt"):
        findings.append(Finding("low", "pdf", "pdf.encrypted"))
    links = sorted({u.decode("latin-1") for u in re.findall(rb"/URI\s*\((https?://[^)\s]{4,200})", text)})
    if links:
        findings.append(Finding("info", "pdf", "pdf.links",
                                {"count": len(links), "links": ", ".join(links[:5])}))
    return findings


KERNEL_LIBRARIES = {"ntoskrnl.exe", "hal.dll", "ndis.sys", "fltmgr.sys", "wdfldr.sys", "win32k.sys", "tdi.sys"}


def self_extracting(data):
    """(kind, archive) inside a Windows program that extracts itself, or None."""
    if data[:2] != b"MZ":
        return None
    import pefile
    try:
        with pefile.PE(data=data, fast_load=True) as pe:
            start = pe.get_overlay_data_start_offset()
            directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
            signature = directories[4].VirtualAddress if len(directories) > 4 and directories[4].Size else 0
    except Exception:  # the pe module notes the error
        return None
    if start is None:
        return None
    return archives.find_embedded(data, start, signature if signature > start else len(data))


def hidden_programs(data):
    """[(name, content)] of the programs in the resources of a Windows program."""
    import pefile
    try:
        with pefile.PE(data=data, fast_load=True) as pe:
            pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
            return programs.hidden_programs(pe, data)
    except Exception:  # the pe module notes the error
        return []


def signer(signature):
    """(name, whether the author vouches for himself) from an Authenticode signature, or None."""
    from cryptography.hazmat.primitives.serialization import pkcs7
    from cryptography.x509.oid import NameOID
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            certificates = pkcs7.load_der_pkcs7_certificates(programs.trim_signature(signature))
        issuers = {c.issuer for c in certificates if c.issuer != c.subject}
        # The ones that did not issue any other. An authority comes with the certificates it issued.
        last = [c for c in certificates if c.subject not in issuers]
        chosen = next((c for c in last if c.issuer == c.subject), None) or last[0]
        names = chosen.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        return (str(names[0].value) if names else chosen.subject.rfc4514_string())[:100], chosen.issuer == chosen.subject
    except Exception:  # unusual or damaged signature
        return None


def check_pe(sample):
    if sample.data[:2] != b"MZ":
        return None
    import pefile
    findings = []
    pe = pefile.PE(data=sample.data)
    try:
        sections, dense = [], []
        for section in pe.sections:
            name = section.Name.rstrip(b"\x00").decode("latin-1")
            sections.append(name)
            executable = section.Characteristics & 0x20000000
            if executable and section.SizeOfRawData > 1024 and section.get_entropy() > 7.2:
                dense.append(f"{name} ({section.get_entropy():.2f})")
        if dense:
            findings.append(Finding("medium", "pe", "pe.packed_code", {"names": ", ".join(dense)}, "T1027.002"))
        if any(n.startswith("UPX") for n in sections):
            findings.append(Finding("low", "pe", "pe.upx", {"names": ", ".join(sections)}, "T1027.002"))

        imports = {f.name.decode("latin-1") for dll in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
                   for f in dll.imports if f.name}

        def imported(name):
            return any(n in imports for n in (name, name + "A", name + "W"))

        for names, key, mitre in (
            (("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"), "pe.injection", "T1055"),
            (("SetWindowsHookEx", "GetAsyncKeyState"), "pe.keylogging", "T1056.001"),
            (("CreateProcess", "WriteProcessMemory", "SetThreadContext", "ResumeThread"), "pe.hollowing", "T1055.012"),
        ):
            if all(imported(n) for n in names):
                findings.append(Finding("high", "pe", key, {"names": ", ".join(names)}, mitre))
        if imported("URLDownloadToFile"):
            findings.append(Finding("medium", "pe", "pe.downloads", mitre="T1105"))

        directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        # .NET programs do not list what they use as imports, but keep the names of the methods.
        if len(directories) > 14 and directories[14].Size:
            def names_method(*names):
                return any(b"\0" + n + b"\0" in sample.data for n in names)
            if (names_method(b"get_EntryPoint") and names_method(b"Invoke")
                    and names_method(b"FromBase64String", b"CreateDecryptor", b"GZipStream", b"DownloadData")):
                findings.append(Finding("medium", "pe", "pe.dotnet_loader", mitre="T1620"))
        if b"MEI\014\013\012\013\016" in sample.data[-4096:]:
            findings.append(Finding("low", "pe", "pe.pyinstaller", mitre="T1027.002"))

        libraries = {dll.dll.decode("latin-1").lower() for dll in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) if dll.dll}
        is_driver = pe.OPTIONAL_HEADER.Subsystem == 1 and bool(libraries & KERNEL_LIBRARIES)
        if is_driver:
            findings.append(Finding("low", "pe", "pe.driver"))
        signed = False
        if len(directories) > 4 and directories[4].Size:
            start = directories[4].VirtualAddress
            who = signer(sample.data[start + 8:start + directories[4].Size])
            if not programs.signature_matches(pe, sample.data):
                if who:
                    findings.append(Finding("high", "pe", "pe.false_signature", {"name": who[0]}, "T1036.001"))
                else:
                    findings.append(Finding("medium", "pe", "pe.broken_signature", mitre="T1036.001"))
            elif who is None:
                findings.append(Finding("info", "pe", "pe.signed"))
            elif not who[1]:
                signed = True
                findings.append(Finding("info", "pe", "pe.signed_by", {"name": who[0]}))
            elif is_driver:
                findings.append(Finding("medium", "pe", "pe.driver_self_signed", {"name": who[0]}, "T1553.002"))
            else:
                findings.append(Finding("low", "pe", "pe.self_signed", {"name": who[0]}, "T1553.002"))
        else:
            findings.append(Finding("low", "pe", "pe.driver_unsigned" if is_driver else "pe.unsigned"))
        findings += [Finding(severity, "pe", key, values, mitre)
                     for severity, key, values, mitre in programs.behaviors(pe, sample.data, signed)]
    finally:
        pe.close()
    return findings


def check_zip(sample):
    kind, data = identify(sample.data)[0], sample.data
    unpacker = self_extracting(data)
    if unpacker:
        kind, data = unpacker
    if kind not in ("zip", "rar", "7z"):
        return None
    entries = archives.list_entries(data, kind)
    findings, programs, doubles = [], [], []
    if unpacker:
        findings.append(Finding("info", "zip", "zip.self_extracting"))
    for entry in entries:
        parts = _split_name(re.split(r"[\\/]", entry.name)[-1])
        if len(parts) > 1 and parts[-1] in EXECUTABLE_EXTENSIONS:
            programs.append(entry.name)
            if len(parts) > 2 and parts[-2].strip() in HARMLESS_EXTENSIONS:
                doubles.append(entry.name)
    outside = [e.name for e in entries if escapes(e.name)]
    if outside:
        findings.append(Finding("high", "zip", "zip.outside_path", {"names": ", ".join(outside[:5])}))
    if doubles:
        findings.append(Finding("high", "zip", "zip.double_extension",
                                {"names": ", ".join(doubles[:5])}, "T1036.007"))
    if programs:
        # Unpacking programs is what every installer does.
        findings.append(Finding("low" if unpacker else "medium", "zip", "zip.programs",
                                {"names": ", ".join(programs[:5])}, "T1204.002"))
    if any(e.encrypted for e in entries):
        findings.append(Finding("medium", "zip", "zip.password", mitre="T1027.013"))
    total = sum(e.size for e in entries)
    if total > 1024 ** 3 and total > 100 * max(len(sample.data), 1):
        findings.append(Finding("high", "zip", "zip.bomb", {"size": f"{total / 1024 ** 3:.1f}"}, "T1499"))
    findings.append(Finding("info", "zip", "zip.entries", {"count": len(entries)}))
    return findings


def ask_malwarebazaar(sha256, key):
    """(status, answer) about a hash. Only the hash is sent."""
    request = urllib.request.Request(
        "https://mb-api.abuse.ch/api/v1/",
        data=urllib.parse.urlencode({"query": "get_info", "hash": sha256}).encode(),
        headers={"Auth-Key": key, "User-Agent": "HexHound"})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            body = json.loads(response.read(2_000_000))
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise HexHoundError("error.bad_key") from None
        raise HexHoundError("error.bad_answer", status=f"HTTP {e.code}") from None
    except OSError:  # no connection, or too slow
        raise HexHoundError("error.no_connection") from None
    except ValueError:
        raise HexHoundError("error.bad_answer", status="?") from None
    status = str(body.get("query_status") if isinstance(body, dict) else "?")
    if "auth" in status or "api_key" in status:
        raise HexHoundError("error.bad_key")
    return status, body


def check_reputation(sample):
    key = keys.load()
    if not key:
        raise HexHoundError("error.no_key")
    status, body = ask_malwarebazaar(sample.sha256, key)
    if status == "hash_not_found":
        return [Finding("info", "reputation", "reputation.unknown")]
    if status != "ok":
        raise HexHoundError("error.bad_answer", status=status)
    family = (body.get("data") or [{}])[0].get("signature") or "?"
    return [Finding("critical", "reputation", "reputation.known", {"family": family})]
