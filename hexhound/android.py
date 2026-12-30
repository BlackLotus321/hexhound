# SPDX-License-Identifier: GPL-3.0-or-later
"""Android apps (APK): permissions, components, hidden code and signature.

A permission alone says little, because honest apps ask for them too.
The risk comes from combinations that are typical of malware.
"""
import io
import re
import struct
import zipfile
from dataclasses import dataclass, field

from .detectors import DECOMPRESSION_LIMIT, Finding, identify

DEX_LIMIT = 300 * 1024 * 1024
ANDROID = "android.permission."
SENSITIVE = {
    "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "READ_CONTACTS", "READ_CALL_LOG", "RECORD_AUDIO", "CAMERA",
    "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES",
    "CALL_PHONE", "MANAGE_EXTERNAL_STORAGE", "QUERY_ALL_PACKAGES", "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
}
# Attributes are identified by number: malware often erases or changes their names.
ATTRIBUTES = {0x01010003: "name", 0x01010006: "permission"}
COMPONENTS = {"activity", "service", "receiver", "provider"}


@dataclass
class Manifest:
    package: str = ""
    permissions: set = field(default_factory=set)
    components: list = field(default_factory=list)  # class names
    guards: set = field(default_factory=set)  # permissions that protect components
    actions: set = field(default_factory=set)
    categories: set = field(default_factory=set)


def _strings(data, offset):
    """Reads the string table of a binary XML file."""
    count, _, flags, start, _ = struct.unpack_from("<5I", data, offset + 8)
    if count > 200_000:
        raise ValueError("string table too big")
    utf8 = flags & 0x100
    result = []
    for i in range(count):
        position = offset + start + struct.unpack_from("<I", data, offset + 28 + 4 * i)[0]
        try:
            if utf8:
                position += 2 if data[position] & 0x80 else 1  # length in characters
                size = data[position]
                position += 1
                if size & 0x80:
                    size = (size & 0x7F) << 8 | data[position]
                    position += 1
                result.append(data[position:position + size].decode("utf-8", "replace"))
            else:
                size = struct.unpack_from("<H", data, position)[0]
                position += 2
                if size & 0x8000:
                    size = (size & 0x7FFF) << 16 | struct.unpack_from("<H", data, position)[0]
                    position += 2
                result.append(data[position:position + 2 * size].decode("utf-16-le", "replace"))
        except (IndexError, struct.error):
            result.append("")  # a broken entry must not hide the others
    return result


def parse_manifest(data):
    """Reads the binary AndroidManifest.xml."""
    manifest, strings, resources = Manifest(), [], []
    text = lambda index: strings[index] if index < len(strings) else ""
    offset = struct.unpack_from("<H", data, 2)[0]
    while offset + 8 <= len(data):
        kind, _, size = struct.unpack_from("<HHI", data, offset)
        if size < 8:
            raise ValueError("invalid block")
        if kind == 0x0001 and not strings:
            strings = _strings(data, offset)
        elif kind == 0x0180:
            resources = struct.unpack_from(f"<{(min(size, len(data) - offset) - 8) // 4}I", data, offset + 8)
        elif kind == 0x0102:
            tag = text(struct.unpack_from("<I", data, offset + 20)[0])
            start, length, count = struct.unpack_from("<3H", data, offset + 24)
            values = {}
            for i in range(count):
                position = offset + 16 + start + i * (length or 20)
                _, name, raw = struct.unpack_from("<3I", data, position)
                value_type, value = struct.unpack_from("<BI", data, position + 15)
                key = ATTRIBUTES.get(resources[name] if name < len(resources) else 0, text(name))
                values[key] = text(raw) if raw != 0xFFFFFFFF else text(value) if value_type == 3 else ""
            _add_element(manifest, tag, values)
        offset += size
    if not strings:
        raise ValueError("no string table")
    return manifest


def _add_element(manifest, tag, values):
    name = values.get("name", "")
    if tag == "manifest":
        manifest.package = values.get("package", "")
    elif tag.startswith("uses-permission"):
        manifest.permissions.add(name.removeprefix(ANDROID))
    elif tag in COMPONENTS or tag == "application":
        if name:
            full = manifest.package + name if name.startswith(".") else name
            manifest.components.append(full if "." in full else f"{manifest.package}.{full}")
        if tag != "application" and values.get("permission"):
            manifest.guards.add(values["permission"].removeprefix(ANDROID))
    elif tag == "action":
        manifest.actions.add(name)
    elif tag == "category":
        manifest.categories.add(name)


def rate_manifest(manifest, carries_app):
    """Findings from the permissions and components declared by the app."""
    findings = []

    def add(severity, key, mitre="", **values):
        findings.append(Finding(severity, "apk", key, values, mitre))

    has = manifest.permissions.__contains__
    reads_sms = has("READ_SMS") or has("RECEIVE_SMS")
    messaging_app = "android.provider.Telephony.SMS_DELIVER" in manifest.actions
    accessibility = "BIND_ACCESSIBILITY_SERVICE" in manifest.guards
    notifications = "BIND_NOTIFICATION_LISTENER_SERVICE" in manifest.guards
    admin = "BIND_DEVICE_ADMIN" in manifest.guards
    installs = has("REQUEST_INSTALL_PACKAGES")

    if accessibility and reads_sms:
        add("high", "apk.takeover", "T1453")
    if accessibility and has("SYSTEM_ALERT_WINDOW"):
        add("medium", "apk.overlay", "T1417.002")
    elif accessibility:
        add("low", "apk.accessibility", "T1453")
    if reads_sms and has("INTERNET"):
        add("low" if messaging_app else "medium", "apk.sms", "T1636.004")
    if has("SEND_SMS") and not messaging_app:
        add("low", "apk.sends_sms", "T1582")
    if notifications:
        add("low", "apk.notifications", "T1517")  # with SMS too, it is the same danger: reading codes
    if admin:
        add("medium" if accessibility or reads_sms else "low", "apk.admin", "T1626.001")
    if installs and carries_app:
        add("high", "apk.dropper", "T1544")
    elif installs and (accessibility or reads_sms):
        add("medium" if accessibility else "low", "apk.installs", "T1544")
    has_icon = any(c.endswith((".LAUNCHER", ".LEANBACK_LAUNCHER")) for c in manifest.categories)
    if not has_icon and (accessibility or reads_sms or admin):
        add("medium", "apk.no_icon", "T1628.001")

    sensitive = sorted(manifest.permissions & SENSITIVE)
    add("info", "apk.summary", package=manifest.package or "?", permissions=", ".join(sensitive) or "-")
    return findings


def _signature(data, archive):
    """Raw bytes that hold the certificate, or None if the app is not signed."""
    found = b""
    end = data.rfind(b"APK Sig Block 42")
    if end >= 8:
        size = struct.unpack_from("<Q", data, end - 8)[0]
        found = data[max(0, end + 16 - size):end]
    for entry in archive.infolist():
        if re.fullmatch(r"META-INF/[^/]+\.(RSA|DSA|EC)", entry.filename, re.I) and entry.file_size < 1_000_000:
            found += archive.read(entry)
    return found or None


def _hidden_code(archive, sample):
    """Names of apps or code stored where only resources should be."""
    names, budget = [], 5 * DECOMPRESSION_LIMIT
    for entry in archive.infolist():
        if not entry.filename.startswith(("assets/", "res/raw/")) or entry.is_dir():
            continue
        try:
            with archive.open(entry) as f:
                head = f.read(4)
                if head == b"dex\n":
                    names.append(entry.filename)
                elif head == b"PK\x03\x04":
                    content = head + f.read(budget)
                    budget -= len(content)
                    if budget <= 0:
                        sample.partial = True
                        break
                    if identify(content)[0] == "apk":
                        names.append(entry.filename)
        except Exception:
            sample.partial = True
    return names


def check_apk(sample):
    if sample.data[:4] != b"PK\x03\x04":
        return None
    try:
        archive = zipfile.ZipFile(io.BytesIO(sample.data))
    except zipfile.BadZipFile:
        return None  # the zip module reports it
    with archive:
        entries = {e.filename: e for e in archive.infolist()}
        if "AndroidManifest.xml" not in entries:
            return None
        findings = []
        # Android ignores this flag. Malware sets it so that analysis tools give up.
        if any(e.flag_bits & 1 for e in entries.values()):
            findings.append(Finding("high", "apk", "apk.tampered", mitre="T1406"))
            for entry in entries.values():
                entry.flag_bits &= ~1

        hidden = _hidden_code(archive, sample)
        if hidden:
            findings.append(Finding("medium", "apk", "apk.hidden_code", {"names": ", ".join(hidden[:5])}, "T1406"))

        manifest = None
        try:
            with archive.open("AndroidManifest.xml") as f:
                manifest = parse_manifest(f.read(DECOMPRESSION_LIMIT))
        except Exception:
            sample.partial = True
            if not any(f.key == "apk.tampered" for f in findings):
                findings.append(Finding("high", "apk", "apk.tampered", mitre="T1406"))
        if manifest:
            findings += rate_manifest(manifest, bool(hidden))

        code, budget = b"", DEX_LIMIT
        for name, entry in entries.items():
            if re.fullmatch(r"classes\d*\.dex", name):
                try:
                    with archive.open(entry) as f:
                        code += f.read(budget - len(code))
                except Exception:
                    sample.partial = True
        if len(code) >= budget:
            sample.partial = True
        if code and manifest and manifest.components:
            # Classes promised by the manifest but absent from the code are unpacked while running.
            wanted = {("L" + c.replace(".", "/") + ";").encode("utf-8", "replace") for c in manifest.components}
            missing = sum(c not in code for c in wanted)
            if missing > len(wanted) / 2:
                findings.append(Finding("medium", "apk", "apk.packed",
                                        {"missing": missing, "total": len(wanted)}, "T1406.002"))
        if b"DexClassLoader;" in code:
            findings.append(Finding("info", "apk", "apk.dynamic_code", mitre="T1407"))

        try:
            signature = _signature(sample.data, archive)
        except Exception:
            signature = b""
            sample.partial = True
        if signature is None:
            findings.append(Finding("medium", "apk", "apk.unsigned"))
        elif b"Android Debug" in signature:
            findings.append(Finding("low", "apk", "apk.debug_signature"))
    return findings
