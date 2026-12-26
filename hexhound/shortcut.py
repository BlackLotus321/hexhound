# SPDX-License-Identifier: GPL-3.0-or-later
"""Windows shortcuts (LNK): the command that a double click really runs."""
import re
import struct
from dataclasses import dataclass

from .detectors import Finding, identify

INTERPRETERS = re.compile(
    r"\b(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|msiexec|curl|"
    r"forfiles|conhost|pcalua|ftp|wmic|schtasks)(?:\.exe)?\b", re.I)
SUSPICIOUS = re.compile(
    r"https?:|\\\\[\w.]+@|\\\\\d+\.\d+|\s-e(?:nc|ncodedcommand)?\s|-w(?:in|indowstyle)?\s+(?:hidden|1)\b|"
    r"\biex\b|invoke-|downloadstring|frombase64|%(?:local)?(?:appdata|temp)%|\$env:|javascript:|vbscript:|"
    r"\.(?:hta|vbs|vbe|js|jse|ps1|bat|scr)\b", re.I)
LARGE = 100 * 1024


@dataclass
class Shortcut:
    target: str = ""
    arguments: str = ""
    minimized: bool = False


def parse_shortcut(data):
    flags = struct.unpack_from("<I", data, 20)[0]
    shortcut = Shortcut(minimized=struct.unpack_from("<I", data, 60)[0] == 7)
    offset, targets = 76, []
    if flags & 0x01:  # list of folders and files that leads to the target
        size = struct.unpack_from("<H", data, offset)[0]
        block = data[offset + 2:offset + 2 + size]
        targets += [m.decode("latin-1") for m in re.findall(rb"[\w .()-]{1,100}\.(?:exe|com|bat|cmd)", block, re.I)]
        targets += [m.decode("utf-16-le") for m in
                    re.findall(rb"(?:[\w .()-]\x00){1,100}\.\x00(?:e\x00x\x00e|c\x00o\x00m|b\x00a\x00t|c\x00m\x00d)\x00",
                               block, re.I)]
        offset += 2 + size
    if flags & 0x02:
        size, _, info_flags, _, path = struct.unpack_from("<5I", data, offset)
        if info_flags & 1:
            targets.insert(0, data[offset + path:offset + size].split(b"\0")[0].decode("latin-1"))
        offset += size
    wide = flags & 0x80
    for bit in (0x04, 0x08, 0x10, 0x20, 0x40):  # name, relative path, folder, arguments, icon
        if not flags & bit:
            continue
        size = struct.unpack_from("<H", data, offset)[0] * (2 if wide else 1)
        text = data[offset + 2:offset + 2 + size].decode("utf-16-le" if wide else "latin-1", "replace")
        offset += 2 + size
        if bit == 0x08:
            targets.append(text)
        elif bit == 0x20:
            shortcut.arguments = text
    while offset + 8 <= len(data):  # extra blocks: one may hold the target with variables
        size, signature = struct.unpack_from("<II", data, offset)
        if size < 8:
            break
        if signature == 0xA0000001:
            targets.append(data[offset + 268:offset + 788].decode("utf-16-le", "replace").split("\0")[0])
        offset += size
    targets = [t for t in targets if t]
    # Show the target that names an interpreter, if any of them does.
    shortcut.target = next((t for t in targets if INTERPRETERS.search(t)), targets[0] if targets else "")
    return shortcut


def check_shortcut(sample):
    if identify(sample.data)[0] != "lnk":
        return None
    shortcut = parse_shortcut(sample.data)
    arguments = " ".join(shortcut.arguments.split())
    command = f"{shortcut.target} {arguments}".strip()[:300] or "?"
    findings = []
    # Only the end of the target counts: a folder may be called "cmd".
    program = re.split(r"[\\/]", shortcut.target)[-1]
    interpreter = INTERPRETERS.search(program)
    if interpreter and arguments and SUSPICIOUS.search(f" {arguments} "):
        findings.append(Finding("high", "lnk", "lnk.dangerous_command", {"command": command}, "T1204.002"))
        if shortcut.minimized:
            findings.append(Finding("medium", "lnk", "lnk.minimized", mitre="T1564.003"))
    elif interpreter and arguments:
        findings.append(Finding("medium", "lnk", "lnk.command", {"command": command}, "T1204.002"))
    else:
        findings.append(Finding("info", "lnk", "lnk.target", {"command": command}))
    if re.search(r"\s{50}", shortcut.arguments):
        findings.append(Finding("high", "lnk", "lnk.hidden_arguments", mitre="T1027.012"))
    if len(sample.data) > LARGE:
        findings.append(Finding("medium", "lnk", "lnk.large", {"size": len(sample.data) // 1024}, "T1027.009"))
    return findings
