# SPDX-License-Identifier: GPL-3.0-or-later
"""What a Windows program can do, from the functions it asks the system for and the text it carries.

One function alone says little: honest programs also start others or use the Internet. What counts here are
combinations that are rare in them, measured with thousands of legitimate programs.
"""
import hashlib

NETWORK = {"ws2_32.dll", "wsock32.dll", "wininet.dll", "winhttp.dll", "urlmon.dll"}
START = {"CreateProcess", "CreateProcessAsUser", "WinExec", "ShellExecute", "ShellExecuteEx", "system"}
# Files, windows and devices of tools used to study malware. Naming several is typical of who hides from them.
ANALYSIS_TOOLS = (
    b"vmtoolsd", b"vmwaretray", b"vmwareuser", b"vboxservice", b"vboxtray", b"\\\\.\\vmci", b"\\\\.\\hgfs", b"sbiedll",
    b"ollydbg", b"windbgframeclass", b"wireshark.exe", b"procmon", b"ida64.exe", b"immunitydebugger", b"joeboxserver",
    b"processhacker.exe", b"dumpcap.exe", b"regmon", b"filemon", b"procexp", b"xenservice",
)
MAX_HIDDEN = 50


def imported_functions(pe):
    """(functions, libraries, how many). The A or W at the end, for the kind of text, is removed."""
    functions, libraries, count = set(), set(), 0
    for table in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
        for library in getattr(pe, table, []):
            libraries.add((library.dll or b"").decode("latin-1").lower())
            for function in library.imports:
                count += 1
                if function.name:
                    name = function.name.decode("latin-1")
                    functions.add(name[:-1] if name[-1:] in ("A", "W") else name)
    return functions, libraries, count


def hidden_programs(pe, data):
    """[(name, content)] of the Windows programs kept in the resources of another one."""
    found = []
    pending = [(getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None), "")]
    while pending and len(found) < MAX_HIDDEN:
        directory, path = pending.pop(0)
        for entry in getattr(directory, "entries", []):
            name = f"{path}/{entry.name or entry.id}".strip("/")
            if hasattr(entry, "directory"):
                if name.count("/") < 3:
                    pending.append((entry.directory, name))
            elif hasattr(entry, "data"):
                try:
                    start = pe.get_offset_from_rva(entry.data.struct.OffsetToData)
                except Exception:  # points outside the file
                    continue
                content = data[start:start + entry.data.struct.Size]
                header = int.from_bytes(content[60:64], "little")
                if content[:2] == b"MZ" and content[header:header + 4] == b"PE\0\0":
                    found.append((f"resource {name}", content))
    return found[:MAX_HIDDEN]


def trim_signature(signature):
    """Without the zeros that programs add at the end."""
    return signature[:4 + int.from_bytes(signature[2:4], "big")] if signature[:2] == b"\x30\x82" else signature


def signature_matches(pe, data):
    """Whether the signature was made for this exact program, or copied from another one."""
    header = pe.OPTIONAL_HEADER
    checksum = header.get_file_offset() + 64
    entry = header.DATA_DIRECTORY[4]
    pointer, start, end = entry.get_file_offset(), entry.VirtualAddress, entry.VirtualAddress + entry.Size
    if start < pointer + 8 or end > len(data):
        return False
    view, signature = memoryview(data), trim_signature(data[start + 8:end])
    for algorithm in ("sha256", "sha1", "sha384", "md5"):
        digest = hashlib.new(algorithm, usedforsecurity=False)
        for part in (view[:checksum], view[checksum + 4:pointer], view[pointer + 8:start], view[end:]):
            digest.update(part)
        if digest.digest() in signature:
            return True
    return False


def dotnet_behaviors(data, level):
    """.NET programs do not declare the functions they use, but keep their names in the file."""
    def names(*options):
        return [n for n in options if b"\0" + n.encode() + b"\0" in data]

    found = []
    writes = names("WriteProcessMemory", "NtWriteVirtualMemory", "ZwWriteVirtualMemory")
    threads = names("CreateRemoteThread", "QueueUserAPC", "RtlCreateUserThread")
    contexts = names("SetThreadContext", "Wow64SetThreadContext", "NtUnmapViewOfSection", "ZwUnmapViewOfSection")
    strong = "low" if level == "low" else "high"
    if writes and contexts:
        found.append((strong, "pe.hollowing", {"names": ", ".join(writes + contexts)}, "T1055.012"))
    elif writes and threads and names("VirtualAllocEx"):
        found.append((strong, "pe.injection", {"names": ", ".join(["VirtualAllocEx"] + writes + threads)}, "T1055"))
    keys = names("GetAsyncKeyState", "SetWindowsHookEx", "SetWindowsHookExA", "SetWindowsHookExW")
    text = names("ToUnicodeEx", "ToUnicode", "GetKeyboardState")
    window = names("GetForegroundWindow", "GetWindowText", "GetWindowTextA", "GetWindowTextW")
    if keys and text and len(window) >= 2:
        found.append((level, "pe.keylogging", {"names": ", ".join(keys + text + window)}, "T1056.001"))
    camera = names("capGetDriverDescriptionA", "capGetDriverDescriptionW", "capCreateCaptureWindowA",
                   "capCreateCaptureWindowW")
    if camera and names("TcpClient", "Socket", "NetworkStream", "WebClient"):
        found.append((level, "pe.camera", {"names": ", ".join(camera)}, "T1125"))
    critical = names("NtSetInformationProcess", "RtlSetProcessIsCritical")
    if critical:
        found.append((level, "pe.critical_process", {"names": ", ".join(critical)}, "T1562"))
    if names("TcpClient", "Socket", "NetworkStream") and names("Process") and (
            "cmd.exe".encode("utf-16-le") in data.lower()):
        found.append((level, "pe.remote_commands", {"names": ".NET"}, "T1059.003"))
    return found


def behaviors(pe, data, signed):
    """[(severity, key, values, MITRE technique)]. A genuine signature lowers them, as it says who answers for it."""
    functions, libraries, count = imported_functions(pe)
    low = data.lower()

    def mentions(text):
        return text in low or b"".join(bytes((c, 0)) for c in text) in low

    level, found = "low" if signed else "medium", []
    online, starts = libraries & NETWORK, functions & START
    installs = functions & {"CreateService", "StartServiceCtrlDispatcher"}

    hidden = hidden_programs(pe, data)
    if hidden:
        runs = starts or functions & {"CreateService", "NtLoadDriver", "LoadLibrary"}
        found.append((level if runs else "low", "pe.hidden_program", {"names": ", ".join(n for n, _ in hidden[:5])},
                      "T1027.009"))
    if online and starts and (mentions(b"cmd.exe") or mentions(b"command.com")):
        found.append((level, "pe.remote_commands", {"names": ", ".join(sorted(online))}, "T1059.003"))
    if installs and online:
        found.append((level, "pe.online_service", {"names": ", ".join(sorted(online))}, "T1543.003"))
    if {"CreateService", "CopyFile", "GetModuleFileName"} <= functions:
        found.append((level, "pe.installs_itself", {}, "T1543.003"))
    tools = [tool.decode().strip("\\.") for tool in ANALYSIS_TOOLS if mentions(tool)]
    if len(tools) >= 2:
        found.append((level, "pe.avoids_analysis", {"names": ", ".join(tools[:5])}, "T1497.001"))
    is_dotnet = len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 14 and pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].Size
    if is_dotnet:
        found += dotnet_behaviors(data, level)
    is_upx = any(s.Name.startswith(b"UPX") for s in pe.sections)
    if 0 < count <= 12 and {"LoadLibrary", "GetProcAddress"} <= functions and not is_dotnet and not is_upx:
        found.append((level, "pe.hidden_functions", {"count": count}, "T1027.007"))
    # Administration tools do many of these things: together they must not turn a signed program into an alarm.
    return found[:1] + [("info", *rest) for _, *rest in found[1:]] if signed else found
