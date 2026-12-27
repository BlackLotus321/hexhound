# SPDX-License-Identifier: GPL-3.0-or-later
"""Outlook messages (MSG), converted in memory to a normal email so that the same checks apply."""
import html
import io
import re
import struct
from email import encoders, message_from_string, policy
from email.message import Message
from email.mime.base import MIMEBase
from email.mime.message import MIMEMessage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr

import olefile

MAX_RTF = 10 * 1024 * 1024
MAX_NESTED = 5
PROPERTIES = "__properties_version1.0"
SUBJECT, HEADERS, SENDER, SENDER_ADDRESS, SENDER_SMTP = "0037", "007D", "0C1A", "0C1F", "5D01"
TEXT, RTF, HTML = "1000", "1009", "1013"
FILE_DATA, LONG_NAME, SHORT_NAME = "3701", "3707", "3704"

# Text that every compressed RTF is assumed to start with, defined by the format.
RTF_START = (rb"{\rtf1\ansi\mac\deff0\deftab720{\fonttbl;}{\f0\fnil \froman \fswiss \fmodern \fscript "
             rb"\fdecor MS Sans SerifSymbolArialTimes New RomanCourier{\colortbl\red0\green0\blue0"
             b"\r\n" rb"\par \pard\plain\f0\fs20\b\i\u\tab\tx")


def is_message(data):
    if PROPERTIES.encode("utf-16-le") not in data:
        return False
    try:
        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            return ole.exists(PROPERTIES)
    except Exception:
        return False


def _read(ole, folder, prop):
    """A property as text, or as bytes if it is binary."""
    for kind, encoding in (("001F", "utf-16-le"), ("001E", "cp1252"), ("0102", None)):
        path = [*folder, f"__substg1.0_{prop}{kind}"]
        if ole.exists(path):
            raw = ole.openstream(path).read()
            return raw if encoding is None else raw.decode(encoding, "replace").rstrip("\0")
    return ""


def decompress_rtf(data):
    _, _, kind, _ = struct.unpack_from("<4I", data)
    if kind == 0x414C454D:  # stored without compression
        return data[16:16 + MAX_RTF]
    if kind != 0x75465A4C:
        raise ValueError("unknown RTF compression")
    window = bytearray(4096)
    window[:len(RTF_START)] = RTF_START
    write, position, output = len(RTF_START), 16, bytearray()

    def add(value):
        nonlocal write
        output.append(value)
        window[write] = value
        write = (write + 1) % 4096

    while position < len(data) and len(output) < MAX_RTF:
        flags = data[position]
        position += 1
        for bit in range(8):
            if position >= len(data):
                break
            if not flags >> bit & 1:
                add(data[position])
                position += 1
                continue
            if position + 2 > len(data):
                return bytes(output)
            token = data[position] << 8 | data[position + 1]
            position += 2
            offset = token >> 4
            if offset == write:
                return bytes(output)
            for i in range((token & 15) + 2):
                add(window[(offset + i) % 4096])
    return bytes(output)


def rtf_to_html(rtf):
    """Recovers the page that Outlook keeps inside RTF, or at least the links of a normal RTF."""
    if b"\\fromhtml" not in rtf[:2000]:
        links = re.findall(rb'HYPERLINK\s{1,20}"([^"]{1,2000})"', rtf)
        return "".join(f'<a href="{html.escape(link.decode("latin-1"))}"></a>' for link in links)
    output, stack, skip = [], [], False
    for match in re.finditer(rb"\\([a-z]+)(-?\d+)? ?|\\'([0-9a-fA-F]{2})|\\(.)|([{}])|([^\\{}\r\n]+)", rtf, re.S):
        word, number, code, symbol, brace, text = match.groups()
        if brace == b"{":
            stack.append(skip)
        elif brace == b"}":
            skip = stack.pop() if stack else False
        elif symbol == b"*":
            skip = True  # an optional part, shown only if it is a piece of the page
        elif word == b"htmltag":
            skip = False
        elif word in (b"fonttbl", b"colortbl", b"stylesheet", b"info", b"pict"):
            skip = True
        elif word == b"htmlrtf":
            skip = number != b"0"
        elif skip:
            continue
        elif word in (b"par", b"line"):
            output.append(b"\n")
        elif word == b"tab":
            output.append(b"\t")
        elif code:
            output.append(bytes([int(code, 16)]))
        elif symbol and symbol in b"{}\\":
            output.append(symbol)
        elif text:
            output.append(text)
    return b"".join(output).decode("cp1252", "replace")


def _headers(ole, folder):
    message = MIMEMultipart()
    original = message_from_string(str(_read(ole, folder, HEADERS) or ""), policy=policy.compat32)
    for name, value in original.items():
        if not name.lower().startswith("content-") and name.lower() != "mime-version":
            message[name] = " ".join(str(value).split())
    if "From" not in message:
        address = next((a for a in (str(_read(ole, folder, p)) for p in (SENDER_SMTP, SENDER_ADDRESS)) if "@" in a), "")
        name = " ".join(str(_read(ole, folder, SENDER)).split())
        message["From"] = formataddr((name, address)) if address else name
    if "Subject" not in message:
        message["Subject"] = " ".join(str(_read(ole, folder, SUBJECT)).split())
    return message


def _body(ole, folder):
    page = _read(ole, folder, HTML)
    if not page:
        compressed = _read(ole, folder, RTF)
        page = rtf_to_html(decompress_rtf(compressed)) if isinstance(compressed, bytes) and compressed else ""
    if isinstance(page, bytes):
        charset = re.search(rb"charset=[\"']?([\w-]+)", page[:4096])
        try:
            page = page.decode(charset.group(1).decode() if charset else "utf-8", "replace")
        except LookupError:
            page = page.decode("utf-8", "replace")
    return page, str(_read(ole, folder, TEXT))


def _convert(ole, folder, depth):
    message = _headers(ole, folder)
    partial = False
    try:
        page, text = _body(ole, folder)
    except Exception:  # damaged text: the sender and the attachments still matter
        page, text, partial = "", str(_read(ole, folder, TEXT)), True
    for content, kind in ((text, "plain"), (page, "html")):
        if content:
            message.attach(MIMEText(content.encode("utf-8", "replace").decode("utf-8"), kind, "utf-8"))

    level = len(folder)
    names = {path[level] for path in ole.listdir(streams=True, storages=True)
             if path[:level] == folder and len(path) > level and path[level].startswith("__attach_version1.0_#")}
    for name in sorted(names):
        attachment = [*folder, name]
        filename = str(_read(ole, attachment, LONG_NAME) or _read(ole, attachment, SHORT_NAME)).strip()
        inner = [*attachment, f"__substg1.0_{FILE_DATA}000D"]
        if ole.exists([*inner, PROPERTIES]):
            if depth >= MAX_NESTED:
                partial = True
                continue
            nested, nested_partial = _convert(ole, inner, depth + 1)
            partial = partial or nested_partial
            part: Message = MIMEMessage(nested)
            part.add_header("Content-Disposition", "attachment", filename=(filename or "message") + ".eml")
        else:
            content = _read(ole, attachment, FILE_DATA)
            if not isinstance(content, bytes):
                partial = True  # an embedded object that is not a file
                continue
            part = MIMEBase("application", "octet-stream")
            part.set_payload(content)
            encoders.encode_base64(part)
            part.add_header("Content-Disposition", "attachment", filename=filename or name)
        message.attach(part)
    return message, partial


def to_email(data):
    """Returns (message, partial)."""
    with olefile.OleFileIO(io.BytesIO(data)) as ole:
        return _convert(ole, [], 0)
