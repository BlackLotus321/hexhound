# SPDX-License-Identifier: GPL-3.0-or-later
"""Passwords, keys and recovery codes left in plain text.

They are not malware and do not change the risk, but any malware would look for them.
The secrets themselves never leave this file: findings carry only their kind and how many there are.
"""
import base64
import csv
import re

from .detectors import Finding, identify

MAX_TEXT = 20 * 1024 * 1024
MODULE = "secrets"

PRIVATE_KEY = re.compile(
    r"-----BEGIN (?P<kind>(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?)PRIVATE KEY-----"
    r"(?P<body>(?:\\[nr]|[\w+/=:,.\s-]){60,})")
TOKENS = {
    "GitHub": r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_\w{82})\b",
    "GitLab": r"\bglpat-[\w-]{20,}",
    "AWS": r"(?i:aws_secret_access_key)\W{1,10}([A-Za-z0-9/+]{40})\b",
    "Slack": r"\bxox[baprs]-[\w-]{20,}",
    "Stripe": r"\b[sr]k_live_[A-Za-z0-9]{24,}",
    "OpenAI": r"\bsk-proj-[\w-]{40,}",
    "Anthropic": r"\bsk-ant-[\w-]{40,}",
    "npm": r"\bnpm_[A-Za-z0-9]{36}\b",
    "PyPI": r"\bpypi-AgEIcHlwaS5vcmc[\w-]{50,}",
    "Telegram": r"\b\d{8,10}:AA[\w-]{33}\b",
}
PASSWORD_COLUMNS = {"password", "login_password", "palavra-passe", "senha"}
ACCOUNT_COLUMNS = {"url", "username", "login_uri", "login_username", "login name", "web site", "website", "email",
                   "utilizador"}
CODES_NAME = re.compile(r"(?:backup|recovery|recupera\w*|reserva)\W*_*(?:de\W*)?(?:codes?|c[oó]digos?)|"
                        r"(?:codes?|c[oó]digos?)\W*_*(?:de\W*)?(?:backup|recovery|recupera\w*|reserva)", re.I)
CODE = re.compile(r"(?<![\w-])(?=[a-z-]*\d)[a-z0-9]{4,10}(?:[- ][a-z0-9]{4,10})?(?![\w-])", re.I)
ENV_NAME = re.compile(r"(?:.*\.)?env(?:\.(?!example|sample|template|dist)\w+)*", re.I)
ENV_SECRET = re.compile(r"^\s*(?:export\s+)?\w*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY)\w*\s*=\s*[\"']?([^\s\"'#]{8,})",
                        re.I)
PLACEHOLDER = re.compile(r"(?i)change|example|your|xxx|<|\$\{|placeholder|secret_?here|\*\*\*")


def _looks_random(value):
    """Rules out documentation, such as ghp_xxxxxxxx."""
    return len(set(value)) >= 12 and not re.search(r"(.)\1{5}", value)


def _is_protected(kind, body):
    """A key that needs a password is much less urgent."""
    if kind.startswith("ENCRYPTED") or "ENCRYPTED" in body[:200]:
        return True
    if kind.startswith("OPENSSH"):
        try:
            start = base64.b64decode(re.sub(r"\\[nr]|\s", "", body)[:60])
        except ValueError:
            return False
        # "openssh-key-v1", then the name of the cipher with its length.
        return start.startswith(b"openssh-key-v1\0") and start[19:23] != b"none"
    return False


def _exported_passwords(text):
    """How many passwords there are in a file exported by a browser or password manager."""
    if re.search(r'"encrypted"\s*:\s*false', text[:5000]):
        return len(re.findall(r'"password"\s*:\s*"[^"]', text))
    first = text[:2000].split("\n", 1)[0]
    if "," not in first and ";" not in first:
        return 0
    rows = csv.reader(text.splitlines(), delimiter="," if first.count(",") >= first.count(";") else ";")
    try:
        header = [column.strip().lower() for column in next(rows)]
        column = next((i for i, name in enumerate(header) if name in PASSWORD_COLUMNS), None)
        if column is None or not ACCOUNT_COLUMNS & set(header):
            return 0
        return sum(len(row) > column and bool(row[column].strip()) for row in rows)
    except (csv.Error, StopIteration):
        return 0


def check_secrets(sample):
    kind, _ = identify(sample.data)
    if kind not in ("text", "script"):
        return None
    if len(sample.data) > MAX_TEXT:
        sample.partial = True
    raw = sample.data[:MAX_TEXT]
    text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace")
    findings = []

    def add(key, mitre="T1552.001", **values):
        findings.append(Finding("private", MODULE, key, values, mitre))

    passwords = _exported_passwords(text)
    if passwords:
        add("secrets.passwords", count=passwords)

    keys = sum(not _is_protected(m["kind"], m["body"]) for m in PRIVATE_KEY.finditer(text))
    if keys:
        add("secrets.private_key", "T1552.004", count=keys)

    services = [name for name, pattern in TOKENS.items()
                if any(_looks_random(m[m.lastindex or 0]) for m in re.finditer(pattern, text))]
    if services:
        add("secrets.token", services=", ".join(services))

    login = re.search(r"<auth-user-pass>\s{0,20}[^\s<]{1,200}\s{1,20}\S{1,200}\s{0,20}</auth-user-pass>", text)
    env = ENV_NAME.fullmatch(sample.name) and any(
        (m := ENV_SECRET.match(line)) and not PLACEHOLDER.search(m[1]) for line in text.splitlines() if len(line) < 1000)
    if login or env:
        add("secrets.settings")

    if len(raw) < 20_000:
        codes = len(set(CODE.findall(text)))
        named = CODES_NAME.search(sample.name)
        if (named and codes >= 5) or (codes >= 8 and CODES_NAME.search(text)):
            add("secrets.recovery_codes")
    return findings
