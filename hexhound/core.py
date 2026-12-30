# SPDX-License-Identifier: GPL-3.0-or-later
"""Runs the modules and works out the risk."""
import hashlib
import io
import json
import os
import time
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from . import VERSION, android, archives, detectors, exposed, i18n, java, mail, packages, shortcut, trust
from .i18n import HexHoundError

MAX_SIZE = 300 * 1024 * 1024
MAX_EMAIL_SIZE = 100 * 1024 * 1024  # reading a message takes about nine times its size in memory
MAX_INNER_SIZE = 1024 * 1024 * 1024  # all together, read one at a time
MAX_INNER_FILE = 200 * 1024 * 1024  # kept in memory at once
MAX_INNER_FILES = 10_000
MAX_DEPTH = 3
RISKS = ["low", "medium", "high"]
# "private" marks passwords and keys in plain text: worth a warning, but not a sign of malware.
POINTS = {"info": 0, "private": 0, "low": 1, "medium": 3, "high": 5, "critical": 10}

# Files that hold other files, and the module that must be on to look inside.
CONTAINERS = {"zip": "zip", "rar": "zip", "7z": "zip", "apk": "apk", "jar": "jar", "ooxml": "office", "odf": "office",
              "email": "email", "msg": "email", **dict.fromkeys(packages.KINDS, "package")}
APPS = ("apk", "jar")

# To add a module, write its function in detectors.py or in a file of its own, add it here
# and describe it in i18n.py as "module.<name>".
MODULES = {
    "type": detectors.check_type,
    "yara": detectors.check_yara,
    "office": detectors.check_office,
    "pdf": detectors.check_pdf,
    "pe": detectors.check_pe,
    "lnk": shortcut.check_shortcut,
    "apk": android.check_apk,
    "jar": java.check_jar,
    "email": mail.check_email,
    "zip": detectors.check_zip,
    "package": packages.check_package,
    "secrets": exposed.check_secrets,
    "reputation": detectors.check_reputation,
}


@dataclass
class ModuleRun:
    module: str
    state: str  # ok | na | off | error
    findings: int
    seconds: float
    note: str = ""


@dataclass
class Report:
    path: str
    size: int
    file_type: str
    md5: str
    sha256: str
    date: str
    runs: dict = field(default_factory=dict)  # module name -> ModuleRun
    findings: list = field(default_factory=list)
    risk: str = "low"
    score: int = 0
    seconds: float = 0.0
    inner_files: int = 0
    inner_risks: list = field(default_factory=list)  # (path inside, risk, score) of each file inside
    partial: bool = False  # something inside could not be read
    trusted: bool = False  # chosen by the user

    @property
    def exposed(self):
        return any(f.severity == "private" for f in self.findings)

    @property
    def needs_attention(self):
        return not self.trusted and (self.risk != "low" or self.incomplete or self.exposed)

    @property
    def level(self):
        """What to show: the risk, unless the user trusts this exact file."""
        return "trusted" if self.trusted else self.risk

    @property
    def incomplete(self):
        return self.partial or any(run.state == "error" for run in self.runs.values())

    def riskiest_inside(self):
        """[(path inside, risk, score)] of the files inside with medium or high risk, riskiest first."""
        return sorted((r for r in self.inner_risks if r[1] != "low"), key=lambda r: (-r[2], r[0]))

    def count_inside(self):
        return {risk: sum(r[1] == risk for r in self.inner_risks) for risk in RISKS}

    def shared_folder(self):
        """Folder shared by every file inside, left out of the texts to make them shorter."""
        names = [name for name, _, _ in self.inner_risks]
        shared = os.path.commonprefix(names) if len(names) > 1 else ""
        return shared[:shared.rfind("/") + 1]

    @property
    def lookup_url(self):
        """Page of this exact file on VirusTotal. Only the hash is in the address, and only a click opens it.

        Empty for files with passwords or keys, so that nobody is led to upload them there."""
        return "" if self.exposed else f"https://www.virustotal.com/gui/file/{self.sha256}"

    def to_dict(self):
        """Keys and ids never change; only the texts follow the current language."""
        findings = []
        for f in self.findings:
            title, detail, advice = f.texts()
            findings.append({"id": f.key, "module": f.module, "severity": f.severity, "title": title,
                             "detail": detail, "advice": advice, "mitre": f.mitre, "inside": f.location})
        return {
            "hexhound": VERSION, "language": i18n.get_language(), "path": self.path, "size": self.size,
            "type": self.file_type, "md5": self.md5, "sha256": self.sha256, "date": self.date,
            "risk": self.risk, "trusted": self.trusted, "exposed": self.exposed, "score": self.score, "incomplete": self.incomplete,
            "seconds": round(self.seconds, 3), "inner_files": self.inner_files,
            "inner_risks": [{"inside": name, "risk": risk, "score": score} for name, risk, score in self.riskiest_inside()],
            "findings": findings,
            "modules": [{"module": r.module, "state": r.state, "findings": r.findings,
                         "seconds": round(r.seconds, 3), "note": r.note} for r in self.runs.values()],
        }


def short_names(reports):
    """Names without the folders they share, easier to read and without revealing the user's folders."""
    paths = [os.path.abspath(r.path) for r in reports]
    try:
        base = os.path.commonpath([os.path.dirname(p) for p in paths]) if paths else ""
    except ValueError:  # different drives on Windows
        return [os.path.basename(p) for p in paths]
    return [os.path.relpath(p, base) for p in paths]


def _is_git_internal(path):
    """Git's own files. Hooks in use still count: Git runs them, so they are a place to hide malware."""
    if ".git" not in path.parts[:-1]:
        return False
    inside = path.parts[path.parts.index(".git") + 1:]
    return not (inside[0] == "hooks" and path.suffix != ".sample")


def list_files(target, recursive=False, ignored=None):
    """The files of a folder. Those left out for being internal to Git are added to 'ignored'."""
    if target.is_file():
        return [target]
    if target.is_dir():
        candidates = target.rglob("*") if recursive else target.glob("*")
        # Symbolic links are skipped: they may point outside the folder.
        files = sorted(f for f in candidates if f.is_file() and not f.is_symlink())
        internal = {f for f in files if _is_git_internal(f.relative_to(target))}
        if ignored is not None:
            ignored += internal
        return [f for f in files if f not in internal]
    raise HexHoundError("error.not_found", path=target)


def rate(findings):
    score = sum(POINTS[f.severity] for f in findings)
    if score >= 8:
        return score, "high"
    if score >= 3:
        return score, "medium"
    return score, "low"


@dataclass
class Budget:
    """Shared by a whole analysis, so that nested archives cannot exhaust the computer."""
    files: int = MAX_INNER_FILES
    size: int = MAX_INNER_SIZE


def _run_modules(sample, report, selected, online, location):
    """Runs the modules on one file and returns its findings."""
    found = []
    for name, check in MODULES.items():
        if selected is not None and name not in selected:
            continue
        # Inner hashes are not looked up, to avoid hundreds of requests for one archive.
        if name == "reputation" and location:
            continue
        run = report.runs.setdefault(name, ModuleRun(name, "na", 0, 0.0))
        if name == "reputation" and not online:
            run.state = "off"
            continue
        start = time.perf_counter()
        try:
            findings = check(sample)
            if findings is not None and run.state != "error":
                run.state = "ok"
        except Exception as e:  # a malformed file must not stop the analysis
            findings = []
            note = str(e) if isinstance(e, HexHoundError) else f"{type(e).__name__}: {e}"
            run.state = "error"
            run.note = run.note or (f"{location}: " if location else "") + note[:200]
        for finding in findings or []:
            # Web pages in an app come with scripts, and Android does not run Windows programs.
            if location and finding.key == "zip.programs" and report.file_type in APPS:
                finding.severity = "info"
            if location and finding.key == "type.entropy":
                continue
            finding.location = location
            found.append(finding)
            run.findings += 1
        run.seconds += time.perf_counter() - start
    report.partial = report.partial or sample.partial
    return found


def _is_covered(name, kind):
    """Files inside an app that its own module already reads, or that hold no code."""
    if name.rstrip("/").endswith(".class"):
        return True
    return kind == "apk" and (name.endswith((".arsc", ".xml")) or name.startswith("META-INF/")
                              or (name.startswith("res/") and not name.startswith("res/raw/")))


def _attachments(data, budget, report):
    try:
        for name, content in mail.attachments(data):
            if budget.files <= 0 or len(content) > budget.size:
                report.partial = True
                return
            budget.files -= 1
            budget.size -= len(content)
            yield name, content
    except Exception:  # malformed message
        report.partial = True


def _packed_files(data, kind, budget, report, found, location):
    """Yields (name, content) from a RAR or 7z archive."""
    try:
        entries = archives.list_entries(data, kind)
    except Exception:  # the zip module notes the error
        return
    if all(e.encrypted for e in entries):  # empty, or behind a password, which the zip module reports
        return
    try:
        files, complete, note = archives.read_files(data, kind, entries, budget.files,
                                                    min(budget.size, MAX_INNER_FILE))
    except archives.MissingTool:
        found.append(detectors.Finding("low", "zip", "zip.missing_tool", location=location))
        report.runs["zip"].findings += 1
        report.partial = True
        return
    if not complete:
        report.partial = True
        if note:
            report.runs["zip"].note = report.runs["zip"].note or note[:200]
    for name, content in files:
        budget.files -= 1
        budget.size -= len(content)
        if not _is_covered(name, kind):
            yield name, content


def _streamed_files(sample, kind, budget, report):
    """Yields (name, content) from TAR archives, compressed files and Linux packages."""
    try:
        for member in packages.members(sample.data, kind, sample.name):
            if budget.files <= 0 or budget.size <= 0:
                report.partial = True
                return
            budget.files -= 1
            limit = min(budget.size, MAX_INNER_FILE)
            try:
                content = member.read(limit)
            except packages.LimitReached:
                budget.size -= limit
                report.partial = True
                continue
            budget.size -= len(content)
            yield member.name, content
    except Exception:  # damaged or endless
        report.partial = True


def _inner_files(data, kind, budget, report):
    """Yields (name, content) from an archive in memory. Nothing is written to disk."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        report.partial = True
        return
    with archive:
        for entry in archive.infolist():
            if kind in APPS:
                entry.flag_bits &= ~1  # a false password: the system runs the app anyway
            if entry.is_dir() or entry.flag_bits & 1 or _is_covered(entry.filename, kind):
                continue  # the zip module reports passwords
            if budget.files <= 0 or budget.size <= 0:
                report.partial = True
                return
            budget.files -= 1
            try:
                with archive.open(entry) as f:
                    content = f.read(min(budget.size, MAX_INNER_FILE) + 1)
            except Exception:  # damaged entry or unsupported compression
                report.partial = True
                continue
            if len(content) > min(budget.size, MAX_INNER_FILE):
                budget.size -= MAX_INNER_FILE
                report.partial = True
                continue
            budget.size -= len(content)
            yield entry.filename, content


def _inspect(sample, report, selected, online, budget, location="", depth=0):
    """Analyzes a file and, if it is an archive, what is inside it."""
    found = _run_modules(sample, report, selected, online, location)
    kind, data = detectors.identify(sample.data)[0], sample.data
    if kind == "pe":
        kind, data = detectors.self_extracting(data) or (kind, data)
    is_document = kind in ("ooxml", "odf")
    if sample.data[:2] == b"MZ" and (selected is None or "pe" in selected):
        for name, content in detectors.hidden_programs(sample.data):
            if depth >= MAX_DEPTH or budget.files <= 0 or len(content) > budget.size:
                report.partial = True
                break
            budget.files -= 1
            budget.size -= len(content)
            report.inner_files += 1
            inner_location = f"{location} > {name}" if location else name
            _inspect(detectors.Sample(name, content, ""), report, selected, online, budget, inner_location, depth + 1)
    if kind in CONTAINERS and (selected is None or CONTAINERS[kind] in selected):
        # Apps are full of names such as index.html.js and of public keys, which are normal there.
        inner_selected = set(MODULES if selected is None else selected) - {"type", "secrets"} if (
            kind in APPS or kind in packages.KINDS and packages.is_system_package(sample.data, kind)) else selected
        if depth >= MAX_DEPTH:
            report.partial = True
        else:
            if kind in ("email", "msg"):
                inner_files = _attachments(sample.data, budget, report)
            elif kind in ("rar", "7z"):
                inner_files = _packed_files(data, kind, budget, report, found, location)
            elif kind in packages.KINDS:
                inner_files = _streamed_files(sample, kind, budget, report)
            else:
                inner_files = _inner_files(data, kind, budget, report)
            for name, content in inner_files:
                inner_location = f"{location} > {name}" if location else name
                inner_kind, _ = detectors.identify(content)
                if is_document:
                    # The office module already reads the normal parts of a document.
                    if inner_kind not in ("pe", "elf", "lnk", "zip", "rar", "7z", "apk", "jar", "ooxml", "odf", "pdf",
                                          *packages.KINDS):
                        continue
                    if inner_kind in ("pe", "elf", "lnk", "apk", "jar"):
                        found.append(detectors.Finding("high", "office", "office.embedded_program",
                                                       mitre="T1204.002", location=inner_location))
                        report.runs["office"].findings += 1
                report.inner_files += 1
                inner = detectors.Sample(name.replace("\\", "/").split("/")[-1], content, "")
                _inspect(inner, report, inner_selected, online, budget, inner_location, depth + 1)

    report.findings += found
    # The riskiest file decides: many harmless files must not add up to a high risk.
    score, risk = rate(found)
    if location:
        report.inner_risks.append((location, risk, score))
    if score > report.score:
        report.score, report.risk = score, risk


def file_hash(path):
    """SHA-256 of a file of any size, without loading it into memory."""
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest() if hasattr(hashlib, "file_digest") else _slow_hash(f)


def _slow_hash(f):  # Python 3.10
    digest = hashlib.sha256()
    while block := f.read(1024 * 1024):
        digest.update(block)
    return digest.hexdigest()


def analyze(path, selected=None, online=False):
    path = Path(path)
    if not path.is_file():
        raise HexHoundError("error.not_regular")
    if path.stat().st_size > MAX_SIZE:
        raise HexHoundError("error.too_big", limit=MAX_SIZE // 1024 // 1024, sha256=file_hash(path))

    start = time.perf_counter()
    data = path.read_bytes()
    if len(data) > MAX_EMAIL_SIZE and detectors.identify(data)[0] == "email":
        raise HexHoundError("error.too_big", limit=MAX_EMAIL_SIZE // 1024 // 1024, sha256=file_hash(path))
    report = Report(
        path=str(path),
        size=len(data),
        file_type=detectors.identify(data)[1],
        md5=hashlib.md5(data, usedforsecurity=False).hexdigest(),
        sha256=hashlib.sha256(data).hexdigest(),
        date=datetime.now().astimezone().isoformat(timespec="seconds"),
    )
    _inspect(detectors.Sample(path.name, data, report.sha256), report, selected, online, Budget())
    order = list(POINTS)
    report.findings.sort(key=lambda f: -order.index(f.severity))
    # A file known to be malware is never shown as trusted.
    known = any(f.key == "reputation.known" for f in report.findings)
    report.trusted = report.sha256 in trust.load() and not known
    report.seconds = time.perf_counter() - start
    return report


def to_json(reports):
    return json.dumps([r.to_dict() for r in reports], ensure_ascii=False, indent=2)


def by_risk(report):
    """Sort key: riskiest first and trusted files last."""
    return report.trusted, -RISKS.index(report.risk), -report.score, not report.exposed, not report.incomplete, report.path


def main_reason(report):
    """Title of the most serious finding, in the current language."""
    if report.findings and report.findings[0].severity != "info":
        return report.findings[0].texts()[0]
    return i18n.t("report.incomplete_short") if report.incomplete else ""


def group_findings(findings, verbose=True, shared=""):
    """The same finding in several files of an archive counts once: {(severity, mitre, texts): [places]}."""
    groups = {}
    for finding in findings:
        if verbose or finding.severity != "info":
            places = groups.setdefault((finding.severity, finding.mitre, finding.texts()), [])
            place = finding.location.removeprefix(shared)
            if place and place not in places:
                places.append(place)
    return groups


def export(reports, destination, skipped=()):
    """HTML or JSON, depending on the extension."""
    if destination.suffix.lower() in (".html", ".htm"):
        from .html_report import render
        content = render(reports, skipped)
    else:
        content = to_json(reports)
    destination.write_text(content, encoding="utf-8")
