# SPDX-License-Identifier: GPL-3.0-or-later
"""Everything shown in the terminal."""
import random
import re
from datetime import datetime

from rich.console import Console
from rich.table import Table
from rich.text import Text

from . import VERSION, i18n
from .i18n import t

out = Console(highlight=False)
ACCENT = "#3fd9b4"
RISK_STYLE = {"low": "bold green", "medium": "bold yellow", "high": "bold red"}
SEVERITY_STYLE = {"info": "blue", "low": "cyan", "medium": "yellow", "high": "red",
                  "critical": "bold white on red"}
STATE_STYLE = {"ok": "green", "error": "bold red", "na": "bright_black", "off": "bright_black"}

LOGO = r"""
██╗  ██╗███████╗██╗  ██╗██╗  ██╗ ██████╗ ██╗   ██╗███╗   ██╗██████╗
██║  ██║██╔════╝╚██╗██╔╝██║  ██║██╔═══██╗██║   ██║████╗  ██║██╔══██╗
███████║█████╗   ╚███╔╝ ███████║██║   ██║██║   ██║██╔██╗ ██║██║  ██║
██╔══██║██╔══╝   ██╔██╗ ██╔══██║██║   ██║██║   ██║██║╚██╗██║██║  ██║
██║  ██║███████╗██╔╝ ██╗██║  ██║╚██████╔╝╚██████╔╝██║ ╚████║██████╔╝
╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝╚═════╝
""".strip("\n").splitlines()
GRADIENT = ["#7ef9d0", "#5eeac0", "#3fd9b4", "#2bc0ad", "#1fa3a3", "#1b8497"]


def clean(text):
    """Neutralizes control sequences: a sample's name or content may carry them."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]", "\ufffd", str(text))


def banner():
    from .core import MODULES
    from .detectors import list_rules
    out.print()
    for line, color in zip(LOGO, GRADIENT):
        out.print(Text("  " + line, style=color), no_wrap=True, overflow="crop")
    out.print(Text(f"\n  {t(f'banner.tip{random.randint(1, 4)}')}\n", style="italic bright_black"))
    try:
        rules = len(list_rules())
    except Exception:
        rules = 0
    for key, value in (("version", VERSION), ("modules", len(MODULES)), ("rules", rules)):
        out.print(Text.assemble(("     =[ ", ACCENT), f"{t(f'banner.{key}'):<8} ", (str(value), "bold")))
    out.print()


def start():
    out.print(Text(t("report.start", version=VERSION, time=f"{datetime.now():%Y-%m-%d %H:%M}")))


def _size(number):
    for unit in ("B", "KB", "MB"):
        if number < 1024 or unit == "MB":
            return f"{number:.0f} {unit}" if unit == "B" else f"{number:.1f} {unit}"
        number /= 1024


def table(columns, rows):
    grid = Table(box=None, padding=(0, 3, 0, 0), header_style=f"bold {ACCENT}")
    for column in columns:
        grid.add_column(column)
    for row in rows:
        grid.add_row(*[cell if isinstance(cell, Text) else Text(clean(cell)) for cell in row])
    out.print(grid)


def show_report(report, verbose=False):
    out.print()
    out.print(Text.assemble(t("report.for"), (clean(report.path), "bold")))
    out.print(Text(f"{t('report.type'):<8} {t(f'file.{report.file_type}')}, {_size(report.size)}"))
    if report.inner_files:
        out.print(Text(f"{t('report.inside'):<8} {t('report.inner_files', count=report.inner_files)}"))
    out.print(Text(f"MD5:     {report.md5}"))
    out.print(Text(f"SHA-256: {report.sha256}"), soft_wrap=True)
    out.print()

    table((t("col.module"), t("col.state"), t("col.findings"), t("col.time")), [
        (i18n.module_name(run.module), Text(t(f"state.{run.state}"), style=STATE_STYLE[run.state]),
         run.findings if run.state == "ok" else "-", f"{run.seconds:.2f}s" if run.state == "ok" else "-")
        for run in report.runs.values()])
    for run in report.runs.values():
        if run.note:
            out.print(Text.assemble(("[!] ", "bold red"), f"{i18n.module_name(run.module)}: {clean(run.note)}"))
    out.print()

    # The same finding in several files of an archive is shown only once.
    visible = {}
    for finding in report.findings:
        if verbose or finding.severity != "info":
            places = visible.setdefault((finding.severity, finding.mitre, finding.texts()), [])
            if finding.location and finding.location not in places:
                places.append(finding.location)
    for (severity, mitre, (title, detail, advice)), places in visible.items():
        line = Text.assemble((f" {t(f'severity.{severity}')} ", SEVERITY_STYLE[severity]),
                             " ", (clean(title), "bold"))
        if mitre:
            line.append(f"  {clean(mitre)}", style="bright_black")
        out.print(line)
        shown = ", ".join(places[:3]) + (f" (+{len(places) - 3})" if len(places) > 3 else "")
        place = f"{t('report.inside')} {shown}" if places else ""
        notes = [(text, style) for text, style in ((place, "bold"), (detail, ""), (advice, ACCENT)) if text]
        for i, (text, style) in enumerate(notes):
            prefix = "|_ " if i == len(notes) - 1 else "|  "
            out.print(Text.assemble((prefix, "bright_black"), (clean(text), style)))
    if visible:
        out.print()

    out.print(Text.assemble(t("report.risk"), (t(f"risk.{report.risk}"), RISK_STYLE[report.risk]),
                            t("report.score", score=report.score)))
    if report.incomplete:
        out.print(Text(t("report.incomplete"), style="bold red"))
    if report.risk == "low":
        out.print(Text(t("report.clean")))


def finish(reports):
    count = {risk: sum(r.risk == risk for r in reports) for risk in RISK_STYLE}
    out.print()
    out.print(Text(t("report.done", count=len(reports), time=f"{sum(r.seconds for r in reports):.2f}", **count)))


def summary(reports):
    table(("#", t("col.risk"), t("col.score"), t("col.file")), [
        (i, Text(t(f"risk.{r.risk}"), style=RISK_STYLE[r.risk]), r.score, r.path)
        for i, r in enumerate(reports, 1)])


def info(message):
    out.print(Text.assemble(("[*] ", "bold blue"), clean(message)))


def success(message):
    out.print(Text.assemble(("[+] ", "bold green"), clean(message)))


def error(message):
    Console(stderr=True, highlight=False).print(Text.assemble(("[-] ", "bold red"), clean(message)))
