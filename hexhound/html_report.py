# SPDX-License-Identifier: GPL-3.0-or-later
"""Report as a single HTML page: nothing loaded from the Internet and no scripts.

Names and texts come from suspicious files, so every one of them goes through text().
"""
import html
import os
from datetime import datetime

from . import VERSION, core, i18n, ui
from .i18n import t

# With many files, low risk ones are only listed in the table.
MAX_LOW_DETAILS = 20
MAX_INSIDE = 200

STYLE = """
:root { --ink: #17252a; --soft: #5a6b70; --line: #d7dfe1; --paper: #fff; --back: #f3f6f6; --accent: #0b6e69;
  --low: #1c6b3c; --medium: #8a5300; --high: #b3202c; --info: #45606b; --private: #7a2a86; }
@media (prefers-color-scheme: dark) { :root { --ink: #e4ecec; --soft: #9db0b3; --line: #2d3b3f;
  --paper: #162024; --back: #0e1518; --accent: #4fd6bd; --low: #6fd598; --medium: #f2b457; --high: #ff8087;
  --info: #a4bcc4; --private: #dc9be6; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--back); color: var(--ink); font: 16px/1.5 system-ui, sans-serif; }
main { max-width: 60rem; margin: 0 auto; padding: 2rem 1rem 3rem; }
h1 { font-size: 1.7rem; margin: 0; } h2 { font-size: 1.25rem; margin: 0 0 .25rem; } h3 { font-size: 1rem; margin: 0; }
p { margin: .25rem 0; } .soft { color: var(--soft); }
section { background: var(--paper); border: 1px solid var(--line); border-radius: 8px; padding: 1.25rem;
  margin-top: 1.25rem; }
.verdict { font-size: 1.35rem; font-weight: 700; }
.low { color: var(--low); } .medium { color: var(--medium); } .high, .critical { color: var(--high); }
.private { color: var(--private); }
.info, .trusted { color: var(--info); }
.tag { border: 1px solid currentColor; border-radius: 4px; padding: 0 .45rem; font-size: .8rem; font-weight: 700;
  white-space: nowrap; }
.finding { border-top: 1px solid var(--line); padding: .85rem 0 .1rem; margin-top: .85rem; }
.advice { font-weight: 600; color: var(--accent); }
h3 .tag { margin-right: .35rem; } footer { margin-top: 1.25rem; }
td.name { min-width: 9rem; }
.scroll { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; } th { text-align: left; font-size: .85rem; color: var(--soft); }
th, td { padding: .45rem .75rem .45rem 0; border-bottom: 1px solid var(--line); vertical-align: top; }
.name, code { overflow-wrap: anywhere; } code { font: .85rem/1.5 ui-monospace, monospace; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: .15rem 1rem; margin: .75rem 0 0; }
dt { color: var(--soft); } dd { margin: 0; min-width: 0; } a { color: var(--accent); }
summary { cursor: pointer; color: var(--soft); margin-top: 1rem; }
@media print { :root { --ink: #000; --soft: #444; --line: #bbb; --paper: #fff; --back: #fff; --accent: #0b5a56;
  --low: #14532d; --medium: #7a4a00; --high: #9b1c26; --info: #37505a; --private: #65206f; }
  body { font-size: 11pt; } main { padding: 0; max-width: none; } section { border: 0; padding: 0; }
  .finding, tr { break-inside: avoid; } h2 { break-after: avoid; } }
"""


def text(value):
    return html.escape(ui.clean(value))


def _tag(level, label):
    return f'<span class="tag {level}">{text(label)}</span>'


def _findings(report):
    parts = []
    for (severity, mitre, (title, detail, advice)), places in core.group_findings(report.findings, shared=report.shared_folder()).items():
        lines = [f"<h3>{_tag(severity, t(f'severity.{severity}'))} {text(title)}</h3>"]
        if places:
            shown = ", ".join(places[:10]) + (f" (+{len(places) - 10})" if len(places) > 10 else "")
            lines.append(f'<p class="name">{text(t("report.inside"))} <code>{text(shown)}</code></p>')
        if detail:
            lines.append(f'<p class="name">{text(detail)}</p>')
        if advice:
            lines.append(f'<p class="advice">{text(advice)}</p>')
        if mitre:
            lines.append(f'<p class="soft">MITRE ATT&amp;CK {text(mitre)}</p>')
        parts.append(f'<div class="finding">{"".join(lines)}</div>')
    return "".join(parts)


def _inside_table(report):
    inside = report.riskiest_inside()
    if not inside or report.inner_files < 2:
        return ""
    shared = report.shared_folder()
    rows = "".join(f"<tr><td>{_tag(risk, t(f'risk.{risk}'))}</td><td>{score}</td>"
                   f'<td class="name">{text(name.removeprefix(shared))}</td></tr>'
                   for name, risk, score in inside[:MAX_INSIDE])
    more = f'<p class="soft">{text(t("report.more", count=len(inside) - MAX_INSIDE))}</p>' if len(inside) > MAX_INSIDE else ""
    title = t("report.inside_risks", count=report.inner_files, **report.count_inside())
    return (f'<div class="finding"><h3>{text(title)}</h3><div class="scroll"><table>{rows}</table></div>{more}</div>')


def _file_section(report, name, anchor):
    rows = [(t("report.type"), text(f"{t(f'file.{report.file_type}')}, {ui.format_size(report.size)}"))]
    if report.inner_files:
        rows.append((t("report.inside"), text(t("report.inner_files", count=report.inner_files))))
    rows += [("MD5:", f"<code>{text(report.md5)}</code>"), ("SHA-256:", f"<code>{text(report.sha256)}</code>")]
    if report.lookup_url:
        rows.append(("VirusTotal:", f'<a href="{text(report.lookup_url)}" target="_blank" rel="noopener noreferrer">'
                                    f'{text(t("html.lookup"))}</a><br><span class="soft">'
                                    f'{text(t("html.lookup_note"))}</span>'))
    details = "".join(f"<dt>{text(label)}</dt><dd>{value}</dd>" for label, value in rows)
    messages = ""
    if report.incomplete:
        messages += f'<p class="high">{text(t("report.incomplete"))}</p>'
    if report.trusted:
        messages += f"<p>{text(t('report.trusted', risk=t(f'risk.{report.risk}')))}</p>"
    elif report.risk == "low":
        messages += f"<p>{text(t('report.clean'))}</p>"
    modules = "".join(
        f"<tr><td>{text(i18n.module_name(r.module))}</td><td>{text(t(f'state.{r.state}'))}</td>"
        f'<td>{r.findings if r.state == "ok" else "-"}</td><td class="name">{text(r.note)}</td></tr>'
        for r in report.runs.values())
    return (
        f'<section id="{anchor}"><h2 class="name">{text(name)}</h2>'
        f'<p class="verdict {report.level}">{text(t("report.risk") + t(f"risk.{report.level}"))}'
        f'<span class="soft">{text(t("report.score", score=report.score))}</span></p>{messages}'
        f"<dl>{details}</dl>{_inside_table(report)}{_findings(report)}"
        f"<details><summary>{text(t('html.modules'))}</summary><div class=\"scroll\"><table>"
        f"<tr><th>{text(t('col.module'))}</th><th>{text(t('col.state'))}</th><th>{text(t('col.findings'))}</th>"
        f"<th></th></tr>{modules}</table></div></details></section>")


def render(reports, skipped=()):
    """The whole page, in the current language, riskiest files first."""
    items = sorted(zip(reports, core.short_names(reports)), key=lambda item: core.by_risk(item[0]))
    count = {level: sum(r.level == level for r in reports) for level in [*core.RISKS, "trusted"]}
    low_details = count["low"] + count["trusted"] <= MAX_LOW_DETAILS
    sections, rows = "", ""
    for number, (report, name) in enumerate(items, 1):
        label = text(name)
        if report.level not in ("low", "trusted") or report.exposed or (
                report.incomplete and not report.trusted) or low_details:
            sections += _file_section(report, name, f"f{number}")
            label = f'<a href="#f{number}">{label}</a>'
        rows += (f"<tr><td>{_tag(report.level, t(f'risk.{report.level}'))}</td><td>{report.score}</td>"
                 f'<td class="name">{label}</td><td>{text(core.main_reason(report))}</td></tr>')

    missed = "".join(f'<tr><td class="name">{text(os.path.basename(path))}</td><td>{text(reason)}</td></tr>'
                     for path, reason in skipped)
    if missed:
        missed = (f'<section><h2 class="medium">{text(t("report.skipped", count=len(skipped)))}</h2>'
                  f'<div class="scroll"><table>{missed}</table></div></section>')
    overview = ""
    if len(reports) != 1:
        totals = t("html.totals", count=len(reports), **count)
        exposed = sum(r.exposed for r in reports)
        if exposed:
            totals += " " + t("report.exposed_count", count=exposed)
        if count["trusted"]:
            totals += " " + t("report.trusted_count", count=count["trusted"])
        note = "" if low_details else f'<p class="soft">{text(t("html.low_omitted"))}</p>'
        overview = (f"<section><h2>{text(t('html.summary'))}</h2><p>{text(totals)}</p>{note}"
                    f'<div class="scroll"><table><tr><th>{text(t("col.risk"))}</th><th>{text(t("col.score"))}</th>'
                    f"<th>{text(t('col.file'))}</th><th>{text(t('col.reason'))}</th></tr>{rows}</table></div></section>")
    title = text(t("html.title"))
    return (
        f'<!DOCTYPE html>\n<html lang="{"pt-PT" if i18n.get_language() == "pt" else "en"}">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{title}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<main>\n"
        f'<header><h1>{title}</h1><p class="soft">HexHound {VERSION}, {datetime.now():%Y-%m-%d %H:%M}</p></header>\n'
        f"{overview}{missed}{sections}\n"
        f'<footer><p class="soft">{text(t("html.footer"))}</p></footer>\n</main>\n</body>\n</html>\n')
