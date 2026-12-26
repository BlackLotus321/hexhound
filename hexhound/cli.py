# SPDX-License-Identifier: GPL-3.0-or-later
"""HexHound: static analyzer for suspicious files. It never runs the samples."""
import argparse
import sys
from pathlib import Path

from . import VERSION, core, i18n, ui
from .html_report import render
from .i18n import HexHoundError, t


class HelpFormatter(argparse.HelpFormatter):
    def add_usage(self, usage, actions, groups, prefix=None):
        super().add_usage(usage, actions, groups, t("cli.usage"))


def build_parser():
    parser = argparse.ArgumentParser(prog="hexhound", description=t("cli.description"), epilog=t("cli.epilog"),
                                     formatter_class=HelpFormatter, add_help=False)
    arguments = parser.add_argument_group(t("cli.arguments"))
    arguments.add_argument("targets", nargs="*", metavar="target", help=t("cli.targets"))
    options = parser.add_argument_group(t("cli.options"))
    options.add_argument("-h", "--help", action="help", help=t("cli.help"))
    options.add_argument("-m", "--modules", help=t("cli.modules"))
    options.add_argument("-r", "--recursive", action="store_true", help=t("cli.recursive"))
    options.add_argument("-v", "--verbose", action="store_true", help=t("cli.verbose"))
    options.add_argument("--online", action="store_true", help=t("cli.online"))
    options.add_argument("--json", metavar="FILE", help=t("cli.json"))
    options.add_argument("--html", metavar="FILE", help=t("cli.html"))
    options.add_argument("--lang", choices=list(i18n.LANGUAGES), help=t("cli.lang"))
    options.add_argument("--no-banner", action="store_true", help=t("cli.no_banner"))
    options.add_argument("--version", action="version", version=f"HexHound {VERSION}", help=t("cli.version"))
    return parser


def choose_language():
    """The language must be known before building the parser, so that --help is translated too."""
    early = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    early.add_argument("--lang", nargs="?")
    wanted = early.parse_known_args()[0].lang
    i18n.set_language(wanted if wanted in i18n.LANGUAGES else i18n.detect_language())


def parse_modules(text, parser):
    names = [n for n in text.split(",") if n.strip()]
    resolved = [i18n.resolve_module(n, core.MODULES) for n in names]
    unknown = [n.strip() for n, r in zip(names, resolved) if r is None]
    if unknown or not names:
        parser.error(t("error.unknown_module", names=", ".join(unknown) or "-",
                       available=", ".join(map(i18n.module_name, core.MODULES))))
    return resolved


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    choose_language()
    parser = build_parser()
    args = parser.parse_args()

    # Without this, a forgotten name would overwrite the file to analyze.
    if args.html and Path(args.html).suffix.lower() not in (".html", ".htm"):
        parser.error(t("error.html_name"))
    if not args.targets and (args.html or args.json):
        parser.error(t("error.no_target"))
    if not args.targets:
        from .console import Console
        if not args.no_banner:
            ui.banner()
        Console(online=args.online).cmdloop()
        return 0

    selected = parse_modules(args.modules, parser) if args.modules is not None else None
    json_only = args.json == "-"
    if not json_only:
        if not args.no_banner:
            ui.banner()
        ui.start()

    reports, files, errors = [], [], 0
    for target in args.targets:
        try:
            files += core.list_files(Path(target), args.recursive)
        except (OSError, HexHoundError) as e:
            ui.error(e)
            errors += 1
    files = list(dict.fromkeys(files))
    with ui.progress(0 if json_only else len(files)) as advance:
        for f in files:
            advance(f)
            try:
                report = core.analyze(f, selected, args.online)
            except (OSError, HexHoundError) as e:
                ui.error(f"{f}: {e}")
                errors += 1
                continue
            reports.append(report)
            # With many files, only the ones that deserve attention are shown in full.
            alone = len(files) == 1
            if not json_only and (alone or args.verbose or report.risk != "low" or report.incomplete):
                ui.show_report(report, args.verbose)

    if json_only:
        print(core.to_json(reports))
    else:
        if len(reports) > 1:
            ui.ranking(enumerate(reports, 1))
        ui.finish(reports)
    for name, make in ((args.html, render), (None if json_only else args.json, core.to_json)):
        if not name:
            continue
        try:
            Path(name).write_text(make(reports), encoding="utf-8")
            if not json_only:
                ui.info(t("report.saved", path=name))
        except OSError as e:
            ui.error(e)
            errors += 1

    worst = max((core.RISKS.index(r.risk) for r in reports), default=0)
    if worst == 2:
        return 2
    if errors or any(r.incomplete for r in reports):
        return 3
    return worst


def run():
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
