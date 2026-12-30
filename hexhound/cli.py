# SPDX-License-Identifier: GPL-3.0-or-later
"""HexHound: static analyzer for suspicious files. It never runs the samples."""
import argparse
import re
import subprocess
import sys
from pathlib import Path

from . import VERSION, background, core, desktop, detectors, i18n, keys, trust, ui, watch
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
    options.add_argument("--key", choices=("on", "off"), help=t("cli.key"))
    options.add_argument("--json", metavar="FILE", help=t("cli.json"))
    options.add_argument("--html", metavar="FILE", help=t("cli.html"))
    options.add_argument("--open", action="store_true", help=t("cli.open"))
    options.add_argument("--watch", metavar="FOLDER", help=t("cli.watch"))
    options.add_argument("--background", choices=("on", "off"), help=t("cli.background"))
    options.add_argument("--sha256", metavar="HASH", help=t("cli.sha256"))
    options.add_argument("--dolphin", choices=("on", "off"), help=t("cli.dolphin"))
    options.add_argument("--trust", action="store_true", help=t("cli.trust"))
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


def watch_folder(folder, recursive, selected=None, online=False):
    """Analyzes what arrives in a folder until the user presses Ctrl+C."""
    folder = Path(folder).expanduser()
    if not folder.is_dir():
        raise HexHoundError("error.not_folder", path=folder)

    def handle(path):
        try:
            report = core.analyze(path, selected, online)
        except HexHoundError as e:  # for example, too big
            ui.error(f"{path}: {e}")
            watch.notify(t("watch.skipped"), f"{ui.clean(path.name)}: {e}")
            return
        except OSError:  # deleted or moved before it could be read
            return
        ui.watch_line(report)
        if report.needs_attention:
            ui.show_report(report)
            title = t("watch.alert", risk=t(f"risk.{report.risk}")) if report.risk != "low" else t("watch.notice")
            watch.notify(title, f"{ui.clean(path.name)}: {ui.clean(core.main_reason(report))}")

    ui.info(t("watch.started", path=folder))
    try:
        watch.follow(folder, recursive, handle)
        ui.error(t("watch.gone", path=folder))
        return 3
    except KeyboardInterrupt:
        ui.out.print()
        ui.info(t("watch.stopped"))
        return 0


def watch_in_background(state, folder, recursive):
    try:
        if state == "on":
            ui.success(t("background.on", path=background.turn_on(folder, recursive)))
            ui.info(t("background.log"))
        else:
            background.turn_off()
            ui.success(t("background.off"))
        return 0
    except (OSError, subprocess.SubprocessError, HexHoundError) as e:
        ui.error(e)
        return 3


def compare_hash(path, expected):
    """Compares a file with the SHA-256 published by whoever made it."""
    try:
        found = core.file_hash(path)
    except OSError as e:
        ui.error(e)
        return 3
    ui.out.print(f"SHA-256: {found}", soft_wrap=True)
    if found == expected:
        ui.success(t("hash.same"))
        return 0
    ui.error(t("hash.different"))
    return 2


def malwarebazaar_key(state):
    """Asks for the key, tries it and saves it, or forgets it."""
    try:
        if state == "off":
            keys.remove()
            ui.success(t("key.removed"))
            return 0
        ui.info(t("key.where"))
        try:
            key = keys.check(keys.ask(t("key.ask")))
        except EOFError:
            raise HexHoundError("error.not_a_key") from None
        try:
            detectors.ask_malwarebazaar("0" * 64, key)
            ui.success(t("key.works"))
        except HexHoundError as e:
            if e.key != "error.no_connection":
                raise
            ui.info(t("key.not_tried"))
        keys.save(key)
        ui.success(t("key.saved", path=keys.path()))
        return 0
    except (OSError, HexHoundError) as e:
        ui.error(e)
        return 3


def dolphin_menu(state):
    try:
        if state == "on":
            ui.success(t("desktop.installed", path=desktop.install_menu()))
            ui.info(t("desktop.reopen"))
        else:
            desktop.remove_menu()
            ui.success(t("desktop.removed"))
        return 0
    except OSError as e:
        ui.error(e)
        return 3


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    choose_language()
    parser = build_parser()
    args = parser.parse_args()

    if args.key:
        return malwarebazaar_key(args.key)
    if args.dolphin:
        return dolphin_menu(args.dolphin)
    if args.background:
        if args.background == "on" and not args.watch:
            parser.error(t("error.background_folder"))
        return watch_in_background(args.background, args.watch, args.recursive)
    if args.sha256:
        if len(args.targets) != 1 or not re.fullmatch(r"[0-9a-fA-F]{64}", args.sha256.strip()):
            parser.error(t("error.sha256"))
        return compare_hash(args.targets[0], args.sha256.strip().lower())
    if args.watch and (args.targets or args.html or args.json or args.trust or args.open):
        parser.error(t("error.watch_alone"))
    # Without this, a forgotten name would overwrite the file to analyze.
    if args.html and Path(args.html).suffix.lower() not in (".html", ".htm"):
        parser.error(t("error.html_name"))
    if args.trust and any(Path(target).is_dir() for target in args.targets):
        parser.error(t("error.trust_folder"))
    if not args.targets and (args.html or args.json or args.trust or args.open):
        parser.error(t("error.no_target"))
    if not args.targets and not args.watch:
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
    if args.watch:
        try:
            return watch_folder(args.watch, args.recursive, selected, args.online)
        except HexHoundError as e:
            ui.error(e)
            return 3

    reports, files, skipped, ignored, errors = [], [], [], [], 0
    for target in args.targets:
        try:
            files += core.list_files(Path(target), args.recursive, ignored)
        except (OSError, HexHoundError) as e:
            ui.error(e)
            errors += 1
    files = list(dict.fromkeys(files))
    if ignored and not json_only:
        ui.info(t("report.git_ignored", count=len(ignored)))
    with ui.progress(0 if json_only else len(files)) as advance:
        for f in files:
            advance(f)
            try:
                report = core.analyze(f, selected, args.online)
            except (OSError, HexHoundError) as e:
                skipped.append((str(f), str(e)))
                continue
            reports.append(report)
            # With many files, only the ones that deserve attention are shown in full.
            alone = len(files) == 1
            if not json_only and (alone or args.verbose or report.needs_attention):
                ui.show_report(report, args.verbose)

    if json_only:
        for path, reason in skipped:
            ui.error(f"{path}: {reason}")
        print(core.to_json(reports))
    else:
        if len(reports) > 1:
            ui.ranking(enumerate(reports, 1))
        ui.finish(reports, skipped)
    for name, make in ((args.html, lambda r: render(r, skipped)), (None if json_only else args.json, core.to_json)):
        if not name:
            continue
        try:
            Path(name).write_text(make(reports), encoding="utf-8")
            if not json_only:
                ui.info(t("report.saved", path=name))
        except OSError as e:
            ui.error(e)
            errors += 1

    if args.open:
        try:
            path, opened = desktop.open_report(render(reports, skipped))
            if not opened:
                ui.info(t("report.saved", path=path))
        except OSError as e:
            ui.error(e)
            errors += 1

    if args.trust:
        for report in reports:
            try:
                trust.add(report.sha256, Path(report.path).name)
                if not json_only:
                    ui.success(t("console.trusted", name=Path(report.path).name))
            except (OSError, ValueError) as e:
                ui.error(e)
                errors += 1

    judged = [r for r in reports if not r.trusted]
    worst = max((core.RISKS.index(r.risk) for r in judged), default=0)
    if worst == 2:
        return 2
    if errors or skipped or any(r.incomplete for r in judged):
        return 3
    return worst


def run():
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
