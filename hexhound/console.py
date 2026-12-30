# SPDX-License-Identifier: GPL-3.0-or-later
"""Interactive console. Commands work in every language at any time."""
import cmd
import glob
import shlex
from pathlib import Path

from . import core, i18n, trust, ui
from .detectors import list_rules, rule_text
from .i18n import HexHoundError, t

YES = {"on", "yes", "sim", "ligado"}
NO = {"off", "no", "nao", "não", "desligado"}


class Console(cmd.Cmd):
    def __init__(self, online=False):
        super().__init__()
        self.active = set(core.MODULES)
        self.online = online
        self.reports = []
        self.skipped = []
        # \001 and \002 tell readline that the colors take no space.
        colored = ui.out.is_terminal and ui.out.color_system is not None and self._setup_readline()
        self.prompt = "\001\033[1;4;36m\002hexhound\001\033[0m\002 > " if colored else "hexhound > "
        ui.out.print(t("console.hint") + "\n")

    @staticmethod
    def _setup_readline():
        try:
            import readline
        except ImportError:
            return False
        # TAB must complete whole paths, slashes included.
        readline.set_completer_delims(" \t\n")
        return True

    @staticmethod
    def _split(line):
        try:
            # No escapes, so that Windows paths (C:\folder) work.
            lexer = shlex.shlex(line, posix=True)
            lexer.whitespace_split, lexer.escape, lexer.commenters = True, "", ""
            return list(lexer)
        except ValueError:
            ui.error(t("console.unclosed"))
            return []

    @staticmethod
    def _usage(command):
        ui.error(t("console.usage", usage=i18n.usage(command)))

    def onecmd(self, line):
        try:
            return super().onecmd(line)
        except KeyboardInterrupt:
            ui.out.print()
            ui.info(t("console.interrupted"))
        except HexHoundError as e:
            ui.error(e)
        except Exception as e:
            ui.error(f"{type(e).__name__}: {e}")

    def cmdloop(self, intro=None):
        while True:
            try:
                return super().cmdloop(intro)
            except KeyboardInterrupt:
                ui.out.print()
                ui.info(t("console.use_exit"))

    def emptyline(self):
        pass

    def default(self, line):
        ui.error(t("console.unknown", name=line.split()[0]))

    def do_analyze(self, line):
        targets = self._split(line)
        recursive = "-r" in targets
        targets = [target for target in targets if target != "-r"]
        if not targets:
            return self._usage("analyze")
        files, ignored = [], []
        for target in targets:
            try:
                files += core.list_files(Path(target).expanduser(), recursive, ignored)
            except (OSError, HexHoundError) as e:
                ui.error(e)
        files = list(dict.fromkeys(files))
        if ignored:
            ui.info(t("report.git_ignored", count=len(ignored)))
        first, skipped = len(self.reports), []
        if len(files) == 1:
            ui.info(t("console.sniffing", path=files[0]))
        try:
            with ui.progress(len(files)) as advance:
                for f in files:
                    advance(f)
                    try:
                        self.reports.append(core.analyze(f, self.active, self.online))
                    except (OSError, HexHoundError) as e:
                        skipped.append((str(f), str(e)))
        except KeyboardInterrupt:  # keep what was already analyzed
            ui.info(t("console.interrupted"))
        new = self.reports[first:]
        self.skipped += skipped
        if len(files) == 1:
            for path, reason in skipped:
                ui.error(f"{path}: {reason}")
            for report in new:
                ui.show_report(report)
        elif files:
            if new:
                ui.ranking(enumerate(new, first + 1))
            ui.finish(new, skipped)
            ui.info(t("console.see_details"))

    def complete_analyze(self, text, *_):
        return [p + ("/" if Path(p).is_dir() else "") for p in glob.glob(glob.escape(text) + "*")]

    def do_watch(self, line):
        from .cli import watch_folder
        folder = self._split(line)
        recursive = "-r" in folder
        folder = [f for f in folder if f != "-r"]
        if len(folder) != 1:
            return self._usage("watch")
        watch_folder(folder[0], recursive, self.active, self.online)

    complete_watch = complete_analyze

    def do_history(self, _):
        if not self.reports:
            return ui.info(t("console.empty"))
        ui.summary(enumerate(self.reports, 1))

    def do_show(self, line):
        number = line.strip()
        if not number.isdecimal() or not 1 <= int(number) <= len(self.reports):
            return self._usage("show")
        ui.show_report(self.reports[int(number) - 1], verbose=True)

    def do_trust(self, line):
        number = line.strip()
        if not number.isdecimal() or not 1 <= int(number) <= len(self.reports):
            return self._usage("trust")
        report = self.reports[int(number) - 1]
        if any(f.key == "reputation.known" for f in report.findings):
            return ui.error(t("error.trust_malware"))
        name = Path(report.path).name
        trust.add(report.sha256, name)
        self._update_trust()
        ui.success(t("console.trusted", name=name))
        if report.risk != "low":
            ui.info(t("console.trust_warning", risk=t(f"risk.{report.risk}")))

    def do_untrust(self, line):
        items, number = list(trust.load().items()), line.strip()
        if not number.isdecimal() or not 1 <= int(number) <= len(items):
            return self._usage("untrust")
        sha256, details = items[int(number) - 1]
        trust.remove(sha256)
        self._update_trust()
        ui.success(t("console.untrusted", name=details.get("name", sha256)))

    def _update_trust(self):
        trusted = trust.load()
        for report in self.reports:
            report.trusted = report.sha256 in trusted

    def do_trusted(self, _):
        items = trust.load()
        if not items:
            return ui.info(t("console.no_trusted"))
        ui.table(("#", t("col.file"), t("col.date"), "SHA-256"),
                 [(i, d.get("name", ""), d.get("date", ""), sha256[:16])
                  for i, (sha256, d) in enumerate(items.items(), 1)])

    def do_modules(self, _):
        rows = []
        for name in core.MODULES:
            on = name in self.active and (name != "reputation" or self.online)
            rows.append((i18n.module_name(name), t("state.on" if on else "state.off"), t(f"module.{name}")))
        ui.table((t("col.module"), t("col.state"), t("col.description")), rows)

    def do_enable(self, line):
        self._switch(line, True)

    def do_disable(self, line):
        self._switch(line, False)

    def _switch(self, line, on):
        name = i18n.resolve_module(line, core.MODULES)
        if name is None:
            available = ", ".join(map(i18n.module_name, core.MODULES))
            return ui.error(t("error.unknown_module", names=line.strip() or "-", available=available))
        (self.active.add if on else self.active.discard)(name)
        ui.success(t("console.enabled" if on else "console.disabled", name=i18n.module_name(name)))
        if on and name == "reputation" and not self.online:
            ui.info(t("console.needs_online"))

    def complete_enable(self, text, *_):
        return [n for n in map(i18n.module_name, core.MODULES) if n.startswith(text)]

    complete_disable = complete_enable

    def do_online(self, line):
        value = line.strip().lower()
        if value not in YES | NO:
            return self._usage("online")
        self.online = value in YES
        ui.success(t("console.online_on" if self.online else "console.online_off"))

    def do_key(self, line):
        from .cli import malwarebazaar_key
        value = line.strip().lower() or "on"
        if value not in YES | NO:
            return self._usage("key")
        malwarebazaar_key("on" if value in YES else "off")

    def do_rules(self, _):
        ui.table((t("col.rule"), t("col.severity"), t("col.title")),
                 [(name, t(f"severity.{severity}"), rule_text(meta, "title") or name)
                  for name, severity, meta in list_rules()])

    def do_export(self, line):
        destination = self._split(line)
        if len(destination) != 1:
            return self._usage("export")
        if not self.reports:
            return ui.error(t("console.nothing_to_export"))
        path = Path(destination[0]).expanduser()
        if path.exists():
            return ui.error(t("console.exists", path=path))
        core.export(self.reports, path, self.skipped)
        ui.success(t("report.saved", path=path))

    def do_lang(self, line):
        code = line.strip().lower()
        if code not in i18n.LANGUAGES:
            ui.info(t("console.language", name=i18n.LANGUAGES[i18n.get_language()]))
            return self._usage("lang")
        try:
            i18n.set_language(code, save=True)
        except OSError:
            ui.error(t("console.not_saved"))
        ui.success(t("console.language", name=i18n.LANGUAGES[code]))

    def complete_lang(self, text, *_):
        return [code for code in i18n.LANGUAGES if code.startswith(text)]

    def do_banner(self, _):
        ui.banner()

    def do_help(self, _):
        ui.table((t("col.command"), t("col.does")), i18n.COMMANDS[i18n.get_language()].values())

    def do_exit(self, _):
        ui.out.print(t("console.bye"))
        return True

    def do_EOF(self, _):
        ui.out.print()
        return True

    def completenames(self, text, *_):
        names = (usage.split()[0] for usage, _ in i18n.COMMANDS[i18n.get_language()].values())
        return [n for n in names if n.startswith(text)]


# Every translated command name points to the same method.
for _commands in i18n.COMMANDS.values():
    for _command, (_command_usage, _) in _commands.items():
        _alias = _command_usage.split()[0]
        for _prefix in ("do_", "complete_"):
            if hasattr(Console, _prefix + _command):
                setattr(Console, _prefix + _alias, getattr(Console, _prefix + _command))

# British spelling.
Console.do_analyse = Console.do_analyze
Console.complete_analyse = Console.complete_analyze
