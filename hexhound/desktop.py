# SPDX-License-Identifier: GPL-3.0-or-later
"""Integration with the desktop: the menu of Dolphin, the KDE file manager, and opening reports."""
import os
import shutil
import sys
import webbrowser
from pathlib import Path

from . import i18n


def menu_file():
    base = os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share"
    return Path(base) / "kio" / "servicemenus" / "hexhound.desktop"


def _quote(text):
    """Quotes an argument of the Exec key. The rules of .desktop files are not those of the shell."""
    for character in '\\"`$':
        text = text.replace(character, "\\" + character)
    # The value of the key is unescaped once more before it is read as a command.
    return '"' + text.replace("\\", "\\\\").replace("%", "%%") + '"'


def _command():
    """How to start this same HexHound from outside a terminal."""
    program = shutil.which(sys.argv[0])
    if program and Path(program).stem == "hexhound":
        return [os.path.abspath(program)]
    return [sys.executable, "-m", "hexhound"]


def menu_text():
    names = {code: i18n.TEXTS[code]["desktop.analyze"] for code in i18n.LANGUAGES}
    lines = [
        "[Desktop Entry]", "Type=Service", "MimeType=application/octet-stream;inode/directory;",
        "Actions=hexhound;", "X-KDE-Priority=TopLevel", "",
        "[Desktop Action hexhound]", f"Name={names['en']}",
        *(f"Name[{code}]={name}" for code, name in names.items() if code != "en"),
        "Icon=edit-find", f"Exec={' '.join(map(_quote, _command()))} --no-banner --open -- %F", "",
    ]
    return "\n".join(lines)


def install_menu():
    path = menu_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(menu_text(), encoding="utf-8")
    path.chmod(0o755)  # Dolphin ignores menus of the user that are not executable
    return path


def remove_menu():
    menu_file().unlink(missing_ok=True)


def report_file():
    """Where the last report opened is kept. Each one replaces the one before."""
    base = os.environ.get("LOCALAPPDATA") if os.name == "nt" else os.environ.get("XDG_CACHE_HOME")
    return (Path(base) if base else Path.home() / ".cache") / "hexhound" / "report.html"


def open_report(content):
    """Saves the page, readable only by the user, and opens it in the browser. Returns (path, opened)."""
    path = report_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
        f.write(content)
    return path, webbrowser.open(path.as_uri())
