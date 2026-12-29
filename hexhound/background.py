# SPDX-License-Identifier: GPL-3.0-or-later
"""Watches a folder in the background, from login, with a systemd service of the user. No root needed."""
import os
import shutil
import subprocess
from pathlib import Path

from .desktop import command
from .i18n import HexHoundError

SERVICE = "hexhound-watch.service"


def service_file():
    base = os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config"
    return Path(base) / "systemd" / "user" / SERVICE


def _quote(text):
    """Quotes an argument of ExecStart, where $ and % also have a meaning."""
    text = text.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
    return f'"{text}"'


def service_text(folder, recursive=False):
    arguments = [*command(), "--no-banner", *(["--recursive"] if recursive else []), "--watch", str(folder)]
    if any(character in str(folder) for character in "\n\r"):
        raise HexHoundError("error.not_folder", path=folder)
    return "\n".join([
        "[Unit]", "Description=HexHound: analyzes the files that arrive in a folder", "",
        "[Service]", f"ExecStart={' '.join(map(_quote, arguments))}", "Environment=PYTHONUNBUFFERED=1",
        "Restart=on-failure", "RestartSec=30",
        # It opens suspicious files, so it gets no new privileges and a limit of memory.
        "NoNewPrivileges=yes", "MemoryMax=3G", "Nice=10", "",
        "[Install]", "WantedBy=default.target", ""])


def _systemctl(*arguments):
    program = shutil.which("systemctl") if os.name == "posix" else None
    if not program:
        raise HexHoundError("error.no_systemd")
    result = subprocess.run([program, "--user", *arguments], stdin=subprocess.DEVNULL, capture_output=True,
                            text=True, errors="replace", timeout=60)
    if result.returncode:
        raise HexHoundError("error.systemd", message=" ".join(result.stderr.split())[:300] or result.returncode)


def turn_on(folder, recursive=False):
    folder = Path(folder).expanduser().resolve()
    if not folder.is_dir():
        raise HexHoundError("error.not_folder", path=folder)
    text = service_text(folder, recursive)
    _systemctl("--version")  # fails here, before writing anything, where there is no systemd
    path = service_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    _systemctl("daemon-reload")
    _systemctl("enable", SERVICE)
    _systemctl("restart", SERVICE)  # also applies a change of folder
    return folder


def turn_off():
    if service_file().exists():
        _systemctl("disable", "--now", SERVICE)
        service_file().unlink()
        _systemctl("daemon-reload")
