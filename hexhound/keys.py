# SPDX-License-Identifier: GPL-3.0-or-later
"""The user's own abuse.ch key, for MalwareBazaar. It is asked for here, so that it never goes in a command."""
import getpass
import os
import sys

from .i18n import HexHoundError, config_file


def path():
    return config_file().with_name("abusech.key")


def load():
    """The key, from the environment or from the file, or an empty text."""
    key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    if key:
        return key
    try:
        return path().read_text(encoding="utf-8").strip()
    except (OSError, ValueError):
        return ""


def ask(prompt):
    """Reads the key without showing it. From Python 3.14, each character appears as an asterisk."""
    options = {"echo_char": "*"} if sys.version_info >= (3, 14) else {}
    return getpass.getpass(prompt, **options)


def check(key):
    """The key without spaces around it. Refuses a command pasted by mistake."""
    key = key.strip()
    if not 16 <= len(key) <= 200 or not key.isascii() or not key.isprintable() or " " in key:
        raise HexHoundError("error.not_a_key")
    return key


def save(key):
    """Only the user can read the file."""
    destination = path()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(".tmp")
    temporary.unlink(missing_ok=True)
    with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
        f.write(key + "\n")
    temporary.replace(destination)


def remove():
    path().unlink(missing_ok=True)
