# SPDX-License-Identifier: GPL-3.0-or-later
"""Files that the user chose to trust, by SHA-256. Any change in the file ends the trust.

Trusted files are still analyzed: only the way they are shown changes.
"""
import json
from datetime import date

from .i18n import config_file


def _path():
    return config_file().with_name("trusted.json")


def load():
    """{sha256: {"name": ..., "date": ...}}, or nothing if the list does not exist or is damaged."""
    try:
        return _load()
    except (OSError, ValueError):
        return {}


def _load():
    items = json.loads(_path().read_text(encoding="utf-8"))
    if not isinstance(items, dict) or not all(isinstance(v, dict) for v in items.values()):
        raise ValueError(f"damaged list: {_path()}")
    return items


def _save(items):
    path = _path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(items, ensure_ascii=False, indent=2), encoding="utf-8")
    temporary.replace(path)  # never leaves half a list


def add(sha256, name):
    try:
        items = _load()
    except FileNotFoundError:
        items = {}
    # A damaged list raises an error here, instead of being replaced by a new one.
    items[sha256] = {"name": name, "date": date.today().isoformat()}
    _save(items)


def remove(sha256):
    items = _load()
    items.pop(sha256, None)
    _save(items)
