# SPDX-License-Identifier: GPL-3.0-or-later
"""Watches a folder and analyzes the files that arrive."""
import html
import os
import shutil
import subprocess
import time
from pathlib import Path

INTERVAL = 2  # seconds
# Names that browsers use while a download is not finished.
UNFINISHED = (".part", ".crdownload", ".download", ".partial", ".tmp", ".opdownload")


class Watcher:
    """Tells which files are new or changed. The ones already there are left alone."""

    def __init__(self, folder, recursive=False):
        self.folder, self.recursive = Path(folder), recursive
        self.seen = self._scan()
        self.pending = {}

    def _scan(self):
        found = {}
        for root, folders, names in os.walk(self.folder):
            if not self.recursive:
                folders.clear()
            folders[:] = [f for f in folders if not f.startswith(".")]
            for name in names:
                if name.startswith(".") or name.lower().endswith(UNFINISHED):
                    continue
                path = Path(root, name)
                try:
                    if path.is_symlink() or not path.is_file():
                        continue
                    status = path.stat()
                except OSError:  # deleted or renamed in the meantime
                    continue
                if status.st_size:  # some browsers create an empty file first
                    found[path] = (status.st_size, status.st_mtime_ns, status.st_ino)
        return found

    def poll(self):
        """Files ready to analyze: new ones that stopped changing since the last call."""
        current, ready = self._scan(), []
        for path, state in current.items():
            if self.seen.get(path) == state:
                self.pending.pop(path, None)
            elif self.pending.get(path) == state:
                ready.append(path)
                self.seen[path] = state
                del self.pending[path]
            else:
                self.pending[path] = state
        for known in (self.seen, self.pending):
            for path in known.keys() - current.keys():
                del known[path]
        return ready


def notify(title, message):
    """Desktop notification on Linux. Elsewhere, and without notify-send, the terminal is enough."""
    program = shutil.which("notify-send") if os.name == "posix" else None
    if not program:
        return False
    try:
        # The text may contain the name of a suspicious file, and some desktops accept HTML in it.
        subprocess.run([program, "--app-name=HexHound", "--icon=dialog-warning", "--", title, html.escape(message)],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def follow(folder, recursive, handle, interval=INTERVAL):
    """Calls handle(path) for each new file until the folder disappears or the user stops it."""
    watcher = Watcher(folder, recursive)
    while Path(folder).is_dir():
        for path in watcher.poll():
            handle(path)
        time.sleep(interval)
