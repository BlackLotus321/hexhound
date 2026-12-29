# Changelog

## 0.8.0

- Easy install with pipx.
- `--watch FOLDER` analyzes every file that arrives, with notifications on Linux.
- `--dolphin on` adds HexHound to the right-click menu of the KDE file manager, and `--open` shows the report in the browser.
- Your own YARA rules go in `~/.config/hexhound/rules/` and survive updates.

## 0.7.2

- RAR files can also be read with 7-Zip, for Windows systems where the included `tar` does not read them.
- When an archive cannot be read, the report says why.

## 0.7.1

- Warns about passwords, private keys, access keys and recovery codes in plain text, without ever showing them.
- The summary and the HTML report list the files that could not be analyzed, for example because of their size.

## 0.7.0

- RAR and 7z archives, with every file inside. RAR needs the free program bsdtar.
- Outlook messages (`.msg`), with the same checks as other emails.
- Trusted files, by SHA-256: `trust`, `trusted` and `untrust` in the console, `--trust` in the command line.

## 0.6.0

- Saved emails (`.eml`): false senders, SPF, DKIM and DMARC results, misleading links, password forms, and every attachment, also in attached messages.

## 0.5.0

- HTML report (`--html report.html`, or `export report.html` in the console).
- Folders: progress, only risky files in full, and a summary with the riskiest first.
- Console: `analyze -r` includes subfolders, and Ctrl+C keeps what was already analyzed.

## 0.4.1

- First public release.
