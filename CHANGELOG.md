# Changelog

## 0.9.1

- The HTML report links to the VirusTotal page of each file, without an account or key. The terminal shows the link for medium and high risk. Only the hash is sent, and only when you open it. Files with passwords or keys have no link.

## 0.9.0

- Linux packages (`.deb` and Arch), TAR and compressed files, with their install scripts.
- `--background on` keeps watching a folder from login, with systemd.
- Files over 100 MB get their SHA-256, and `--sha256` compares a file with the published value.
- Archives can have up to 10,000 files and 1 GB.
- Fixed: files made on purpose (PDF, `.env`, Office) could keep the analysis busy for minutes.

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
