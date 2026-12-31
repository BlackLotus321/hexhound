# Changelog

## 1.0.1

First official release, also on PyPI: `pipx install hexhound`.

- .NET programs: code injection, recording keys, using the camera, remote commands and blocking the computer when closed. Two of the four recent samples missed by 1.0.0 were of this kind.

- The README has the results measured with scams, legitimate files, teaching samples and recent malware.

## 0.9.7

- Android: fewer false alarms, measured with 40 open source apps. Reading SMS and notifications no longer counts twice, and web pages kept in an app are not reported as programs.

## 0.9.6

- Emails: many more signs of phishing, found with thousands of real scams: senders without a real address, free trial senders, cloud storage links, filler text, letters from other alphabets, and words of haste, prizes, easy money and blackmail in several languages. These words only count together with other signs.
- Reads the server checks written by Outlook and Hotmail, and subjects with accents that were not encoded.
- More known names (banks, deliveries, crypto wallets), and fewer false alarms with old web addresses.

## 0.9.5

- `--key on` asks for the MalwareBazaar key, tries it and saves it. Before, it had to be set by hand in every terminal.
- Clear messages when the key is refused or there is no connection.

## 0.9.4

- Files up to 300 MB are analyzed (emails up to 100 MB).
- A signature that cannot be read is now reported as damaged, not as copied from another program.

## 0.9.3

- Windows programs: combinations that are rare in honest ones, such as the Internet with the command line, services that use the Internet or copy themselves, looking for analysis tools, and hiding the functions they use.
- Programs hidden in the resources of another one are analyzed too.
- Warns when a signature was copied from another program, or the program was changed after being signed.
- Archives: a table with the riskiest files inside, and shorter names.

## 0.9.2

- Windows programs that extract themselves (RAR, 7z and ZIP): every file inside is analyzed, without running anything.
- Recognizes Windows drivers, and warns about the ones with a test signature.
- Shows the name in the digital signature, and says when a program was signed by its own author.
- Folders: internal Git files are left out, except hooks in use, and the summary shows short names.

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
