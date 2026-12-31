# HexHound

*[Português](https://github.com/BlackLotus321/hexhound/blob/main/README.pt.md)*

Analyzer for suspicious files, for the command line. It reads the file, **never runs it**, and explains what it found in English or Portuguese.

![HexHound in the terminal](https://raw.githubusercontent.com/BlackLotus321/hexhound/main/docs/screenshot.png)

## Install

Needs Python 3.10 or newer. The simplest way is [pipx](https://pipx.pypa.io), which keeps HexHound apart from your other programs:

```bash
pipx install hexhound
```

To get pipx: `sudo pacman -S python-pipx` on Arch, `sudo apt install pipx` on Debian and Ubuntu, `brew install pipx` on macOS, `python -m pip install --user pipx` on Windows. If the command `hexhound` is not found afterwards, run `pipx ensurepath` and open a new terminal.

Update with `pipx upgrade hexhound` and remove with `pipx uninstall hexhound`. To work on the code, see [CONTRIBUTING.md](https://github.com/BlackLotus321/hexhound/blob/main/CONTRIBUTING.md).

## Use

```bash
hexhound                             # interactive console
hexhound invoice.docm                # direct analysis
hexhound ~/Downloads -r -v           # folder, subfolders and details
hexhound ~/Downloads --html r.html   # report for the browser, easy to print or share
hexhound message.eml                 # saved email and its attachments
hexhound attached.zip --json r.json  # report for other programs
hexhound a.pdf -m type,yara,pdf      # only some modules
hexhound a.pdf --lang pt             # one run in Portuguese
```

With a folder, HexHound shows in full only the files that deserve attention, and ends with a summary that puts the riskiest first. The HTML report is a single file with no scripts, loads nothing from the Internet and does not show the folders of your computer.

In the console, type `help`. `export report.html` saves the session. On Linux and macOS, TAB completes commands and paths.

Exit codes: `0` low risk, `1` medium, `2` high, `3` error or incomplete analysis.

## Watch a folder

`hexhound --watch ~/Downloads` analyzes every file that arrives, until you press Ctrl+C. Files that were already there are left alone. On Linux you also get a desktop notification when a file deserves attention. It warns you, but does not block or delete anything: wait for the result before opening the file.

To do it in the background from login, on Linux with systemd:

```bash
hexhound --watch ~/Downloads --background on
journalctl --user -u hexhound-watch    # what it found
hexhound --background off
```

It does not need root.

## Large files

Files over 300 MB, and emails over 100 MB, are not analyzed, but the summary gives their SHA-256. To check a download of any size against the value on its official site:

```bash
hexhound linux.iso --sha256 519c8483...
```

## Right-click in Dolphin

On KDE, `hexhound --dolphin on` adds "Analyze with HexHound" to the menu of files and folders, and shows the report in the browser. `--dolphin off` removes it. In other systems, `hexhound file --open` does the same from the terminal. The page is kept in the cache folder, only for your user, and the next one replaces it.

## Language

In the console, `lang en` or `lang pt` changes the language and remembers it. The first time, HexHound follows the system language. Commands work in both languages at any time.

All texts are in `hexhound/i18n.py`. JSON keys and ids never change with the language.

## Modules

| Module | What it looks for |
|---|---|
| type | Real type, double extension, disguised programs |
| yara | Rules in `hexhound/rules/` |
| office | Macros, remote content, DDE and hidden programs, in Office and LibreOffice (`.ods`, `.odt`, `.odp`) |
| pdf | JavaScript, automatic actions, `/Launch`, attachments |
| pe | Windows programs: packing, code injection, keylogging, what .NET programs can do, drivers, test and copied signatures, programs hidden inside, remote commands, services, hiding from analysis |
| lnk | The command a Windows shortcut really runs |
| apk | Android apps: suspicious combinations of permissions, hidden code, signature |
| jar | Java programs: running commands, encrypted code, remote control |
| email | Saved emails (`.eml`, and `.msg` from Outlook): false sender, SPF/DKIM/DMARC results, misleading links, words typical of scams, and every attachment |
| zip | ZIP, RAR and 7z, also inside Windows programs that extract themselves: programs, double extensions, password, bombs, and every file inside |
| package | Linux packages (`.deb`, Arch), `.tar`, `.gz`, `.bz2`, `.xz` and `.zst`: dangerous install scripts, names that escape the folder, and every file inside |
| secrets | Passwords, private keys, access keys and recovery codes in plain text |
| reputation | Hash on MalwareBazaar, only with `--online` |

To use reputation, create a free key at https://auth.abuse.ch and run `hexhound --key on`, which asks for it, tries it and saves it for your user only. `hexhound --key off` forgets it. The variable `ABUSECH_AUTH_KEY` also works. Only the SHA-256 hash is sent. Check the abuse.ch terms before commercial use.

Without a key, the HTML report has a link to the VirusTotal page of each file, and the terminal shows it for medium and high risk. HexHound never opens it by itself, and the address only carries the SHA-256. If VirusTotal does not know the file, that does not mean it is safe. Do not upload private files there. Files with passwords or keys have no link.

## Emails

Save the message as an `.eml` file: in Thunderbird, File > Save As; in Gmail, the menu of the message > Download message. Do not open its links or attachments. HexHound opens nothing online and looks only for signs and words typical of scams, so a well written one may get a low risk.

## Archives and packages

Each file inside is analyzed in memory, never extracted to disk, up to 3 levels deep, 10,000 files and 1 GB (200 MB in RAR and 7z). If something is left out, the report says the analysis is incomplete. Only the hash of the archive itself is looked up online.

RAR is a closed format, so reading what is inside needs `bsdtar`, a free program, or 7-Zip. macOS and Arch Linux have it, and recent versions of Windows include it as `tar`. On Debian and Ubuntu, install `libarchive-tools`; on Fedora, `bsdtar`. On Windows, if RAR files are reported as incomplete, install [7-Zip](https://www.7-zip.org). It is also used for some 7z files: these are copied to a temporary file, still compressed, which is deleted right away. Without it, HexHound checks only the names and says so. Some old RAR files and archives split in parts cannot be read.

## Passwords and keys in plain text

These files are not malware, so they keep their risk, but any malware would look for them. HexHound marks them as `exposed` and says what kind of secret there is, **never the secret itself**. It recognizes password exports (CSV and JSON), private keys without a password, keys of services such as GitHub or AWS, `.env` and VPN settings, and recovery codes. It does not find every secret. The names of the files do appear in the reports, so think before sharing them.

## Trusted files

If an honest file always gets an alarm, trust it: `trust 3` in the console, with the number from the history, or `hexhound file.zip --trust`. From then on it shows as TRUSTED, goes to the end of the summary and does not change the exit code. It is still analyzed, and `show` tells the risk found.

The trust is for that exact file, by its SHA-256: any change ends it, and it does not count inside other files. `trusted` shows the list and `untrust 1` removes one. The list stays on your computer. Only trust files when you know where they came from.

## Risk

Each finding adds points: low 1, medium 3, high 5, critical 10. From 3 the risk is medium, from 8 it is high. In an archive, the riskiest file decides.

## Add rules

Put a `.yar` file in `~/.config/hexhound/rules/` (on Windows, `%APPDATA%\hexhound\rules`). It stays there when you update. In `meta`, use `severity`, `mitre` and `title`, `description` and `advice`. Add `_en` or `_pt` to those last three to translate them.

## Tests

```bash
pip install pytest
python -m pytest
```

## Measured results

Measured in December 2026, counting medium and high risk as an alarm:

| Set | Result |
|---|---|
| 3,000 scam emails, not used while writing the rules | 76% caught |
| 4,150 legitimate emails, from 2002 | 0.7% false alarms |
| 3,455 legitimate Windows programs and libraries | 1.4% false alarms, 2 of them high |
| 40 open source Android apps | 7 medium, none high: they read SMS or control the screen |
| 14 recent samples from MalwareBazaar: 9 Windows programs and 5 Android apps | 10 caught |
| 65 programs of the *Practical Malware Analysis* labs | 30 caught |

The scam emails come from [phishing_pot](https://github.com/rf-peixoto/phishing_pot), which also has misleading advertising, and the legitimate ones from SpamAssassin. The labs are old teaching samples. The recent samples were tested with version 1.0.0; two of the four missed were .NET programs, which 1.0.1 looks at more closely. **Fourteen samples are too few to give a detection rate**, so do not count on HexHound to catch everything.

## Limits

- Low risk **does not guarantee** that the file is safe. This does not replace an antivirus.
- It does not look inside password-protected files, and does not check who issued a digital signature, only if it belongs to the program.
- In `.apk` and `.jar` it reads permissions, names and calls, but does not follow the logic of the code. Obfuscated malware may get through.
- Only handle real samples in an isolated virtual machine. To try it out, use the harmless EICAR file.
- Your antivirus may react to the YARA rules or to EICAR. This is expected.

## Contribute

Ideas, rules and translations are welcome: see [CONTRIBUTING.md](https://github.com/BlackLotus321/hexhound/blob/main/CONTRIBUTING.md). For security problems, see [SECURITY.md](https://github.com/BlackLotus321/hexhound/blob/main/SECURITY.md). Never send malware, only its SHA-256.

## License

Free software under the [GNU GPL 3.0 or later](https://github.com/BlackLotus321/hexhound/blob/main/LICENSE). You can use, study, change and share it, also commercially. If you distribute it, changed or not, you must keep the same license and provide the source code. It comes with no warranty.
