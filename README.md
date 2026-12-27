# HexHound

*[Português](README.pt.md)*

Analyzer for suspicious files, for the command line. It reads the file, **never runs it**, and explains what it found in English or Portuguese.

![HexHound in the terminal](docs/screenshot.png)

## Install

Needs Python 3.10 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e .
```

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
| pe | Windows programs: packing, code injection, keylogging, hidden .NET loaders |
| lnk | The command a Windows shortcut really runs |
| apk | Android apps: suspicious combinations of permissions, hidden code, signature |
| jar | Java programs: running commands, encrypted code, remote control |
| email | Saved emails (`.eml`): false sender, SPF/DKIM/DMARC results, misleading links, and every attachment |
| zip | Programs, double extensions, password, bombs, and every file inside |
| reputation | Hash on MalwareBazaar, only with `--online` |

To use reputation, create a key at https://auth.abuse.ch and set `ABUSECH_AUTH_KEY`. Only the SHA-256 hash is sent. Check the abuse.ch terms before commercial use.

## Emails

Save the message as an `.eml` file: in Thunderbird, File > Save As; in Gmail, the menu of the message > Download message. Do not open its links or attachments. HexHound opens nothing online and does not judge the text of the message, so a well written scam may get a low risk. Outlook `.msg` files are not read yet.

## ZIP files

Each file inside is analyzed in memory, never extracted to disk, up to 3 levels deep, 2000 files and 200 MB. If something is left out, the report says the analysis is incomplete. Only the hash of the ZIP itself is looked up online.

## Risk

Each finding adds points: low 1, medium 3, high 5, critical 10. From 3 the risk is medium, from 8 it is high. In a ZIP, the riskiest file decides.

## Add rules

Put a `.yar` file in `hexhound/rules/`. In `meta`, use `severity`, `mitre` and `title`, `description` and `advice`. Add `_en` or `_pt` to those last three to translate them.

## Tests

```bash
pip install pytest
python -m pytest
```

## Limits

- Low risk **does not guarantee** that the file is safe. This does not replace an antivirus.
- It does not look inside RAR, 7z or password-protected files, and does not validate digital signatures.
- In `.apk` and `.jar` it reads permissions, names and calls, but does not follow the logic of the code. Obfuscated malware may get through.
- Only handle real samples in an isolated virtual machine. To try it out, use the harmless EICAR file.
- Your antivirus may react to the YARA rules or to EICAR. This is expected.

## Contribute

Ideas, rules and translations are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). For security problems, see [SECURITY.md](SECURITY.md). Never send malware, only its SHA-256.

## License

Free software under the [GNU GPL 3.0 or later](LICENSE). You can use, study, change and share it, also commercially. If you distribute it, changed or not, you must keep the same license and provide the source code. It comes with no warranty.
