# SPDX-License-Identifier: GPL-3.0-or-later
"""Every user-facing text, in English and European Portuguese.

To add a language, copy one block in TEXTS, FINDINGS, COMMANDS and MODULE_NAMES.
The tests check that all languages have the same keys and placeholders.
"""
import json
import locale
import os
from pathlib import Path

LANGUAGES = {"en": "English", "pt": "Português (Portugal)"}

TEXTS = {
    "en": {
        "cli.description": "Analyzes suspicious files without running them. With no arguments, opens the console.",
        "cli.epilog": "Exit codes: 0 low risk, 1 medium, 2 high, 3 error or incomplete analysis.",
        "cli.usage": "usage: ",
        "cli.arguments": "arguments",
        "cli.options": "options",
        "cli.targets": "files or folders to analyze",
        "cli.modules": "only these modules, separated by commas",
        "cli.recursive": "include subfolders",
        "cli.verbose": "also show informational findings",
        "cli.online": "look up the hash (never the file) on MalwareBazaar; needs ABUSECH_AUTH_KEY",
        "cli.html": "save the report as an HTML page, to read in the browser or print",
        "cli.json": "save the report as JSON ('-' for the screen)",
        "cli.lang": "language for this run: en or pt",
        "cli.no_banner": "do not show the banner",
        "cli.help": "show this help",
        "cli.version": "show the version",
        "error.unknown_module": "Unknown module: {names}. Available: {available}",
        "error.html_name": "--html needs a file name that ends in .html",
        "error.no_target": "choose a file or folder to analyze",
        "error.not_found": "Not found: {path}",
        "error.not_regular": "not a regular file",
        "error.too_big": "larger than the {limit} MB limit",
        "error.no_rules": "there are no rules in the rules/ folder",
        "error.no_key": "the ABUSECH_AUTH_KEY variable is missing (free key at auth.abuse.ch)",
        "error.bad_answer": "unexpected answer: {status}",
        "banner.version": "version",
        "banner.modules": "modules",
        "banner.rules": "rules",
        "banner.tip1": "If it smells bad, don't open it.",
        "banner.tip2": "No invoice needs macros.",
        "banner.tip3": "Sniff first, click later.",
        "banner.tip4": "That urgent attachment can wait a minute.",
        "report.start": "Starting HexHound {version} at {time}",
        "report.for": "Report for ",
        "report.type": "Type:",
        "report.inside": "Inside:",
        "report.inner_files": "{count} file(s) analyzed",
        "col.module": "MODULE",
        "col.state": "STATE",
        "col.findings": "FINDINGS",
        "col.time": "TIME",
        "col.risk": "RISK",
        "col.score": "SCORE",
        "col.file": "FILE",
        "col.reason": "MAIN REASON",
        "col.description": "DESCRIPTION",
        "col.rule": "RULE",
        "col.severity": "SEVERITY",
        "col.title": "TITLE",
        "col.command": "COMMAND",
        "col.does": "WHAT IT DOES",
        "state.ok": "ok",
        "state.na": "n/a",
        "state.off": "off",
        "state.on": "on",
        "state.error": "error",
        "severity.info": "info",
        "severity.low": "low",
        "severity.medium": "medium",
        "severity.high": "high",
        "severity.critical": "critical",
        "risk.low": "LOW",
        "risk.medium": "MEDIUM",
        "risk.high": "HIGH",
        "report.risk": "RISK: ",
        "report.score": "  (score {score})",
        "report.incomplete": "Incomplete analysis: part of the file could not be analyzed, so the risk may be higher.",
        "report.clean": "No signs of malware found. This does not guarantee that the file is safe.",
        "report.done": "HexHound done: {count} file(s) in {time}s. High: {high}, medium: {medium}, low: {low}",
        "report.incomplete_short": "Incomplete analysis",
        "report.ranking": "Riskiest first",
        "report.more": "and {count} more",
        "html.title": "HexHound report",
        "html.summary": "Summary",
        "html.totals": "{count} file(s) analyzed. High risk: {high}, medium: {medium}, low: {low}.",
        "html.low_omitted": "To keep the report short, low risk files are only listed in this table.",
        "html.modules": "Modules used",
        "html.footer": "Automatic static analysis: the files were read, not run. A low risk does not "
                       "guarantee that a file is safe, and this report does not replace an antivirus.",
        "report.saved": "Report saved to {path}",
        "console.hint": "Type 'help' to see the commands.",
        "console.unclosed": "Unclosed quotes.",
        "console.interrupted": "Interrupted.",
        "console.use_exit": "Type 'exit' to close.",
        "console.unknown": "Unknown command: {name}. Type 'help'.",
        "console.sniffing": "Sniffing {path}",
        "console.see_details": "Use 'show <n>' for details.",
        "console.empty": "Nothing analyzed yet.",
        "console.nothing_to_export": "There is nothing to export.",
        "console.exists": "{path} already exists. Choose another name.",
        "console.enabled": "{name} is on",
        "console.disabled": "{name} is off",
        "console.needs_online": "This module also needs 'online on'.",
        "console.online_on": "Online is on. Only the hash is sent, never the file.",
        "console.online_off": "Online is off.",
        "console.language": "Language: {name}",
        "console.not_saved": "The language could not be saved for next time.",
        "console.usage": "Usage: {usage}",
        "console.bye": "See you.",
        "file.empty": "empty file",
        "file.pe": "Windows program (PE)",
        "file.elf": "Linux program (ELF)",
        "file.pdf": "PDF document",
        "file.ole": "OLE container (old Office or MSI)",
        "file.word": "Word document (OOXML)",
        "file.excel": "Excel document (OOXML)",
        "file.powerpoint": "PowerPoint document (OOXML)",
        "file.ods": "LibreOffice spreadsheet (ODS)",
        "file.odt": "LibreOffice text document (ODT)",
        "file.odp": "LibreOffice presentation (ODP)",
        "file.odf": "LibreOffice document (ODF)",
        "file.apk": "Android app (APK)",
        "file.dex": "Android code (DEX)",
        "file.jar": "Java program (JAR)",
        "file.class": "Java class",
        "file.email": "email message (EML)",
        "file.zip": "ZIP archive",
        "file.rtf": "RTF document",
        "file.rar": "RAR archive",
        "file.7z": "7-Zip archive",
        "file.gzip": "GZIP archive",
        "file.png": "PNG image",
        "file.jpg": "JPEG image",
        "file.gif": "GIF image",
        "file.lnk": "Windows shortcut (LNK)",
        "file.script": "script with shebang",
        "file.text": "text or script",
        "file.data": "unrecognized binary data",
        "module.type": "Real type, misleading extension and entropy",
        "module.yara": "YARA rules from the rules/ folder",
        "module.office": "Macros, remote content and DDE in Office and LibreOffice",
        "module.pdf": "JavaScript, automatic actions and attachments in PDFs",
        "module.pe": "Structure of Windows programs (.exe, .dll)",
        "module.lnk": "Command that a Windows shortcut (.lnk) really runs",
        "module.apk": "Permissions, hidden code and signature of Android apps",
        "module.jar": "What Java programs (.jar, .class) do",
        "module.email": "Sender, links and attachments of saved emails (.eml)",
        "module.zip": "ZIP archives and every file inside, without extracting to disk",
        "module.reputation": "Hash on MalwareBazaar (only when online is on)",
    },
    "pt": {
        "cli.description": "Analisa ficheiros suspeitos sem os executar. Sem argumentos, abre a consola.",
        "cli.epilog": "Códigos de saída: 0 risco baixo, 1 médio, 2 alto, 3 erro ou análise incompleta.",
        "cli.usage": "uso: ",
        "cli.arguments": "argumentos",
        "cli.options": "opções",
        "cli.targets": "ficheiros ou pastas a analisar",
        "cli.modules": "só estes módulos, separados por vírgulas",
        "cli.recursive": "incluir subpastas",
        "cli.verbose": "mostrar também achados informativos",
        "cli.online": "consultar o hash (nunca o ficheiro) no MalwareBazaar; requer ABUSECH_AUTH_KEY",
        "cli.html": "guardar o relatório numa página HTML, para ler no navegador ou imprimir",
        "cli.json": "guardar o relatório em JSON ('-' para o ecrã)",
        "cli.lang": "idioma desta execução: en ou pt",
        "cli.no_banner": "não mostrar o banner",
        "cli.help": "mostrar esta ajuda",
        "cli.version": "mostrar a versão",
        "error.unknown_module": "Módulo desconhecido: {names}. Existem: {available}",
        "error.html_name": "--html precisa de um nome de ficheiro que acabe em .html",
        "error.no_target": "indica um ficheiro ou pasta a analisar",
        "error.not_found": "Não encontrei: {path}",
        "error.not_regular": "não é um ficheiro normal",
        "error.too_big": "maior do que o limite de {limit} MB",
        "error.no_rules": "não há regras na pasta rules/",
        "error.no_key": "falta a variável ABUSECH_AUTH_KEY (chave gratuita em auth.abuse.ch)",
        "error.bad_answer": "resposta inesperada: {status}",
        "banner.version": "versão",
        "banner.modules": "módulos",
        "banner.rules": "regras",
        "banner.tip1": "Se cheira mal, não abras.",
        "banner.tip2": "Nenhuma fatura precisa de macros.",
        "banner.tip3": "Primeiro farejar, depois clicar.",
        "banner.tip4": "O anexo urgente pode esperar um minuto.",
        "report.start": "A iniciar HexHound {version} em {time}",
        "report.for": "Relatório de ",
        "report.type": "Tipo:",
        "report.inside": "Dentro:",
        "report.inner_files": "{count} ficheiro(s) analisado(s)",
        "col.module": "MÓDULO",
        "col.state": "ESTADO",
        "col.findings": "ACHADOS",
        "col.time": "TEMPO",
        "col.risk": "RISCO",
        "col.score": "PONTOS",
        "col.file": "FICHEIRO",
        "col.reason": "MOTIVO PRINCIPAL",
        "col.description": "DESCRIÇÃO",
        "col.rule": "REGRA",
        "col.severity": "SEVERIDADE",
        "col.title": "TÍTULO",
        "col.command": "COMANDO",
        "col.does": "O QUE FAZ",
        "state.ok": "ok",
        "state.na": "n/a",
        "state.off": "desligado",
        "state.on": "ligado",
        "state.error": "erro",
        "severity.info": "info",
        "severity.low": "baixa",
        "severity.medium": "média",
        "severity.high": "alta",
        "severity.critical": "crítica",
        "risk.low": "BAIXO",
        "risk.medium": "MÉDIO",
        "risk.high": "ALTO",
        "report.risk": "RISCO: ",
        "report.score": "  ({score} pontos)",
        "report.incomplete": "Análise incompleta: parte do ficheiro não pôde ser analisada, o risco pode ser maior.",
        "report.clean": "Não encontrei sinais de malware. Isto não garante que o ficheiro seja seguro.",
        "report.done": "HexHound concluído: {count} ficheiro(s) em {time}s. Alto: {high}, médio: {medium}, baixo: {low}",
        "report.incomplete_short": "Análise incompleta",
        "report.ranking": "Do mais arriscado para o menos",
        "report.more": "e mais {count}",
        "html.title": "Relatório do HexHound",
        "html.summary": "Resumo",
        "html.totals": "{count} ficheiro(s) analisado(s). Risco alto: {high}, médio: {medium}, baixo: {low}.",
        "html.low_omitted": "Para o relatório ficar curto, os ficheiros de risco baixo só aparecem nesta tabela.",
        "html.modules": "Módulos usados",
        "html.footer": "Análise estática automática: os ficheiros foram lidos, não executados. Um risco baixo não "
                       "garante que um ficheiro seja seguro, e este relatório não substitui um antivírus.",
        "report.saved": "Relatório guardado em {path}",
        "console.hint": "Escreve 'ajuda' para ver os comandos.",
        "console.unclosed": "Aspas por fechar.",
        "console.interrupted": "Interrompido.",
        "console.use_exit": "Escreve 'sair' para fechar.",
        "console.unknown": "Comando desconhecido: {name}. Escreve 'ajuda'.",
        "console.sniffing": "A farejar {path}",
        "console.see_details": "Usa 'ver <n>' para os detalhes.",
        "console.empty": "Ainda não analisaste nada.",
        "console.nothing_to_export": "Não há análises para exportar.",
        "console.exists": "{path} já existe. Escolhe outro nome.",
        "console.enabled": "{name} ligado",
        "console.disabled": "{name} desligado",
        "console.needs_online": "Este módulo também precisa de 'online sim'.",
        "console.online_on": "Online ligado. Só o hash é enviado, nunca o ficheiro.",
        "console.online_off": "Online desligado.",
        "console.language": "Idioma: {name}",
        "console.not_saved": "Não consegui guardar o idioma para a próxima vez.",
        "console.usage": "Uso: {usage}",
        "console.bye": "Até à próxima.",
        "file.empty": "ficheiro vazio",
        "file.pe": "programa Windows (PE)",
        "file.elf": "programa Linux (ELF)",
        "file.pdf": "documento PDF",
        "file.ole": "contentor OLE (Office antigo ou MSI)",
        "file.word": "documento Word (OOXML)",
        "file.excel": "documento Excel (OOXML)",
        "file.powerpoint": "documento PowerPoint (OOXML)",
        "file.ods": "folha de cálculo LibreOffice (ODS)",
        "file.odt": "documento de texto LibreOffice (ODT)",
        "file.odp": "apresentação LibreOffice (ODP)",
        "file.odf": "documento LibreOffice (ODF)",
        "file.apk": "app Android (APK)",
        "file.dex": "código Android (DEX)",
        "file.jar": "programa Java (JAR)",
        "file.class": "classe Java",
        "file.email": "mensagem de email (EML)",
        "file.zip": "arquivo ZIP",
        "file.rtf": "documento RTF",
        "file.rar": "arquivo RAR",
        "file.7z": "arquivo 7-Zip",
        "file.gzip": "arquivo GZIP",
        "file.png": "imagem PNG",
        "file.jpg": "imagem JPEG",
        "file.gif": "imagem GIF",
        "file.lnk": "atalho Windows (LNK)",
        "file.script": "script com shebang",
        "file.text": "texto ou script",
        "file.data": "dados binários não reconhecidos",
        "module.type": "Tipo real, extensão enganadora e entropia",
        "module.yara": "Regras YARA da pasta rules/",
        "module.office": "Macros, conteúdo remoto e DDE em Office e LibreOffice",
        "module.pdf": "JavaScript, ações automáticas e anexos em PDF",
        "module.pe": "Estrutura de programas Windows (.exe, .dll)",
        "module.lnk": "Comando que um atalho Windows (.lnk) executa mesmo",
        "module.apk": "Permissões, código escondido e assinatura de apps Android",
        "module.jar": "O que fazem os programas Java (.jar, .class)",
        "module.email": "Remetente, links e anexos de emails guardados (.eml)",
        "module.zip": "Arquivos ZIP e cada ficheiro lá dentro, sem extrair para o disco",
        "module.reputation": "Hash no MalwareBazaar (só com online ligado)",
    },
}

# finding id -> (title, detail, advice)
FINDINGS = {
    "en": {
        "type.bidi_name": ("Name with invisible characters that reverse the text",
                           "A trick to hide the real extension.", "Do not open the file."),
        "type.double_extension": ("Misleading double extension", "Looks like .{shown} but is .{real}.",
                                  "Do not open it. Check with the sender through another channel."),
        "type.disguised_program": ("Program disguised as a document",
                                   "The extension is .{ext} but the content is a program.",
                                   "Do not open it. Delete or isolate the file."),
        "type.entropy": ("Entropy {value} out of 8",
                         "Close to 8 means compressed or encrypted content, normal in ZIPs and images.", ""),
        "office.remote_content": ("Loads remote content when opened", "{target}",
                                  "Do not open it. This technique brings in code after passing the antivirus."),
        "office.dde": ("DDE link", "{name}", "Do not accept link updates in this document."),
        "office.ole_object": ("Embedded OLE object", "{name}",
                              "Do not double-click objects inside the document."),
        "office.macros": ("Contains macros", "Macros are code that runs inside the document.",
                          "Only enable macros if you expected the file and trust its source."),
        "office.macro_autorun": ("The macro starts by itself", "{names}", ""),
        "office.macro_dangerous": ("The macro runs programs or downloads files", "{names}",
                                   "Do not enable macros. Isolate the file."),
        "office.macro_iocs": ("Addresses and names in the macro", "{names}", ""),
        "office.embedded_program": ("Program hidden inside the document", "",
                                    "Do not open it. A normal document does not carry programs."),
        "office.script_path": ("Calls a script outside the document", "{target}",
                               "Do not open it. This exploits a flaw in old LibreOffice versions."),
        "office.external_data": ("Links to external data", "{target}",
                                 "Only update the links if you know the address."),
        "office.encrypted": ("Encrypted document", "The content could not be analyzed.",
                             "Be suspicious if the password came in the same message."),
        "pdf.javascript": ("Contains JavaScript",
                           "Used in legitimate forms, but also to exploit vulnerabilities.",
                           "Only open it in an up-to-date reader with JavaScript turned off."),
        "pdf.auto_javascript": ("Has automatic actions and JavaScript",
                                "The code may run as soon as the PDF is opened.", ""),
        "pdf.launch": ("Tries to launch a program", "/Launch action.",
                       "Do not open it. A normal PDF does not need this."),
        "pdf.attachments": ("Has attached files", "", "Do not open attachments from inside the PDF."),
        "pdf.encrypted": ("Encrypted PDF", "Part of the content could not be analyzed.", ""),
        "pdf.links": ("{count} web address(es)", "{links}", "Check the domain before clicking."),
        "pe.packed_code": ("Compressed or encrypted code", "{names}",
                           "Common in malware, but also in installers."),
        "pe.upx": ("Packed with UPX", "{names}", ""),
        "pe.injection": ("Functions to inject code into other programs", "{names}",
                         "Do not run it without checking its source."),
        "pe.keylogging": ("Functions to record keystrokes", "{names}",
                          "Do not run it without checking its source."),
        "pe.downloads": ("Downloads files from the Internet", "URLDownloadToFile", ""),
        "pe.signed": ("Has a digital signature", "HexHound does not check if the signature is genuine.", ""),
        "pe.unsigned": ("No digital signature", "", "Only download programs from the official site."),
        "apk.takeover": (
            "Can control the screen and read SMS",
            "Accessibility service plus access to messages: typical of apps that steal bank codes.",
            "Do not install it. If it is installed, turn on airplane mode, uninstall it and call your bank.",
        ),
        "apk.overlay": (
            "Can control the screen and draw over other apps",
            "This lets it show fake login pages. Password managers also use it.",
            "Only install it from the official store.",
        ),
        "apk.accessibility": (
            "Asks to use the accessibility service",
            "It can see and touch what is on the screen.",
            "Do not turn it on unless the app really needs it.",
        ),
        "apk.sms": (
            "Can read SMS and use the Internet",
            "Bank codes arrive by SMS.",
            "Deny this permission if it is not a messaging app.",
        ),
        "apk.sends_sms": (
            "Can send SMS",
            "It may cost money or spread the app to your contacts.",
            "Deny this permission if it makes no sense.",
        ),
        "apk.notifications": (
            "Can read notifications",
            "They may contain codes and private messages.",
            "Only allow it if you know why it needs it.",
        ),
        "apk.admin": (
            "Asks to be device administrator",
            "Can lock the phone and make it hard to uninstall.",
            "Do not accept unless it is your company's app.",
        ),
        "apk.dropper": (
            "Carries another app and can install it",
            "A common way to bring in malware after the installation.",
            "Do not install it.",
        ),
        "apk.installs": (
            "Can install other apps",
            "Together with the other permissions, this is suspicious.",
            "Do not allow unknown sources.",
        ),
        "apk.no_icon": (
            "Has no icon in the app list",
            "Hides itself although it asks for sensitive access.",
            "Look for it in Settings, Apps, and uninstall it.",
        ),
        "apk.tampered": (
            "App altered to block analysis",
            "The file is damaged on purpose or by accident. Android may still install it.",
            "Do not install it.",
        ),
        "apk.hidden_code": (
            "Code stored among the resources",
            "{names}",
            "Honest apps rarely need this.",
        ),
        "apk.packed": (
            "The real code is hidden",
            "{missing} of {total} declared components are not in the code. Used by malware and by some bank or game apps.",
            "Only install it from the official store.",
        ),
        "apk.dynamic_code": (
            "Can load code while running",
            "Common in advertising libraries, and also in malware.",
            "",
        ),
        "apk.unsigned": (
            "App without a signature",
            "Android does not install unsigned apps.",
            "Do not follow instructions to get around this.",
        ),
        "apk.debug_signature": (
            "Signed with a test certificate",
            "Official stores do not accept these apps.",
            "Only install it if you know who made it.",
        ),
        "apk.summary": (
            "Android app {package}",
            "Sensitive permissions: {permissions}",
            "",
        ),
        "jar.encrypted_code": (
            "Decrypts code and runs it",
            "{names}",
            "Do not run it. This is a common way to hide malware.",
        ),
        "jar.download_run": (
            "Downloads files and runs programs",
            "{names}",
            "Do not run it without checking its source.",
        ),
        "jar.runs_programs": (
            "Can run other programs",
            "{names}",
            "Common in development tools. In an email attachment it is suspicious.",
        ),
        "jar.remote_control": (
            "Can control the computer remotely",
            "Captures the screen, runs programs and connects to a server.",
            "Do not run it.",
        ),
        "jar.classes": (
            "{count} Java class(es) analyzed",
            "",
            "",
        ),
        "lnk.dangerous_command": (
            "Shortcut that runs a dangerous command",
            "{command}",
            "Do not open it. A real document is not a shortcut.",
        ),
        "lnk.command": (
            "Shortcut that runs a command",
            "{command}",
            "Only open it if you made it or know what the command does.",
        ),
        "lnk.minimized": (
            "Runs with its window minimized",
            "Hides what it is doing.",
            "",
        ),
        "lnk.hidden_arguments": (
            "Command hidden behind blank spaces",
            "Windows does not show it in the shortcut properties.",
            "Do not open it.",
        ),
        "lnk.large": (
            "Shortcut too large ({size} KB)",
            "It may carry another file inside.",
            "Do not open it.",
        ),
        "lnk.target": (
            "Where the shortcut leads",
            "{command}",
            "",
        ),
        "pe.hollowing": (
            "Functions to hide inside another program",
            "{names}",
            "Do not run it without checking its source.",
        ),
        "pe.dotnet_loader": (
            "Unpacks a hidden program and runs it in memory",
            ".NET program with methods typical of loaders.",
            "Do not run it without checking its source.",
        ),
        "pe.pyinstaller": (
            "Python program turned into an .exe",
            "The Python code inside is not analyzed.",
            "Common in honest tools, and also in password stealers.",
        ),
        "email.false_address": (
            "The sender's name shows a different address",
            "Shows {shown} but comes from {real}.",
            "Do not reply or click. Contact the person or company through a number or site you already know.",
        ),
        "email.false_name": (
            "The sender uses a known name with another address",
            "{name}, sent from {real}. It may be a partner of the company, but this is typical of scams.",
            "Do not click. Open the company's site or app yourself.",
        ),
        "email.similar_domain": (
            "The sender's address imitates a known name",
            "{domain}",
            "Do not click. Open the company's site or app yourself.",
        ),
        "email.odd_letters": (
            "The sender's address uses letters from another alphabet",
            "{domain}",
            "They may look like normal letters. Do not trust this address.",
        ),
        "email.reply_free": (
            "Replies go to a free email account",
            "{address}",
            "Do not reply. Confirm by phone, above all if it is about payments or bank details.",
        ),
        "email.reply_other": (
            "Replies go to another address",
            "{address}",
            "",
        ),
        "email.not_verified": (
            "The server could not confirm the sender",
            "{results}. The address may be forged. It also happens with forwarded messages.",
            "Do not trust the address shown.",
        ),
        "email.checks": (
            "Server checks: {results}",
            "They confirm the address, not the intentions of whoever wrote it.",
            "",
        ),
        "email.no_checks": (
            "No server checks",
            "The message does not say if the sender was confirmed.",
            "",
        ),
        "email.summary": (
            "From {sender}, {date}",
            "Subject: {subject}",
            "",
        ),
        "email.attachments": (
            "Attachments",
            "{names}",
            "",
        ),
        "email.false_link": (
            "A link shows one site and opens another",
            "{links}",
            "Do not click. Type the address in the browser yourself.",
        ),
        "email.disguised_link": (
            "Link disguised with another site's name",
            "{links}",
            "Do not click. What counts is what comes after the @ sign.",
        ),
        "email.number_link": (
            "Link to a number instead of a name",
            "{links}",
            "Do not click. Companies use names in their addresses.",
        ),
        "email.odd_link": (
            "Link with letters from another alphabet",
            "{links}",
            "Do not click. It may imitate a known site.",
        ),
        "email.similar_link": (
            "Link that imitates a known name",
            "{links}",
            "Do not click. Open the company's site or app yourself.",
        ),
        "email.download_link": (
            "Link that downloads a program",
            "{links}",
            "Do not click. Download programs only from the official site.",
        ),
        "email.password_form": (
            "Asks for a password inside the email",
            "No serious company does this.",
            "Do not fill it in. If you already did, change the password now.",
        ),
        "email.risky_attachment": (
            "Attachment that can run programs",
            "{names}",
            "Do not open it. Confirm with the sender through another channel.",
        ),
        "email.dangerous_page": (
            "Attached web page that asks for data or creates files",
            "{name}",
            "Do not open it. It is a common way to steal passwords and get past filters.",
        ),
        "email.page": (
            "Web page attached",
            "{name}",
            "Open it only if you expected it.",
        ),
        "zip.double_extension": ("File with a double extension inside", "{names}", "Do not extract or open it."),
        "zip.programs": ("Contains programs or scripts", "{names}",
                         "Do not run them without checking their source."),
        "zip.password": ("Password protected",
                         "The content could not be analyzed. Used to get past email filters.",
                         "Be suspicious if the password came in the same message."),
        "zip.bomb": ("Possible decompression bomb", "{size} GB declared.", "Do not extract it."),
        "zip.entries": ("{count} entries", "The files inside are also analyzed, up to 3 levels deep.", ""),
        "reputation.unknown": ("Hash unknown to MalwareBazaar", "This does not prove that the file is safe.", ""),
        "reputation.known": ("Known malware", "MalwareBazaar: {family}",
                             "Isolate the file and, if it was opened, disconnect the computer from the network."),
    },
    "pt": {
        "type.bidi_name": ("Nome com caracteres invisíveis que invertem o texto",
                           "Truque para esconder a extensão verdadeira.", "Não abras o ficheiro."),
        "type.double_extension": ("Extensão dupla enganadora", "Parece .{shown} mas é .{real}.",
                                  "Não abras. Confirma com quem enviou, por outro canal."),
        "type.disguised_program": ("Programa disfarçado de documento",
                                   "A extensão é .{ext} mas o conteúdo é um programa.",
                                   "Não abras. Apaga ou isola o ficheiro."),
        "type.entropy": ("Entropia {value} em 8",
                         "Perto de 8 indica conteúdo comprimido ou cifrado, normal em ZIP e imagens.", ""),
        "office.remote_content": ("Carrega conteúdo remoto ao abrir", "{target}",
                                  "Não abras. É uma técnica para trazer código depois de passar o antivírus."),
        "office.dde": ("Ligação DDE", "{name}", "Não aceites atualizar ligações neste documento."),
        "office.ole_object": ("Objeto OLE incorporado", "{name}",
                              "Não faças duplo clique em objetos dentro do documento."),
        "office.macros": ("Contém macros", "As macros são código que corre dentro do documento.",
                          "Só ativa macros se esperavas o ficheiro e confias na origem."),
        "office.macro_autorun": ("A macro arranca sozinha", "{names}", ""),
        "office.macro_dangerous": ("A macro executa programas ou descarrega ficheiros", "{names}",
                                   "Não ativar macros. Isola o ficheiro."),
        "office.macro_iocs": ("Endereços e nomes na macro", "{names}", ""),
        "office.embedded_program": ("Programa escondido dentro do documento", "",
                                    "Não abras. Um documento normal não traz programas."),
        "office.script_path": ("Chama um script fora do documento", "{target}",
                               "Não abras. Explora uma falha de versões antigas do LibreOffice."),
        "office.external_data": ("Ligação a dados externos", "{target}",
                                 "Só atualiza as ligações se conheces o endereço."),
        "office.encrypted": ("Documento cifrado", "O conteúdo não pôde ser analisado.",
                             "Desconfia se a palavra-passe veio na mesma mensagem."),
        "pdf.javascript": ("Contém JavaScript",
                           "Usado em formulários legítimos, mas também para explorar falhas.",
                           "Abre só num leitor atualizado e com JavaScript desligado."),
        "pdf.auto_javascript": ("Tem ações automáticas e JavaScript",
                                "O código pode correr assim que o PDF é aberto.", ""),
        "pdf.launch": ("Tenta lançar um programa", "Ação /Launch.",
                       "Não abras. Um PDF normal não precisa disto."),
        "pdf.attachments": ("Tem ficheiros anexados", "", "Não abras anexos de dentro do PDF."),
        "pdf.encrypted": ("PDF cifrado", "Parte do conteúdo não pôde ser analisada.", ""),
        "pdf.links": ("{count} endereço(s) web", "{links}", "Confirma o domínio antes de clicar."),
        "pe.packed_code": ("Código comprimido ou cifrado", "{names}",
                           "Comum em malware, mas também em instaladores."),
        "pe.upx": ("Empacotado com UPX", "{names}", ""),
        "pe.injection": ("Funções para injetar código noutros programas", "{names}",
                         "Não executes sem confirmar a origem."),
        "pe.keylogging": ("Funções para registar teclas", "{names}", "Não executes sem confirmar a origem."),
        "pe.downloads": ("Descarrega ficheiros da Internet", "URLDownloadToFile", ""),
        "pe.signed": ("Tem assinatura digital", "O HexHound não valida se a assinatura é verdadeira.", ""),
        "pe.unsigned": ("Sem assinatura digital", "", "Descarrega programas só do site oficial."),
        "apk.takeover": (
            "Pode controlar o ecrã e ler SMS",
            "Serviço de acessibilidade e acesso a mensagens: típico de apps que roubam códigos do banco.",
            "Não instales. Se já está instalada, ativa o modo de avião, desinstala e liga ao teu banco.",
        ),
        "apk.overlay": (
            "Pode controlar o ecrã e desenhar por cima de outras apps",
            "Permite mostrar páginas de login falsas. Os gestores de palavras-passe também usam isto.",
            "Instala só a partir da loja oficial.",
        ),
        "apk.accessibility": (
            "Pede o serviço de acessibilidade",
            "Pode ver e tocar no que está no ecrã.",
            "Não o ligues se a app não precisar mesmo.",
        ),
        "apk.sms": (
            "Pode ler SMS e usar a Internet",
            "Os códigos do banco chegam por SMS.",
            "Recusa esta permissão se não for uma app de mensagens.",
        ),
        "apk.sends_sms": (
            "Pode enviar SMS",
            "Pode custar dinheiro ou espalhar a app pelos teus contactos.",
            "Recusa esta permissão se não fizer sentido.",
        ),
        "apk.notifications": (
            "Pode ler as notificações",
            "Podem ter códigos e mensagens privadas.",
            "Permite só se souberes para que precisa.",
        ),
        "apk.admin": (
            "Pede para ser administrador do dispositivo",
            "Pode bloquear o telemóvel e dificultar a desinstalação.",
            "Não aceites, a não ser que seja a app da tua empresa.",
        ),
        "apk.dropper": (
            "Traz outra app escondida e pode instalá-la",
            "Forma comum de trazer malware depois da instalação.",
            "Não instales.",
        ),
        "apk.installs": (
            "Pode instalar outras apps",
            "Junto com as outras permissões, é suspeito.",
            "Não autorizes fontes desconhecidas.",
        ),
        "apk.no_icon": (
            "Não tem ícone na lista de apps",
            "Esconde-se apesar de pedir acessos sensíveis.",
            "Procura-a em Definições, Apps, e desinstala-a.",
        ),
        "apk.tampered": (
            "App alterada para impedir a análise",
            "O ficheiro está danificado, de propósito ou por acidente. O Android pode instalá-la na mesma.",
            "Não instales.",
        ),
        "apk.hidden_code": (
            "Código guardado entre os recursos",
            "{names}",
            "As apps legítimas raramente precisam disto.",
        ),
        "apk.packed": (
            "O código verdadeiro está escondido",
            "{missing} de {total} componentes declarados não estão no código. Usado por malware e por algumas apps de bancos ou jogos.",
            "Instala só a partir da loja oficial.",
        ),
        "apk.dynamic_code": (
            "Pode carregar código durante a execução",
            "Comum em bibliotecas de publicidade e também em malware.",
            "",
        ),
        "apk.unsigned": (
            "App sem assinatura",
            "O Android não instala apps sem assinatura.",
            "Não sigas instruções para contornar isto.",
        ),
        "apk.debug_signature": (
            "Assinada com um certificado de testes",
            "As lojas oficiais não aceitam estas apps.",
            "Instala só se souberes quem a fez.",
        ),
        "apk.summary": (
            "App Android {package}",
            "Permissões sensíveis: {permissions}",
            "",
        ),
        "jar.encrypted_code": (
            "Decifra código e executa-o",
            "{names}",
            "Não executes. É uma forma comum de esconder malware.",
        ),
        "jar.download_run": (
            "Descarrega ficheiros e executa programas",
            "{names}",
            "Não executes sem confirmar a origem.",
        ),
        "jar.runs_programs": (
            "Pode executar outros programas",
            "{names}",
            "Comum em ferramentas de programação. Num anexo de email é suspeito.",
        ),
        "jar.remote_control": (
            "Pode controlar o computador à distância",
            "Captura o ecrã, executa programas e liga-se a um servidor.",
            "Não executes.",
        ),
        "jar.classes": (
            "{count} classe(s) Java analisada(s)",
            "",
            "",
        ),
        "lnk.dangerous_command": (
            "Atalho que executa um comando perigoso",
            "{command}",
            "Não abras. Um documento verdadeiro não é um atalho.",
        ),
        "lnk.command": (
            "Atalho que executa um comando",
            "{command}",
            "Abre só se o criaste ou sabes o que o comando faz.",
        ),
        "lnk.minimized": (
            "Executa com a janela minimizada",
            "Esconde o que está a fazer.",
            "",
        ),
        "lnk.hidden_arguments": (
            "Comando escondido atrás de espaços em branco",
            "O Windows não o mostra nas propriedades do atalho.",
            "Não abras.",
        ),
        "lnk.large": (
            "Atalho grande demais ({size} KB)",
            "Pode trazer outro ficheiro lá dentro.",
            "Não abras.",
        ),
        "lnk.target": (
            "Destino do atalho",
            "{command}",
            "",
        ),
        "pe.hollowing": (
            "Funções para se esconder dentro de outro programa",
            "{names}",
            "Não executes sem confirmar a origem.",
        ),
        "pe.dotnet_loader": (
            "Desempacota um programa escondido e executa-o em memória",
            "Programa .NET com métodos típicos de carregadores.",
            "Não executes sem confirmar a origem.",
        ),
        "pe.pyinstaller": (
            "Programa Python convertido em .exe",
            "O código Python lá dentro não é analisado.",
            "Comum em ferramentas legítimas e também em malware que rouba palavras-passe.",
        ),
        "email.false_address": (
            "O nome do remetente mostra outro endereço",
            "Mostra {shown} mas vem de {real}.",
            "Não respondas nem cliques. Contacta a pessoa ou empresa por um número ou site que já conheças.",
        ),
        "email.false_name": (
            "O remetente usa um nome conhecido com outro endereço",
            "{name}, enviado de {real}. Pode ser um parceiro da empresa, mas é típico de burlas.",
            "Não cliques. Abre tu o site ou a app da empresa.",
        ),
        "email.similar_domain": (
            "O endereço do remetente imita um nome conhecido",
            "{domain}",
            "Não cliques. Abre tu o site ou a app da empresa.",
        ),
        "email.odd_letters": (
            "O endereço do remetente usa letras de outro alfabeto",
            "{domain}",
            "Podem parecer letras normais. Não confies neste endereço.",
        ),
        "email.reply_free": (
            "As respostas vão para uma conta de email gratuita",
            "{address}",
            "Não respondas. Confirma por telefone, sobretudo se falar de pagamentos ou de IBAN.",
        ),
        "email.reply_other": (
            "As respostas vão para outro endereço",
            "{address}",
            "",
        ),
        "email.not_verified": (
            "O servidor não conseguiu confirmar o remetente",
            "{results}. O endereço pode ser falso. Também acontece em mensagens reencaminhadas.",
            "Não confies no endereço apresentado.",
        ),
        "email.checks": (
            "Verificações do servidor: {results}",
            "Confirmam o endereço, não as intenções de quem escreveu.",
            "",
        ),
        "email.no_checks": (
            "Sem verificações do servidor",
            "A mensagem não diz se o remetente foi confirmado.",
            "",
        ),
        "email.summary": (
            "De {sender}, {date}",
            "Assunto: {subject}",
            "",
        ),
        "email.attachments": (
            "Anexos",
            "{names}",
            "",
        ),
        "email.false_link": (
            "Um link mostra um site e abre outro",
            "{links}",
            "Não cliques. Escreve tu o endereço no navegador.",
        ),
        "email.disguised_link": (
            "Link disfarçado com o nome de outro site",
            "{links}",
            "Não cliques. O que conta é o que vem depois do @.",
        ),
        "email.number_link": (
            "Link para um número em vez de um nome",
            "{links}",
            "Não cliques. As empresas usam nomes nos seus endereços.",
        ),
        "email.odd_link": (
            "Link com letras de outro alfabeto",
            "{links}",
            "Não cliques. Pode imitar um site conhecido.",
        ),
        "email.similar_link": (
            "Link que imita um nome conhecido",
            "{links}",
            "Não cliques. Abre tu o site ou a app da empresa.",
        ),
        "email.download_link": (
            "Link que descarrega um programa",
            "{links}",
            "Não cliques. Descarrega programas só do site oficial.",
        ),
        "email.password_form": (
            "Pede uma palavra-passe dentro do email",
            "Nenhuma empresa séria faz isto.",
            "Não preenchas. Se já preencheste, muda já a palavra-passe.",
        ),
        "email.risky_attachment": (
            "Anexo que pode executar programas",
            "{names}",
            "Não abras. Confirma com quem enviou, por outro canal.",
        ),
        "email.dangerous_page": (
            "Página web em anexo que pede dados ou cria ficheiros",
            "{name}",
            "Não abras. É uma forma comum de roubar palavras-passe e de fugir aos filtros.",
        ),
        "email.page": (
            "Página web em anexo",
            "{name}",
            "Abre só se a esperavas.",
        ),
        "zip.double_extension": ("Ficheiro com extensão dupla lá dentro", "{names}", "Não extraias nem abras."),
        "zip.programs": ("Contém programas ou scripts", "{names}",
                         "Não os executes sem confirmar a origem."),
        "zip.password": ("Protegido por palavra-passe",
                         "O conteúdo não pôde ser analisado. É usado para fugir a filtros de email.",
                         "Desconfia se a palavra-passe veio na mesma mensagem."),
        "zip.bomb": ("Possível bomba de descompressão", "{size} GB declarados.", "Não extraias."),
        "zip.entries": ("{count} entrada(s)", "Os ficheiros lá dentro também são analisados, até 3 níveis.", ""),
        "reputation.unknown": ("Hash desconhecido no MalwareBazaar", "Não prova que o ficheiro seja seguro.", ""),
        "reputation.known": ("Malware conhecido", "MalwareBazaar: {family}",
                             "Isola o ficheiro e, se foi aberto, desliga o computador da rede."),
    },
}

# command id -> (usage, description). The first word of the usage is the command name.
COMMANDS = {
    "en": {
        "analyze": ("analyze [-r] <file|folder>", "Analyze files or folders (-r: subfolders too)"),
        "history": ("history", "List the analyses in this session"),
        "show": ("show <n>", "Show one analysis in detail"),
        "modules": ("modules", "List modules and their state"),
        "enable": ("enable <module>", "Turn a module on"),
        "disable": ("disable <module>", "Turn a module off"),
        "rules": ("rules", "List the YARA rules"),
        "online": ("online <on|off>", "Look up hashes on MalwareBazaar"),
        "export": ("export <file.html|file.json>", "Save a report of this session"),
        "lang": ("lang <en|pt>", "Change the language"),
        "banner": ("banner", "Show the banner"),
        "help": ("help", "Show this list"),
        "exit": ("exit", "Close the console"),
    },
    "pt": {
        "analyze": ("analisar [-r] <ficheiro|pasta>", "Analisar ficheiros ou pastas (-r: e subpastas)"),
        "history": ("historico", "Listar as análises desta sessão"),
        "show": ("ver <n>", "Ver uma análise em detalhe"),
        "modules": ("modulos", "Listar módulos e o seu estado"),
        "enable": ("ligar <módulo>", "Ligar um módulo"),
        "disable": ("desligar <módulo>", "Desligar um módulo"),
        "rules": ("regras", "Listar as regras YARA"),
        "online": ("online <sim|nao>", "Consultar hashes no MalwareBazaar"),
        "export": ("exportar <ficheiro.html|ficheiro.json>", "Guardar um relatório da sessão"),
        "lang": ("idioma <en|pt>", "Mudar o idioma"),
        "banner": ("banner", "Mostrar o banner"),
        "help": ("ajuda", "Mostrar esta lista"),
        "exit": ("sair", "Fechar a consola"),
    },
}

# Only the names that change between languages.
MODULE_NAMES = {"en": {}, "pt": {"type": "tipo", "reputation": "reputacao"}}

_language = "en"


def config_file():
    base = os.environ.get("APPDATA") if os.name == "nt" else os.environ.get("XDG_CONFIG_HOME")
    return (Path(base) if base else Path.home() / ".config") / "hexhound" / "config.json"


def detect_language():
    """Saved choice first, then the system language, then English."""
    try:
        saved = json.loads(config_file().read_text(encoding="utf-8")).get("language")
        if saved in LANGUAGES:
            return saved
    except (OSError, ValueError, AttributeError):
        pass
    system = next((os.environ[v] for v in ("LC_ALL", "LC_MESSAGES", "LANG") if os.environ.get(v)), "")
    if not system:
        try:
            system = locale.getlocale()[0] or ""
        except ValueError:
            system = ""
    return "pt" if system.lower().startswith(("pt", "portuguese")) else "en"


def set_language(code, save=False):
    global _language
    if code not in LANGUAGES:
        raise ValueError(code)
    _language = code
    if save:
        path = config_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"language": code}), encoding="utf-8")


def get_language():
    return _language


def t(key, **values):
    return TEXTS[_language][key].format(**values)


def finding_texts(key, values):
    return tuple(text.format(**values) for text in FINDINGS[_language][key])


def usage(command):
    return COMMANDS[_language][command][0]


def module_name(module):
    return MODULE_NAMES[_language].get(module, module)


def resolve_module(name, modules):
    """Accepts a module name in any language. Returns None if there is no such module."""
    name = name.strip().lower()
    if name in modules:
        return name
    for names in MODULE_NAMES.values():
        for module, translated in names.items():
            if name == translated:
                return module
    return None


class HexHoundError(Exception):
    """An expected problem, with a translated message."""

    def __init__(self, key, **values):
        super().__init__(t(key, **values))
