# SPDX-License-Identifier: GPL-3.0-or-later
"""Saved emails (EML and MSG): sender, server checks, links and attachments. Nothing is looked up online."""
import re
import unicodedata
from email import message_from_bytes, policy
from email.header import decode_header, make_header
from email.utils import getaddresses
from html.parser import HTMLParser
from urllib.parse import urlsplit

from . import outlook, scams
from .detectors import EXECUTABLE_EXTENSIONS, Finding, identify

MAX_BODY = 5 * 1024 * 1024
MAX_PARTS = 2000
MAX_HEADER = 2000  # longer ones are cut: they are only meant to slow the analysis down
MAX_LINKS = 5000
MAX_TEXT = 50_000  # characters searched for typical words

# Names often used in scams -> domains that really belong to them. Add yours here.
BRANDS = {
    "ctt": "ctt.pt", "mb way": "mbway.pt sibs.pt sibs.com", "millennium bcp": "millenniumbcp.pt",
    "activobank": "activobank.pt", "caixa geral de depositos": "cgd.pt", "cgd": "cgd.pt",
    "novo banco": "novobanco.pt", "santander": "santander.pt santander.com", "bpi": "bancobpi.pt",
    "montepio": "montepio.pt bancomontepio.pt", "credito agricola": "creditoagricola.pt",
    "autoridade tributaria": "at.gov.pt portaldasfinancas.gov.pt",
    "portal das financas": "at.gov.pt portaldasfinancas.gov.pt", "seguranca social": "seg-social.pt",
    "edp": "edp.pt edp.com", "via verde": "viaverde.pt", "paypal": "paypal.com paypal.me",
    "microsoft": "microsoft.com microsoftonline.com", "apple": "apple.com", "amazon": "amazon.com",
    "google": "google.com google-analytics.com", "netflix": "netflix.com", "dhl": "dhl.com",
    "fedex": "fedex.com", "whatsapp": "whatsapp.com", "facebook": "facebook.com facebookmail.com",
    "instagram": "instagram.com", "linkedin": "linkedin.com",
    "bradesco": "bradesco.com.br bradesco.com", "itau": "itau.com.br", "correios": "correios.com.br correios.pt correios.es",
    "mercado pago": "mercadopago.com mercadopago.com.br", "mercado livre": "mercadolivre.com.br mercadolivre.com",
    "receita federal": "gov.br", "detran": "gov.br", "spotify": "spotify.com", "disney+": "disneyplus.com",
    "docusign": "docusign.com docusign.net", "dropbox": "dropbox.com dropboxmail.com", "office 365": "microsoft.com office.com",
    "microsoft 365": "microsoft.com office.com", "coinbase": "coinbase.com", "binance": "binance.com",
    "metamask": "metamask.io consensys.io", "ledger": "ledger.com", "trust wallet": "trustwallet.com", "trezor": "trezor.io",
    "revolut": "revolut.com", "wells fargo": "wellsfargo.com", "american express": "americanexpress.com aexp.com",
    "sparkasse": "sparkasse.de", "volksbank": "volksbank.de vr.de", "postbank": "postbank.de", "ing-diba": "ing.de",
    "deutsche bahn": "bahn.de deutschebahn.com", "digid": "digid.nl", "postnl": "postnl.nl postnl.com", "ups": "ups.com",
    "usps": "usps.com", "costco": "costco.com", "mcafee": "mcafee.com", "norton": "norton.com nortonlifelock.com gen.com",
    "icloud": "icloud.com apple.com", "shein": "shein.com sheingroup.com",
}
# Also ordinary words or surnames: they only count when the name shown is nothing else.
SHORT_BRANDS = {"ledger", "norton", "ups", "costco", "digid"}
COUNTRY_ENDINGS = {"com", "pt", "es", "fr", "de", "it", "eu", "ie", "nl", "co.uk", "com.br"}
FREE_MAIL = {"gmail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com", "aol.com",
             "proton.me", "protonmail.com", "gmx.com", "mail.com", "sapo.pt", "outlook.pt", "live.com.pt"}
RISKY_ATTACHMENTS = EXECUTABLE_EXTENSIONS | {"iso", "img", "vhd", "vhdx", "one", "chm", "reg", "url"}
RISKY_DOWNLOADS = RISKY_ATTACHMENTS - {"com", "one"}  # ".com" also ends a web address
DOMAIN = r"(?:[\w-]+\.)+[a-z]{2,24}"


def _plain(text):
    """Lower case and without accents, to compare names."""
    text = unicodedata.normalize("NFKD", text.lower())
    return " ".join("".join(c for c in text if not unicodedata.combining(c)).split())


def _decode(value):
    try:
        return " ".join(str(make_header(decode_header(str(value)))).split())
    except Exception:
        return " ".join(str(value).split())


def _values(message, name):
    """Every value of a header. Some programs write accents without encoding them."""
    return [str(value).encode("utf-8", "surrogateescape").decode("utf-8", "replace")
            for header, value in message.raw_items() if header.lower() == name.lower()]


def _header(message, name):
    values = _values(message, name) or [""]
    return _decode(str(values[0])[:MAX_HEADER])


def _address(message, name):
    """(display name, address) of a header."""
    values = _values(message, name)
    # Split before decoding: an encoded name may hide commas or other addresses.
    found = getaddresses([" ".join(str(values[0])[:MAX_HEADER].split())]) if values else []
    if not found:
        return "", ""
    return _decode(found[0][0]), found[0][1].lower()


def main_domain(host):
    """example.com for www.example.com, and example.co.uk for www.example.co.uk."""
    labels = host.lower().strip(".").split(".")
    size = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in (
        "co", "com", "gov", "org", "net", "edu", "ac") else 2
    return ".".join(labels[-size:])


def _belongs(host, brand):
    host = host.lower().strip(".")
    if any(host == d or host.endswith("." + d) for d in BRANDS[brand].split()):
        return True
    name, _, ending = main_domain(host).partition(".")
    return name == brand and ending in COUNTRY_ENDINGS


def _brand_in_name(name):
    name = _plain(name)
    return next((b for b in BRANDS if (name == b if b in SHORT_BRANDS else
                                       re.search(rf"(?<!\w){re.escape(b)}(?!\w)", name))), None)


def _brand_in_host(host):
    """A known name used as a word of an address that does not belong to it, as in ctt-delivery.example."""
    words = re.split(r"[.-]", host.lower())
    return next((b for b in BRANDS if b.replace(" ", "") in words and not _belongs(host, b)), None)


def _mixed_letters(host):
    """Letters from another alphabet that look like Latin ones."""
    for label in host.split("."):
        try:
            label = label.encode("ascii").decode("idna")
        except UnicodeError:
            pass
        if any(c.isalpha() and not unicodedata.name(c, "").startswith("LATIN") for c in label):
            return main_domain(host).rsplit(".", 1)[-1].isascii() and not host.rsplit(".", 1)[-1].startswith("xn--")
    return False


def _disguised(word):
    """Greek or Cyrillic letters inside a Latin word, to get past the filters."""
    alphabets = {unicodedata.name(c, "?").split()[0] for c in word if c.isalpha()}
    return "LATIN" in alphabets and bool(alphabets & {"GREEK", "CYRILLIC", "ARMENIAN", "CHEROKEE", "MYANMAR", "GEORGIAN"}) and (
        sum(c.isalpha() for c in word) > 3)


class _Page(HTMLParser):
    """Links with their visible text, and forms."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.password, self.form = [], False, False
        self.words, self._hidden = [], 0
        self._target, self._text = None, []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("style", "script", "title"):
            self._hidden += 1
        if tag == "a":
            self._close()
            self._target = attrs.get("href") or ""
        elif tag == "form":
            self.form = True
        elif tag == "input" and (attrs.get("type") or "").lower() == "password":
            self.password = True

    def handle_data(self, data):
        if not self._hidden:
            self.words.append(data)
        if self._target is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag in ("style", "script", "title") and self._hidden:
            self._hidden -= 1
        if tag == "a":
            self._close()

    def _close(self):
        if self._target is not None:
            self.links.append((self._target.strip(), " ".join("".join(self._text).split())))
        self._target, self._text = None, []


def read_page(text):
    page = _Page()
    page.feed(text)
    page.close()
    page._close()
    return page


def _parts(message):
    """The parts of a message, without entering messages attached to it."""
    pending, count = [message], 0
    while pending:
        part = pending.pop(0)
        count += 1
        if count > MAX_PARTS:
            raise ValueError("too many parts")
        if part.get_content_maintype() == "multipart" and part.is_multipart():
            pending = list(part.get_payload()) + pending
        else:
            yield part


def _is_attachment(part):
    kind = part.get_content_type()
    return bool(part.get_filename()) or part.get_content_disposition() == "attachment" or (
        part.get_content_maintype() != "text" and kind != "message/delivery-status")


def _content(part):
    if part.is_multipart():  # an attached message
        return b"\n".join(p.as_bytes() for p in part.get_payload())
    return part.get_payload(decode=True) or b""


def _parse(data):
    # compat32 does not reject malformed headers, which scams often have.
    return message_from_bytes(data.removeprefix(b"\xef\xbb\xbf"), policy=policy.compat32)


def read_message(data):
    """Returns (message, partial) of an EML or MSG file."""
    return outlook.to_email(data) if outlook.is_message(data) else (_parse(data), False)


def attachments(data):
    """Yields (name, content) of each attachment, in memory."""
    for number, part in enumerate(_parts(read_message(data)[0]), 1):
        if _is_attachment(part):
            default = "message.eml" if part.get_content_type() == "message/rfc822" else f"attachment-{number}"
            yield _decode(part.get_filename() or default) or default, _content(part)


def _body_text(part, sample):
    content = _content(part)
    if len(content) > MAX_BODY:
        sample.partial = True
    try:
        return content[:MAX_BODY].decode(part.get_content_charset() or "utf-8", "replace")
    except LookupError:  # unknown encoding
        return content[:MAX_BODY].decode("utf-8", "replace")


def server_checks(message):
    """SPF, DKIM and DMARC as noted by the server that received the message.

    Headers are added on top, so only the first server is trusted: the ones below may be made up.
    """
    results, trusted = {}, None
    for value in _values(message, "Authentication-Results"):
        value = re.sub(r"\([^()]*\)", " ", " ".join(str(value)[:MAX_HEADER].split()))
        server, _, checks = value.partition(";")
        if "=" in server:  # Outlook does not write the name of the server first
            server, checks = "", value
        trusted = server.strip().lower() if trusted is None else trusted
        if server.strip().lower() != trusted:
            break
        for method, result in re.findall(r"\b(spf|dkim|dmarc|compauth)\s*=\s*(\w+)", checks.lower()):
            # One valid DKIM signature is enough.
            if method not in results or (method == "dkim" and result == "pass"):
                results[method] = result
    return results


def _check_sender(message, checks):
    findings = []

    def add(severity, key, mitre="T1566", **values):
        findings.append(Finding(severity, "email", key, values, mitre))

    name, address = _address(message, "From")
    domain = address.rpartition("@")[2]
    shown = re.search(rf"[\w.+-]+@({DOMAIN})", name, re.I)
    brand = _brand_in_name(name)
    if shown and domain and main_domain(shown.group(1)) != main_domain(domain):
        add("high", "email.false_address", shown=shown.group(0), real=address)
    elif brand and domain and not _belongs(domain, brand):
        add("medium", "email.false_name", name=name[:100], real=address)
    elif domain and _brand_in_host(domain):
        add("medium", "email.similar_domain", domain=domain)
    if domain and _mixed_letters(domain):
        add("medium", "email.odd_letters", domain=domain)
    # Exchange writes the senders of its own company in another format.
    if message.get("From") and ("." not in domain or "\ufffd" in domain) and not re.search(
            r"/o=|@localhost$", address):
        add("medium", "email.no_address", address=(address or name or "-")[:100])
    subject = _header(message, "Subject")
    odd = [word for text in (name, subject) for word in text.split() if _disguised(word)]
    if odd:
        add("medium", "email.odd_words", names=", ".join(odd[:5])[:150])

    reply = _address(message, "Reply-To")[1]
    reply_domain = reply.rpartition("@")[2]
    if domain and reply_domain in FREE_MAIL and domain not in FREE_MAIL:
        add("medium", "email.reply_free", address=reply)
    elif domain and reply_domain and main_domain(reply_domain) != main_domain(domain):
        add("info", "email.reply_other", address=reply, mitre="")

    spf, dkim, dmarc, all_together = (checks.get(k) for k in ("spf", "dkim", "dmarc", "compauth"))
    unprotected = dmarc in (None, "none", "permerror", "temperror")
    listed = ", ".join(f"{k.upper()} {v}" for k, v in checks.items())
    if dmarc == "fail" or all_together == "fail" or (unprotected and spf in ("fail", "softfail") and dkim != "pass"):
        add("medium", "email.not_verified", results=listed)
    elif checks:
        add("info", "email.checks", results=listed, mitre="")
    else:
        add("info", "email.no_checks", mitre="")
    add("info", "email.summary", mitre="", sender=address or "?", subject=subject[:150] or "-",
        date=_header(message, "Date")[:60] or "-")
    return findings


def _host(link):
    link = link.strip()
    if link.startswith("//"):
        link = "https:" + link
    try:
        parts = urlsplit(link)
        return (parts.hostname or "", parts) if parts.scheme.lower() in ("http", "https") else ("", parts)
    except ValueError:  # malformed on purpose or by accident
        return "", None


def _check_links(links, sender, verified):
    found = {}

    def add(severity, key, value, mitre="T1566.002"):
        found.setdefault((severity, key, mitre), []).append(value)

    for link, text in links[:MAX_LINKS]:
        link, text = link[:MAX_HEADER], text[:MAX_HEADER]
        host, parts = _host(link)
        if not host:
            continue
        short = link[:150]
        shown = re.fullmatch(rf"(?:https?://)?({DOMAIN})(?:[/?#:]\S*)?", text, re.I)
        if shown and main_domain(shown.group(1)) != main_domain(host):
            # Honest newsletters count clicks through another site, but on links to the sender itself.
            own = verified and main_domain(shown.group(1)) == sender
            if not own:
                add("medium", "email.false_link", f"{shown.group(1)} > {host}")
        if "@" in parts.netloc and re.search(DOMAIN, parts.netloc.rpartition("@")[0], re.I):
            add("high", "email.disguised_link", short)
        if re.fullmatch(r"[\d.]+|0x[\da-f]+|[\da-f:]*:[\da-f:]+", host):
            add("medium", "email.number_link", short)
        elif _mixed_letters(host):
            add("medium", "email.odd_link", host)
        elif _brand_in_host(host):
            add("medium", "email.similar_link", host)
        ending = parts.path.rpartition(".")[2].lower()
        if ending in RISKY_DOWNLOADS and not (ending in ("dll", "exe") and parts.query):  # old sites run on .dll?... pages
            add("medium", "email.download_link", short, "T1204.001")
    return [Finding(severity, "email", key, {"links": ", ".join(list(dict.fromkeys(values))[:5])}, mitre)
            for (severity, key, mitre), values in found.items()]


def _check_words(message, text, links, findings, checks):
    """Typical words of a scam, which only count together with something wrong in the sender or the links."""
    found = []
    address = _address(message, "From")[1]
    domain = address.rpartition("@")[2]
    sender = main_domain(domain)
    others = {h for h in (_host(link)[0] for link, _ in links[:MAX_LINKS]) if h and main_domain(h) != sender}
    free = sorted({h for h in others if scams.is_free_page(h)})
    known = {f.key for f in findings}
    text = _plain(_header(message, "Subject") + " . " + text[:MAX_TEXT])

    # Free sender whose links lead to somewhere else, apart from the site of the service itself.
    if scams.is_free_sender(domain) and any(not re.search(r"(?:microsoft|office|google|zendesk)\.com$", h) for h in others):
        found.append(Finding("medium", "email", "email.free_sender", {"domain": domain}, "T1566"))
    cloud = [h for h in free if scams.is_cloud_page(h)]
    if cloud:
        found.append(Finding("medium", "email", "email.cloud_page", {"links": ", ".join(cloud[:5])}, "T1566.002"))
        free = [h for h in free if h not in cloud]
    if re.search(r"(?<!\S)(?=[a-z]*\d)(?=\d*[a-z])[a-z0-9]{100,}(?!\S)", text):
        found.append(Finding("medium", "email", "email.filler", mitre="T1027"))

    strange = bool(found or known & {
        "email.not_verified", "email.false_name", "email.false_address", "email.similar_domain", "email.reply_free",
        "email.no_address", "email.odd_words", "email.number_link", "email.odd_link", "email.similar_link"})
    unknown_sender = domain in FREE_MAIL or strange
    money = {m.group(0) for m in scams.MONEY.finditer(text)}
    blackmail = {m.group(0) for m in scams.BLACKMAIL.finditer(text)}
    if len(blackmail) >= 2 and (scams.BITCOIN.search(message_text(message)) or "bitcoin" in text):
        found.append(Finding("high", "email", "email.blackmail", mitre="T1657"))
    elif len(money) >= 3 or (len(money) >= 2 and unknown_sender):
        found.append(Finding("medium", "email", "email.easy_money", {"names": ", ".join(sorted(money)[:4])}, "T1657"))
    else:
        words = [m.group(0) for m in (scams.PRESSURE.search(text), scams.PRIZE.search(text)) if m]
        proven = checks.get("dmarc") == "pass"
        if words and (unknown_sender or (free and not proven)):
            found.append(Finding("medium", "email", "email.pressure", {"names": ", ".join(words)[:150]}, "T1566"))
        elif words:
            found.append(Finding("info", "email", "email.pressure", {"names": ", ".join(words)[:150]}))
    if free:
        found.append(Finding("info" if checks.get("dmarc") == "pass" else "low", "email", "email.free_page",
                             {"links": ", ".join(free[:5])}, "T1566.002"))
    return found


def message_text(message):
    """Text of the message as written, for addresses where capital letters matter."""
    class Ignored:
        partial = False
    return " ".join(_body_text(p, Ignored)[:MAX_TEXT] for p in _parts(message)
                    if not _is_attachment(p) and p.get_content_maintype() == "text")


def check_email(sample):
    if identify(sample.data)[0] not in ("email", "msg"):
        return None
    # A mailbox file holds many messages and only the first one is read.
    if sample.data.startswith(b"From ") and re.search(rb"\r?\n\r?\nFrom \S+.{0,60}\d{4}", sample.data):
        sample.partial = True
    message, partial = read_message(sample.data)
    sample.partial = sample.partial or partial
    checks = server_checks(message)
    findings = _check_sender(message, checks)
    sender = main_domain(_address(message, "From")[1].rpartition("@")[2])

    links, form, risky, pages, names, words = [], False, [], [], [], []
    for part in _parts(message):
        if _is_attachment(part):
            name = _decode(part.get_filename() or "")
            if name:
                names.append(name)
            ext = name.lower().rstrip(". ").rpartition(".")[2]
            if ext in RISKY_ATTACHMENTS:
                risky.append(name)
            elif ext in ("html", "htm", "xhtml", "shtml", "svg") or part.get_content_type() == "text/html":
                text = _body_text(part, sample)
                page = read_page(text)
                # A page that builds a file by itself gets past the filters of the email server.
                smuggles = re.search(r"\batob\s*\(|fromCharCode", text) and re.search(
                    r"new\s+Blob|msSaveOrOpenBlob|createObjectURL", text)
                pages.append((name or "html", page.password or page.form or bool(smuggles)))
        elif part.get_content_type() == "text/html":
            page = read_page(_body_text(part, sample))
            links += page.links
            words.append(" ".join(page.words))
            form = form or page.password
        elif part.get_content_maintype() == "text":
            text = _body_text(part, sample)
            links += [(link, "") for link in re.findall(r"https?://[^\s<>\"']+", text)]
            words.append(text)

    if len(links) > MAX_LINKS:
        sample.partial = True
    findings += _check_links(links, sender, checks.get("dmarc") == "pass")
    findings += _check_words(message, " ".join(words), links, findings, checks)
    if form:
        findings.append(Finding("high", "email", "email.password_form", mitre="T1566"))
    if risky:
        findings.append(Finding("high", "email", "email.risky_attachment", {"names": ", ".join(risky[:5])}, "T1566.001"))
    for name, dangerous in pages:
        key = "email.dangerous_page" if dangerous else "email.page"
        findings.append(Finding("high" if dangerous else "low", "email", key, {"name": name}, "T1566.001"))
    if names:
        findings.append(Finding("info", "email", "email.attachments", {"names": ", ".join(names[:10])}))
    return findings
