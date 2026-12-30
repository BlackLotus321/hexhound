# SPDX-License-Identifier: GPL-3.0-or-later
"""Words typical of scams, in several languages, and services where anyone gets a free address.

Honest emails use these words too. They only raise the risk together with other signs, never by themselves.
Lower case and without accents. To add a language, add its phrases to each group.
"""
import re

PRESSURE = re.compile(r"""\b(?:
  (?:account|mailbox|subscription|membership|profile|card|wallet|storage|cloud)\b.{0,40}\b(?:suspend|locked|blocked|limited|
    restricted|deactivat|terminat|expired|on\ hold|will\ be\ (?:closed|deleted))
  | unusual\ (?:sign.?in|activity|login) | suspicious\ (?:sign.?in|activity|login) | payment\ (?:failed|declined|was\ (?:declined|un))
  | (?:verify|confirm|update|validate)\ your\ (?:account|identity|information|details|payment|billing|address|wallet|email)
  | (?:immediate|urgent)\ action | action\ required | final\ (?:notice|warning|reminder) | last\ (?:warning|chance)
  | within\ (?:the\ next\ )?(?:12|24|48|72)\ hours | (?:storage|mailbox)\ (?:is\ )?(?:almost\ )?full
  | conta\b.{0,40}\b(?:suspens|bloquead|limitad|cancelad|encerrad|expir) | (?:confirm|atualiz|valid|verifi)\w*\ (?:os\ |a\ )?(?:seus?|sua|teus?|tua)\ (?:dados|conta|identidade|pagamento)
  | pagamento\ (?:recusado|pendente|falhado|nao\ (?:foi\ )?processado) | acao\ (?:necessaria|imediata) | ultim[ao]\ (?:aviso|chance|notificacao|oportunidade)
  | (?:em|proximas|prazo\ de)\ (?:24|48|72)\ horas | regulariz\w+ | (?:encomenda|objeto|pacote)\b.{0,30}\b(?:retid|bloquead|taxad|aguarda|suspens)
  | (?:taxa|taxas)\ (?:alfandegaria|aduaneira|de\ importacao)\w* | cuenta\b.{0,40}\b(?:suspendid|bloquead|limitad) | (?:verifique|confirme|actualice)\ su\ \w+
  | accion\ requerida | compte\b.{0,40}\b(?:suspendu|bloque|limite|desactive) | (?:verifiez|confirmez|mettez\ a\ jour)\ (?:votre|vos)\ \w+
  | action\ requise | derni(?:er|ere)\ (?:avis|rappel|chance) | sous\ (?:24|48|72)\ ?h | konto\b.{0,40}\b(?:gesperrt|eingeschrankt|gekundigt|abgelaufen)
  | (?:bestatigen|aktualisieren|uberprufen)\ sie\ (?:ihre?n?|bitte)\ \w+ | letzte\ (?:mahnung|warnung|erinnerung) | handeln\ erforderlich
  | (?:innerhalb\ von\ )?(?:24|48|72)\ stunden | zahlung\ (?:fehlgeschlagen|abgelehnt) | actie\ vereist | (?:laatste|dringende)\ (?:waarschuwing|herinnering|melding)
  | rekening\b.{0,40}\b(?:geblokkeerd|beperkt) | (?:bevestig|controleer)\ (?:uw|je)\ \w+
)""", re.X)

PRIZE = re.compile(r"""\b(?:
  you(?:\ have|'ve|\ were|\ are)?\ (?:been\ )?(?:won|selected|chosen)\b | (?:claim|collect|redeem)\ (?:your|you|the)\ (?:\w+\ ){0,3}(?:reward|prize|bonus|gift|spins|tokens|airdrop)
  | (?:lucky|consumer|our)\ winner | free\ spins | no\ deposit | casino | airdrop | jackpot
  | (?:voce|tu)\ (?:foi\ (?:selecionad|sorteado)|ganh)\w* | resgat\w+\ (?:o\ |os\ |a\ )?(?:seus?|sua)\ \w+ | has\ (?:ganado|sido\ seleccionad)\w*
  | vous\ avez\ (?:gagne|ete\ (?:selectionne|choisi)) | (?:sie\ (?:haben|sind).{0,40}\b(?:gewonnen|gewinner|ausgewahlt)) | freispiele | (?:je|u)\ (?:hebt|bent).{0,40}\b(?:gewonnen|geselecteerd|uitgekozen)
)""", re.X)

MONEY = re.compile(r"""\b(?:
  next\ of\ kin | inheritance | beneficiary | (?:late|deceased)\ (?:husband|client|father|customer) | atm\ (?:visa\ )?card | compensation\ (?:fund|payment)
  | (?:million|mil)\ (?:us\ |united\ states\ )?(?:dollars|usd|euros?|pounds) | (?:usd|us|eur|gbp|[$\u20ac\u00a3])\ ?[\d.,]+\ ?(?:million|m\b) | charity\ (?:project|donation)
  | (?:donate|donation)\ (?:of|the\ sum) | (?:business|mutual|lucrative)\ (?:proposal|benefit) | noble\ proposal | strictly\ confidential | fund\ transfer | western\ union
  | widow | cancer | barrister | (?:god|allah)\ bless | my\ private\ (?:email|e-mail) | heranca | herencia | heritage | erbschaft | milhoes\ de\ (?:dolares|euros) | millones\ de\ (?:dolares|euros)
)""", re.X)

BLACKMAIL = re.compile(r"""\b(?:
  recorded\ (?:you|a\ video|video) | (?:your|the)\ (?:web)?cam(?:era)?\b | masturbat\w* | (?:porn|adult)\ (?:site|website|video)\w* | (?:i\ have\ |i\ )(?:hacked|infected|full\ access)
  | (?:your|all)\ contacts | trojan | spyware | malware\ on\ your | gravei | hackeei | webcam | camara\ web | sites\ para\ adultos | te\ he\ grabado | piratiert | gehackt
)""", re.X)
BITCOIN = re.compile(r"(?<![0-9a-zA-Z])(?:bc1[a-z0-9]{25,60}|[13][1-9A-HJ-NP-Za-km-z]{25,34})(?![0-9a-zA-Z])")

# Anyone can send email or publish a page from these, in minutes and without paying.
FREE_SENDERS = ("onmicrosoft.com", "firebaseapp.com", "web.app", "myshopify.com", "zendesk.com", "freshdesk.com")
FREE_PAGES = (
    "onmicrosoft.com", "firebaseapp.com", "web.app", "run.app", "cloudfunctions.net", "appspot.com", "storage.googleapis.com",
    "pages.dev", "workers.dev", "r2.dev", "github.io", "gitlab.io", "netlify.app", "vercel.app", "herokuapp.com", "onrender.com",
    "glitch.me", "repl.co", "weebly.com", "wixsite.com", "blogspot.com", "000webhostapp.com", "ipfs.io", "duckdns.org",
    "ngrok.io", "ngrok-free.app", "trycloudflare.com", "azurewebsites.net", "blob.core.windows.net", "web.core.windows.net",
    "cloudapp.azure.com", "s3.amazonaws.com", "translate.goog", "sites.google.com", "docs.google.com", "drive.google.com",
    "forms.gle", "forms.office.com", "bit.ly", "tinyurl.com", "is.gd", "t.co", "ow.ly", "cutt.ly", "rb.gy", "rebrand.ly",
    "shorturl.at", "t.ly", "s.id", "v.gd", "goo.gl", "tiny.cc", "lnkd.in", "qrco.de",
)


# Raw storage and test pages of the big clouds. Companies link to their own site, not straight to these.
CLOUD_PAGES = ("storage.googleapis.com", "web.core.windows.net", "blob.core.windows.net", "cloudfunctions.net", "run.app")


def is_cloud_page(host):
    host = host.lower().strip(".")
    return any(host == d or host.endswith("." + d) for d in CLOUD_PAGES)


def is_free_page(host):
    """Amazon addresses may have the region in the middle, as in s3.eu-west-1.amazonaws.com."""
    host = host.lower().strip(".")
    return any(host == d or host.endswith("." + d) for d in FREE_PAGES) or bool(
        re.search(r"(?:^|\.)s3[.-][\w.-]*amazonaws\.com$", host))


def is_free_sender(domain):
    return any(domain.endswith("." + d) for d in FREE_SENDERS)
