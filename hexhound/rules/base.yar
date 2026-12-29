/* HexHound base rules.
   Metadata used in the report: severity (info, low, medium, high, critical), mitre,
   and title, description and advice, each with a language suffix (_en, _pt). */

rule EICAR_Test
{
    meta:
        severity = "critical"
        title_en = "EICAR test file"
        title_pt = "Ficheiro de teste EICAR"
        description_en = "Harmless file made to test antivirus software."
        description_pt = "Ficheiro inofensivo, criado para testar antivírus."
        advice_en = "It is only a test. If it was not you, ask who put it here."
        advice_pt = "É só um teste. Se não foste tu, pergunta quem o colocou aqui."
    strings:
        $a = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
        $b = "$H+H*"
    condition:
        filesize < 1KB and all of them
}

rule Hidden_PowerShell
{
    meta:
        severity = "high"
        mitre = "T1059.001"
        title_en = "Hidden or encoded PowerShell"
        title_pt = "PowerShell escondido ou codificado"
        description_en = "Hidden window or Base64 command."
        description_pt = "Janela oculta ou comando em Base64."
        advice_en = "Do not run it."
        advice_pt = "Não executes."
    strings:
        $ps = /powershell(\.exe)?["' ]/ nocase ascii wide
        $encoded = /\s-e(nc|ncodedcommand)?\s+["']?[A-Za-z0-9+\/]{40}/ nocase ascii wide
        $hidden = /\s-w(in|indowstyle)?\s+(hidden|1)\b/ nocase ascii wide
    condition:
        $ps and ($encoded or $hidden)
}

rule PowerShell_Download_Execute
{
    meta:
        severity = "high"
        mitre = "T1105"
        title_en = "Downloads and runs code in memory"
        title_pt = "Descarrega e executa código em memória"
        description_en = "Combines an Internet download with immediate execution."
        description_pt = "Combina transferência da Internet com execução imediata."
        advice_en = "Do not run it."
        advice_pt = "Não executes."
    strings:
        $d1 = "DownloadString" nocase ascii wide
        $d2 = "DownloadData" nocase ascii wide
        $d3 = "Invoke-WebRequest" nocase ascii wide
        $x1 = "Invoke-Expression" nocase ascii wide
        $x2 = /\bIEX\b/ nocase ascii wide
    condition:
        filesize < 5MB and any of ($d*) and any of ($x*)
}

rule Windows_Script_Executes
{
    meta:
        severity = "medium"
        mitre = "T1059"
        title_en = "Script that runs Windows commands"
        title_pt = "Script que lança comandos no Windows"
        description_en = "JavaScript or VBScript with access to the command line."
        description_pt = "JavaScript ou VBScript com acesso à linha de comandos."
        advice_en = "A normal document or page does not need this."
        advice_pt = "Um documento ou página normal não precisa disto."
    strings:
        $w = "WScript.Shell" nocase ascii wide
        $r = /\.(Run|Exec)\s*\(?\s*["'a-z]/ nocase ascii wide
        $c = "CreateObject" nocase ascii wide
        $x = "ActiveXObject" nocase ascii wide
    condition:
        filesize < 2MB and uint16(0) != 0x5A4D and $w and $r and ($c or $x)
}

rule Ransom_Note
{
    meta:
        severity = "high"
        mitre = "T1486"
        title_en = "Typical ransom note text"
        title_pt = "Texto típico de nota de resgate"
        description_en = "Combines encrypted files with a payment demand."
        description_pt = "Combina ficheiros cifrados com pedido de pagamento."
        advice_en = "Disconnect the device from the network, do not pay and get expert help."
        advice_pt = "Desliga o equipamento da rede, não pagues e pede ajuda especializada."
    strings:
        $c1 = "files have been encrypted" nocase ascii wide
        $c2 = "files are encrypted" nocase ascii wide
        $c3 = "ficheiros foram encriptados" nocase ascii wide
        $c4 = "arquivos foram criptografados" nocase ascii wide
        $p1 = "bitcoin" nocase ascii wide
        $p2 = "monero" nocase ascii wide
        $p3 = ".onion" nocase ascii wide
    condition:
        any of ($c*) and any of ($p*)
}

rule Deletes_Backups
{
    meta:
        severity = "high"
        mitre = "T1490"
        title_en = "Deletes Windows backups"
        title_pt = "Apaga cópias de segurança do Windows"
        description_en = "Common command in ransomware."
        description_pt = "Comando comum em ransomware."
        advice_en = "Do not run it. Check that you have offline backups."
        advice_pt = "Não executes. Confirma que tens cópias offline."
    strings:
        $a = /vssadmin(\.exe)?\s+delete\s+shadows/ nocase ascii wide
        $b = /wmic(\.exe)?\s+shadowcopy\s+delete/ nocase ascii wide
        $c = /wbadmin(\.exe)?\s+delete\s+catalog/ nocase ascii wide
    condition:
        any of them
}

rule Steals_Browser_Passwords
{
    meta:
        severity = "high"
        mitre = "T1555.003"
        title_en = "Looks for passwords saved in the browser"
        title_pt = "Procura palavras-passe guardadas no navegador"
        description_en = "Knows where browsers keep passwords and how to decrypt them."
        description_pt = "Sabe onde os navegadores guardam as palavras-passe e como as decifrar."
        advice_en = "Do not run it. If you did, change your passwords on another device."
        advice_pt = "Não executes. Se já executaste, muda as palavras-passe noutro dispositivo."
    strings:
        $folder = /(Chrome|Edge|Brave-Browser|Opera Stable)[\\\/]{1,2}User Data/ nocase ascii wide
        $store = "Login Data" ascii wide
        $key1 = "encrypted_key" ascii wide
        $key2 = "CryptUnprotectData" ascii wide
    condition:
        filesize < 50MB and $folder and $store and any of ($key*)
}

rule Sends_Data_To_Chat_Service
{
    meta:
        severity = "medium"
        mitre = "T1567"
        title_en = "Sends data to a Telegram bot or Discord channel"
        title_pt = "Envia dados para um bot do Telegram ou canal do Discord"
        description_en = "Often used to receive stolen data, and also by honest bots."
        description_pt = "Muito usado para receber dados roubados e também por bots legítimos."
        advice_en = "Be suspicious if the program has nothing to do with these services."
        advice_pt = "Desconfia se o programa não tem nada a ver com estes serviços."
    strings:
        $telegram = /api\.telegram\.org\/bot/ ascii wide
        $discord = /discord(app)?\.com\/api\/webhooks\/[0-9]{15}/ ascii wide
    condition:
        any of them
}

rule Disables_Defender
{
    meta:
        severity = "high"
        mitre = "T1562.001"
        title_en = "Turns off or gets around the Windows antivirus"
        title_pt = "Desliga ou contorna o antivírus do Windows"
        description_en = "Changes the Microsoft Defender settings."
        description_pt = "Altera as definições do Microsoft Defender."
        advice_en = "Do not run it."
        advice_pt = "Não executes."
    strings:
        $set = /Set-MpPreference[^\r\n]{0,200}-Disable\w+/ nocase ascii wide
        $add = /Add-MpPreference[^\r\n]{0,200}-Exclusion\w+/ nocase ascii wide
    condition:
        any of them
}

rule Starts_With_Windows
{
    meta:
        severity = "low"
        mitre = "T1547.001"
        title_en = "Can start by itself with Windows"
        title_pt = "Pode arrancar sozinho com o Windows"
        description_en = "Common in honest programs, and also in malware."
        description_pt = "Comum em programas legítimos e também em malware."
    strings:
        $run = /Software[\\\/]{1,2}Microsoft[\\\/]{1,2}Windows[\\\/]{1,2}CurrentVersion[\\\/]{1,2}Run(Once)?\b/ nocase ascii wide
    condition:
        $run
}

rule Linux_Script_Download_Execute
{
    meta:
        severity = "medium"
        mitre = "T1059.004"
        title_en = "Script that downloads and runs code"
        title_pt = "Script que descarrega e executa código"
        description_en = "Common in installers, and also in malware for Linux."
        description_pt = "Comum em instaladores e também em malware para Linux."
        advice_en = "Read what it downloads before running it."
        advice_pt = "Vê o que descarrega antes de o executares."
    strings:
        $pipe = /\n[^#\n]{0,300}\b(curl|wget)\b[^\n|;]{0,300}\|\s*(sudo\s+)?(ba|da|z)?sh\b/
    condition:
        filesize < 1MB and uint16(0) == 0x2123 and $pipe
}

rule Linux_Reverse_Shell
{
    meta:
        severity = "high"
        mitre = "T1059.004"
        title_en = "Gives control of the computer to someone else"
        title_pt = "Entrega o controlo do computador a outra pessoa"
        description_en = "Opens a command line for whoever is on the other side."
        description_pt = "Abre uma linha de comandos para quem está do outro lado."
        advice_en = "Do not run it."
        advice_pt = "Não executes."
    strings:
        $bash = /sh\s+-i\s*[0-9]?[>&]{1,2}\s*\/dev\/(tcp|udp)\//
        $nc = /\b(nc|ncat|netcat)\b[^\n]{0,100}\s-e\s+\/bin\/(ba|da|z)?sh\b/
    condition:
        filesize < 1MB and any of them
}
