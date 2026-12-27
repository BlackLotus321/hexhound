# HexHound

*[English](README.md)*

Analisador de ficheiros suspeitos para a linha de comandos. Lê o ficheiro, **nunca o executa**, e explica em português ou inglês o que encontrou.

![O HexHound no terminal](docs/screenshot.pt.png)

## Instalar

Precisa de Python 3.10 ou mais recente.

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e .
```

## Usar

```bash
hexhound                             # consola interativa
hexhound fatura.docm                 # análise direta
hexhound ~/Downloads -r -v           # pasta, subpastas e detalhe
hexhound ~/Downloads --html r.html   # relatório para o navegador, fácil de imprimir ou enviar
hexhound mensagem.eml                # email guardado e os seus anexos
hexhound anexo.zip --json r.json     # relatório para outros programas
hexhound a.pdf -m tipo,yara,pdf      # só alguns módulos
hexhound a.pdf --lang en             # uma execução em inglês
```

Numa pasta, o HexHound só mostra por completo os ficheiros que merecem atenção e acaba com um resumo, do mais arriscado para o menos. O relatório HTML é um só ficheiro sem scripts, não carrega nada da Internet e não mostra as pastas do teu computador.

Na consola, escreve `ajuda`. `exportar relatorio.html` guarda a sessão. Em Linux e macOS, a tecla TAB completa comandos e caminhos.

Códigos de saída: `0` risco baixo, `1` médio, `2` alto, `3` erro ou análise incompleta.

## Idioma

Na consola, `idioma pt` ou `idioma en` muda o idioma e guarda a escolha. Da primeira vez, o HexHound segue o idioma do sistema. Os comandos funcionam sempre nas duas línguas.

Todos os textos estão em `hexhound/i18n.py`. As chaves e os ids do JSON não mudam com o idioma.

## Módulos

| Módulo | O que procura |
|---|---|
| tipo | Tipo real, extensão dupla, programas disfarçados |
| yara | Regras da pasta `hexhound/rules/` |
| office | Macros, conteúdo remoto, DDE e programas escondidos, em Office e LibreOffice (`.ods`, `.odt`, `.odp`) |
| pdf | JavaScript, ações automáticas, `/Launch`, anexos |
| pe | Programas Windows: empacotamento, injeção de código, registo de teclas, carregadores .NET escondidos |
| lnk | O comando que um atalho Windows executa mesmo |
| apk | Apps Android: combinações suspeitas de permissões, código escondido, assinatura |
| jar | Programas Java: executar comandos, código cifrado, controlo remoto |
| email | Emails guardados (`.eml`): remetente falso, resultados de SPF/DKIM/DMARC, links enganadores e cada anexo |
| zip | Programas, extensões duplas, palavra-passe, bombas e cada ficheiro lá dentro |
| reputacao | Hash no MalwareBazaar, só com `--online` |

Para usar a reputação, cria uma chave em https://auth.abuse.ch e define `ABUSECH_AUTH_KEY`. Só o hash SHA-256 é enviado. Confirma os termos da abuse.ch antes de uso comercial.

## Emails

Guarda a mensagem como ficheiro `.eml`: no Thunderbird, Ficheiro > Guardar como; no Gmail, o menu da mensagem > Transferir mensagem. Não abras os links nem os anexos. O HexHound não abre nada online e não avalia o texto da mensagem, por isso uma burla bem escrita pode dar risco baixo. Ainda não lê os ficheiros `.msg` do Outlook.

## Ficheiros ZIP

Cada ficheiro lá dentro é analisado em memória, nunca extraído para o disco, até 3 níveis, 2000 ficheiros e 200 MB. Se algo ficar de fora, o relatório diz que a análise está incompleta. Só o hash do próprio ZIP é consultado online.

## Risco

Cada achado soma pontos: baixa 1, média 3, alta 5, crítica 10. A partir de 3 o risco é médio, a partir de 8 é alto. Num ZIP, decide o ficheiro mais arriscado.

## Acrescentar regras

Põe um ficheiro `.yar` em `hexhound/rules/`. Em `meta`, usa `severity`, `mitre` e `title`, `description` e `advice`. Junta `_en` ou `_pt` a estes três para os traduzir.

## Testes

```bash
pip install pytest
python -m pytest
```

## Limites

- Um risco baixo **não garante** que o ficheiro seja seguro. Não substitui um antivírus.
- Não vê o que está dentro de RAR, 7z ou ficheiros com palavra-passe, nem valida assinaturas digitais.
- Nos `.apk` e `.jar` lê permissões, nomes e chamadas, mas não segue a lógica do código. Malware ofuscado pode passar.
- Usa amostras reais só numa máquina virtual isolada. Para experimentar, usa o ficheiro EICAR, que é inofensivo.
- O antivírus pode reagir às regras YARA ou ao EICAR. É esperado.

## Contribuir

Ideias, regras e traduções são bem-vindas: vê [CONTRIBUTING.md](CONTRIBUTING.md). Para problemas de segurança, vê [SECURITY.md](SECURITY.md). Nunca envies malware, só o SHA-256.

## Licença

Software livre com a licença [GNU GPL 3.0 ou posterior](LICENSE). Podes usar, estudar, alterar e partilhar, também comercialmente. Se o distribuíres, alterado ou não, tens de manter a mesma licença e disponibilizar o código. Não tem garantia.
