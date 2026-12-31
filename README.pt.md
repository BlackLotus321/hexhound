# HexHound

*[English](https://github.com/BlackLotus321/hexhound/blob/main/README.md)*

Analisador de ficheiros suspeitos para a linha de comandos. Lê o ficheiro, **nunca o executa**, e explica em português ou inglês o que encontrou.

![O HexHound no terminal](https://raw.githubusercontent.com/BlackLotus321/hexhound/main/docs/screenshot.pt.png)

## Instalar

Precisa de Python 3.10 ou mais recente. A forma mais simples é o [pipx](https://pipx.pypa.io), que mantém o HexHound separado dos teus outros programas:

```bash
pipx install hexhound
```

Para teres o pipx: `sudo pacman -S python-pipx` em Arch, `sudo apt install pipx` em Debian e Ubuntu, `brew install pipx` em macOS, `python -m pip install --user pipx` em Windows. Se depois o comando `hexhound` não for encontrado, corre `pipx ensurepath` e abre um terminal novo.

Atualiza com `pipx upgrade hexhound` e remove com `pipx uninstall hexhound`. Para mexer no código, vê [CONTRIBUTING.md](https://github.com/BlackLotus321/hexhound/blob/main/CONTRIBUTING.md).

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

## Vigiar uma pasta

`hexhound --watch ~/Downloads` analisa cada ficheiro que chega, até carregares em Ctrl+C. Os que já lá estavam ficam como estão. Em Linux recebes também uma notificação quando um ficheiro merece atenção. Avisa, mas não bloqueia nem apaga nada: espera pelo resultado antes de abrires o ficheiro.

Para o fazer em segundo plano desde o início de sessão, em Linux com systemd:

```bash
hexhound --watch ~/Downloads --background on
journalctl --user -u hexhound-watch    # o que encontrou
hexhound --background off
```

Não precisa de root.

## Ficheiros grandes

Os ficheiros com mais de 300 MB, e os emails com mais de 100 MB, não são analisados, mas o resumo dá o SHA-256. Para comparar uma transferência de qualquer tamanho com o valor do site oficial:

```bash
hexhound linux.iso --sha256 519c8483...
```

## Botão direito no Dolphin

No KDE, `hexhound --dolphin on` junta "Analisar com o HexHound" ao menu dos ficheiros e pastas, e mostra o relatório no navegador. `--dolphin off` retira-o. Noutros sistemas, `hexhound ficheiro --open` faz o mesmo a partir do terminal. A página fica na pasta de cache, só para o teu utilizador, e a seguinte substitui-a.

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
| pe | Programas Windows: empacotamento, injeção de código, registo de teclas, o que os programas .NET podem fazer, controladores (drivers), assinaturas de teste e copiadas, programas escondidos lá dentro, comandos à distância, serviços, fugir à análise |
| lnk | O comando que um atalho Windows executa mesmo |
| apk | Apps Android: combinações suspeitas de permissões, código escondido, assinatura |
| jar | Programas Java: executar comandos, código cifrado, controlo remoto |
| email | Emails guardados (`.eml`, e `.msg` do Outlook): remetente falso, resultados de SPF/DKIM/DMARC, links enganadores, palavras típicas de burlas e cada anexo |
| zip | ZIP, RAR e 7z, também dentro de programas Windows que se extraem sozinhos: programas, extensões duplas, palavra-passe, bombas e cada ficheiro lá dentro |
| pacote | Pacotes Linux (`.deb`, Arch), `.tar`, `.gz`, `.bz2`, `.xz` e `.zst`: scripts de instalação perigosos, nomes que fogem da pasta e cada ficheiro lá dentro |
| segredos | Palavras-passe, chaves privadas, chaves de acesso e códigos de recuperação à vista |
| reputacao | Hash no MalwareBazaar, só com `--online` |

Para usar a reputação, cria uma chave gratuita em https://auth.abuse.ch e corre `hexhound --key on`, que a pede, experimenta e guarda só para o teu utilizador. `hexhound --key off` esquece-a. A variável `ABUSECH_AUTH_KEY` também funciona. Só o hash SHA-256 é enviado. Confirma os termos da abuse.ch antes de uso comercial.

Sem chave, o relatório HTML tem um link para a página de cada ficheiro no VirusTotal, e o terminal mostra-o nos riscos médio e alto. O HexHound nunca o abre sozinho, e o endereço só leva o SHA-256. Se o VirusTotal não conhecer o ficheiro, isso não quer dizer que seja seguro. Não envies ficheiros privados para lá. Os ficheiros com palavras-passe ou chaves não têm link.

## Emails

Guarda a mensagem como ficheiro `.eml`: no Thunderbird, Ficheiro > Guardar como; no Gmail, o menu da mensagem > Transferir mensagem. Não abras os links nem os anexos. O HexHound não abre nada online e procura só sinais e palavras típicas de burlas, por isso uma bem escrita pode dar risco baixo.

## Arquivos e pacotes

Cada ficheiro lá dentro é analisado em memória, nunca extraído para o disco, até 3 níveis, 10 000 ficheiros e 1 GB (200 MB em RAR e 7z). Se algo ficar de fora, o relatório diz que a análise está incompleta. Só o hash do próprio arquivo é consultado online.

O RAR é um formato fechado, por isso ler o que está lá dentro precisa do `bsdtar`, um programa livre, ou do 7-Zip. O macOS e o Arch Linux já o têm, e as versões recentes do Windows incluem-no com o nome `tar`. Em Debian e Ubuntu, instala `libarchive-tools`; em Fedora, `bsdtar`. Em Windows, se os RAR aparecerem como análise incompleta, instala o [7-Zip](https://www.7-zip.org). Também é usado em alguns 7z: esses são copiados para um ficheiro temporário, ainda comprimidos, que é logo apagado. Sem ele, o HexHound verifica só os nomes e avisa. Alguns RAR antigos e arquivos divididos em partes não podem ser lidos.

## Palavras-passe e chaves à vista

Estes ficheiros não são malware, por isso mantêm o risco, mas qualquer malware os procuraria. O HexHound marca-os como `exposto` e diz que tipo de segredo há, **nunca o segredo em si**. Reconhece exportações de palavras-passe (CSV e JSON), chaves privadas sem palavra-passe, chaves de serviços como o GitHub ou a AWS, configurações `.env` e de VPN, e códigos de recuperação. Não encontra todos os segredos. Os nomes dos ficheiros aparecem nos relatórios, por isso pensa antes de os partilhares.

## Ficheiros de confiança

Se um ficheiro legítimo dá sempre alarme, podes confiar nele: `confiar 3` na consola, com o número do histórico, ou `hexhound ficheiro.zip --trust`. A partir daí aparece como CONFIANÇA, vai para o fim do resumo e não altera o código de saída. Continua a ser analisado, e `ver` diz o risco encontrado.

A confiança vale para aquele ficheiro exato, pelo SHA-256: qualquer alteração acaba com ela, e não conta dentro de outros ficheiros. `confiados` mostra a lista e `desconfiar 1` retira um. A lista fica no teu computador. Confia só em ficheiros de que conheces a origem.

## Risco

Cada achado soma pontos: baixa 1, média 3, alta 5, crítica 10. A partir de 3 o risco é médio, a partir de 8 é alto. Num arquivo, decide o ficheiro mais arriscado.

## Acrescentar regras

Põe um ficheiro `.yar` em `~/.config/hexhound/rules/` (em Windows, `%APPDATA%\hexhound\rules`). Fica lá quando atualizas. Em `meta`, usa `severity`, `mitre` e `title`, `description` e `advice`. Junta `_en` ou `_pt` a estes três para os traduzir.

## Testes

```bash
pip install pytest
python -m pytest
```

## Resultados medidos

Medidos em dezembro de 2026, contando risco médio e alto como alarme:

| Conjunto | Resultado |
|---|---|
| 3000 emails de burlas, não usados ao escrever as regras | 76% apanhados |
| 4150 emails legítimos, de 2002 | 0,7% de falsos alarmes |
| 3455 programas e bibliotecas Windows legítimos | 1,4% de falsos alarmes, 2 deles altos |
| 40 apps Android de código aberto | 7 médios, nenhum alto: leem SMS ou controlam o ecrã |
| 14 amostras recentes do MalwareBazaar: 9 programas Windows e 5 apps Android | 10 apanhadas |
| 65 programas dos exercícios do *Practical Malware Analysis* | 30 apanhados |

Os emails de burlas vêm da coleção [phishing_pot](https://github.com/rf-peixoto/phishing_pot), que também tem publicidade enganosa, e os legítimos do SpamAssassin. Os exercícios são amostras antigas, feitas para ensinar. As amostras recentes foram testadas com a versão 1.0.0; duas das quatro que escaparam eram programas .NET, que a 1.0.1 observa com mais atenção. **Catorze amostras são poucas para dar uma taxa de deteção**, por isso não contes com o HexHound para apanhar tudo.

## Limites

- Um risco baixo **não garante** que o ficheiro seja seguro. Não substitui um antivírus.
- Não vê o que está dentro de ficheiros com palavra-passe, nem verifica quem emitiu uma assinatura digital, só se ela pertence ao programa.
- Nos `.apk` e `.jar` lê permissões, nomes e chamadas, mas não segue a lógica do código. Malware ofuscado pode passar.
- Usa amostras reais só numa máquina virtual isolada. Para experimentar, usa o ficheiro EICAR, que é inofensivo.
- O antivírus pode reagir às regras YARA ou ao EICAR. É esperado.

## Contribuir

Ideias, regras e traduções são bem-vindas: vê [CONTRIBUTING.md](https://github.com/BlackLotus321/hexhound/blob/main/CONTRIBUTING.md). Para problemas de segurança, vê [SECURITY.md](https://github.com/BlackLotus321/hexhound/blob/main/SECURITY.md). Nunca envies malware, só o SHA-256.

## Licença

Software livre com a licença [GNU GPL 3.0 ou posterior](https://github.com/BlackLotus321/hexhound/blob/main/LICENSE). Podes usar, estudar, alterar e partilhar, também comercialmente. Se o distribuíres, alterado ou não, tens de manter a mesma licença e disponibilizar o código. Não tem garantia.
