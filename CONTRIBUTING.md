# Contributing

*Português mais abaixo.*

1. Clone the repository, create an environment with `python3 -m venv .venv`, activate it, install with `pip install -e . pytest` and run `python -m pytest`.
2. Code, comments and rule names are in English. Every visible text exists in English and European Portuguese (`hexhound/i18n.py` and the `_en`/`_pt` fields of the rules). If you only speak one, say so and we help with the other.
3. A new detection needs two tests: a harmless sample that must be caught and a normal file that must not.
4. Signs that are common in honest programs are at most `low`. High risk comes from suspicious combinations.
5. HexHound never runs a sample and never extracts it to disk.
6. **Never add malware to the repository, issues or pull requests.** Share only the SHA-256.

Contributions are published under the project license, GPL-3.0-or-later.

# Contribuir

1. Clona o repositório, cria um ambiente com `python3 -m venv .venv`, ativa-o, instala com `pip install -e . pytest` e corre `python -m pytest`.
2. O código, os comentários e os nomes das regras são em inglês. Todo o texto visível existe em inglês e em português de Portugal (`hexhound/i18n.py` e os campos `_en`/`_pt` das regras). Se só falas uma das línguas, diz e nós ajudamos com a outra.
3. Uma deteção nova precisa de dois testes: uma amostra inofensiva que tem de ser apanhada e um ficheiro normal que não pode dar alarme.
4. Sinais comuns em programas legítimos não passam de `low`. O risco alto vem de combinações suspeitas.
5. O HexHound nunca executa uma amostra nem a extrai para o disco.
6. **Nunca juntes malware ao repositório, às issues ou aos pull requests.** Partilha só o SHA-256.

As contribuições são publicadas com a licença do projeto, GPL-3.0-or-later.
