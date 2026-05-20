# 🔍 dependency-vuln-scanner

> **CLI Python que cruza seu `requirements.txt` com a base [OSV.dev](https://osv.dev) e lista as vulnerabilidades conhecidas.** Sem servidor, sem cadastro, sem API key — só HTTP e pandas.

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Tests](https://github.com/filipemorasca/dependency-vuln-scanner/actions/workflows/tests.yml/badge.svg)](https://github.com/filipemorasca/dependency-vuln-scanner/actions/workflows/tests.yml)

---

## 🎯 Problema

Toda semana surgem novos CVEs em pacotes do PyPI. Você precisa saber **rápido** se algum bate com o que está no seu `requirements.txt`. Ferramentas existentes (`pip-audit`, `safety`) resolvem — mas têm limites:

- `pip-audit` precisa instalar as deps na máquina antes de scanear
- `safety` (versão gratuita) tem base de dados defasada
- Ambos pesam para integrar em pre-commit hook simples

Este projeto é uma alternativa **offline-friendly e dependency-free**: lê o texto do `requirements.txt`, faz request HTTP para a API pública da [OSV.dev](https://osv.dev/) (mantida pelo Google) e devolve a lista de vulnerabilidades.

## 💡 Como funciona

```
┌──────────────────┐    ┌──────────────────┐    ┌──────────────────┐
│ requirements.txt │ ─▶ │ Parser (regex)   │ ─▶ │ OSV.dev REST API │
└──────────────────┘    └──────────────────┘    └──────────────────┘
                                                          │
                                                          ▼
                                                ┌──────────────────┐
                                                │ Tabela / JSON    │
                                                └──────────────────┘
```

- **Parser**: lê `requirements.txt`, suporta `==`, `>=`, `~=`, `>`. Ignora comentários, links `-r`/`-e`/`-c`.
- **Cliente OSV**: faz `POST https://api.osv.dev/v1/query` com cada `{package, version, ecosystem: "PyPI"}`. Sem auth.
- **Renderizador**: tabela colorida no terminal (default) ou JSON para integração com CI.

---

## 🚀 Quick start

### Instalação

```bash
git clone https://github.com/filipemorasca/dependency-vuln-scanner.git
cd dependency-vuln-scanner
pip install -e .
```

### Uso

```bash
# Scan básico
vulnscan examples/requirements-vulnerable.txt

# Output em JSON (para CI)
vulnscan examples/requirements-vulnerable.txt --json > report.json

# Falhar o build se houver QUALQUER vulnerabilidade
vulnscan requirements.txt --fail-on any

# Falhar só em HIGH/CRITICAL
vulnscan requirements.txt --fail-on high
```

### Exemplo de output

```
🔍 dependency-vuln-scanner
   Lendo: examples/requirements-vulnerable.txt
   12 pacotes analisados

❌ 3 vulnerabilidades encontradas:

┌──────────┬──────────┬─────────────────┬──────────┬─────────────────────────┐
│ Pacote   │ Versão   │ Vulnerabilidade │ Severity │ Fix em                  │
├──────────┼──────────┼─────────────────┼──────────┼─────────────────────────┤
│ flask    │ 2.2.2    │ GHSA-m2qf-hxjv  │ HIGH     │ 2.2.5                   │
│ requests │ 2.28.0   │ CVE-2023-32681  │ MEDIUM   │ 2.31.0                  │
│ django   │ 4.0.0    │ CVE-2024-24680  │ HIGH     │ 4.2.10                  │
└──────────┴──────────┴─────────────────┴──────────┴─────────────────────────┘

Recomendação: rode `pip install --upgrade ...` com as versões da coluna "Fix em".
```

---

## 🛠 Integração em CI (GitHub Actions)

```yaml
- name: Scan dependencies
  run: |
    pip install dependency-vuln-scanner
    vulnscan requirements.txt --fail-on high
```

## 🪝 Integração em pre-commit

```yaml
# .pre-commit-config.yaml
- repo: local
  hooks:
    - id: vulnscan
      name: Scan dependencies for known vulnerabilities
      entry: vulnscan requirements.txt --fail-on high
      language: system
      files: requirements.*\.txt$
      pass_filenames: false
```

---

## 📂 Estrutura

```
dependency-vuln-scanner/
├── src/vuln_scanner/
│   ├── __init__.py
│   ├── cli.py          # Entry point (argparse + orquestração)
│   ├── parser.py       # Parser de requirements.txt
│   └── osv_client.py   # Cliente HTTP para OSV.dev
├── tests/
│   ├── test_parser.py
│   └── test_osv_client.py
├── examples/
│   ├── requirements-vulnerable.txt
│   └── requirements-clean.txt
├── pyproject.toml
└── README.md
```

---

## 🧪 Rodando testes

```bash
pip install -e ".[dev]"
pytest -v
```

---

## ⚠️ Limites conhecidos

- **Suporta apenas PyPI**. OSV.dev cobre npm, Maven, Go, etc., mas este CLI está focado em Python.
- **Não resolve transitivas**. Lê apenas o que está no `requirements.txt`. Para resolução completa, use `pip-audit` ou rode em cima de um `requirements-frozen.txt` gerado por `pip freeze`.
- **Não detecta CVEs sem fix publicado**. OSV.dev pode listar vulnerabilidades sem versão de fix — o CLI mostra mas não para o build se for o único caso.

## 🤔 Por que não usar `pip-audit` direto?

Use! Ele é excelente. Este projeto é **didático** — mostra como ferramentas desse tipo são construídas por dentro. Vale ter no portfólio porque demonstra:

1. Consumo de API REST pública (OSV.dev)
2. Parsing de formatos textuais (requirements.txt)
3. CLI bem comportado com `argparse`
4. Empacotamento moderno (`pyproject.toml`)
5. Testes (`pytest`)

Em um time real, eu integraria `pip-audit` no pipeline — não reescreveria.

---

## 🏷️ Topics sugeridos (configurar no GitHub)

`security` · `appsec` · `python` · `cli` · `cve` · `vulnerability-scanner` · `osv` · `supply-chain-security` · `devsecops`

## 📜 Licença

MIT — veja [LICENSE](LICENSE).
