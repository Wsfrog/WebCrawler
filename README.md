# Web Crawler

Crawler em Python que mapeia um site e levanta sinais de exposição: headers de segurança ausentes, vazamento de versão, cookies fracos, comentários HTML, formulários, e-mails e domínios externos.

## Setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Abre o `crawler.py`, muda a variável `ALVO` no topo e roda:

```bash
python crawler.py
```

O resultado sai no terminal e em `relatorio.json`.

## O que faz hoje

- Crawl só no mesmo domínio, respeitando `robots.txt` e delay entre requests
- Checa 6 security headers (HSTS, CSP, XFO etc.)
- Detecta headers que vazam tecnologia/versão (`Server`, `X-Powered-By`)
- Analisa flags dos cookies (Secure, HttpOnly, SameSite)
- Extrai comentários HTML, formulários (e se têm campo de senha) e e-mails
- Lista domínios externos linkados

## Aviso

Use só em sites que você tem permissão pra testar.