import json
import re
import time
from collections import deque
from datetime import datetime
from urllib.parse import urljoin, urlparse, urldefrag
from urllib.robotparser import RobotFileParser

import requests
from bs4 import BeautifulSoup, Comment

# ================= CONFIG =================
ALVO = "https://example.com"   # coloca o alvo aqui(MEU NOBRE APENAS COLOQUE SITES QUE VC TEM AUTORIZACAO 😎👍)
MAX_PAGINAS = 30               # limite de paginas pra visitar
DELAY = 1.0                    # segundos entre cada request
TIMEOUT = 10
ARQUIVO_SAIDA = "relatorio.json"
USER_AGENT = "Mozilla/5.0 (compatible; WebCrawler/0.1)"
# ==========================================

REGEX_EMAIL = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")

HEADERS_SEGURANCA = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

# headers que entregam tecnologia/versao do servidor
HEADERS_VAZAMENTO = ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"]


sessao = requests.Session()
sessao.headers["User-Agent"] = USER_AGENT

dominio = urlparse(ALVO).netloc
visitadas = set()
paginas = []
dominios_externos = set()
emails_achados = set()


def carregar_robots():
    rp = RobotFileParser()
    p = urlparse(ALVO)
    url = f"{p.scheme}://{p.netloc}/robots.txt"
    try:
        r = sessao.get(url, timeout=TIMEOUT)
        rp.parse(r.text.splitlines() if r.status_code == 200 else [])
    except requests.RequestException:
        rp.parse([])
    return rp


def analisar_pagina(url, resp):
    soup = BeautifulSoup(resp.text, "html.parser")

    # headers de seguranca que faltam
    faltando = [h for h in HEADERS_SEGURANCA if h not in resp.headers]

    # headers que vazam info
    vazando = {h: resp.headers[h] for h in HEADERS_VAZAMENTO if h in resp.headers}

    # cookies
    cookies = []
    try:
        for c in resp.raw.headers.getlist("Set-Cookie"):
            baixo = c.lower()
            cookies.append({
                "nome": c.split("=")[0],
                "secure": "secure" in baixo,
                "httponly": "httponly" in baixo,
                "samesite": "samesite" in baixo,
            })
    except AttributeError:
        pass

    # comentarios esquecidos no html
    comentarios = []
    for c in soup.find_all(string=lambda t: isinstance(t, Comment)):
        c = c.strip()
        if c:
            comentarios.append(c[:200])

    # formularios
    forms = []
    for f in soup.find_all("form"):
        forms.append({
            "action": urljoin(url, f.get("action", "")),
            "method": f.get("method", "get").lower(),
            "tem_senha": f.find("input", {"type": "password"}) is not None,
        })

    emails = set(REGEX_EMAIL.findall(resp.text))
    emails_achados.update(emails)

    titulo = ""
    if soup.title and soup.title.string:
        titulo = soup.title.string.strip()

    return {
        "url": url,
        "status": resp.status_code,
        "titulo": titulo,
        "headers_faltando": faltando,
        "headers_vazando": vazando,
        "cookies": cookies,
        "comentarios_html": comentarios,
        "forms": forms,
        "emails": sorted(emails),
    }


def crawl():
    robots = carregar_robots()
    fila = deque([ALVO])

    while fila and len(visitadas) < MAX_PAGINAS:
        url = urldefrag(fila.popleft())[0]

        if url in visitadas:
            continue
        if not robots.can_fetch(USER_AGENT, url):
            print(f"[-] bloqueado pelo robots: {url}")
            continue

        visitadas.add(url)

        try:
            resp = sessao.get(url, timeout=TIMEOUT)
        except requests.RequestException as e:
            print(f"[!] erro em {url}: {e}")
            continue

        print(f"[+] {resp.status_code} {url}")

        if "text/html" not in resp.headers.get("Content-Type", ""):
            continue

        paginas.append(analisar_pagina(url, resp))

        # pega os links da pagina
        soup = BeautifulSoup(resp.text, "html.parser")
        for a in soup.find_all("a", href=True):
            link = urldefrag(urljoin(url, a["href"]))[0]
            p = urlparse(link)

            if p.scheme not in ("http", "https"):
                continue

            if p.netloc == dominio:
                if link not in visitadas:
                    fila.append(link)
            else:
                dominios_externos.add(p.netloc)

        time.sleep(DELAY)


def mostrar_resumo():
    print("\n========== RESUMO ==========")
    print(f"Paginas visitadas: {len(paginas)}")
    print(f"Dominios externos: {len(dominios_externos)}")
    print(f"Emails encontrados: {len(emails_achados)}")

    for p in paginas:
        problemas = []

        if p["headers_faltando"]:
            problemas.append(f"{len(p['headers_faltando'])} headers de seguranca faltando")
        if p["headers_vazando"]:
            problemas.append(f"vazando versao: {list(p['headers_vazando'])}")
        if p["comentarios_html"]:
            problemas.append(f"{len(p['comentarios_html'])} comentarios no html")
        if any(f["tem_senha"] and f["method"] == "get" for f in p["forms"]):
            problemas.append("form de senha usando GET")
        if any(not c["secure"] or not c["httponly"] for c in p["cookies"]):
            problemas.append("cookie sem Secure/HttpOnly")

        if problemas:
            print(f"\n{p['url']}")
            for pr in problemas:
                print(f"  - {pr}")


def main():
    print(f"[*] alvo: {ALVO}\n")
    crawl()

    relatorio = {
        "alvo": ALVO,
        "data": datetime.now().isoformat(),
        "paginas_visitadas": len(paginas),
        "dominios_externos": sorted(dominios_externos),
        "emails": sorted(emails_achados),
        "paginas": paginas,
    }

    with open(ARQUIVO_SAIDA, "w", encoding="utf-8") as f:
        json.dump(relatorio, f, indent=2, ensure_ascii=False)

    mostrar_resumo()
    print(f"\n[ok] relatorio salvo em {ARQUIVO_SAIDA}")


if __name__ == "__main__":
    main()