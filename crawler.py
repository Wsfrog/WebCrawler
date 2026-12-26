import argparse
import json
import re
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from collections import deque
from datetime import datetime
from pathlib import Path
from urllib.parse import urldefrag, urljoin, urlparse
from urllib.robotparser import RobotFileParser

import requests
from bs4 import BeautifulSoup, Comment

try:
    import lxml       #(parser mais rápido, opcional)
    PARSER = "lxml"
except ImportError:
    PARSER = "html.parser"

UA = "Mozilla/5.0 (compatible; WebCrawler/0.3)"
MAX_BYTES = 2_000_000
REGEX_EMAIL = re.compile(r"[\w.%+-]+@[\w-]+(?:\.[\w-]+)*\.[a-zA-Z]{2,}")
ORDEM = {"alta": 0, "media": 1, "baixa": 2}

HEADERS_SEGURANCA = {
    "Strict-Transport-Security": "media", "Content-Security-Policy": "media",
    "X-Content-Type-Options": "baixa", "X-Frame-Options": "media",
    "Referrer-Policy": "baixa", "Permissions-Policy": "baixa",
}

HEADERS_VAZAMENTO = ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator")

class Cliente:
    """Session por thread + intervalo mínimo global entre requests."""

    def __init__(self, delay, timeout):
        self.delay, self.timeout = delay, timeout
        self.local, self.trava, self.proximo = threading.local(), threading.Lock(), 0.0

    def baixar(self, url):
        with self.trava:
            agora = time.monotonic()
            espera = max(0.0, self.proximo - agora)
            self.proximo = agora + espera + self.delay
        time.sleep(espera)
        if not hasattr(self.local, "s"):
            self.local.s = requests.Session()
            self.local.s.headers["User-Agent"] = UA
        # redirect manual para nunca sair do domínio autorizado
        with self.local.s.get(url, timeout=self.timeout, stream=True, allow_redirects=False) as r:
            tipo = r.headers.get("Content-Type", "").lower()
            corpo = bytearray()
            if "text/html" in tipo or url.endswith("/robots.txt"):
                for bloco in r.iter_content(65536):
                    corpo.extend(bloco)
                    if len(corpo) >= MAX_BYTES:
                        break
            enc = r.encoding if "charset" in tipo and r.encoding else "utf-8"
            try:
                texto = corpo[:MAX_BYTES].decode(enc, errors="replace")
            except LookupError:
                texto = corpo[:MAX_BYTES].decode("utf-8", errors="replace")
            return r.status_code, r.headers, r.raw.headers.getlist("Set-Cookie"), texto


def carregar_robots(cliente, alvo):
    rp = RobotFileParser()
    url = urljoin(alvo, "/robots.txt")
    try:
        for _ in range(5):
            status, headers, _, texto = cliente.baixar(url)
            destino = urljoin(url, headers.get("Location", ""))
            if not (300 <= status < 400 and urlparse(destino).netloc == urlparse(alvo).netloc):
                break
            url = destino
        if status >= 500:
            rp.disallow_all = True
        else:
            rp.parse(texto.splitlines() if status == 200 else [])
    except requests.RequestException:
        rp.disallow_all = True
    return rp

def achados_da_pagina(url, headers, cookies, comentarios, forms):
    """Retorna pares (severidade, descrição)."""
    https = url.startswith("https://")
    csp = headers.get("Content-Security-Policy", "")
    for nome, sev in HEADERS_SEGURANCA.items():
        ignorar = (nome == "Strict-Transport-Security" and not https) or \
                  (nome == "X-Frame-Options" and "frame-ancestors" in csp)
        if nome not in headers and not ignorar:
            yield sev, f"header ausente: {nome}"
    for nome in HEADERS_VAZAMENTO:
        if nome in headers:
            yield "baixa", f"header expõe tecnologia: {nome}: {headers[nome]}"
    for linha in cookies:
        nome, *attrs = [p.strip() for p in linha.split(";")]
        nome = nome.split("=")[0]
        attrs = {a.split("=")[0].lower() for a in attrs}
        for flag, sev in (("Secure", "media"), ("HttpOnly", "media"), ("SameSite", "baixa")):
            if flag.lower() not in attrs:
                yield sev, f"cookie {nome} sem {flag}"
    for f in forms:
        if f["tem_senha"]:
            if f["method"] == "get":
                yield "alta", f"senha enviada por GET: {f['action']}"
            if not (https and f["action"].startswith("https://")):
                yield "alta", f"senha trafegando sem HTTPS: {f['action']}"
    if comentarios:
        yield "baixa", f"{len(comentarios)} comentário(s) no HTML"

def analisar(url, status, headers, cookies, soup, html):
    forms = [{
        "action": urljoin(url, f.get("action", "")),
        "method": f.get("method", "get").lower(),
        "tem_senha": f.find("input", type=re.compile("^password$", re.I)) is not None,
    } for f in soup.find_all("form")]
    comentarios = [c.strip()[:200] for c in soup.find_all(string=lambda t: isinstance(t, Comment)) if c.strip()]
    achados = sorted(set(achados_da_pagina(url, headers, cookies, comentarios, forms)),
                     key=lambda a: (ORDEM[a[0]], a[1]))
    return {
        "url": url,
        "status": status,
        "titulo": soup.title.get_text(strip=True) if soup.title else "",
        "forms": forms,
        "emails": sorted(set(REGEX_EMAIL.findall(html))),
        "comentarios_html": comentarios,
        "achados": [{"severidade": s, "descricao": d} for s, d in achados],
    }

def crawl(args):
    cliente = Cliente(args.delay, args.timeout)
    robots = carregar_robots(cliente, args.alvo)
    dominio = urlparse(args.alvo).netloc.lower()
    fila, vistas = deque(), set()
    paginas, externos, erros = [], set(), []

    def enfileirar(link, nivel):
        link = urldefrag(link)[0]
        p = urlparse(link)
        if p.scheme not in ("http", "https"):
            return
        if not p.path:
            link = p._replace(path="/").geturl()
        if p.netloc.lower() != dominio:
            externos.add(p.netloc.lower())
        elif link not in vistas and nivel <= args.profundidade:
            vistas.add(link)
            fila.append((link, nivel))

    enfileirar(args.alvo, 0)
    enviadas = 0
    with ThreadPoolExecutor(args.workers) as pool:
        tarefas = {}
        while fila or tarefas:
            while fila and len(tarefas) < args.workers and enviadas < args.max:
                url, nivel = fila.popleft()
                if robots.can_fetch(UA, url):
                    tarefas[pool.submit(cliente.baixar, url)] = url, nivel
                    enviadas += 1
                else:
                    print(f"[-] bloqueado pelo robots: {url}")
            if not tarefas:
                break
            for t in wait(tarefas, return_when=FIRST_COMPLETED).done:
                url, nivel = tarefas.pop(t)
                try:
                    status, headers, cookies, html = t.result()
                    print(f"[+] {status} {url}")
                    if 300 <= status < 400 and "Location" in headers:
                        enfileirar(urljoin(url, headers["Location"]), nivel)
                    elif "text/html" in headers.get("Content-Type", "").lower():
                        soup = BeautifulSoup(html, PARSER)
                        paginas.append(analisar(url, status, headers, cookies, soup, html))
                        for a in soup.find_all("a", href=True):
                            enfileirar(urljoin(url, a["href"]), nivel + 1)
                except Exception as e:
                    print(f"[!] erro em {url}: {e}")
                    erros.append({"url": url, "erro": str(e)})

    return {
        "alvo": args.alvo,
        "data": datetime.now().isoformat(),
        "paginas": sorted(paginas, key=lambda p: p["url"]),
        "dominios_externos": sorted(externos),
        "erros": erros,
    }

def comparar(antigo, novo):
    a = {p["url"]: p for p in antigo["paginas"]}
    n = {p["url"]: p for p in novo["paginas"]}

    def itens(pagina):
        achados = {f"[{x['severidade']}] {x['descricao']}" for x in pagina["achados"]}
        forms = {f"[form] {f['method'].upper()} {f['action']}" for f in pagina["forms"]}
        return achados | forms

    mudancas = [f"+ página nova: {u}" for u in sorted(n.keys() - a.keys())]
    mudancas += [f"- página não vista desta vez: {u}" for u in sorted(a.keys() - n.keys())]
    for url in sorted(a.keys() & n.keys()):
        antes, agora = itens(a[url]), itens(n[url])
        mudancas += [f"+ {url} {i}" for i in sorted(agora - antes)]
        mudancas += [f"- {url} {i}" for i in sorted(antes - agora)]
    return mudancas


def resumo(rel):
    todos = sorted((ORDEM[x["severidade"]], x["severidade"], x["descricao"], p["url"])
                   for p in rel["paginas"] for x in p["achados"])
    print(f"\n===== RESUMO =====\nPáginas: {len(rel['paginas'])} | "
          f"Domínios externos: {len(rel['dominios_externos'])}")
    print(" | ".join(f"{s}: {sum(t[1] == s for t in todos)}" for s in ORDEM))
    agrupados = {}
    for _, sev, desc, url in todos:
        agrupados.setdefault((sev, desc), []).append(url)
    for (sev, desc), urls in agrupados.items():
        extra = f" (+{len(urls) - 1} páginas)" if len(urls) > 1 else ""
        print(f"  [{sev.upper()}] {desc} -> {urls[0]}{extra}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("alvo", help="URL inicial, ex.: https://meusite.com")
    ap.add_argument("-m", "--max", type=int, default=30, help="máximo de requests de páginas")
    ap.add_argument("-p", "--profundidade", type=int, default=3)
    ap.add_argument("-d", "--delay", type=float, default=1.0)
    ap.add_argument("-w", "--workers", type=int, default=4)
    ap.add_argument("-t", "--timeout", type=float, default=10)
    ap.add_argument("-o", "--saida", help="padrão: relatorio_<dominio>.json")
    args = ap.parse_args()
    if urlparse(args.alvo).scheme not in ("http", "https"):
        ap.error("o alvo precisa começar com http:// ou https://")
    args.workers = max(1, args.workers)
    saida = Path(args.saida or f"relatorio_{urlparse(args.alvo).netloc.replace(':', '_')}.json")

    anterior = json.loads(saida.read_text(encoding="utf-8")) if saida.exists() else None
    rel = crawl(args)
    resumo(rel)
    if not rel["paginas"]:
        print("\n[!] nenhuma página analisada; relatório anterior mantido")
        return
    if anterior and anterior.get("alvo") == args.alvo and all("achados" in p for p in anterior["paginas"]):
        rel["mudancas"] = comparar(anterior, rel)
        print(f"\n===== MUDANÇAS desde {anterior['data'][:16]} =====")
        print("\n".join(rel["mudancas"]) or "nenhuma")
    saida.write_text(json.dumps(rel, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n[ok] relatório salvo em {saida}")


if __name__ == "__main__":
    main()