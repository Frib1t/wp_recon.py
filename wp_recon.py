#!/usr/bin/env python3
"""
wp_recon.py - Herramienta de reconocimiento pasivo de plataforma WordPress
para auditorías de seguridad autorizadas.

Repo: https://github.com/Frib1t/wp-recon

Comprueba: enumeración de usuarios vía REST API, exposición de versión,
enumeración de plugins/themes, disponibilidad de sitemaps y exposición
de wp-cli.phar.

Uso:
    python3 wp_recon.py -u dominio.com [opciones]
    python3 wp_recon.py -l dominios.txt [opciones]

No realiza ninguna acción de explotación, fuerza bruta ni envío de
credenciales. Solo peticiones GET/HEAD de solo lectura contra rutas
públicas conocidas.
"""

import argparse
import concurrent.futures
import hashlib
import random
import re
import sys
import signal
import threading
from datetime import datetime

try:
    import requests
except ImportError:
    sys.exit("[!] Falta el módulo 'requests'. Instálalo con: pip install requests --break-system-packages")

try:
    from pwn import log as pwn_log  # noqa: F401  (se mantiene el import por si se quiere reactivar)
    HAS_PWNTOOLS = True
except ImportError:
    HAS_PWNTOOLS = False

requests.packages.urllib3.disable_warnings()

# ----------------------------------------------------------------------
# Configuración global
# ----------------------------------------------------------------------

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Edg/120.0.0.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
]

SITEMAP_PATHS = [
    "sitemap.xml",
    "sitemap_index.xml",
    "wp-sitemap.xml",
    "wp-sitemap-users-1.xml",
    "author-sitemap.xml",
    "sitemap-author.xml",
]

WPCLI_PATHS = [
    "wp-cli.phar",
    "wp-cli.local.phar",
    "tools/wp-cli.phar",
    "bin/wp-cli.phar",
    "vendor/wp-cli/wp-cli/wp-cli.phar",
]

TIMEOUT = 10

# lock global solo para el volcado atómico de cada bloque de dominio
print_lock = threading.Lock()
output_lines = []


# ----------------------------------------------------------------------
# Utilidades de color / formato
# ----------------------------------------------------------------------

def get_ua(fixed_ua=None):
    if fixed_ua:
        return fixed_ua
    return random.choice(USER_AGENTS)


def ok(text):
    return f"\033[1;32m{text}\033[0m"


def bad(text):
    return f"\033[1;31m{text}\033[0m"


def warn(text):
    return f"\033[1;33m{text}\033[0m"


def strip_ansi(text):
    return re.sub(r'\x1b\[[0-9;]*m', '', text)


def flush_buffer(buf, outfile):
    """
    Vuelca TODO el bloque de un dominio de una sola vez, de forma atómica.
    Esto evita que, con varios hilos, las líneas de un dominio se intercalen
    con las de otro (cada log() individual competía por el lock, pero entre
    líneas sueltas cualquier otro hilo podía meter las suyas en medio).
    """
    text = "\n".join(buf)
    with print_lock:
        print(text)
        if outfile:
            output_lines.append(strip_ansi(text))


def req(method, url, ua, extra_headers=None, allow_redirects=False):
    headers = {"User-Agent": ua}
    if extra_headers:
        headers.update(extra_headers)
    try:
        return requests.request(
            method, url, headers=headers, timeout=TIMEOUT,
            verify=False, allow_redirects=allow_redirects
        )
    except requests.RequestException:
        return None


def body_hash(resp):
    if resp is None or resp.content is None:
        return None
    return hashlib.sha256(resp.content).hexdigest()


# ----------------------------------------------------------------------
# Módulos de comprobación
# Cada check_* recibe `buf` (lista) y le hace buf.append(...) en vez de
# imprimir directamente, para que el volcado final sea atómico por dominio.
# ----------------------------------------------------------------------

def def_handler(sig, frame):
    print("\n\n[!] Saliendo...\n")
    sys.exit(1)
# Ctrl+C
signal.signal(signal.SIGINT,def_handler)

def check_user_enum(domain, ua, buf):
    """Enumeración de usuarios vía REST API y ?author=n, sin fuerza bruta de credenciales."""
    base = f"https://{domain}"
    buf.append(f"  {warn('[Enumeración de usuarios]')}")

    found_any = False

    # Endpoint estándar de listado
    for ep in ["wp-json/wp/v2/users", "index.php/wp-json/wp/v2/users"]:
        r = req("GET", f"{base}/{ep}", ua)
        if r is not None and r.status_code not in (404, 502, 503):
            slugs = re.findall(r'"slug":"([^"]*)"', r.text)
            names = re.findall(r'"name":"([^"]*)"', r.text)
            if slugs or names:
                found_any = True
                buf.append(f"    [{r.status_code}] {base}/{ep} {ok('✔')}  slugs={slugs} names={names}")
            else:
                buf.append(f"    [{r.status_code}] {base}/{ep} {warn('?')} (responde pero sin datos de usuario)")

    # Rango de IDs 1-9
    for n in range(1, 10):
        eps = [
            f"wp-json/wp/v2/users/{n}",
            f"wp-json/wp/?rest_route=/wp/v2/users/{n}",
            f"wp-json/wp/?rest_route=/wp/v2/users/{n}/?author={n}",
        ]
        for ep in eps:
            r = req("GET", f"{base}/{ep}", ua)
            if r is not None and r.status_code not in (404, 502, 503):
                slugs = re.findall(r'"slug":"([^"]*)"', r.text)
                names = re.findall(r'"name":"([^"]*)"', r.text)
                if slugs or names:
                    found_any = True
                    buf.append(f"    [{r.status_code}] {base}/{ep} {ok('✔')}  slugs={slugs} names={names}")

        # ?author=n vía redirect (no requiere credenciales, es una petición GET anónima)
        r = req("GET", f"{base}/?author={n}", ua, allow_redirects=False)
        if r is not None and r.status_code in (301, 302) and "Location" in r.headers:
            loc = r.headers["Location"]
            if loc and loc.rstrip("/") != f"{base}/?author={n}".rstrip("/"):
                found_any = True
                buf.append(f"    [author={n}] -> {loc} {ok('✔')}")

    if not found_any:
        buf.append(f"    Sin exposición detectada {ok('✘ (bien sanitizado)')}")


def check_oembed(domain, ua, buf):
    """Comprobación de oembed (puede usarse para SSRF/blind requests si no está bien restringido)."""
    base = f"https://{domain}"
    test_url = f"{base}/"
    url = f"{base}/wp-json/oembed/1.0/embed?url={test_url}"
    buf.append(f"  {warn('[oEmbed]')}")
    r = req("GET", url, ua)
    if r is not None and r.status_code == 200 and ("html" in r.text.lower() or "provider_name" in r.text.lower()):
        buf.append(f"    {url} {ok('✔ expuesto')}")
    else:
        code = r.status_code if r is not None else "sin respuesta"
        buf.append(f"    {url} {bad('✘')} ({code})")


def check_version(domain, ua, buf):
    base = f"https://{domain}"
    buf.append(f"  {warn('[Versión de WordPress]')}")

    # license.txt
    r = req("GET", f"{base}/license.txt", ua)
    lic_ok = r is not None and r.status_code == 200 and "wordpress" in r.text.lower()[:2000]
    buf.append(f"    {base}/license.txt {ok('✔') if lic_ok else bad('✘')}")

    # meta generator tag
    r = req("GET", base, ua)
    gen_match = None
    if r is not None and r.status_code == 200:
        m = re.search(r'content="WordPress\s*([\d.]*)"', r.text, re.IGNORECASE)
        if m:
            gen_match = m.group(1) or "(sin número de versión)"
    buf.append(f"    meta generator {ok('✔ ' + gen_match) if gen_match else bad('✘')}")


def get_soft404_baseline(base, ua, ext):
    """
    Pide una ruta aleatoria que sabemos que NO existe, para detectar servidores
    que devuelven 200 (soft-404) en vez de 404 para cualquier ruta.
    Devuelve (status_code, hash_del_cuerpo, longitud) para poder comparar
    contra cada ruta real más adelante.
    """
    probe_path = f"no-existe-{random.randint(100000, 999999)}.{ext}"
    r = req("GET", f"{base}/{probe_path}", ua)
    if r is None:
        return None, None, None
    return r.status_code, body_hash(r), len(r.content or b"")


def confirm_with_get(url, ua, baseline_status, baseline_hash, baseline_len):
    """
    Confirma por GET si una ruta que dio 200 en HEAD es un hallazgo real o un
    falso positivo por soft-404 (comparando contra la respuesta de una ruta
    inexistente conocida). Devuelve (confirmado: bool, detalle: str).
    """
    r = req("GET", url, ua)
    if r is None:
        return False, "sin respuesta al confirmar por GET"
    if r.status_code != 200:
        return False, f"GET devolvió {r.status_code} (el HEAD dio 200, inconsistente)"

    h = body_hash(r)
    length = len(r.content or b"")

    # Si el código, el hash y la longitud coinciden con la página de "no existe",
    # es casi con toda seguridad la misma plantilla de error -> falso positivo.
    if baseline_status == 200 and h == baseline_hash and length == baseline_len:
        return False, "contenido idéntico a la página de ruta inexistente (soft-404 confirmado)"

    return True, f"contenido distinto al soft-404 baseline (longitud={length} bytes)"


def check_wpcli(domain, ua, buf):
    base = f"https://{domain}"
    buf.append(f"  {warn('[wp-cli.phar expuesto]')}")

    baseline_status, baseline_hash, baseline_len = get_soft404_baseline(base, ua, "phar")
    soft_404 = baseline_status == 200
    if soft_404:
        buf.append(f"    {warn('⚠ El servidor devuelve 200 para rutas inexistentes (soft-404).')}")
        buf.append(f"    {warn('  Cada positivo se confirma con una petición GET adicional comparando el contenido.')}")

    for path in WPCLI_PATHS:
        url = f"{base}/{path}"
        r = req("HEAD", url, ua)
        head_found = r is not None and r.status_code == 200

        if not head_found:
            buf.append(f"    {url} {bad('✘')}")
            continue

        if not soft_404:
            # servidor "normal" (404 real) -> el 200 del HEAD ya es fiable
            buf.append(f"    {url} {ok('✔')}")
            continue

        # servidor con soft-404 detectado -> confirmamos con GET
        confirmed, detail = confirm_with_get(url, ua, baseline_status, baseline_hash, baseline_len)
        if confirmed:
            buf.append(f"    {url} {ok('✔ confirmado por GET')} ({detail})")
        else:
            buf.append(f"    {url} {bad('✘ falso positivo')} ({detail})")


def check_plugins(domain, ua, buf):
    base = f"https://{domain}"
    r = req("GET", base, ua)
    buf.append(f"  {warn('[Plugins detectados]')}")
    if r is None or r.status_code != 200:
        buf.append(f"    Sin respuesta ({r.status_code if r else 'timeout'})")
        return
    matches = sorted(set(re.findall(r'''["']([^"']*wp-content/plugins/[^"']*)["']''', r.text)))
    if matches:
        for m in matches:
            buf.append(f"    {m} {ok('✔')}")
    else:
        buf.append(f"    Sin plugins visibles en el HTML {bad('✘')}")


def check_themes(domain, ua, buf):
    base = f"https://{domain}"
    r = req("GET", base, ua)
    buf.append(f"  {warn('[Themes detectados]')}")
    if r is None or r.status_code != 200:
        buf.append(f"    Sin respuesta ({r.status_code if r else 'timeout'})")
        return
    matches = sorted(set(re.findall(r'''["']([^"']*themes/[^"']*)["']''', r.text)))
    if matches:
        for m in matches:
            buf.append(f"    {m} {ok('✔')}")
    else:
        buf.append(f"    Sin themes visibles en el HTML {bad('✘')}")


def check_sitemaps(domain, ua, buf):
    base = f"https://{domain}"
    buf.append(f"  {warn('[Sitemaps]')}")

    baseline_status, baseline_hash, baseline_len = get_soft404_baseline(base, ua, "xml")
    soft_404 = baseline_status == 200
    if soft_404:
        buf.append(f"    {warn('⚠ El servidor devuelve 200 para rutas inexistentes (soft-404).')}")
        buf.append(f"    {warn('  Cada positivo se confirma con una petición GET adicional comparando el contenido.')}")

    for path in SITEMAP_PATHS:
        url = f"{base}/{path}"
        r = req("HEAD", url, ua)
        code = r.status_code if r is not None else "timeout"
        head_found = code == 200

        if not head_found:
            buf.append(f"    {url} {bad('✘')} ({code})")
            continue

        if not soft_404:
            buf.append(f"    {url} {ok('✔')} ({code})")
            continue

        confirmed, detail = confirm_with_get(url, ua, baseline_status, baseline_hash, baseline_len)
        if confirmed:
            buf.append(f"    {url} {ok('✔ confirmado por GET')} ({detail})")
        else:
            buf.append(f"    {url} {bad('✘ falso positivo')} ({detail})")


def check_ip_leak_pages(domain, ua, buf):
    """/wp-json/wp/v2/pages a veces filtra IPs internas en el contenido renderizado o en cabeceras."""
    base = f"https://{domain}"
    r = req("GET", f"{base}/wp-json/wp/v2/pages", ua)
    buf.append(f"  {warn('[Posible fuga de IP interna en /wp-json/wp/v2/pages]')}")
    if r is None:
        buf.append(f"    Sin respuesta {bad('✘')}")
        return
    ip_pattern = r'\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b'
    found_ips = sorted(set(re.findall(ip_pattern, r.text)))
    if found_ips:
        buf.append(f"    IPs internas encontradas: {', '.join(found_ips)} {ok('✔')}")
    else:
        buf.append(f"    Sin IPs internas visibles {bad('✘')}")


# ----------------------------------------------------------------------
# Orquestación por dominio (modo "full recon" tipo linpeas)
# Cada función construye su propio buffer y lo vuelca de una sola vez al
# terminar, para que la salida de distintos dominios (hilos distintos) no
# se intercale nunca, sea cual sea el número de hilos usados.
# ----------------------------------------------------------------------

def full_recon_domain(domain, fixed_ua, outfile, include_assets=False):
    ua = get_ua(fixed_ua)
    buf = [f"\n\033[1;31m[+] {domain}\033[0m  (UA: {ua[:50]}...)"]
    check_user_enum(domain, ua, buf)
    check_oembed(domain, ua, buf)
    check_version(domain, ua, buf)
    check_wpcli(domain, ua, buf)
    if include_assets:
        check_plugins(domain, ua, buf)
        check_themes(domain, ua, buf)
    check_sitemaps(domain, ua, buf)
    check_ip_leak_pages(domain, ua, buf)
    flush_buffer(buf, outfile)


def sitemap_only_domain(domain, fixed_ua, outfile, include_assets=False):
    ua = get_ua(fixed_ua)
    buf = [f"\n\033[1;31m[+] {domain}\033[0m"]
    check_sitemaps(domain, ua, buf)
    flush_buffer(buf, outfile)


def assets_only_domain(domain, fixed_ua, outfile, include_assets=False):
    ua = get_ua(fixed_ua)
    buf = [f"\n\033[1;31m[+] {domain}\033[0m"]
    check_plugins(domain, ua, buf)
    check_themes(domain, ua, buf)
    flush_buffer(buf, outfile)


def user_enum_only_domain(domain, fixed_ua, outfile, include_assets=False):
    ua = get_ua(fixed_ua)
    buf = [f"\n\033[1;31m[+] {domain}\033[0m"]
    check_user_enum(domain, ua, buf)
    flush_buffer(buf, outfile)


MODES = {
    "full": full_recon_domain,
    "sitemap": sitemap_only_domain,
    "users": user_enum_only_domain,
    "assets": assets_only_domain,
}


# ----------------------------------------------------------------------
# main
# ----------------------------------------------------------------------

def load_domains(args):
    domains = []
    if args.url:
        domains.append(args.url.strip())
    if args.list:
        try:
            with open(args.list) as f:
                domains.extend([l.strip() for l in f if l.strip() and not l.strip().startswith("#")])
        except OSError as e:
            sys.exit(f"[!] No se pudo leer el fichero de dominios: {e}")
    # normaliza: quita http(s):// y barras finales si el usuario las puso
    clean = []
    for d in domains:
        d = re.sub(r'^https?://', '', d).rstrip('/')
        clean.append(d)
    return clean


def main():
    parser = argparse.ArgumentParser(
        description="wp_recon.py - Reconocimiento pasivo de plataforma WordPress para auditorías autorizadas.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos:
  python3 wp_recon.py -u ejemplo.com
  python3 wp_recon.py -l dominios.txt -m full -t 10 -o resultado.txt
  python3 wp_recon.py -l dominios.txt -m full --assets -o resultado.txt
  python3 wp_recon.py -l dominios.txt -m sitemap --rua
  python3 wp_recon.py -l dominios.txt -m users -a "Mi-User-Agent/1.0"
  python3 wp_recon.py -l dominios.txt -m assets
""",
    )
    parser.add_argument("-u", "--url", help="Dominio único a analizar (ej: ejemplo.com)")
    parser.add_argument("-l", "--list", help="Fichero con listado de dominios, uno por línea")
    parser.add_argument(
        "-m", "--mode", choices=MODES.keys(), default="full",
        help=("Modo de escaneo: full (todas las comprobaciones excepto plugins/themes salvo que uses --assets), "
              "sitemap (solo sitemaps), users (solo enumeración de usuarios), "
              "assets (solo plugins/themes). Por defecto: full")
    )
    parser.add_argument("-t", "--threads", type=int, default=2, help="Número de hilos concurrentes (por defecto 2)")
    parser.add_argument("-o", "--output", help="Fichero donde guardar el resultado (texto plano, sin colores)")
    parser.add_argument(
        "--rua", action="store_true",
        help="Rotar user-agent aleatoriamente por cada dominio (por defecto ya rota; usa -a para fijar uno)"
    )
    parser.add_argument("-a", "--user-agent", help="Fuerza un User-Agent fijo en vez de rotar aleatoriamente")
    parser.add_argument(
        "--assets", action="store_true",
        help="Incluir enumeración de plugins y themes en el modo 'full' (desactivado por defecto, es más ruidoso/lento)"
    )

    args = parser.parse_args()

    if not args.url and not args.list:
        parser.print_help()
        sys.exit(1)

    domains = load_domains(args)
    if not domains:
        sys.exit("[!] No se ha proporcionado ningún dominio válido.")

    fn = MODES[args.mode]
    fixed_ua = args.user_agent if args.user_agent else None

    print(f"\033[1;34m[i] {len(domains)} dominio(s) | modo={args.mode} | hilos={args.threads} | UA fijo={'sí' if fixed_ua else 'no (rotando)'}\033[0m")
    start = datetime.now()

    total = len(domains)
    done_count = 0
    errors = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {executor.submit(fn, d, fixed_ua, args.output, args.assets): d for d in domains}
        for f in concurrent.futures.as_completed(futures):
            d = futures[f]
            # las excepciones dentro de cada hilo se propagan aquí
            exc = f.exception()
            done_count += 1
            if exc:
                errors += 1
                with print_lock:
                    print(bad(f"[!] Error en {d}: {exc}"))
            with print_lock:
                print(f"\033[1;36m[progreso] {done_count}/{total} dominios completados (último: {d})\033[0m")

    elapsed = (datetime.now() - start).total_seconds()

    with print_lock:
        if errors:
            print(bad(f"[progreso] {total} dominios en {elapsed:.1f}s ({errors} con errores)"))
        else:
            print(ok(f"[progreso] {total} dominios en {elapsed:.1f}s"))

    print(f"\n\033[1;34m[i] Completado en {elapsed:.1f}s\033[0m")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write("\n".join(output_lines) + "\n")
        print(f"\033[1;34m[i] Resultado guardado en: {args.output}\033[0m")


if __name__ == "__main__":
    main()
