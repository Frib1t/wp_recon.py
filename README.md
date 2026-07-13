# wp-recon

Herramienta de reconocimiento **pasivo** de plataformas WordPress para auditorías de seguridad autorizadas. Automatiza comprobaciones habituales de OSINT/recon (enumeración de usuarios vía REST API, exposición de versión, plugins/themes, sitemaps, `wp-cli.phar` expuesto) contra uno o varios dominios, con salida coloreada en consola y exportable a fichero de texto plano para anexos de informe.

> ⚠️ **Uso exclusivamente en auditorías autorizadas.** Esta herramienta solo realiza peticiones `GET`/`HEAD` de solo lectura contra rutas públicas conocidas. No hace fuerza bruta, no envía credenciales, no explota vulnerabilidades. Usarla contra sistemas sin autorización explícita es ilegal.

---

## Índice

- [Características](#características)
- [Instalación](#instalación)
- [Uso rápido](#uso-rápido)
- [Modos de escaneo](#modos-de-escaneo)
- [Parámetros](#parámetros)
- [Ejemplos](#ejemplos)
- [Detección de falsos positivos (soft-404)](#detección-de-falsos-positivos-soft-404)
- [Formato de salida](#formato-de-salida)
- [Aviso legal](#aviso-legal)

---

## Características

- **Enumeración de usuarios** vía `wp-json/wp/v2/users`, rango de IDs, `?author=n` y variantes de `rest_route`.
- **Detección de versión** de WordPress (`license.txt`, `readme.html`, meta generator tag).
- **Enumeración de plugins y themes** visibles en el HTML (parámetro opcional, desactivado por defecto).
- **Comprobación de sitemaps** (`sitemap.xml`, `wp-sitemap.xml`, sitemap de autores, etc.).
- **Detección de `wp-cli.phar` expuesto** en rutas comunes.
- **Confirmación automática por GET** para evitar falsos positivos por servidores con soft-404 (páginas de error que devuelven código `200`).
- **Multi-hilo** con salida atómica por dominio (sin líneas mezcladas entre hilos).
- **Rotación de User-Agent** aleatoria o fija.
- **Exportación a fichero** de texto plano (sin colores ANSI) para adjuntar en informes.

---

## Instalación

Requiere Python 3.8+.

```bash
git clone https://github.com/Frib1t/wp-recon.git
cd wp-recon
pip install -r requirements.txt --break-system-packages
```

O manualmente:

```bash
pip install requests --break-system-packages
```

Ninguna otra dependencia es estrictamente necesaria. `pwntools` es opcional (ver más abajo).

---

## Uso rápido

```bash
# Un solo dominio, todas las comprobaciones (excepto plugins/themes)
python3 wp_recon.py -u ejemplo.com

# Lista de dominios desde fichero
python3 wp_recon.py -l dominios.txt

# Guardar resultado en fichero además de verlo en pantalla
python3 wp_recon.py -l dominios.txt -o resultado.txt
```

`dominios.txt` es un fichero de texto con un dominio por línea (con o sin `https://`, se normaliza automáticamente). Las líneas que empiezan por `#` se ignoran.

```
# dominios.txt
ejemplo.com
otro-sitio.es
blog.miempresa.com
```

---

## Modos de escaneo

| Modo      | Descripción                                                                 |
|-----------|------------------------------------------------------------------------------|
| `full`    | Todas las comprobaciones (por defecto), excepto plugins/themes salvo `--assets` |
| `sitemap` | Solo comprobación de sitemaps                                               |
| `users`   | Solo enumeración de usuarios vía REST API                                  |
| `assets`  | Solo enumeración de plugins y themes                                       |

```bash
python3 wp_recon.py -l dominios.txt -m sitemap
python3 wp_recon.py -l dominios.txt -m users
python3 wp_recon.py -l dominios.txt -m assets
python3 wp_recon.py -l dominios.txt -m full --assets   # full + plugins/themes
```

---

## Parámetros

| Parámetro          | Descripción                                                                 |
|---------------------|------------------------------------------------------------------------------|
| `-u`, `--url`       | Dominio único a analizar                                                   |
| `-l`, `--list`      | Fichero con listado de dominios, uno por línea                             |
| `-m`, `--mode`      | Modo de escaneo: `full`, `sitemap`, `users`, `assets` (por defecto `full`)  |
| `-t`, `--threads`   | Número de hilos concurrentes (por defecto `2`)                             |
| `-o`, `--output`    | Fichero donde guardar el resultado en texto plano                          |
| `-a`, `--user-agent`| Fuerza un User-Agent fijo en vez de rotar aleatoriamente                   |
| `--rua`             | Fuerza rotación aleatoria de User-Agent (comportamiento por defecto)       |
| `--assets`          | Incluye enumeración de plugins/themes en el modo `full`                    |
| `-h`, `--help`      | Muestra la ayuda completa                                                  |

> **Sobre `-t/--threads`:** valores altos pueden provocar timeouts o respuestas erróneas si el objetivo está detrás de un WAF/CDN agresivo. Si ves errores de conexión en varios dominios, baja el número de hilos (`-t 2` o `-t 1`) en vez de subirlo.

---

## Ejemplos

```bash
# Escaneo completo con 5 hilos y guardado en fichero
python3 wp_recon.py -l dominios.txt -m full -t 5 -o resultado.txt

# Escaneo completo incluyendo plugins/themes
python3 wp_recon.py -l dominios.txt -m full --assets -o resultado.txt

# Solo sitemaps, con User-Agent fijo
python3 wp_recon.py -l dominios.txt -m sitemap -a "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"

# Un solo dominio, enumeración de usuarios
python3 wp_recon.py -u ejemplo.com -m users
```

---

## Detección de falsos positivos (soft-404)

Algunos servidores devuelven código `200 OK` para **cualquier** ruta, incluso las que no existen (páginas de error personalizadas sin código HTTP correcto). Esto generaría falsos positivos masivos en las comprobaciones de `wp-cli.phar` y sitemaps.

Para evitarlo, antes de comprobar las rutas reales, la herramienta:

1. Pide una ruta aleatoria que **sabe que no existe** (`no-existe-XXXXXX.phar` / `.xml`).
2. Si esa ruta también responde `200`, marca el dominio como "soft-404" y avisa en la salida.
3. Para cada ruta real que dé `200` en un dominio marcado como soft-404, hace una petición `GET` adicional y compara el **hash SHA-256** y la **longitud del contenido** contra la respuesta de la ruta inexistente.
4. Si coincide → **falso positivo confirmado**. Si el contenido difiere → **hallazgo confirmado por GET**.

Esto asegura que cada ✔ en la salida está confirmado por contenido real, no solo por código de estado.

---

## Formato de salida

```
[+] ejemplo.com  (UA: Mozilla/5.0 ...)
  [Enumeración de usuarios]
    Sin exposición detectada ✘ (bien sanitizado)
  [Versión de WordPress]
    https://ejemplo.com/license.txt ✘
    meta generator ✔ 6.5.2
  [wp-cli.phar expuesto]
    https://ejemplo.com/wp-cli.phar ✘
    https://ejemplo.com/wp-cli.local.phar ✘
  [Sitemaps]
    https://ejemplo.com/sitemap.xml ✔ (200)
    https://ejemplo.com/wp-sitemap.xml ✘ (404)
```

Con `-o resultado.txt`, se genera el mismo contenido sin códigos de color ANSI, listo para pegar en un anexo de informe.

---

## Aviso legal

Esta herramienta se proporciona con fines educativos y de auditoría de seguridad **autorizada**. El autor no se responsabiliza del uso indebido de esta herramienta. Antes de usarla contra cualquier dominio, asegúrate de tener autorización explícita y por escrito del propietario del sistema.

---

## Licencia

MIT
