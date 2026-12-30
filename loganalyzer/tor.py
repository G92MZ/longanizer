"""Nodos de salida de Tor (lista pública del Tor Project).

- Descarga https://check.torproject.org/torbulkexitlist a
  `geoip_data/tor_exits.tsv`; una vez está, funciona 100% offline. Sin red se
  sigue usando la última copia.
- No guarda listas históricas: una sola línea por IP con la primera y la última
  lista en la que apareció (`ip<TAB>primera<TAB>última`). Así también se
  reconocen nodos que ya no están activos.

La lista es de HOY, no de la fecha del log: una coincidencia es un indicio, y
que una IP no salga no descarta Tor (por eso nunca se etiqueta «no es Tor»).
Para confirmar una IP en una fecha: https://metrics.torproject.org/exonerator.html
"""
from __future__ import annotations

import ipaddress
import os
import threading
import time
import urllib.request
from typing import Any, Optional

_ROOT = os.path.dirname(os.path.dirname(__file__))
TOR_FILE = os.path.join(_ROOT, "geoip_data", "tor_exits.tsv")
URL = "https://check.torproject.org/torbulkexitlist"
# La lista real tiene más de mil IPs: con menos, la respuesta no es la lista.
_MIN_IPS = 50

_lock = threading.Lock()
_cache: dict[str, Any] = {"mtime": None, "updated": None, "ips": {}}


def _norm(ip: str) -> Optional[str]:
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    mapped = getattr(a, "ipv4_mapped", None)   # ::ffff:1.2.3.4
    return str(mapped or a)


def _load() -> dict[str, Any]:
    """Lista en memoria; se relee solo si el fichero ha cambiado."""
    global _cache
    try:
        mt = os.stat(TOR_FILE).st_mtime_ns
    except OSError:
        return {"mtime": None, "updated": None, "ips": {}}
    c = _cache
    if c["mtime"] == mt:
        return c
    ips: dict[str, tuple[str, str]] = {}
    updated = None
    try:
        with open(TOR_FILE, encoding="utf-8") as fh:
            for line in fh:
                p = line.rstrip("\n").split("\t")
                if p[0] == "#updated" and len(p) == 2:
                    updated = p[1]
                elif len(p) == 3:
                    ips[p[0]] = (p[1], p[2])
    except (OSError, UnicodeDecodeError):
        return {"mtime": None, "updated": None, "ips": {}}
    _cache = {"mtime": mt, "updated": updated, "ips": ips}
    return _cache


def lookup(ip: str) -> Optional[dict[str, Any]]:
    """{first_seen, last_seen, current} si la IP está en la lista; None si no
    está o no hay lista. `current`: sigue en la última lista descargada."""
    c = _load()
    if not c["ips"]:
        return None
    hit = c["ips"].get(ip) or c["ips"].get(_norm(ip) or "")
    if not hit:
        return None
    return {"first_seen": hit[0], "last_seen": hit[1],
            "current": hit[1] == c["updated"]}


def label(hit: Optional[dict[str, Any]]) -> Optional[str]:
    """Texto corto con las fechas de lista: 'exit 2026-11-02 → 2026-12-30'."""
    if not hit:
        return None
    a, b = hit["first_seen"], hit["last_seen"]
    return f"exit {b}" if a == b else f"exit {a} → {b}"


def refresh() -> dict[str, Any]:
    """Descarga la lista y la fusiona con la que hubiera."""
    req = urllib.request.Request(URL, headers={"User-Agent": "loganalyzer"})
    with urllib.request.urlopen(req, timeout=30) as r:
        text = r.read(5_000_000).decode("utf-8", "replace")
    new = {n for n in map(_norm, text.split()) if n}
    if len(new) < _MIN_IPS:
        raise RuntimeError(f"respuesta inesperada de {URL} ({len(new)} IPs)")
    today = time.strftime("%Y-%m-%d", time.gmtime())
    with _lock:
        ips = dict(_load()["ips"])
        for ip in new:
            ips[ip] = (ips[ip][0] if ip in ips else today, today)
        # Una segunda descarga el mismo día puede traer menos IPs: las que ya
        # se vieron hoy conservan la fecha, que sigue siendo cierta.
        os.makedirs(os.path.dirname(TOR_FILE), exist_ok=True)
        tmp = TOR_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(f"#updated\t{today}\n")
            for ip in sorted(ips):
                fh.write(f"{ip}\t{ips[ip][0]}\t{ips[ip][1]}\n")
        os.replace(tmp, TOR_FILE)
    return status()


def status() -> dict[str, Any]:
    c = _load()
    return {"updated": c["updated"], "known": len(c["ips"]),
            "current": sum(1 for v in c["ips"].values() if v[1] == c["updated"])}


def auto_refresh_async(max_age_hours: int = 24):
    """Al arrancar: descarga en segundo plano SOLO si la lista falta o tiene
    más de max_age_hours. Silenciosa sin red."""
    try:
        if time.time() - os.path.getmtime(TOR_FILE) < max_age_hours * 3600:
            return None
    except OSError:
        pass

    def _worker():
        try:
            refresh()
        except Exception:  # noqa: BLE001
            pass

    t = threading.Thread(target=_worker, daemon=True, name="tor-autorefresh")
    t.start()
    return t
