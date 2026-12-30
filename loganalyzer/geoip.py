"""GeoIP/ASN con bases DB-IP Lite (gratuitas, CC-BY, sin cuenta).

- Descarga bajo demanda (botón) los .mmdb de país y ASN de DB-IP a
  `geoip_data/`; una vez están, funciona 100% offline.
- Marcado de IPs privadas/RFC1918 (y loopback, link-local, etc.) SIN base,
  solo con la stdlib.
- Lectura con la librería `maxminddb` (opcional: si falta, solo RFC1918).

Atribución DB-IP Lite requerida al mostrar datos: "IP Geolocation by DB-IP"
(https://db-ip.com). El país/ASN solo aparece si se ha descargado la base.
"""
from __future__ import annotations

import datetime
import gzip
import ipaddress
import os
import shutil
import tempfile
import time
import urllib.request
from typing import Any, Optional

from . import tor as tor_mod

try:
    import maxminddb
    MMDB_OK = True
except Exception:  # noqa: BLE001
    maxminddb = None
    MMDB_OK = False

_ROOT = os.path.dirname(os.path.dirname(__file__))
GEO_DIR = os.path.join(_ROOT, "geoip_data")
COUNTRY_MMDB = os.path.join(GEO_DIR, "dbip-country-lite.mmdb")
ASN_MMDB = os.path.join(GEO_DIR, "dbip-asn-lite.mmdb")
_BASE = "https://download.db-ip.com/free/dbip-{kind}-lite-{ym}.mmdb.gz"

_readers: dict[str, Any] = {}
_mtimes: dict[str, float] = {}


# ---------------------------------------------------------------------------
# RFC1918 / IP privada (sin base de datos)
# ---------------------------------------------------------------------------
_PRIVATE_NETS = [ipaddress.ip_network(x) for x in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",   # RFC1918
    "127.0.0.0/8", "169.254.0.0/16",                   # loopback / link-local
    "::1/128", "fc00::/7", "fe80::/10",                 # IPv6 loopback/ULA/LL
)]


def plain_ip(ip: str) -> str:
    """La IP en su forma única, para agrupar y comparar: IPv6 abreviada y en
    minúsculas ('0:0:0:0:0:0:0:1' → '::1'), sin '%interfaz', y las IPv4 escritas
    como IPv6 en IPv4 ('::ffff:10.0.0.5' → '10.0.0.5'). Lo que no es una IP, tal
    cual."""
    try:
        a = ipaddress.ip_address(str(ip).split("%", 1)[0])
    except ValueError:
        return ip
    return str(getattr(a, "ipv4_mapped", None) or a)


def ip_forms(text: str, exact: bool = False) -> list[str]:
    """Las formas en que puede estar escrita una IP en un log, para buscarlas
    todas: '::1' → ['::1', '0:0:0:0:0:0:0:1', '0000:…:0001']. Si no es una IP,
    solo el propio texto. exact: para comparar el campo entero; una IPv4 incluye
    entonces sus formas ::ffff: (al buscar texto ya la contienen)."""
    try:
        a = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return [text]
    v4 = a if a.version == 4 else a.ipv4_mapped
    if v4:
        mapped = [f"::ffff:{v4}", f"0:0:0:0:0:ffff:{v4}"]
        forms = [text, str(v4), *mapped] if exact else ([text] if a.version == 4 else [text, *mapped])
    else:
        full = a.exploded
        forms = [text, a.compressed, ":".join(f"{int(g, 16):x}" for g in full.split(":")), full]
    return list(dict.fromkeys(f.lower() for f in forms))


def is_private(ip: str) -> Optional[bool]:
    """True si la IP es de red interna (RFC1918/loopback/link-local/ULA).
    Las de documentación (TEST-NET) se consideran externas a efectos de análisis."""
    try:
        a = ipaddress.ip_address(plain_ip(ip))
    except ValueError:
        return None
    return any(a in n for n in _PRIVATE_NETS)


# ---------------------------------------------------------------------------
# Lectura
# ---------------------------------------------------------------------------
def _reader(path: str):
    if not (MMDB_OK and os.path.exists(path)):
        return None
    mt = os.path.getmtime(path)
    if _readers.get(path) is None or _mtimes.get(path) != mt:
        try:
            _readers[path] = maxminddb.open_database(path)
            _mtimes[path] = mt
        except Exception:  # noqa: BLE001
            _readers[path] = None
    return _readers.get(path)


def lookup(ip: str) -> dict[str, Any]:
    """{ip, private, country, country_code, asn, org, tor}. País/ASN solo si hay
    base; tor solo si la IP está en la lista de nodos de salida (ver tor.py)."""
    priv = is_private(ip)
    out: dict[str, Any] = {"ip": ip, "private": priv, "country": None,
                           "country_code": None, "asn": None, "org": None,
                           "tor": None}
    if priv or priv is None:
        return out
    out["tor"] = tor_mod.lookup(ip)
    rc = _reader(COUNTRY_MMDB)
    if rc is not None:
        try:
            rec = rc.get(plain_ip(ip)) or {}
            c = rec.get("country") or {}
            out["country_code"] = c.get("iso_code")
            out["country"] = (c.get("names") or {}).get("en")
        except Exception:  # noqa: BLE001
            pass
    ra = _reader(ASN_MMDB)
    if ra is not None:
        try:
            rec = ra.get(plain_ip(ip)) or {}
            out["asn"] = rec.get("autonomous_system_number")
            out["org"] = rec.get("autonomous_system_organization")
        except Exception:  # noqa: BLE001
            pass
    return out


# ---------------------------------------------------------------------------
# Descarga (bajo demanda)
# ---------------------------------------------------------------------------
def _recent_months(n: int = 4) -> list[str]:
    """Últimos n meses como 'YYYY-MM' (la publicación del mes actual tarda)."""
    out = []
    d = datetime.date.today().replace(day=1)
    for _ in range(n):
        out.append(d.strftime("%Y-%m"))
        d = (d - datetime.timedelta(days=1)).replace(day=1)
    return out


def _download_one(kind: str, dest: str) -> str:
    last = None
    for ym in _recent_months():
        url = _BASE.format(kind=kind, ym=ym)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "loganalyzer"})
            data = urllib.request.urlopen(req, timeout=120).read()
            raw = gzip.decompress(data)
            with open(dest, "wb") as fh:
                fh.write(raw)
            return ym
        except Exception as e:  # noqa: BLE001
            last = e
            continue
    raise RuntimeError(f"no se pudo descargar dbip-{kind}-lite: {last}")


def refresh() -> dict:
    if not MMDB_OK:
        raise RuntimeError("falta la librería 'maxminddb' (pip install maxminddb)")
    os.makedirs(GEO_DIR, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="geoip_")
    try:
        cm = _download_one("country", os.path.join(tmp, "country.mmdb"))
        am = _download_one("asn", os.path.join(tmp, "asn.mmdb"))
        shutil.move(os.path.join(tmp, "country.mmdb"), COUNTRY_MMDB)
        shutil.move(os.path.join(tmp, "asn.mmdb"), ASN_MMDB)
        _readers.clear(); _mtimes.clear()
        return {"country": cm, "asn": am, **status()}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def status() -> dict:
    def info(p):
        if not os.path.exists(p):
            return None
        return time.strftime("%Y-%m-%d", time.gmtime(os.path.getmtime(p)))
    return {"maxminddb": MMDB_OK,
            "country": info(COUNTRY_MMDB), "asn": info(ASN_MMDB),
            "tor": tor_mod.status()}


def refresh_all() -> dict:
    """Bases GeoIP y lista de Tor, por separado: si falla una, la otra se
    actualiza igual (el fallo va en `errors`). Solo lanza si fallan las dos."""
    errors = []
    for name, fn in (("GeoIP (DB-IP Lite)", refresh), ("Tor exit list", tor_mod.refresh)):
        try:
            fn()
        except Exception as e:  # noqa: BLE001
            errors.append(f"{name}: {str(e)[:200]}")
    if len(errors) == 2:
        raise RuntimeError("; ".join(errors))
    return {**status(), "errors": errors}


# ---------------------------------------------------------------------------
# Auto-actualización al arrancar (no bloqueante)
# ---------------------------------------------------------------------------
def _age_days(p: str):
    if not os.path.exists(p):
        return None
    return (time.time() - os.path.getmtime(p)) / 86400.0


def needs_update(max_age_days: int = 30) -> bool:
    """True si falta alguna base o tiene más de max_age_days (DB-IP Lite se
    publica mensualmente, así que 30 días es el umbral natural)."""
    if not MMDB_OK:
        return False
    for p in (COUNTRY_MMDB, ASN_MMDB):
        age = _age_days(p)
        if age is None or age > max_age_days:
            return True
    return False


def auto_refresh_async(max_age_days: int = 30):
    """Lanza refresh() en un hilo demonio SOLO si la base falta o está caducada.
    No bloquea el arranque y es silenciosa ante cualquier error (p. ej. sin red,
    entornos aislados). Devuelve el hilo lanzado o None si no hacía falta."""
    if not needs_update(max_age_days):
        return None

    def _worker():
        try:
            refresh()
        except Exception:  # noqa: BLE001
            pass  # silencioso: sin red / aislado / sin permiso de salida

    import threading
    t = threading.Thread(target=_worker, daemon=True, name="geoip-autorefresh")
    t.start()
    return t
