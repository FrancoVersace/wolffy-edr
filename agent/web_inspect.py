"""Normalizacion de peticiones web para que las reglas vean el payload real.

Un atacante rara vez envia `' or 1=1--` tal cual: lo codifica en URL (a veces dos
veces), mete comentarios SQL entre palabras (`UNION/**/SELECT`, `/*!50000UNION*/`)
o deja que Apache lo escape como `\\x27`. Las reglas evaluan el campo `payload`,
que deshace todo eso y queda en minusculas con espacios simples.
"""
from __future__ import annotations

import html
import re
from urllib.parse import unquote_plus

MAX_PAYLOAD = 8192
MAX_BODY = 4096

_HEX_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})")
_SQL_COMMENT_OPEN = re.compile(r"/\*!?\d*")
_SPACES = re.compile(r"\s+")

# Senales baratas para decidir si una peticion merece enviarse al servidor.
# No sustituye a las reglas: solo evita reenviar millones de peticiones normales.
_SUSPICIOUS = re.compile(
    r"('|\"|`|--|#|;|<|>|\.\./|\.\.\\|\$\(|\|\||&&|\bunion\b|\bselect\b|\bsleep\s*\(|"
    r"\bbenchmark\s*\(|\bwaitfor\b|information_schema|\bor\s+\d|\band\s+\d|"
    r"\bexec\b|xp_cmdshell|/etc/passwd|win\.ini|php://|file://|\$ne\b|\$where\b|"
    r"\[\$|javascript:|onerror|onload|<script)"
)


def decode(text: str, rounds: int = 3) -> str:
    """Deshace codificacion URL repetida y escapes \\xNN de los logs de Apache."""
    value = _HEX_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text or "")
    for _ in range(rounds):
        decoded = unquote_plus(value)
        if decoded == value:
            break
        value = decoded
    return html.unescape(value)


def normalize(*parts: str) -> str:
    """Payload comparable: decodificado, sin comentarios SQL, en minusculas."""
    joined = " ".join(p for p in parts if p)
    value = decode(joined).replace("\x00", "")
    value = _SQL_COMMENT_OPEN.sub(" ", value).replace("*/", " ")
    value = _SPACES.sub(" ", value).strip().lower()
    return value[:MAX_PAYLOAD]


def looks_suspicious(payload: str, status=None) -> bool:
    if isinstance(status, int) and status >= 400:
        return True
    return bool(payload) and _SUSPICIOUS.search(payload) is not None


def build_event(*, source, client_ip="", method="", url="", status=None, user_agent="",
                referer="", body="", log_file="", host="", duration_ms=None):
    """Evento `web_request` con los campos que usan las reglas WLF-5xxx."""
    url = url or ""
    path, _, query = url.partition("?")
    body = (body or "")[:MAX_BODY]
    try:
        status = int(status) if status not in (None, "", "-") else None
    except (TypeError, ValueError):
        status = None
    payload = normalize(url, body)
    event = {
        "type": "web_request",
        "source": source,
        "client_ip": client_ip or "",
        "method": (method or "").upper(),
        "url": url[:MAX_PAYLOAD],
        "path": decode(path)[:1024],
        "query": query[:MAX_PAYLOAD],
        "status": status,
        "user_agent": (user_agent or "")[:512],
        "referer": (referer or "")[:1024],
        "payload": payload,
        "log_file": log_file,
    }
    if body:
        event["body"] = body
    if host:
        event["host"] = host
    if duration_ms is not None:
        event["duration_ms"] = duration_ms
    event["suspicious"] = looks_suspicious(payload, status) or looks_suspicious(normalize(user_agent))
    return event
