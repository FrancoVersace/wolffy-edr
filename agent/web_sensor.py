"""Sensor web de Wolffy: proxy inverso que registra cada peticion en JSON.

Los logs de acceso no guardan el cuerpo de los POST, que es justo donde viaja la
inyeccion SQL de un formulario de login (`usuario=admin'--`). Este sensor se pone
delante de la aplicacion, reenvia todo sin modificarlo y escribe una linea JSON
por peticion en data/logs/web_sensor.log, que el monitor web lee de forma automatica.

    python wolffy.py sensor --listen 0.0.0.0:8080 --upstream http://127.0.0.1:5000

Solo detecta y registra: no bloquea nada. Pensado para laboratorios y aplicaciones
propias; para produccion es mejor un log de nginx/Apache con el cuerpo incluido.
"""
from __future__ import annotations

import http.client
import json
import logging
import os
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from common.paths import LOG_DIR, ensure_dirs

log = logging.getLogger("wolffy.sensor")

MAX_BODY_LOG = 4096
MAX_BODY_FORWARD = 32 * 1024 * 1024
HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade",
}
TEXT_TYPES = ("application/x-www-form-urlencoded", "application/json", "text/", "application/xml",
              "application/graphql", "multipart/form-data")


class _Writer:
    def __init__(self, path, max_bytes=20 * 1024 * 1024):
        self.path = path
        self.max_bytes = max_bytes
        self.lock = threading.Lock()

    def _rotate(self):
        try:
            if os.path.getsize(self.path) < self.max_bytes:
                return
        except OSError:
            return
        try:
            os.replace(self.path, f"{self.path}.1")
        except OSError:
            # En Windows el agente mantiene el archivo abierto: se vacia en su lugar
            # (el monitor detecta el truncado y sigue leyendo desde el principio).
            open(self.path, "w").close()

    def write(self, record):
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self.lock:
            self._rotate()
            with open(self.path, "a", encoding="utf-8") as handle:
                handle.write(line)


def _loggable_body(raw, content_type):
    if not raw:
        return ""
    content_type = (content_type or "").lower()
    if content_type and not content_type.startswith(TEXT_TYPES):
        return f"<{len(raw)} bytes {content_type.split(';')[0]}>"
    return raw[:MAX_BODY_LOG].decode("utf-8", "replace")


def make_handler(upstream, writer, timeout):
    target = urlsplit(upstream)
    if target.scheme not in ("http", "https") or not target.hostname:
        raise ValueError("--upstream debe ser una URL http(s)://host:puerto")
    connection_cls = http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
    base_path = target.path.rstrip("/")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "WolffySensor"

        def log_message(self, *_):
            pass

        def _proxy(self):
            started = time.monotonic()
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY_FORWARD:
                self.send_error(413)
                return
            body = self.rfile.read(length) if length else b""
            headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP_HEADERS}
            headers["X-Forwarded-For"] = self.client_address[0]
            status, reason, response_headers, payload = 502, "Bad Gateway", [], b"upstream no disponible"
            try:
                conn = connection_cls(target.hostname, target.port, timeout=timeout)
                conn.request(self.command, base_path + self.path, body=body or None, headers=headers)
                response = conn.getresponse()
                status, reason = response.status, response.reason
                response_headers = response.getheaders()
                payload = response.read()
                conn.close()
            except (OSError, http.client.HTTPException) as exc:
                log.warning("upstream %s no responde: %s", upstream, exc)

            self.send_response(status, reason)
            for key, value in response_headers:
                if key.lower() not in HOP_HEADERS and key.lower() != "content-length":
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)

            writer.write({
                "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                "source": "wolffy_sensor",
                "client_ip": self.client_address[0],
                "method": self.command,
                "url": self.path,
                "status": status,
                "user_agent": self.headers.get("User-Agent", ""),
                "referer": self.headers.get("Referer", ""),
                "host": self.headers.get("Host", ""),
                "body": _loggable_body(body, self.headers.get("Content-Type")),
                "duration_ms": round((time.monotonic() - started) * 1000),
            })

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _proxy

    return Handler


def serve(listen, upstream, timeout=30.0):
    ensure_dirs()
    host, _, port = listen.rpartition(":")
    writer = _Writer(LOG_DIR / "web_sensor.log")
    server = ThreadingHTTPServer((host or "127.0.0.1", int(port)), make_handler(upstream, writer, timeout))
    server.daemon_threads = True
    log.info("sensor web en http://%s:%s -> %s (registro: %s)", host or "127.0.0.1", port, upstream, writer.path)
    try:
        server.serve_forever()
    finally:
        server.server_close()
