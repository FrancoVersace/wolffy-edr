"""Lee los logs de acceso de servidores web y emite eventos `web_request`.

Una inyeccion SQL llega al equipo victima dentro de una peticion HTTP: no crea
procesos ni archivos, asi que los monitores de procesos y red no la ven. Este
monitor sigue los logs de nginx, Apache, IIS, XAMPP y del sensor de Wolffy
(`python wolffy.py sensor`), normaliza cada peticion y deja que las reglas
WLF-5xxx decidan.

Formatos soportados, detectados linea a linea:
  - combined / common (nginx y Apache por defecto)
  - W3C extendido de IIS (cabecera `#Fields:`)
  - JSON por linea (sensor de Wolffy, `log_format ... escape=json` de nginx, apps propias)
"""
from __future__ import annotations

import glob
import json
import os
import re
import sys
from pathlib import Path

from common.paths import LOG_DIR

from .base import BaseMonitor
from .web_inspect import build_event

SENSOR_LOG = LOG_DIR / "web_sensor.log"
MAX_LINES_PER_POLL = 5000
MAX_LINE = 65536

# (patron glob, solo_el_mas_reciente_por_carpeta)
DEFAULT_GLOBS = {
    "linux": [
        ("/var/log/nginx/*access*.log", False),
        ("/var/log/apache2/*access*.log", False),
        ("/var/log/httpd/*access*log", False),
        ("/var/log/lighttpd/access.log", False),
        ("/opt/lampp/logs/access_log", False),
    ],
    "darwin": [
        ("/usr/local/var/log/nginx/*access*.log", False),
        ("/opt/homebrew/var/log/nginx/*access*.log", False),
        ("/var/log/apache2/access_log", False),
        ("/usr/local/var/log/httpd/access_log", False),
        ("/opt/homebrew/var/log/httpd/access_log", False),
        ("/Applications/XAMPP/logs/access_log", False),
        ("/Applications/MAMP/logs/apache_access.log", False),
    ],
    "windows": [
        ("C:/inetpub/logs/LogFiles/W3SVC*/u_ex*.log", True),
        ("C:/xampp/apache/logs/access.log", False),
        ("C:/wamp64/logs/access.log", False),
        ("C:/laragon/bin/apache/*/logs/access.log", False),
        ("C:/nginx/logs/access.log", False),
        ("C:/tools/nginx*/logs/access.log", False),
    ],
}

_COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}|-) (?P<size>\S+)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<agent>(?:[^"\\]|\\.)*)")?'
)
_REQUEST = re.compile(r"^(?P<method>[A-Za-z]{3,10}) (?P<url>.+?)(?: HTTP/[\d.]+)?$")

_JSON_KEYS = {
    "client_ip": ("client_ip", "remote_addr", "remote_ip", "ip", "clientip", "c-ip"),
    "method": ("method", "request_method", "verb"),
    "url": ("url", "request_uri", "uri", "path", "cs-uri-stem"),
    "query": ("query", "query_string", "args", "cs-uri-query"),
    "status": ("status", "status_code", "response_status", "sc-status"),
    "user_agent": ("user_agent", "http_user_agent", "agent", "ua"),
    "referer": ("referer", "http_referer", "referrer"),
    "body": ("body", "request_body", "post_data"),
    "host": ("host", "http_host", "server_name"),
    "request": ("request",),
}


def current_platform():
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "darwin"
    return "linux"


def _unescape_apache(text):
    return (text or "").replace('\\"', '"').replace("\\\\", "\\")


def _split_request(request):
    request = _unescape_apache(request)
    match = _REQUEST.match(request)
    if match:
        return match.group("method"), match.group("url")
    # Peticion malformada (escaneres y payloads crudos): se analiza entera.
    return "", request


def parse_combined(line, source="", log_file=""):
    match = _COMBINED.match(line)
    if not match:
        return None
    method, url = _split_request(match.group("request"))
    return build_event(
        source=source or "access_log",
        client_ip=match.group("ip"),
        method=method,
        url=url,
        status=match.group("status"),
        user_agent=_unescape_apache(match.group("agent") or ""),
        referer=_unescape_apache(match.group("referer") or ""),
        log_file=log_file,
    )


def _first(data, key):
    for name in _JSON_KEYS[key]:
        value = data.get(name)
        if value not in (None, "", "-"):
            return value
    return None


def parse_json(line, source="", log_file=""):
    try:
        data = json.loads(line)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    method = _first(data, "method") or ""
    url = _first(data, "url") or ""
    request = _first(data, "request")
    if request and not url:
        method, url = _split_request(str(request))
    query = _first(data, "query")
    if query and "?" not in str(url):
        url = f"{url}?{query}"
    body = _first(data, "body")
    if isinstance(body, (dict, list)):
        body = json.dumps(body, separators=(",", ":"))
    duration = data.get("duration_ms")
    return build_event(
        source=str(data.get("source") or source or "json_log"),
        client_ip=str(_first(data, "client_ip") or ""),
        method=str(method),
        url=str(url),
        status=_first(data, "status"),
        user_agent=str(_first(data, "user_agent") or ""),
        referer=str(_first(data, "referer") or ""),
        body=str(body or ""),
        host=str(_first(data, "host") or ""),
        log_file=log_file,
        duration_ms=duration if isinstance(duration, (int, float)) else None,
    )


def parse_w3c(line, fields, log_file=""):
    values = line.split(" ")
    if len(values) != len(fields):
        return None
    row = dict(zip(fields, values))

    def get(name):
        value = row.get(name, "-")
        return "" if value == "-" else value

    url = get("cs-uri-stem")
    query = get("cs-uri-query")
    if query:
        url = f"{url}?{query}"
    return build_event(
        source="iis",
        client_ip=get("c-ip"),
        method=get("cs-method"),
        url=url,
        status=get("sc-status"),
        # IIS sustituye los espacios del User-Agent por '+'.
        user_agent=get("cs(User-Agent)").replace("+", " "),
        referer=get("cs(Referer)"),
        host=get("cs-host"),
        log_file=log_file,
        duration_ms=int(get("time-taken")) if get("time-taken").isdigit() else None,
    )


class LogParser:
    """Estado de parseo de un archivo: el formato W3C depende de su cabecera."""

    def __init__(self, path=""):
        self.path = path
        self.fields = None
        self.source = "wolffy_sensor" if path and Path(path).name == SENSOR_LOG.name else ""

    def parse(self, line):
        line = line.strip()
        if not line:
            return None
        if line.startswith("#"):
            if line.startswith("#Fields:"):
                self.fields = line[len("#Fields:"):].split()
            return None
        if line.startswith("{"):
            return parse_json(line, self.source, self.path)
        if self.fields:
            event = parse_w3c(line, self.fields, self.path)
            if event:
                return event
        return parse_combined(line, self.source, self.path)


class _Tail:
    def __init__(self, path, from_start):
        self.path = path
        self.parser = LogParser(path)
        self.handle = None
        self.identity = None
        self.offset = 0
        self.pending = b""
        self.from_start = from_start

    def _open(self):
        self.handle = open(self.path, "rb")
        stat = os.fstat(self.handle.fileno())
        self.identity = (stat.st_dev, stat.st_ino)
        if self.from_start:
            self.offset = 0
        else:
            self.offset = stat.st_size
            self._learn_header()
        self.handle.seek(self.offset)
        self.from_start = True  # tras una rotacion el archivo nuevo se lee entero

    def _learn_header(self):
        """IIS escribe `#Fields:` al principio: hay que leerlo aunque se empiece al final."""
        self.handle.seek(0)
        for raw in self.handle.read(16384).splitlines():
            if raw.startswith(b"#Fields:"):
                self.parser.parse(raw.decode("utf-8", "replace"))

    def close(self):
        if self.handle:
            self.handle.close()
        self.handle = None

    def read_lines(self):
        if self.handle is None:
            self._open()
        try:
            stat = os.stat(self.path)
        except OSError:
            self.close()
            return []
        if (stat.st_dev, stat.st_ino) != self.identity or stat.st_size < self.offset:
            self.close()
            self.from_start = True
            self.pending = b""
            self._open()
        if stat.st_size == self.offset:
            return []
        chunk = self.handle.read(MAX_LINE * 64)
        self.offset = self.handle.tell()
        data = self.pending + chunk
        lines = data.split(b"\n")
        self.pending = lines.pop()
        if len(self.pending) > MAX_LINE:
            self.pending = b""
        return [raw.decode("utf-8", "replace") for raw in lines[:MAX_LINES_PER_POLL]]


def discover(config, platform_name=None):
    platform_name = platform_name or current_platform()
    paths = config.get("paths", "auto")
    patterns = []
    if paths == "auto" or paths is None:
        patterns.extend(DEFAULT_GLOBS.get(platform_name, []))
        patterns.append((str(SENSOR_LOG), False))
    elif isinstance(paths, list):
        patterns.extend((str(p), False) for p in paths)
    patterns.extend((str(p), False) for p in (config.get("extra_paths") or []))

    found = []
    for pattern, newest_only in patterns:
        matches = [m for m in glob.glob(os.path.expanduser(pattern)) if os.path.isfile(m)]
        if newest_only:
            by_dir = {}
            for match in matches:
                folder = os.path.dirname(match)
                if folder not in by_dir or os.path.getmtime(match) > os.path.getmtime(by_dir[folder]):
                    by_dir[folder] = match
            matches = list(by_dir.values())
        for match in matches:
            normalized = os.path.normcase(os.path.abspath(match))
            if normalized not in {os.path.normcase(os.path.abspath(f)) for f in found}:
                found.append(match)
    return found


class WebLogMonitor(BaseMonitor):
    label = "web"

    def __init__(self, emit, config, ctx):
        super().__init__(emit, ctx)
        self.config = config
        self.interval = float(config.get("scan_interval", 1.0))
        self.rediscover = float(config.get("rediscover_interval", 10))
        self.forward_all = bool(config.get("forward_all", False))
        self.tails = {}
        self._announced = False

    def _refresh_files(self, first):
        current = discover(self.config)
        for path in current:
            if path not in self.tails:
                # Al arrancar se ignora el historial; un archivo que aparece despues
                # (rotacion diaria de IIS, sensor recien iniciado) se lee completo.
                self.tails[path] = _Tail(path, from_start=not first)
                if not first:
                    self.log.info("nuevo log web: %s", path)
        for path in [p for p in self.tails if p not in current]:
            self.tails.pop(path).close()
        if first or not self._announced:
            if self.tails:
                self._announced = True
                self.log.info("monitor web activo (%d logs): %s", len(self.tails), ", ".join(self.tails))
            elif first:
                self.log.info("monitor web activo; sin logs de servidor web todavia "
                              "(usa 'python wolffy.py sensor' o monitors.web_logs.extra_paths)")

    def run(self):
        self._refresh_files(first=True)
        elapsed = 0.0
        while True:
            for path, tail in list(self.tails.items()):
                try:
                    for line in tail.read_lines():
                        event = tail.parser.parse(line)
                        if event is None:
                            continue
                        if not self.forward_all and not event["suspicious"]:
                            event["_local_only"] = True
                        self.emit(event)
                except PermissionError:
                    self.report_error("sin permisos para leer %s; ejecuta el agente con privilegios", path)
                except Exception:
                    self.report_error("error leyendo el log web %s", path)
            if self.wait(self.interval):
                for tail in self.tails.values():
                    tail.close()
                return
            elapsed += self.interval
            if elapsed >= self.rediscover:
                elapsed = 0.0
                try:
                    self._refresh_files(first=False)
                except Exception:
                    self.report_error("error buscando logs web")
