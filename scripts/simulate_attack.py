#!/usr/bin/env python3
"""Genera actividad inocua que debe disparar reglas de Wolffy EDR.

    python wolffy.py simulate                 # todo
    python wolffy.py simulate --only web      # solo ataques web (inyeccion SQL y otros)
    python wolffy.py simulate --only host     # solo procesos y archivos
    python wolffy.py simulate --target http://127.0.0.1/dvwa/vulnerabilities/sqli/

La parte web levanta una aplicacion falsa en 127.0.0.1 detras del sensor de Wolffy
y le lanza los mismos payloads que usaria un atacante (o sqlmap). Con --target los
envia a una aplicacion tuya ya instalada (DVWA, XAMPP, IIS...) y la deteccion sale de
los logs de ese servidor. Usa --target solo contra equipos que sean tuyos.

Nada de lo que se ejecuta cambia el sistema: los comandos peligrosos se pasan a
`echo` para que aparezcan en la linea de comandos sin ejecutarse.
"""
import argparse
import base64
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

IS_WINDOWS = os.name == "nt"

# (metodo, ruta, cuerpo, que deberia detectar)
WEB_PAYLOADS = [
    ("GET", "/producto.php?id=1' OR '1'='1", None, "WLF-5002 tautologia"),
    ("GET", "/producto.php?id=1%27%20OR%201=1--%20-", None, "WLF-5002 codificado en URL"),
    ("GET", "/producto.php?id=1%2527%2520or%25201%253D1", None, "WLF-5002 doble codificacion"),
    ("GET", "/producto.php?id=-1 UNION ALL SELECT NULL,user(),version()--", None, "WLF-5001 UNION"),
    ("GET", "/producto.php?id=1/**/UNION/**/SELECT/**/1,2,3", None, "WLF-5001 con comentarios"),
    ("GET", "/producto.php?id=1 AND SLEEP(1)", None, "WLF-5003 por tiempo"),
    ("GET", "/producto.php?id=1 AND EXTRACTVALUE(1,CONCAT(0x5c,@@version))", None, "WLF-5004 por error"),
    ("GET", "/producto.php?id=1 ORDER BY 9--", None, "WLF-5004 enumeracion de columnas"),
    ("GET", "/producto.php?id=1; DROP TABLE usuarios--", None, "WLF-5005 destructiva"),
    ("POST", "/login", "usuario=admin%27--&clave=x", "WLF-5002 bypass de login en el cuerpo"),
    ("POST", "/api/login", '{"usuario":{"$ne":null},"clave":{"$ne":null}}', "WLF-5013 NoSQL"),
    ("GET", "/descargar?archivo=../../../../etc/passwd", None, "WLF-5010 recorrido de directorios"),
    ("GET", "/buscar?q=<script>alert(1)</script>", None, "WLF-5011 XSS"),
    ("GET", "/ping?ip=127.0.0.1;whoami", None, "WLF-5012 inyeccion de comandos"),
]
SQLMAP_UA = "sqlmap/1.8#stable (https://sqlmap.org)"


def step(text):
    print(f"\n[sim] {text}", flush=True)


def run_cmd(cmd):
    try:
        subprocess.run(cmd, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
    except FileNotFoundError:
        print(f"      -> omitido, comando no encontrado: {cmd[0]}")
    except subprocess.TimeoutExpired:
        print(f"      -> {cmd[0]} tardo demasiado; se continua")


class _FakeApp(BaseHTTPRequestHandler):
    """Aplicacion de prueba: no tiene base de datos, solo imita sus errores."""

    def log_message(self, *_):
        pass

    def _reply(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        raw = urllib.parse.unquote(self.path + body)
        broken = "'" in raw or '"' in raw
        status = 500 if broken else 200
        payload = (b"You have an error in your SQL syntax" if broken else b"ok")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = _reply


def _send(base, method, path, body, user_agent):
    quoted = urllib.parse.quote(path, safe="/?&=%:;$[]{}'\"()<>,*!@|")
    data = body.encode() if body else None
    headers = {"User-Agent": user_agent}
    if body:
        headers["Content-Type"] = "application/json" if body.startswith("{") else "application/x-www-form-urlencoded"
    request = urllib.request.Request(base.rstrip("/") + quoted, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except (urllib.error.URLError, OSError) as exc:
        return f"sin respuesta ({exc.__class__.__name__})"


def simulate_web(target=None):
    sensor = app = None
    if target:
        base = target
        step(f"Ataques web contra {base} (la deteccion sale de los logs de ese servidor)")
    else:
        from agent import web_sensor
        from common.paths import LOG_DIR, ensure_dirs

        ensure_dirs()
        app = ThreadingHTTPServer(("127.0.0.1", 0), _FakeApp)
        threading.Thread(target=app.serve_forever, daemon=True).start()
        upstream = f"http://127.0.0.1:{app.server_address[1]}"
        writer = web_sensor._Writer(LOG_DIR / "web_sensor.log")
        sensor = ThreadingHTTPServer(("127.0.0.1", 0), web_sensor.make_handler(upstream, writer, 10))
        threading.Thread(target=sensor.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{sensor.server_address[1]}"
        step(f"Aplicacion de prueba en {upstream} detras del sensor de Wolffy en {base}")
        print(f"      registro: {writer.path}")

    try:
        for method, path, body, expected in WEB_PAYLOADS:
            status = _send(base, method, path, body, "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0")
            print(f"      {method:4} {path[:60]:60} -> {status}   ({expected})")
        step("WLF-5006 / WLF-5008: rafaga con User-Agent de sqlmap")
        for i in range(10):
            _send(base, "GET", f"/producto.php?id={i}' AND {i}={i}-- -", None, SQLMAP_UA)
        print("      10 peticiones enviadas")
    finally:
        for server in (sensor, app):
            if server:
                server.shutdown()
                server.server_close()


def simulate_host():
    step("WLF-2001: Ejecucion de herramienta SQL injection (falso sqlmap)")
    if IS_WINDOWS:
        run_cmd(["powershell", "-c", "Copy-Item $env:SystemRoot\\System32\\PING.EXE $env:TEMP\\sqlmap.exe -Force; "
                 "& $env:TEMP\\sqlmap.exe -n 3 127.0.0.1 | Out-Null; Remove-Item $env:TEMP\\sqlmap.exe"])
    else:
        run_cmd(["sh", "-c", "cp /bin/sleep /tmp/sqlmap && /tmp/sqlmap 2; rm -f /tmp/sqlmap"])

    step("WLF-2002: Script con patrones SQL injection")
    run_cmd([sys.executable, "-c", "import time; print('UNION SELECT 1,2,3'); time.sleep(2)"])

    if IS_WINDOWS:
        step("WLF-1101: PowerShell con comando codificado")
        enc = base64.b64encode('Write-Host "Wolffy Test"; Start-Sleep 2'.encode("utf-16-le")).decode()
        run_cmd(["powershell", "-EncodedCommand", enc])

        step("WLF-1104: mshta con script inline (en Windows 11 reciente se cierra al instante y puede no verse)")
        try:
            subprocess.Popen(["mshta", "javascript:setTimeout(function(){close();}, 2000);"])
            time.sleep(1)
        except FileNotFoundError:
            print("      -> omitido, mshta no disponible")

        step("WLF-1106: Intento de deshabilitar Windows Defender (solo texto)")
        run_cmd(["powershell", "-c", "Write-Host 'Set-MpPreference -DisableRealtimeMonitoring test'; Start-Sleep 2"])

        step("WLF-3010: Agregar usuario a Administradores (solo texto, no se ejecuta)")
        run_cmd(["cmd", "/c", "echo net localgroup Administrators wolffy_sim /add & ping -n 3 127.0.0.1 >nul"])

        step("WLF-3009: Borrado de logs con wevtutil (solo texto, no se ejecuta)")
        run_cmd(["cmd", "/c", "echo wevtutil cl System & ping -n 3 127.0.0.1 >nul"])
    else:
        step("WLF-1021: Uso sospechoso de sudo (no interactivo: si pide clave, se omite)")
        run_cmd(["sudo", "-n", "bash", "-c", "sleep 2"])

        step("WLF-3012: Archivo oculto en /tmp")
        hidden = "/tmp/.hidden_wolffy_test"
        run_cmd(["touch", hidden])
        time.sleep(1)
        if os.path.exists(hidden):
            os.remove(hidden)

    step("WLF-1010/1011: Simulacion de ransomware en Descargas (se borra al terminar)")
    downloads = Path.home() / "Downloads"
    downloads.mkdir(exist_ok=True)
    workdir = tempfile.mkdtemp(prefix="wolffy_sim_", dir=str(downloads))
    try:
        for i in range(10):
            with open(os.path.join(workdir, f"doc_{i}.txt.locked"), "w") as handle:
                handle.write("x")
            time.sleep(0.1)
        with open(os.path.join(workdir, "HOW_TO_DECRYPT_FILES.txt"), "w") as handle:
            handle.write("simulacion de Wolffy")
        time.sleep(3)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description="Simulacion inocua de ataques para Wolffy EDR")
    parser.add_argument("--only", choices=("all", "web", "host"), default="all")
    parser.add_argument("--target", help="URL de una aplicacion web propia a la que enviar los payloads")
    args = parser.parse_args()

    print("Iniciando simulacion. Revisa el dashboard de Wolffy en 15-20 segundos.")
    if args.only in ("all", "web"):
        simulate_web(args.target)
    if args.only in ("all", "host"):
        simulate_host()
    print("\n[sim] Listo. Las alertas deberian aparecer pronto.")


if __name__ == "__main__":
    main()
