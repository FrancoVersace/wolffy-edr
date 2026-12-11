# Wolffy EDR

Sistema de deteccion y respuesta en endpoints: un agente que vigila procesos, archivos, red y las peticiones que recibe su servidor web, un motor de reglas YAML y un servidor con API REST y dashboard web. Funciona en Linux, macOS y Windows con Python 3.9 o superior.

## Inicio rapido

```bash
python wolffy.py install     # crea .venv e instala dependencias
python wolffy.py start       # servidor + agente (Ctrl+C para detener)
```

Dashboard: http://127.0.0.1:8000

Para vigilar archivos del sistema (`/etc`, `/root`, otros usuarios) y ver todas las conexiones de red, ejecuta el agente con privilegios (`sudo python wolffy.py start` en Linux/macOS, terminal de administrador en Windows). Sin ellos funciona igual, pero con visibilidad parcial.

## Comandos

| Comando | Funcion |
|---|---|
| `install` | Crea `.venv`, instala dependencias y genera la clave compartida |
| `start [--background] [--no-agent]` | Inicia servidor y agente |
| `stop` | Detiene lo iniciado con `--background` |
| `status` | Estado de componentes, API y reglas |
| `server` / `agent` | Ejecuta un solo componente |
| `token [--secret]` | Muestra el token del dashboard y la clave de agentes |
| `check-rules [--file ruta]` | Valida un archivo de reglas |
| `test` | Ejecuta las pruebas |
| `sensor --upstream URL [--listen IP:PUERTO]` | Proxy que registra cada peticion web, con su cuerpo, para detectar inyecciones |
| `simulate [--only web\|host] [--target URL]` | Genera actividad inocua que dispara varias reglas |

## Varios equipos

1. En el servidor, en `config/server.yaml` pon `host: 0.0.0.0`. Al hacerlo se genera un token para el dashboard (`python wolffy.py token --secret`).
2. En cada equipo: `python wolffy.py install` y luego
   `python wolffy.py agent --server http://IP_SERVIDOR:8000 --secret CLAVE`.

Los agentes firman cada peticion con HMAC-SHA256 y marca de tiempo; el servidor rechaza firmas invalidas y peticiones repetidas fuera de una ventana de 5 minutos. Sin TLS el trafico viaja sin cifrar: en redes no confiables coloca un proxy inverso con HTTPS y usa `server.url: https://...` en el agente.

## Ataques web e inyeccion SQL

Una inyeccion SQL contra este equipo no crea procesos ni archivos: viaja dentro de una peticion HTTP. Por eso el agente incluye el monitor `web_logs`, que lee los logs de acceso del servidor web, decodifica cada peticion y la pasa por las reglas `WLF-5xxx`.

Se buscan solos los logs de nginx, Apache, IIS (`C:/inetpub/logs/LogFiles/W3SVC*`), XAMPP, WAMP y Laragon. Se leen los formatos combined/common, W3C de IIS y JSON por linea. Otra ruta se añade con `monitors.web_logs.extra_paths`.

Que se detecta:

| Regla | Ataque |
|---|---|
| WLF-5001 | `UNION SELECT` |
| WLF-5002 | Tautologias y comentarios: `' or '1'='1`, `admin'--` |
| WLF-5003 | A ciegas por tiempo: `SLEEP`, `PG_SLEEP`, `WAITFOR DELAY`, `BENCHMARK` |
| WLF-5004 | Por error o enumeracion: `EXTRACTVALUE`, `information_schema`, `@@version`, `ORDER BY n--` |
| WLF-5005 | Destructiva o con ejecucion: `; DROP TABLE`, `xp_cmdshell`, `INTO OUTFILE` (critica) |
| WLF-5006 / 5007 | User-Agent de sqlmap y de escaneres web |
| WLF-5008 | Campaña: 8 peticiones con SQLi del mismo cliente en 2 minutos (critica) |
| WLF-5009 | Errores 5xx provocados por entrada con comillas o SQL |
| WLF-5010 a 5017 | Recorrido de directorios, XSS, inyeccion de comandos y Log4Shell, NoSQL, fuerza bruta en login, enumeracion de rutas, web shells y archivos sensibles |
| WLF-5101 | El motor de base de datos lanza una shell (resultado de `xp_cmdshell` o `COPY ... PROGRAM`) |
| WLF-5102 | Script `.php`/`.aspx`/`.jsp` nuevo en la raiz web |

Antes de evaluar, la peticion se decodifica (URL doble, escapes `\xNN`, entidades HTML) y se quitan los comentarios SQL (`UNION/**/SELECT`, `/*!50000UNION*/`), de modo que las variantes ofuscadas tambien coinciden. Las reglas usan el campo `payload`, que es la URL mas el cuerpo, ya decodificados y en minusculas.

**Formularios POST.** Los logs de acceso no guardan el cuerpo de las peticiones, y es ahi donde va la inyeccion de un login (`usuario=admin'--`). Hay dos opciones:

- Poner el sensor de Wolffy delante de la aplicacion. Reenvia todo sin cambios y escribe `data/logs/web_sensor.log`, que el agente lee solo:

  ```bash
  python wolffy.py sensor --listen 0.0.0.0:8080 --upstream http://127.0.0.1:5000
  ```

  Los clientes entran por el puerto 8080. El sensor solo registra: no bloquea nada.
- En nginx, registrar el cuerpo en JSON y añadir ese log a `extra_paths`:

  ```nginx
  log_format wolffy escape=json '{"remote_addr":"$remote_addr","request":"$request","status":$status,'
                                '"http_user_agent":"$http_user_agent","request_body":"$request_body"}';
  access_log /var/log/nginx/wolffy.log wolffy;
  ```

Solo se envian al servidor las peticiones sospechosas. Las normales se evaluan en el agente, para los umbrales de fuerza bruta y enumeracion, y se descartan. Con `forward_all: true` se envian todas. Las IP de confianza, como un escaner autorizado, se excluyen con `allowlist.client_ips`, que admite rangos CIDR.

En el dashboard, el resumen muestra los **origenes de ataques web** agrupados por IP. El detalle de cada alerta enseña la peticion decodificada, el metodo, la ruta y la respuesta HTTP.

Para probarlo:

```bash
python wolffy.py simulate --only web                    # app de prueba local detras del sensor
python wolffy.py simulate --only web --target http://127.0.0.1/dvwa/vulnerabilities/sqli/
```

`--target` envia los payloads a una aplicacion tuya ya instalada; usalo solo contra equipos propios.

## Reglas

Las reglas estan en `config/rules.yaml` y se recargan en caliente cada pocos segundos.

```yaml
- id: WLF-1003
  name: Ejecucion desde directorio temporal
  severity: medium            # low | medium | high | critical
  event_type: process_start   # process_start | file_event | network_connect | listening_port | web_request
  platforms: [linux]          # opcional: linux, darwin, windows
  mitre: T1059
  cooldown: 120               # segundos sin repetir la misma alerta
  match:                      # lista = todas deben cumplirse; tambien all / any / not
    - {field: target, op: startswith_any, value: [/tmp/, /dev/shm/]}
  exclude:                    # si esto coincide, no hay alerta
    - {field: parent_name, op: in, value: [dpkg, apt, pip]}
  dedupe_by: [target]
  message: "Ejecucion desde {target} (usuario {username})"
```

Operadores: `eq`, `ne`, `contains`, `startswith`, `endswith`, `in`, `not_in`, `contains_any`, `startswith_any`, `endswith_any`, `regex`, `gt`, `gte`, `lt`, `lte`, `exists`. Umbrales de frecuencia con `threshold: {count, window, group_by, distinct}`.

Campos principales: procesos (`name`, `cmdline`, `target`, `exe`, `username`, `parent_name`), archivos (`action`, `path`, `filename`, `extension`, `content_changed`), red (`remote_ip`, `remote_port`, `process_name`, `process_path`, `remote_is_private`), web (`client_ip`, `method`, `path`, `query`, `status`, `user_agent`, `payload`, `body`). En Windows los nombres de proceso van sin `.exe`.

En los mensajes se puede usar cualquier campo del evento entre llaves, ademas de `{count}` (umbrales) y `{local_time}`.

Una regla con errores se omite y se registra; el resto sigue funcionando.

## Reducir falsos positivos

- Los eventos de archivos solo se emiten si el contenido realmente cambio (comparacion SHA-256), de modo que un `touch` o un guardado sin cambios no alerta.
- Se suprimen las alertas de persistencia y autenticacion durante instalaciones de paquetes.
- Las conexiones ya existentes al arrancar el agente no generan eventos.
- La deduplicacion y el `cooldown` evitan repeticiones.
- Lista de excepciones propia en `config/agent.yaml`:

```yaml
allowlist:
  rule_ids: [WLF-1004]
  process_names: [nmap]
  paths: [/opt/laboratorio/]
  command_patterns: ['mi-script-interno']
  client_ips: [10.0.0.50, 192.168.1.0/24]   # clientes web de confianza
```

## API (`/api/v1`)

Los endpoints de agentes (`POST /agents/register`, `POST /events`) requieren firma. Los de lectura aceptan `Authorization: Bearer TOKEN` cuando hay token configurado. Documentacion interactiva en `/docs`.

| Metodo | Ruta | Descripcion |
|---|---|---|
| GET | `/health` | Estado del servicio |
| GET | `/stats` | Resumen de agentes, alertas y eventos |
| GET | `/agents`, `/agents/{id}`, `/agents/{id}/metrics` | Agentes y metricas |
| GET | `/alerts` | Filtros: `severity`, `agent_id`, `acknowledged`, `limit`, `offset` |
| GET | `/alerts/timeline` | Alertas por hora y severidad (`hours`) |
| GET | `/alerts/attackers` | Alertas web agrupadas por IP de origen (`hours`, `limit`) |
| GET | `/alerts/{id}` | Detalle |
| POST | `/alerts/{id}/ack`, `/alerts/ack-all` | Reconocer alertas |
| GET | `/events` | Filtros: `event_type`, `agent_id`, paginacion |
| GET | `/rules` | Reglas cargadas y errores |

## Notificaciones push (ntfy)

El servidor puede enviar las alertas a tu celular con [ntfy](https://ntfy.sh). En ntfy.sh no hay contraseñas: cualquiera que conozca el nombre del topic puede suscribirse y leer tus alertas. Por eso el topic no se escribe en `config/server.yaml`, que se sube al repositorio.

1. Genera un nombre dificil de adivinar:

   ```bash
   python -c "import secrets; print('wolffy-' + secrets.token_urlsafe(16))"
   ```

2. Guardalo en uno de estos dos lugares, que no se suben a git:

   - `config/server.local.yaml` (esta en `.gitignore`). Sus valores reemplazan a los de `server.yaml`:

     ```yaml
     notifications:
       ntfy_topic: "wolffy-el-nombre-que-generaste"
       min_severity: "high"   # low, medium, high o critical
     ```

   - O la variable de entorno `WOLFFY_NTFY_TOPIC`, que tiene prioridad sobre el archivo:

     ```bash
     export WOLFFY_NTFY_TOPIC="wolffy-el-nombre-que-generaste"   # Linux / macOS
     setx WOLFFY_NTFY_TOPIC "wolffy-el-nombre-que-generaste"     # Windows (abre una terminal nueva despues)
     ```

3. En la app de ntfy (Android, iOS o web) suscribete a ese mismo nombre.
4. Reinicia con `python wolffy.py start`. En el log aparece `notificaciones ntfy activas (topic wolf..., severidad minima high)`; el topic no se muestra completo.

Solo se envian las alertas con severidad igual o mayor a `min_severity`. Si un topic llego a publicarse (en el repositorio, una captura o un chat), deja de usarlo y genera otro: el historial de git lo conserva aunque lo borres del archivo.

## Datos y configuracion

Todo lo generado vive en `data/` (base de datos, logs, clave, identidad del agente). Variables de entorno: `WOLFFY_DATA_DIR`, `WOLFFY_CONFIG_DIR`, `WOLFFY_SECRET`, `WOLFFY_SERVER_URL`, `WOLFFY_HOST`, `WOLFFY_PORT`, `WOLFFY_DASHBOARD_TOKEN`, `WOLFFY_NTFY_TOPIC`. Los valores de `config/server.local.yaml`, si existe, reemplazan a los de `config/server.yaml` y ese archivo no se sube a git. La retencion de eventos, metricas y alertas se configura en `config/server.yaml`.

## Limitaciones conocidas

- La deteccion de procesos usa sondeo (cada 0.5 s por defecto): un proceso que vive menos que ese intervalo puede pasar desapercibido. Es un EDR ligero, no un sustituto de auditoria a nivel de kernel (auditd, eBPF, ETW).
- Las reglas sobre linea de comandos coinciden con el texto: un comando que solo contenga una cadena maliciosa como texto (por ejemplo, un `grep` buscandola) puede alertar. Usa `allowlist.command_patterns` para esos casos.
- El sistema detecta y alerta; no bloquea ni aisla equipos.
- La deteccion web depende de que exista un log: una aplicacion de desarrollo que no escribe log de acceso (por ejemplo `flask run` o `node app.js`) necesita el sensor delante. Las peticiones HTTPS se ven solo si el log o el sensor estan detras de la terminacion TLS.
- Un payload que solo va en cabeceras distintas del User-Agent (cookies, `X-Forwarded-For`) no aparece en los logs de acceso.
- Las reglas de archivos de usuario se limitan a Descargas, Documentos, Escritorio e Imagenes; añade mas en `monitors.files.extra_paths`.
- En Linux, vigilar muchas rutas puede agotar `fs.inotify.max_user_watches`; el agente lo avisa en el log.
