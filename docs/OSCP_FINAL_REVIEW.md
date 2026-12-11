# Auditoría final independiente de cumplimiento OSCP+ (ZeroScope 0.1.0)

> **Recomendación vigente: no utilizar ZeroScope durante el examen.** Esta auditoría no la
> modifica ni aporta una base para modificarla. No existe aprobación de OffSec para ZeroScope, ni
> para ninguna de sus funciones, y este documento no la sustituye ni la insinúa. La clasificación
> «sin incompatibilidad identificada» describe solo lo revisado aquí y **no es una garantía de
> cumplimiento**.

**Actualización documental del 11 de diciembre de 2026.** El usuario comunicó la respuesta
privada del 10 de diciembre del ticket 460397 sobre UDP. Se consultaron las tres fuentes públicas
posteriormente a esta auditoría. La actualización distingue esa aclaración general del
comportamiento comprobado de ZeroScope. Los bloqueos de Nmap UDP, SNMP, NSE y exportaciones NFS
siguen vigentes. Véase [Aclaración sobre UDP](OSCP_COMPLIANCE.md#udp-clarification).

| | |
| --- | --- |
| Fecha | 10 de diciembre de 2026 |
| Código auditado | commit `225b8f6` (árbol de trabajo limpio), rama `master` |
| Método | Revisión estática y evidencia sintética existente. **No se ejecutó ningún escaneo, ni ninguna herramienta externa, ni se generó tráfico hacia ningún objetivo.** |
| Cambios | La auditoría (secciones 1-8 y anexos) **solo cambió este documento** y no modificó código funcional. Las correcciones posteriores del mismo día se describen en la **sección 9**; no hay commit, push, etiqueta ni publicación. |
| Estado de las medidas | Las medidas de la sección 7 eran propuestas. La sección 9 indica cuáles se aplicaron, cuáles no y cuáles quedan pendientes de decisión o de la respuesta de OffSec. |

Postura adoptada: auditor conservador. No se busca justificar decisiones anteriores; se buscan
motivos por los que la herramienta podría incumplir normas o poner en riesgo una certificación.
Ante la duda, se recomienda renunciar a la función.

## 1. Alcance, método y límites de esta revisión

- **Leído con detalle** (código y comportamiento): `execution/nmap.py`, `probes.py`, `selection.py`,
  `protocols.py`, `runtime.py`, `web.py` (constructores de argumentos y control de origen),
  `health.py`, `nmapdata.py` y `nmapreleases.py` (cabeceras y listas), `cli/enumeration.py` y
  `cli/session.py` (selección, bloqueos, exploración web), `cli/main.py` (retención, saneado),
  `reporting/audit.py`, `reporting/vault.py`, `reporting/reports.py` (exportación),
  `ui/terminal.py` (`--tee`), `core/privacy.py`, `core/filelock.py`, `overview/webmap.py`.
- **Localizado por búsqueda, no leído línea a línea**: parsers, `overview/build.py` y
  `correlate.py`, `storage/database.py`, `reporting/reconciliation.py` y `package.py`,
  `findings/engine.py`, `execution/wordlist.py` y `tls.py`, y el análisis de protocolos de
  `execution/metadata.py`. Son unas 20.800 líneas de código fuente; **no se afirma una revisión
  exhaustiva de todas ellas**.
- **Búsquedas realizadas sobre `src/`**: importaciones de red y de procesos (`socket`, `ssl`,
  `subprocess`, clientes HTTP), cadenas de IA/LLM y de claves de API, UDP/NFS/SNMP, envío de
  credenciales (`USER`, `PASS`, `AUTH`, `NTLM`, `community`, `-D`), confirmaciones interactivas,
  borrado de archivos, variables de entorno leídas.
- **Evidencia sintética**: una exportación Obsidian del espacio de trabajo sintético de
  `tests/overview_data.py`; una comprobación con un `socket` simulado que solo registra lo que se
  intentaría enviar (anexo A); y las pruebas existentes: `test_conservative_safety.py`,
  `test_nfs_snmp.py`, `test_vault_layout.py` y `test_terminal_polish.py` (107 superadas el
  10 de diciembre), más la batería de 215 pruebas afectadas y Ruff de la fase anterior.
- **No se ejecutó** la batería completa (reservada para la validación final), ni ninguna
  herramienta externa real. **No se verificó** el comportamiento real de Nmap, curl, Gobuster,
  dig ni ldapsearch en ninguna plataforma.

## 2. Fuentes: qué se pudo verificar y qué no

Se distinguen cuatro niveles. **Ninguna fuente oficial pudo leerse directamente en esta
auditoría.**

| Fuente | Naturaleza | Acceso en esta auditoría | Qué puede afirmarse |
| --- | --- | --- | --- |
| [Guía del examen OSCP+](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide) | Norma oficial | **No accesible: HTTP 403** (consulta automática del 10 de diciembre; otra anterior, también 403). No se reintentó. | Nada verificado directamente. |
| [FAQ del examen OSCP+](https://help.offsec.com/hc/en-us/articles/4412170923924-OSCP-Exam-FAQ) | Norma oficial / aclaración pública | **No leída**: no se reintentó el acceso automático a ese sitio tras el 403. | Nada verificado directamente. |
| [Política de uso de IA en exámenes de OffSec](https://help.offsec.com/hc/en-us/articles/35549468971156-AI-Usage-Policy-in-OffSec-Exams) | Posible norma oficial | Aparece en el buscador; **no leída**. Las revisiones previas del repositorio no la mencionan. | Debe leerse antes de la auditoría definitiva. |
| Resumen de un buscador sobre esas páginas | **Secundaria, sin verificar** (texto generado por el motor, no una lectura de la página) | Obtenido el 10 de diciembre | Coincide con lo recogido en el repositorio: chatbots y LLM no permitidos durante el examen ni durante el informe; explotación automática (por ejemplo SQLmap, db_autopwn) no permitida; escáneres masivos de vulnerabilidades restringidos; Nmap, Nikto y Burp gratuito citados como permitidos; una herramienta con función similar a una restringida también se considera restringida. **No se considera confirmado.** |
| Ticket **460397** de soporte (respuestas del 3, 5 y 9 de diciembre) | **Aclaración de soporte**, privada | El texto literal **no está en el repositorio ni en esta conversación**: solo existe la paráfrasis del usuario recogida en la documentación. | Dato **reportado por el usuario, no verificado**. Condicional y general: no menciona ninguna función de ZeroScope. |
| Documentación del repositorio sobre «consultada el 8/9 de diciembre» | Interpretación propia | El repositorio **no conserva copia, extracto ni hash** de lo leído. | **No es reproducible**; ver D7. |

Clasificación usada en este documento:

- **Normas oficiales**: ninguna verificada hoy.
- **Aclaraciones de soporte**: el ticket 460397, según el usuario. No aprueba funciones concretas.
- **Interpretaciones propias**: las categorías 1–4 de la revisión del 9 de diciembre (anexo), los
  bloqueos conservadores del proyecto y esta auditoría.
- **Cuestiones no resueltas**: ver 7 y 8.

Una afirmación que el repositorio atribuye a la guía y que esta auditoría **no pudo contrastar**:
la restricción sobre descargar aplicaciones, archivos o código fuente del entorno del examen
(`docs/OSCP_COMPLIANCE.md`, líneas 57-63). Se trata como **hipótesis de trabajo conservadora**,
no como norma confirmada.

## 3. Panorama de capacidades (estado del código auditado)

Fuente de la lista: `CATALOGUE` en `cli/enumeration.py:645-660`, contrastada con los
constructores de argumentos. Los argumentos de cada herramienta externa son un vector cerrado;
ningún comando acepta argumentos libres.

| Operación | Efecto | ¿En el `scan` por defecto? | Cómo omitirla |
| --- | --- | --- | --- |
| Nmap TCP connect (`-sT -n -Pn --disable-arp-ping`) | 65.535 puertos (`tcp-full`), ≤500 sondas/s, 32 en espera | **Sí** (`nmap.py:35-39`; perfil por defecto `tcp-full`) | `--profile tcp-basic\|tcp-common`, `--max-rate` |
| Nmap `-sV` con directorio de datos reducido | 40 sondas TCP revisadas; sin NSE | **Sí** salvo `tcp-basic` y `--ports-only` | `--no-service-detection` |
| Nmap UDP (`-sU`) | — | No | **Bloqueado** (sección 4) |
| curl HEAD, GET `/`, GET `/robots.txt`, OPTIONS | cabeceras y cuerpos ≤2 MiB, guardados | **Sí** (`web.py:39-52`) | `--skip web`, `--metadata-only` |
| curl: sitemap, `security.txt`, ruta inexistente, **scripts, source maps y redirecciones de las páginas guardadas** | GET de cuerpos ≤2 MiB, guardados | **Sí** (`webmap.py:33`, `119-141`) | `--skip web`, `--metadata-only` |
| curl: enlaces y rutas de API de las páginas guardadas | GET | No: solo con `--check-references` | — |
| Gobuster `dir` con la lista de dirb | ~4.600 solicitudes por origen, 5 hilos, `--no-tls-validation` en HTTPS | **Sí**, si hay lista instalada | `--no-wordlist`, `ZEROSCOPE_WORDLIST=none` |
| TLS (un apretón de manos, sin validar certificado) | certificado | Sí | `--skip tls` |
| Lectura de saludo | nada se envía | Sí | `--skip greeting` |
| Correo/FTP: `EHLO`/`CAPA`/`CAPABILITY`/`FEAT` y `STARTTLS`/`STLS`/`AUTH TLS` | capacidades y certificado | Sí | `--skip starttls` |
| SMB2 `NEGOTIATE` | dialecto y firma | Sí | `--skip smb` |
| **NetBIOS: estado de nodo por UDP 137** | un datagrama UDP | **Sí**, si 139 o 445 están abiertos (`selection.py:94-95`) | `--skip netbios` |
| LDAP/LDAPS: lectura anónima del rootDSE (`ldapsearch -x`) | atributos fijos | Sí | `--skip ldap` |
| DNS (`dig`): inverso; SOA/NS/SRV con `--domain` | consultas TCP, sin recursión | Sí (el inverso) | `--skip dns` |
| RDP: negociación X.224 y, si procede, apretón TLS | tipo de seguridad y certificado | Sí | `--skip rdp` |
| RPC: portmapper `DUMP` | programas registrados | Sí | `--skip rpc` |
| Comprobación de vida | conexiones TCP a ≤3 puertos ya abiertos | Sí | — |
| NFS: lista de exportaciones | — | No | **Bloqueado** |
| SNMP | — | No (ningún paso lo selecciona) | Ver A2 |

No hay indicios en el código de: ataques de credenciales, explotación, suplantación,
envenenamiento, escáner de vulnerabilidades, consultas de CVE, IA/LLM, telemetría ni clientes de
red de terceros. Detalle en C5, C6 y D2.

## 4. Cuestión pendiente: cobertura UDP

### 4.1 Restricciones oficiales frente a restricciones conservadoras del proyecto

| Nivel | Contenido | Estado |
| --- | --- | --- |
| **Oficial (OffSec)** | **No se ha podido verificar** que la guía o la FAQ regulen UDP en particular. El resumen secundario no menciona UDP. | No determinado |
| **Aclaración de soporte** | El ticket 460397, según el usuario, no menciona UDP. | No determinado |
| **Restricción conservadora propia** | El escaneo UDP de Nmap está desactivado porque las cargas efectivas de `nmap-payloads` no se han podido verificar (`execution/nmapdata.py`, docstring; `nmap.py:250-251`). | **Vigente y verificada en el código** |
| **Excepción propia existente** | La consulta NetBIOS por UDP 137 sigue activa en `scan` (A3). | Documentada, **no bloqueada** |

La desactivación de UDP es una decisión de prudencia del proyecto, **no** una prohibición oficial
confirmada. Debe documentarse así para no atribuir a OffSec una regla que no se ha verificado.

### 4.2 Estado de los bloqueos (verificado en el código)

| Punto | Archivo | Comportamiento |
| --- | --- | --- |
| Entrada de ejecución de Nmap | `execution/nmap.py:250-251` | `run_operation` rechaza `udp-common` antes de buscar el binario. Es el **único** punto del que parte `subprocess.Popen` para Nmap (`nmap.py:346`). |
| `scan --udp` | `cli/enumeration.py:923-926` | Error inmediato, antes de planificar nada. |
| `udp` (comando) | `cli/enumeration.py:1392-1414` | Siempre lanza el error; no ejecuta nada. |
| Descubrimiento de la sesión | `cli/discovery.py:536-545` | Siempre lanza el error. |
| `--ports-only` | `cli/enumeration.py:896-920` | Rechaza `--udp` y otras opciones incompatibles (probado). |
| Prueba existente | `tests/test_conservative_safety.py:53-60` | Comprueba que no se busca el binario ni se abre un socket. |

Los bloqueos de Nmap-UDP **funcionan**. Los problemas se concentran en lo que rodea el bloqueo:
A2, A3 y A4.

## 5. Hallazgos

Cada hallazgo indica: clasificación, archivos y líneas, comportamiento observado, norma
relacionada, riesgo, evidencia y medida conservadora. «Norma oficial» significa siempre «no
verificada hoy» (sección 2).

Resumen:

| Id. | Cuestión | Clasificación |
| --- | --- | --- |
| A1 | Bloqueos de UDP de Nmap y de NFS en la CLI | Sin incompatibilidad identificada dentro de lo revisado |
| A2 | Código de envío UDP/NFS residual; SNMP sin bloqueo simétrico | **Riesgo potencial** |
| A3 | NetBIOS UDP 137 activo por defecto | **Riesgo potencial** |
| A4 | Interfaz y ayuda describen de forma inexacta lo bloqueado | **Incumplimiento identificado** (de un requisito interno) |
| B1 | Descarga automática de scripts, source maps y redirecciones | **Riesgo potencial** |
| B2 | Conservación de cuerpos HTTP | **Riesgo potencial** |
| B3 | Ausencia de borrado asistido | **Riesgo potencial** |
| B4 | `--tee` | **Riesgo potencial** |
| B5 | Exportaciones Markdown/Obsidian | **Riesgo potencial** |
| B6 | `--migrate-legacy` | Sin incompatibilidad identificada dentro de lo revisado |
| C1 | Alcance y autorización: sin confirmación ni lista de permitidos | **Riesgo potencial** |
| C2 | `-sV` por defecto con 40 sondas | **Riesgo potencial** |
| C3 | Consultas de protocolo por defecto (LDAP anónimo, etc.) | **Riesgo potencial** |
| C4 | Gobuster con lista por defecto | Cumplimiento no verificable |
| C5 | Catálogo cerrado; sin credenciales, explotación ni suplantación | Sin incompatibilidad identificada dentro de lo revisado |
| C6 | Motor de hallazgos descriptivo | Sin incompatibilidad identificada dentro de lo revisado (con reserva) |
| D1 | Herramientas externas y dependencias | Cumplimiento no verificable |
| D2 | IA y asistencia externa | Sin incompatibilidad identificada dentro de lo revisado (con reserva) |
| D3 | Integridad y límites de la auditoría | Cumplimiento no verificable |
| D4 | Conservación de código, comandos y salidas | Cumplimiento no verificable |
| D5 | Diferencias entre plataformas | Cumplimiento no verificable |
| D6 | Laboratorio y scripts | Sin incompatibilidad identificada dentro de lo revisado |
| D7 | Documentación previa no reproducible o desfasada | **Riesgo potencial** |

### A. UDP, NFS y bloqueos

#### A1. Bloqueos de UDP de Nmap y de NFS en la CLI — *Sin incompatibilidad identificada dentro de lo revisado*

- **Archivos**: `nmap.py:250`, `enumeration.py:923`, `1392`, `discovery.py:536`; NFS:
  `probes.py:175-176`; `selection.py:17-21`; `enumeration.py:750`.
- **Observado**: ningún comando de la CLI puede lanzar `-sU`. NFS se rechaza en `probes.run` antes
  de abrir socket, y ningún paso de `selection.select` produce un paso `nfs`: `session.mountd`
  se calcula (`session.py:669`) pero no se usa para lanzar nada (`session.py:224`, `815`).
- **Norma**: no determinada (sección 4.1).
- **Evidencia**: `tests/test_conservative_safety.py:53-60` y la comprobación del anexo A.
- **Medida**: mantener sin cambios. Sin ampliar ni relajar.

#### A2. Código de envío residual y SNMP sin bloqueo simétrico — *Riesgo potencial*

- **Archivos**: `probes.py:34` (`PROBES` incluye `nfs` y `snmp`), `46` (`DATAGRAM`),
  `152-157` (envío SNMP), `175-176` (solo NFS está rechazado), `214`; `metadata.py:249-312`
  (petición de exportaciones NFS), `319` (`SNMP_DISCOVERY`); `nmap.py:56-63`, `143-158` (`-sU`
  y 22 puertos UDP en el constructor de argumentos, sin bloqueo propio: solo lo tiene
  `run_operation`); `nmapdata.py:63-65` (13 sondas UDP conservadas en el directorio de datos).
- **Observado**: el bloqueo de NFS está en `probes.run`, pero **SNMP no tiene uno**. Con un socket
  simulado, `probes.run(root, "192.0.2.10", 161, "snmp", authorized=True)` crea un socket
  `SOCK_DGRAM`, hace `connect` y envía **60 bytes** (el mensaje de descubrimiento SNMPv3);
  la misma llamada con `nfs` se rechaza sin abrir socket (anexo A). Ningún comando de la CLI
  alcanza hoy esa ruta: `selection._kinds` nunca crea un paso `snmp`. Es una capacidad
  **latente**, protegida por ausencia de llamador, no por una barrera. `tests/test_nfs_snmp.py`
  mantiene vivo el código de envío de NFS y de SNMP.
- **Norma**: la guía y el ticket no se han podido contrastar sobre SNMP o NFS. El propio proyecto
  los clasifica como bloqueados (`docs/OSCP_COMPLIANCE.md:148`, `164-165`).
- **Riesgo**: una futura modificación, un script o una llamada de biblioteca puede reactivar UDP
  sin tocar los bloqueos documentados. La documentación dice «SNMP: no se ejecuta», y es cierto
  solo mientras nadie llame a `probes.run("snmp")`.
- **Evidencia**: anexo A; `probes.py:152-157`, `175-176`.
- **Medida conservadora**: (1) rechazar `snmp` en `probes.run` con el mismo mecanismo que `nfs`,
  con su prueba; (2) preferible: **eliminar** el código de envío de NFS y SNMP
  (`metadata.nfs`, `SNMP_DISCOVERY`, ramas de `_converse`) y las pruebas que lo ejercitan,
  conservando solo lo necesario para interpretar registros históricos importados; (3) valorar
  retirar del constructor `nmap.plan` la rama `-sU` y del directorio de datos las 13 sondas UDP.

#### A3. NetBIOS por UDP 137 activo por defecto — *Riesgo potencial*

- **Archivos**: `selection.py:21`, `36`, `94-95`; `probes.py:46`, `158-163`, `214`;
  `enumeration.py:653`; documentado en `README.md:193`, `492`, `503-507`,
  `docs/RELEASE_NOTES_0.1.0.md:22-24` y `docs/OSCP_COMPLIANCE.md:144`.
- **Observado**: cuando 139 o 445 están abiertos, `scan` envía **un datagrama UDP** de estado de
  nodo NetBIOS al puerto 137. No pasa por Nmap y no está bloqueado. Es la única operación UDP
  activa que la CLI puede lanzar.
- **Norma**: no determinada. La restricción de UDP es propia del proyecto y es una excepción
  declarada, no un incumplimiento de ella.
- **Riesgo**: contradice el mensaje coloquial «UDP desactivado» y puede dar a una persona la
  impresión de que ZeroScope no envía UDP. Todo UDP carece de una verificación equivalente a la
  de las sondas TCP (A2, nota sobre `nmap-payloads`).
- **Evidencia**: ruta de código arriba; `README.md:503-507` lo reconoce.
- **Medida conservadora**: la preferida, dado el criterio de renunciar a funciones, es
  **bloquearlo con el mismo criterio que Nmap-UDP**, retirando `netbios` del `scan` por defecto
  (la información de NetBIOS la dan también SMB2 y las importaciones). Si se conserva: rotularlo
  como excepción UDP en `--help`, `doctor` y la cobertura (A4), y excluirlo de cualquier perfil
  que se describa como «sin UDP».

#### A4. La interfaz y la ayuda representan mal lo bloqueado — *Incumplimiento identificado*

Incumple un requisito **interno** de este encargo (representar correctamente bloqueos y
excepciones); **no** se identifica como incumplimiento de una norma de OffSec.

- **Archivos y observado**:
  - `overview/build.py:1221`: la cobertura de cada `scan` muestra «UDP ports — not run — not
    requested: scan --udp, or zeroscope udp». Ambos comandos están **deshabilitados**; «not
    requested» sugiere una opción disponible.
  - `overview/build.py:943`: «UDP not scanned» convive con una consulta NetBIOS UDP que sí pudo
    enviarse (A3). La frase es cierta solo para el escaneo de puertos.
  - `enumeration.py:1397-1403`: el comando `udp` deshabilitado conserva `--max-rate` con la
    ayuda «Ceiling of UDP probes per second (default 100)».
  - `enumeration.py:834-838`: `--udp` consta como «Disabled», lo cual es correcto.
  - Los textos históricos de `docs/OSCP_COMPLIANCE.md:351-365` («Optional UDP profile…»)
    siguen en el documento, aunque marcados como históricos.
- **Riesgo**: un usuario puede deducir que UDP se puede pedir, o que ZeroScope no envía ningún
  UDP.
- **Evidencia**: las líneas citadas.
- **Medida**: cambiar el texto de cobertura a «UDP no se escanea: Nmap UDP está desactivado» y
  mencionar el estado de NetBIOS; retirar `--max-rate` del comando deshabilitado; añadir una
  prueba que fije el texto. **Solo texto**, sin cambio de comportamiento.

### B. Contenido, retención y datos

#### B1. Descarga automática de scripts, source maps y redirecciones — *Riesgo potencial*

- **Archivos**: `overview/webmap.py:33` (`PAGE_KINDS = {script, redirect, sourcemap}`),
  `119-141` (`candidates`: «Without everything, only what a browser loads for a page: scripts,
  source maps and redirects»); `cli/session.py:442-540` (`explore`); `execution/web.py:23`
  (`MAX_BODY` = 2 MiB), `38`.
- **Observado**: **sin ningún indicador opcional**, `scan` pide por GET los scripts JS del mismo
  origen, los source maps y los destinos de redirección de las páginas ya guardadas, y guarda
  cada cuerpo (hasta 2 MiB) como evidencia, con un límite de 500 referencias por origen
  (`web.py:52`). Un source map
  contiene, por diseño, el código fuente de la aplicación.
- **Norma**: restricción sobre descargar aplicaciones, archivos o código fuente del entorno del
  examen, según el repositorio y **no verificada hoy** (sección 2). Excepción condicionada y
  eliminación posterior, también sin verificar.
- **Riesgo**: es la función con mayor probabilidad de entrar en conflicto con esa restricción si
  se confirma. La documentación del proyecto ya lo reconoce (`OSCP_COMPLIANCE.md:57-63`).
- **Evidencia**: código citado; `--metadata-only` lo evita (`session.py:410`, `449`).
- **Medida**: desactivar por defecto la obtención de scripts y source maps (hacerla opt-in,
  o eliminarla); mantener `--metadata-only`; no recuperar ningún cuerpo en `scan` por defecto.

#### B2. Conservación de cuerpos HTTP — *Riesgo potencial*

- **Archivos**: `web.py:38-48` (`_GET = --include --max-filesize 2 MiB`), `retention`
  (`cli/main.py:631`), `storage/sanitized.py`.
- **Observado**: `GET /`, `/robots.txt`, sitemap, `security.txt`, la ruta inexistente y
  `OPTIONS /` se guardan íntegros (cabeceras y cuerpo hasta 2 MiB) en SQLite y en `evidence/`.
  `--omit-body` solo existe para importaciones manuales (curl, HAR, Burp); `--metadata-only` limita
  `scan`/`web` a HEAD.
- **Norma / riesgo**: igual que B1.
- **Medida**: `scan` por defecto solo con HEAD (o `--metadata-only` como valor por defecto) y
  cuerpos opt-in con aviso.

#### B3. Ausencia de borrado asistido — *Riesgo potencial*

- **Archivos**: `cli/main.py:631-647` (`retention` solo lista), `650-664` (`sanitize-workspace`
  crea una copia y deja intacto el original); no existe ningún comando de borrado
  (búsqueda de `unlink`, `rmtree`, `remove`, `shred` en `src/`: solo limpieza interna de
  archivos propios).
- **Observado**: ZeroScope no elimina evidencia. Si la restricción sobre archivos descargados
  exige su eliminación (sin verificar), todo el borrado es manual y puede dejar restos en: el
  espacio de trabajo (`~/zeroscope/ip-*`), SQLite y su `-wal`, `.zeroscope/audit/` (incluidas
  copias del código fuente), `evidence/`, archivos de `--tee`, restauraciones con `evidence -o`,
  ZIP privados, bóvedas Obsidian y cachés del sistema.
- **Medida**: documentar el procedimiento manual completo y su alcance; **no** añadir
  «borrado seguro» sin decisión expresa (sería una capacidad nueva).

#### B4. `--tee` — *Riesgo potencial*

- **Archivos**: `ui/terminal.py:117-136` (`open_log`), `140-165`; `reporting/audit.py:321-346`.
- **Observado**: copia el texto de la consola, sin códigos de color, a un archivo elegido por el
  usuario, **fuera del espacio de trabajo**. No hay comunicación de red. Hallazgos:
  1. El archivo se crea con modo `0600`, pero si **ya existe** se abre en modo anexar **sin
     comprobar sus permisos** (a diferencia de `core/privacy.py:57`, que los rechaza).
  2. No comprueba enlaces duros; en Windows no existe `O_NOFOLLOW`, así que la protección contra
     enlaces simbólicos depende de una comprobación previa.
  3. Su contenido **no se registra ni se resume** en la auditoría; el argumento `--tee RUTA` sí
     queda en los argumentos originales que registra el evento (`audit.py:229`).
  4. No lo cubren `retention`, `sanitize-workspace` ni `audit export`.
  5. Es una copia **derivada**, sin color y con caracteres de control normalizados; **no** es la
     salida original de ninguna herramienta ni sustituye a la auditoría.
  6. Se abre antes de iniciar la auditoría (`audit.py:345`): si esta falla, el archivo ya existe.
- **Norma**: no determinada; es conservación de salidas y de datos del objetivo fuera de la
  auditoría (D4, B3).
- **Medida**: no usar `--tee` en ninguna máquina del examen; si se conserva, aplicar la misma
  comprobación de permisos que `open_private`, registrar su ruta y SHA-256 al terminar, y
  documentar que no forma parte de la evidencia.

#### B5. Exportaciones Markdown y Obsidian — *Riesgo potencial*

- **Archivos**: `reporting/reports.py` (`report`, `export_obsidian`, `write_managed`),
  `reporting/vault.py`, `core/privacy.py`.
- **Observado (evidencia sintética)**: la exportación del espacio sintético crea
  `ZeroScope/Workspaces/192.0.2.10/{Overview.md, Evidence/manifest.md, Targets/*.md}` y el
  marcador oculto `.zeroscope-workspace.json` (identificador, etiqueta —la dirección objetivo—,
  fecha). Se buscaron rutas absolutas del equipo, `Authorization`, `Cookie`, `Bearer`,
  `password` y bytes de certificado: **0 coincidencias**; el valor del `realm` de una
  autenticación HTTP **no** se reproduce. Sí aparecen datos declarados por el servidor
  (producto de un saludo FTP, entradas `Disallow` de `robots.txt`). El nombre de carpeta y el
  marcador revelan la dirección del objetivo.
- **Riesgo**: (a) la exportación **saca datos del espacio de trabajo**: una bóveda con sincronización
  (iCloud, Obsidian Sync, Git…) los copia a terceros; (b) Obsidian admite complementos, algunos
  con LLM o con acceso a toda la bóveda, y la guía prohíbe chatbots y LLM durante el examen y el
  informe (resumen secundario, sin verificar); (c) la redacción es «mejor esfuerzo» y no
  garantiza ausencia de secretos (`README.md`, `OSCP_COMPLIANCE.md`).
- **Evidencia**: exportación sintética (anexo B).
- **Medida**: no exportar a una bóveda sincronizada ni con complementos de IA; tratar la
  exportación como material sensible; revisión manual antes de compartir. Sin cambio de código
  imprescindible.

#### B6. `--migrate-legacy` — *Sin incompatibilidad identificada dentro de lo revisado*

- **Archivos**: `reporting/vault.py:182-224`; `cli/main.py` (opción de `report export`).
- **Observado**: es **opcional**; sin ella una carpeta antigua se sigue usando sin tocarla.
  Con ella, una sola operación `rename` atómica dentro de la misma bóveda, con marcador y
  vuelta atrás ante fallo; `rmdir` solo de la carpeta vacía que ella misma acaba de crear
  (`vault.py:206-217`). No borra notas, no copia, no usa red ni ejecuta herramientas.
- **Residuo**: renombrar carpetas dentro de una bóveda sincronizada puede propagarse al
  servicio de sincronización; es reversible renombrando de vuelta (`previous_folder` en el
  marcador).
- **Medida**: mantener opcional. Documentado en README y CHANGELOG.

### C. Operaciones activas

#### C1. Alcance y autorización — *Riesgo potencial*

- **Archivos**: `nmap.py:121-135` (una sola IP literal; rechaza multicast, no especificada y
  `255.255.255.255`), `web.py:211-231` (el origen debe ser esa IP), `enumeration.py:354-370`
  (`_record_authorization`); búsqueda de `confirm`/`prompt`/`input(`: **no existe ninguna
  confirmación interactiva**.
- **Observado**: la propia orden **es** la autorización; se imprime el plan y se registra, pero no
  se pide confirmación y no existe lista de destinos permitidos. Un solo comando con una IP
  equivocada lanza `tcp-full` + `-sV` + Gobuster + consultas de protocolo. Se admiten IP
  públicas, de loopback y privadas. El control de origen impide expandir el alcance a otros
  hosts desde redirecciones, nombres o certificados (bien).
- **Norma**: la guía limita los ataques a las máquinas del examen (**no verificado hoy**). ZeroScope
  no puede saber qué IP es de examen.
- **Riesgo**: tráfico a una dirección no autorizada por error de teclado o de contexto.
- **Medida**: confirmación explícita por defecto (`--yes` para omitirla) o una lista de destinos
  permitidos declarada por el usuario; por defecto, un perfil menos amplio que `tcp-full`.

#### C2. `-sV` por defecto con 40 sondas TCP — *Riesgo potencial*

- **Archivos**: `nmapdata.py:54-62` (`TCP_PROBES`), `nmap.py:154-165`,
  `docs/OSCP_COMPLIANCE.md:398-431`.
- **Observado**: activo salvo en `tcp-basic` y `--ports-only`. Sin NSE y con directorio de datos
  reducido y verificado por SHA-256 en dos compilaciones. Entre las sondas hay peticiones que
  inician un diálogo de protocolo de autenticación o gestión: `Kerberos` (una AS-REQ de un
  principal inexistente), `LDAPBindReq`, `ms-sql-s`, `oracle-tns`, `mongodb`, `redis-server`,
  `Memcache`, `docker`, `JavaRMI`, `NotesRPC`, `SIPOptions`.
- **Norma**: Nmap figura como permitido en el resumen secundario, **sin** que se haya verificado
  que cada opción o sonda lo esté (el repositorio lo reconoce: «la presencia de una herramienta
  no aprueba todas sus funcionalidades»).
- **Riesgo**: sondas que pueden alterar servicios frágiles o registrarse como intentos de
  protocolo. La revisión de las sondas es del propio desarrollador, no de OffSec.
- **Medida**: hacer `-sV` opt-in; si se mantiene, reducir la lista a las sondas estrictamente
  necesarias para identificar el servicio.

#### C3. Consultas de protocolo por defecto — *Riesgo potencial*

- **Archivos**: `protocols.py:89-112` (ldapsearch `-x`, sin `-D`/`-w`; LDAPS con
  `TLS_REQCERT=never`), `protocols.py:66-82` (dig `+norecurse +nosearch +tcp +time=5
  +tries=1`), `probes.py` (SMB2, RDP, RPC), `metadata.py:123-172` (correo/FTP).
- **Observado**: ningún comando acepta usuario ni contraseña, y no se envía ninguna credencial:
  búsquedas de `USER`, `PASS`, `AUTH LOGIN`, `NTLM`, `community`, `-D` en el código de ejecución
  no devuelven ninguna ruta de envío. Pero `ldapsearch -x` realiza un **bind simple anónimo** y
  `STARTTLS`/`AUTH TLS` negocian seguridad de aplicación.
- **Norma**: no determinada. Ninguna de estas consultas tiene confirmación individual (ticket
  y guía no se han contrastado).
- **Riesgo**: un bind anónimo puede interpretarse como un intento de autenticación; todas dejan
  rastro en los registros del objetivo.
- **Medida**: pasar LDAP, RDP, RPC, SMB2 y mail/FTP a opt-in explícito (`--include`), o
  eliminarlos del `scan`.

#### C4. Gobuster con lista por defecto — *Cumplimiento no verificable*

- **Archivos**: `web.py:313-345` (argumentos), `331` (`--no-tls-validation`),
  `execution/wordlist.py:63-73` (lista de dirb si está instalada).
- **Observado**: ~4.600 solicitudes por origen, HEAD o GET, 5 hilos; se omiten entradas con
  consulta, fragmento, esquema o separadores de ruta; la validación del origen es estricta.
- **Norma**: no se pudo verificar si la guía trata la fuerza bruta de rutas, ni la cláusula de
  «función similar» a una herramienta restringida.
- **Medida**: no ejecutar en el examen; valorar `--no-wordlist` por defecto.

#### C5. Catálogo cerrado, sin credenciales, explotación ni suplantación — *Sin incompatibilidad identificada dentro de lo revisado*

- **Archivos**: constructores de argumentos (`nmap.py:109-175`, `web.py:279-345`,
  `protocols.py:62-112`); `runtime.py:33-65` (entorno limpio sin proxies ni variables que
  cambien lo que se carga; binario con ruta absoluta y no escribible por todos).
- **Observado**: sin argumentos libres, `shell=False` (`nmap.py:346-348`, `process.py:127-130`), sin envío de
  credenciales, sin NSE, sin generación de cargas, sin envenenamiento ni suplantación, sin
  transferencias de zona, sin montaje de NFS, sin listados de SMB. Las entradas con segmentos de
  punto o recorrido codificado se rechazan antes de pedirse (`wordlist.py:58`, `132`).
- **Reserva**: «dentro de lo revisado»; no se analizó cada ruta de cada parser.

#### C6. Motor de hallazgos descriptivo — *Sin incompatibilidad identificada dentro de lo revisado (con reserva)*

- **Archivos**: `findings/rules.py` (17 reglas: puertos abiertos, servicios identificados,
  versiones ausentes, web múltiple, nombres de host, rutas, estados HTTP, redirecciones,
  cabeceras, texto NSE importado, TLS, respuestas de servicio, incompleto, duplicados,
  contradicciones, cambios), `overview/build.py:4-5`.
- **Observado**: las categorías son `observed`, `incomplete`, `changed`…; sin gravedad, puntuación
  ni CVE (búsqueda de `CVE-`, `CVSS`, `severity`, `exploit`: solo afirmaciones negativas).
- **Reserva**: la guía restringe herramientas de función **similar** a un escáner masivo de
  vulnerabilidades. Que ZeroScope sea o no «similar» es una **valoración de OffSec que esta
  auditoría no puede hacer**: combina descubrimiento completo, identificación, enumeración web y
  consultas de protocolo en una sola orden, aunque no interprete vulnerabilidades. Ver sección 8.

### D. Dependencias, auditoría, plataformas y documentación

#### D1. Herramientas externas y dependencias — *Cumplimiento no verificable*

- **Archivos**: `pyproject.toml:11-16`, `uv.lock`, `.github/workflows/ci.yml` (acciones fijadas
  por SHA), `execution/process.py`, `nmapreleases.py:342`.
- **Observado**: cuatro dependencias directas fijadas (`defusedxml`, `pydantic`, `rich`,
  `typer`) y las transitivas del bloqueo (`pydantic-core` es una extensión compilada). No hay
  clientes HTTP ni de red en el entorno de ejecución: solo `socket`/`ssl` de Python
  (`health.py`, `tls.py`, `probes.py`) y `subprocess` (`nmap.py`, `process.py`, `runtime.py`).
  Se ejecutan por `PATH` Nmap, curl, Gobuster, dig y ldapsearch; `vet` exige ruta absoluta y no
  escribible; la auditoría guarda ruta real y SHA-256 del binario. Autocompletado de shell
  desactivado (`main.py:61`).
- **No verificable**: el código de los binarios externos y de las dependencias; el lanzador de
  Kali que añade `--privileged` (la auditoría registra los argumentos de ZeroScope, no los que
  añade el lanzador); la configuración local de curl, dig y ldapsearch más allá del entorno
  limpiado.
- **Medida**: conservar las versiones y los SHA-256 de las dependencias y de las herramientas
  junto al informe, y no actualizar nada durante el uso.

#### D2. IA y asistencia externa — *Sin incompatibilidad identificada dentro de lo revisado (con reserva)*

- **Observado**: no hay en `src/` ni en `scripts/` referencias a modelos de lenguaje, API de
  terceros, claves ni telemetría; ningún archivo de configuración de asistentes de IA está bajo
  control de versiones (`git ls-files`). La herramienta no contiene IA ni LLM.
- **Reservas**: (1) el desarrollo previo con ayuda de IA existe y el repositorio lo dice
  (`README.md:16-17`); el ticket (según el usuario, **no verificado**) lo admite si la herramienta
  no contiene IA; los metadatos de los commits **no** lo reflejan (0 menciones), lo que importa si
  se necesita documentarlo; (2) el uso de **cualquier asistente de IA durante el examen o el
  informe** queda fuera del código y es lo que la guía y la FAQ prohíben (resumen secundario, sin
  verificar); (3) los complementos de Obsidian (B5).
- **Medida**: mantener la advertencia; no usar este asistente ni ningún otro durante el examen y
  el informe.

#### D3. Integridad y límites de la auditoría — *Cumplimiento no verificable*

- **Archivos**: `reporting/audit.py:61-110`, `318-414`; `docs/OSCP_COMPLIANCE.md:387-396`.
- **Observado**: registro anexado (`events.jsonl`) con un `fsync` por evento; se escribe el inicio
  antes de ejecutar; si el cierre no se puede registrar, el comando no se da por completado y la
  salida es 3; la salida que excede el límite se marca fallida; una línea dañada se informa.
- **Límites**: **no resiste manipulación** (sin cadena de hashes ni firma): quien pueda escribir
  en el espacio de trabajo puede alterar eventos y hashes a la vez; los comandos fuera de
  ZeroScope no se registran; `audit` no se audita a sí mismo del mismo modo; la auditoría no
  prueba que se capturara toda la salida original. Es **insuficiente por sí sola** para la
  obligación de documentar código, comandos y salidas completos.
- **Medida**: el candidato debe conservar y revisar manualmente; no presentar la auditoría como
  prueba de integridad.

#### D4. Conservación de código, comandos y salidas originales — *Cumplimiento no verificable*

- **Archivos**: `audit.py:27-47` (`source_snapshot`: archivos `.py` instalados, `pyproject.toml` y
  metadatos), `execution/process.py`, `probes.py:187-249`.
- **Observado**: se guardan los bytes enviados y recibidos de las consultas por socket, la
  salida de las herramientas (con límites) y una copia del código de ZeroScope identificada por
  huella. **No** se guarda el código de las herramientas externas ni de las bibliotecas, ni
  nada anterior a la auditoría.
- **Reserva**: «código, comandos y salidas completos» (ticket, según el usuario) exige una
  revisión manual por parte del candidato; el formato exacto de entrega **no se ha verificado**.

#### D5. Diferencias entre plataformas — *Cumplimiento no verificable*

| Aspecto | Linux (Kali) | macOS | Windows |
| --- | --- | --- | --- |
| `-sV` revisado | Solo Nmap 7.991+dfsg-1kali1 (`nmapreleases.py:190`) | **Rechazado** (ninguna compilación revisada) | Solo Nmap 7.94 del instalador oficial (`nmapreleases.py:36`) |
| Descubrimiento TCP | Usa los datos instalados, **no verificados** | Ídem | Ídem |
| Permisos de archivos | `0600` y rechazo de modos laxos (`privacy.py:57`) | Ídem | **No** se verifican ACL |
| Enlaces simbólicos | `O_NOFOLLOW` | Ídem | No existe: comprobación previa (posible carrera) |
| Bloqueos de archivo | `flock` | `flock` | `msvcrt.locking` (`filelock.py:13`) |
| Nombres de carpeta de la bóveda | Distingue mayúsculas | Normalmente no | No; nombres reservados tratados |
| Validación | Ejecución de 937 pruebas **declarada por el usuario**, no verificada | CI | CI |

- La compilación de Kali se comprobó a partir de sus archivos en Windows y, según
  `OSCP_COMPLIANCE.md:493`, no se ha ejecutado bajo ese control. Ninguna ejecución real de
  Nmap, curl, Gobuster, dig o ldapsearch se ha verificado en esta auditoría.
- La CI ejecuta pruebas en tres sistemas (`ci.yml:15`), no escaneos reales.

#### D6. Laboratorio y scripts — *Sin incompatibilidad identificada dentro de lo revisado*

- Los servicios del laboratorio escuchan en `127.0.0.1` por defecto (`scripts/lab/services.py:38`,
  `advanced_services.py:21`, `real-services-extra.sh:20`); `real-services.sh:13` admite
  `ZEROSCOPE_LAB_ADDRESS`. `scripts/release.py` descarga dependencias solo al construir el
  paquete. `syn_meter.py` abre un socket crudo en `lo` (requiere privilegios). Ninguno forma
  parte de una configuración de examen.

#### D7. Documentación previa no reproducible o desfasada — *Riesgo potencial*

- `OSCP_COMPLIANCE.md` atribuye a la guía y a la FAQ lecturas «del 8 y del 9 de diciembre» y las
  repite en varias secciones, pero el repositorio no conserva copia, extracto ni hash de lo leído.
  Hoy el acceso devuelve 403. Esas afirmaciones **no son reproducibles**.
- Este documento (versión del 9 de diciembre, anexo) tenía el commit `8f0f9f8…`, ya desfasado, y
  una tabla histórica que describe un conflicto de NFS **ya corregido**. Lleva un aviso, pero
  es fácil leerlo como estado actual.
- `OSCP_COMPLIANCE.md:414` sigue diciendo «40 TCP, 13 UDP» sondas conservadas, aunque UDP está
  desactivado (A2).
- **Medida**: archivar en el repositorio, junto a la fecha, un extracto textual y un hash de la
  guía y de la FAQ cuando se lean manualmente; marcar el resto como «histórico».

## 6. Comprobaciones de que las medidas de este encargo se respetan

- No se añadió ninguna capacidad de reconocimiento, explotación, ataque de credenciales,
  suplantación, escáner de vulnerabilidades ni IA. No se eliminó ningún bloqueo.
- Los bloqueos de UDP de Nmap y de NFS siguen activos (A1); la recomendación de no usar
  ZeroScope en el examen sigue en la ayuda de la CLI y en `ui/terminal.py:21`.
- No se afirma que OffSec haya aprobado ZeroScope.
- Las opciones `--tee` y `--migrate-legacy` no abren conexiones ni ejecutan herramientas
  (B4, B6).

## 7. Medidas conservadoras propuestas (no aplicadas)

Orden de prioridad propuesto. Todas **mantienen** los bloqueos existentes y ninguna añade
capacidades.

**Imprescindibles antes de publicar la versión de laboratorio**

1. **A4**: corregir los textos de cobertura y de ayuda sobre UDP (solo texto, con prueba).
2. **A2**: rechazar `snmp` en `probes.run` y, preferiblemente, eliminar el código de envío
   residual de NFS y SNMP y sus pruebas.
3. **A3**: decidir NetBIOS UDP: bloquearlo (preferido) o rotularlo como excepción UDP en
   `--help`, `doctor` y la cobertura.
4. **B4**: endurecer `--tee` (permisos del archivo existente, SHA-256 registrado) o retirarlo.
5. **D7 y sección 2**: leer manualmente la guía, la FAQ y la política de IA; archivar fecha,
   extracto y hash; corregir las afirmaciones que no se sostengan.

**Muy recomendables (reducen superficie; decisión del usuario)**

6. **B1 y B2**: hacer opt-in la obtención de scripts, source maps y cuerpos; `scan` por defecto
   solo con cabeceras.
7. **C1**: confirmación explícita antes de ejecutar, o lista de destinos permitidos.
8. **C2 y C3**: `-sV` y las consultas de protocolo (LDAP anónimo, RDP, RPC, SMB2, correo/FTP) como
   opt-in.
9. **B3**: documentar el procedimiento manual de eliminación; no añadir borrado sin decisión.

**Opcionales**

10. **C4**: Gobuster sin lista por defecto. **D3**: valorar cadena de hashes (cambio de formato;
    requeriría decisión expresa, por afectar al formato de auditoría).

## 8. Conclusión crítica

**Suficientemente documentado.** El catálogo de operaciones y su carácter cerrado; que no se
envían credenciales; que no hay IA, telemetría ni clientes de red de terceros en el código de
ejecución; los bloqueos de UDP de Nmap y de NFS (probados); la existencia y el alcance de
`--tee` y `--migrate-legacy`; los límites reconocidos de la auditoría y de la redacción.

**No puede garantizarse.**

- Que la guía y la FAQ, **que no pudieron leerse hoy**, permitan cada función. Todo el análisis
  normativo se apoya en documentación previa del repositorio, en el ticket parafraseado por el
  usuario y en un resumen secundario.
- Que ZeroScope no sea considerada herramienta de «función similar» a un escáner de
  vulnerabilidades por OffSec, dado que automatiza descubrimiento, identificación y enumeración
  en una orden y de forma amplia por defecto.
- Que la descarga y conservación de scripts, source maps y cuerpos sea compatible con la
  restricción sobre archivos y código fuente del entorno del examen.
- Que la auditoría registre todo el código, los comandos y las salidas que se exigen; que el
  registro no se haya manipulado; y que el comportamiento de las herramientas externas sea el
  revisado.
- Que el comportamiento sea el mismo en Kali, macOS y Windows.

**Debe permanecer bloqueado, o eliminarse.**

- Permanecen bloqueados: Nmap UDP y NFS (sin cambios); SNMP debe bloquearse también en el punto
  de ejecución. Valorar bloquear NetBIOS UDP.
- A eliminar o convertir en opt-in explícito, por la regla de «renunciar antes que asumir
  riesgos»: la descarga automática de scripts y source maps, la conservación de cuerpos por
  defecto, el `-sV` por defecto, el bind LDAP anónimo y las consultas de protocolo por defecto,
  y la lista de Gobuster por defecto.
- El código de envío residual de NFS y SNMP debe eliminarse en lugar de mantenerlo guardado.

**Limitaciones que impiden recomendar ZeroScope durante el examen** (cada una basta por sí sola):

1. No hay base normativa verificada: las fuentes oficiales no se han podido leer.
2. No existe aprobación ni confirmación de OffSec para ZeroScope ni para ninguna de sus funciones.
3. No hay una variante aislada y exclusivamente local: el mismo programa contiene todas las
   operaciones de red (el aviso del anexo sigue vigente).
4. Hay operaciones activas por defecto cuya admisibilidad no está confirmada (B1, B2, C1-C4, A3).
5. La auditoría no garantiza la integridad ni la completitud exigidas, y ZeroScope no ayuda a
   eliminar los datos descargados (B3, D3, D4).
6. El comportamiento real de las herramientas externas y de las plataformas no se ha verificado
   en esta revisión (D1, D5).

**Cambios imprescindibles antes de publicar la versión de laboratorio**: los cinco primeros de la
sección 7. Ninguno amplía capacidades y los cinco se pueden hacer sin tocar los bloqueos.

**Se mantiene la recomendación de no utilizar ZeroScope durante el examen**, sin que esta
auditoría aporte una base suficiente para modificarla.

## 9. Correcciones aplicadas tras la auditoría (10 de diciembre de 2026)

Esta sección no sustituye las secciones 1-8, que describen el código del commit `225b8f6` tal
como se auditó. Registra la intervención posterior, hecha sin escaneos ni tráfico: solo código
local, pruebas con datos sintéticos y lectura de documentación.

### 9.1 Estado de las medidas de la sección 7

| Medida | Estado | Qué se hizo |
| --- | --- | --- |
| 1. A4, textos de UDP | **Aplicada** | La ayuda, `doctor`, el plan, la cobertura y los mensajes ya no sugieren que el escaneo UDP de Nmap pueda solicitarse: lo describen como **restricción conservadora propia de ZeroScope, no regla de OffSec**. |
| 2. A2, SNMP | **Aplicada en parte** | `probes.run` rechaza `snmp` antes de tocar el espacio de trabajo, la auditoría, un socket o un proceso (como NFS). **El código de envío no se eliminó** (se conserva, inalcanzable): quitarlo no era necesario para el bloqueo y se evitó ampliar el cambio. Prueba nueva en `tests/test_conservative_safety.py`. |
| 3. A3, NetBIOS UDP 137 | **No modificada, por decisión expresa** | Sigue activa en `scan` cuando 139 o 445 están abiertos (`--skip netbios` la omite). Se rotula como la única excepción UDP en el plan y en `doctor`. Pendiente de la consulta a OffSec. |
| 4. B4, `--tee` | **Aplicada** | Solo archivos **nuevos** (se rechaza el existente sin sobrescribir ni anexar), creados con el mecanismo privado del espacio de trabajo (0600, `O_EXCL`, `O_NOFOLLOW`), se rechazan enlaces simbólicos incluidos los de directorios padre y no regulares, sin códigos ANSI; la auditoría registra `console_copy` (ruta, tamaño y SHA-256 al terminar). Sigue siendo una copia derivada fuera de `retention`, `sanitize-workspace` y `audit export`. Se conserva la opción porque con estas medidas el riesgo residual queda documentado. |
| 5. D7, lectura de fuentes | **No cumplida** | Ver 9.3: la guía devolvió HTTP 403 de nuevo; la FAQ y la política de IA no se leyeron. Debe hacerlo una persona. |
| 6. B1 y B2, scripts, source maps y cuerpos | **Aplicada en parte** | Los scripts y los source maps **no se descargan nunca** (se listan como omitidos). Los destinos de redirección se piden solo con `HEAD`; `sitemap.xml`, `security.txt` y la ruta inexistente solo con `--check-references`. **No** se hizo `scan` solo-cabeceras por defecto: `GET /` y `GET /robots.txt` (máx. 2 MiB cada uno) se siguen conservando salvo `--metadata-only`. La evidencia ya almacenada no se toca. |
| 7. C1, confirmación antes de ejecutar | **No aplicada** | Cambia el modelo de autorización («la orden es la autorización»); decisión del usuario. |
| 8. C2 y C3, `-sV` y consultas de protocolo opt-in | **No aplicadas** | Fuera del encargo; siguen siendo operaciones activas por defecto con admisibilidad no confirmada. |
| 9. B3, borrado | **Documentada** | El README enumera dónde residen los datos y cómo eliminarlos a mano. No se añadió ninguna orden de borrado. |
| 10. C4 y D3 | **No aplicadas** | Gobuster sigue con su lista por defecto; el audit sigue sin cadena de hashes. |

### 9.2 Consulta pendiente a OffSec sobre UDP

Según el usuario, se envió una consulta específica sobre UDP a OffSec y **no hay respuesta**. En
el repositorio no se registra fecha ni número de caso, y el texto enviado no se ha revisado aquí.
Hasta que llegue la respuesta no cambia ninguna capacidad UDP: el escaneo UDP de Nmap, y ahora
también SNMP, siguen bloqueados; NetBIOS UDP 137 queda como está. Cuando se reciba, se anotará la
respuesta con su fecha y fuente en este documento, en `OSCP_COMPLIANCE.md` y en el CHANGELOG, y
solo entonces se decidirá si algo cambia. No debe presentarse como aprobación de ZeroScope salvo
que lo diga expresamente.

### 9.3 Limitación de acceso a las fuentes oficiales

| Fuente | Resultado |
| --- | --- |
| [Guía del examen OSCP](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide) | HTTP 403 a la recuperación automática el 10 de diciembre de 2026; no se reintentó. **No se leyó.** |
| [FAQ del examen](https://help.offsec.com/hc/en-us/articles/4412170923924-OSCP-Exam-FAQ) | **No se leyó.** |
| [Política de uso de IA](https://help.offsec.com/hc/en-us/articles/35549468971156-AI-Usage-Policy-in-OffSec-Exams) | **No se leyó.** |

Ninguna afirmación normativa de esta revisión o de las correcciones se basa en el texto vigente de
esas tres páginas. Proceden de la documentación previa del repositorio, de un resumen secundario
de un buscador, no verificado, y de la paráfrasis que hace el usuario del ticket 460397. **Las
tres deben leerse manualmente** (archivando fecha, extracto y hash) antes de cualquier decisión
sobre el examen.

### 9.4 Lo que no cambia

La recomendación de **no utilizar ZeroScope durante el examen** se mantiene, y ninguna de las seis
limitaciones de la sección 8 queda resuelta por estas correcciones. No se añadió ninguna
capacidad de red, ni explotación, ni ataque a credenciales, ni escáner de vulnerabilidades, ni
suplantación, ni IA, ni reconocimiento adicional. No hay aprobación de OffSec para ZeroScope.

### 9.5 Validación (local, sin escaneos)

Ver la sección 10.

## 10. Validación definitiva (10 de diciembre de 2026)

Ejecutada en macOS ARM64 con la `.venv` del repositorio (pytest 9.2.0, Ruff 0.17.6), solo con
pruebas locales y datos sintéticos: no se hizo ningún escaneo ni se contactó ningún sistema, y no
se ejecutó ninguna herramienta externa real.

| Comprobación | Resultado |
| --- | --- |
| `python -m pytest -q` (batería completa) | **1022 superadas, 1 omitida** (`test_ad_dns_real.py:175`, requiere `dnsmasq` y `dig` reales del laboratorio) |
| `python -m ruff check .` | Sin incidencias |
| `python -m ruff format --check .` | 142 archivos ya formateados (incluye los bloques de código de los `.md`) |
| Regresión de consola (`test_terminal_polish.py`, `test_scan_experience.py`) | Superadas (incluidas las de `--tee`: archivo nuevo, existente rechazado, enlace simbólico rechazado, sin ANSI, auditoría con `console_copy`) |
| Regresión de Obsidian (`test_vault_layout.py`) | Superadas (carpeta por objetivo, `multi-target`, marcador, migración opcional) |
| Bloqueos (`test_conservative_safety.py`, `test_nfs_snmp.py`) | Superadas: UDP de Nmap y `--ports-only` rechazados, NFS y SNMP rechazados antes de crear socket, proceso o escritura de auditoría |
| Web (`test_webmap.py`, `test_web_intelligence.py`) | Superadas: scripts y source maps nunca solicitados, redirecciones con `HEAD`, archivos de contenido solo con `--check-references` |
| Comprobación con `socket` simulado | `nfs` y `snmp`: rechazo con **0 intentos** de envío |

La omisión es la única de la batería y no está relacionada con estos cambios. Pasar la batería
**no demuestra** cumplimiento de las normas del examen ni el comportamiento real de Nmap, curl,
Gobuster, dig o ldapsearch en Kali o Windows.

### 10.1 Problemas pendientes

1. Lectura manual de la guía, la FAQ y la política de IA (9.3).
2. Respuesta de OffSec sobre UDP (9.2); NetBIOS UDP 137 sin decidir.
3. Operaciones activas por defecto sin confirmación de admisibilidad (C1-C4).
4. Verificación real en Kali y Windows (pasos mínimos de reproducción en la nota del 10 de diciembre de
   `LAB_RELEASE_READINESS.md`); en este Mac no se ejecutaron herramientas externas reales.
5. El registro de auditoría no es a prueba de manipulación; las copias de `--tee` quedan fuera.
6. Código de envío de NFS y SNMP conservado, inalcanzable.

## Anexo A. Comprobación sintética del bloqueo de SNMP y NFS

Un `socket.socket` sustituido por un registrador (nada puede salir del proceso) y un espacio de
trabajo temporal. El resultado siguiente es el **observado en la auditoría** (antes de las
correcciones): SNMP llegaba a intentar el envío. Tras la corrección de la sección 9 el mismo
guion da `snmp -> ExecutionError: SNMP queries are disabled: no SNMP datagram is ever sent. |
attempted: []`. Resultado del 10 de diciembre de 2026 (auditoría):

```text
nfs  -> ExecutionError: NFS export enumeration is disabled. | attempted: []
snmp -> ExecutionError: snmp query timed out. | attempted: [('socket','AF_INET','SOCK_DGRAM'),
                                                            ('connect',('192.0.2.10',161)),
                                                            ('sendall',60)]
```

```python
import socket, tempfile
from pathlib import Path
from zeroscope.core.workspace import init_workspace
from zeroscope.execution import probes
from zeroscope.execution.runtime import ExecutionError

sent = []


class Fake:
    def __init__(self, family, kind, *a, **k):
        sent.append(("socket", family.name, kind.name))

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def settimeout(self, t):
        pass

    def connect(self, addr):
        sent.append(("connect", addr))

    def sendall(self, data):
        sent.append(("sendall", len(data)))

    def recv(self, n):
        raise TimeoutError


probes.socket.socket = Fake  # nothing real is ever opened

root = init_workspace(Path(tempfile.mkdtemp()) / "w")
for probe, variant in (("nfs", "3"), ("snmp", None)):
    sent.clear()
    try:
        probes.run(root, "192.0.2.10", 161, probe, authorized=True, variant=variant)
    except ExecutionError as exc:
        print(probe, "->", exc, "| attempted:", sent)
```

## Anexo B. Qué contiene una exportación Obsidian (espacio sintético)

```text
ZeroScope/Workspaces/192.0.2.10/
├── .zeroscope-workspace.json   (identificador, etiqueta = dirección objetivo, fecha)
├── Overview.md
├── Evidence/manifest.md
└── Targets/<sha256>.md
```

Búsquedas sobre los `.md`: rutas absolutas del equipo, `Authorization`, `Cookie`, `Set-Cookie`,
`Bearer`, `password`, `Staff only` (valor del `realm`), `BEGIN CERT`: **0 coincidencias**. Sí
aparecen: producto de un saludo FTP (1), entradas `Disallow` de `robots.txt` (2) y la palabra
`realm` (2, sin su valor).

---

# Anexo histórico: revisión conservadora del 9 de diciembre de 2026

> **Aviso.** Lo que sigue es la revisión anterior, conservada tal cual por trazabilidad, **no** el
> estado actual. Describe el comportamiento previo al endurecimiento: NFS automático y la ejecución
> UDP de Nmap ya están bloqueados, y `--ports-only` rechaza combinaciones incompatibles. El
> hallazgo 1 (NFS) y el 3 (UDP) están superados; los demás deben contrastarse con las secciones
> 3-5. Su categorización 1-4 es una interpretación propia, no una determinación de OffSec.
> La nota del 10 de diciembre sobre el HTTP 403 se integró en la sección 2.

Fecha: 9 de diciembre de 2026. Revisión estática del árbol de trabajo sobre el commit
`8f0f9f8e1d1a2e71ce9d54451feec5c0e30cc3ee`. No se han ejecutado escaneos ni pruebas de red.
Este documento describe el código revisado; no configura ni desactiva técnicamente nada.
No es una aprobación de ZeroScope ni una garantía de cumplimiento. Las reglas y las instrucciones
individuales del examen pueden cambiar: el candidato debe comprobarlas antes de comenzar.

### Fuentes y alcance de las aclaraciones

- [Guía oficial OSCP+](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide),
  consultada el 9 de diciembre: permite herramientas de enumeración dentro de sus restricciones;
  prohíbe, entre otras cosas, explotación automática, escáneres masivos de vulnerabilidades,
  spoofing y el uso de chatbots de IA. La presencia de una herramienta en la guía no aprueba
  automáticamente todas sus opciones o funcionalidades.
- [FAQ oficial](https://help.offsec.com/hc/en-us/articles/4412170923924-OSCP-Exam-FAQ):
  los chatbots no están permitidos durante el examen **ni durante la elaboración del informe**.
  Esta revisión asistida se realiza antes del examen; no se debe usar este asistente entonces.
- El usuario ha facilitado el texto de dos respuestas privadas del ticket **460397**. No son
  documentos públicos ni se han comprobado independientemente. El 3 de diciembre de 2026 a
  las 08:35 UTC, OffSec indicó que se pueden usar herramientas y scripts propios, incluida la
  enumeración automática, sujetos a las restricciones, que el candidato debe conocer sus funciones
  y herramientas externas y documentar el código, los comandos y las salidas completos. El 5 de
  diciembre a las 00:29 UTC confirmó que el desarrollo previo con asistencia de IA está permitido
  si la herramienta resultante no contiene IA ni LLM y cumple todas las restricciones; también
  indicó que código completo, comandos y salidas pueden incluirse como apéndice del informe.
  El usuario señala que el 9 de diciembre OffSec reiteró esencialmente la respuesta general sin
  revisar el repositorio ni aprobar el proyecto. Ninguna respuesta aportada aprueba una función
  concreta de ZeroScope.

La categoría **1** significa respaldo expreso de una condición general en esas aclaraciones, no
aprobación del proyecto. **2** significa aparentemente compatible, sin confirmación individual;
**3**, cuestión dudosa que requiere consulta; **4**, excluido de la configuración propuesta. Las
categorías 3 y 4 no implican por sí mismas que OffSec haya prohibido la función. A efectos del
examen se excluyen todas las operaciones de las categorías 3 y 4, hasta recibir una respuesta
escrita aplicable. La categoría se refiere al uso y contexto indicados, no a una certeza jurídica.

### Configuración propuesta

**Examen:** no usar ZeroScope para contactar máquinas del examen ni ejecutar sus comandos de red.
Limitar su posible uso a funciones locales de categoría 2, después de comprobar las condiciones
de adquisición y conservación de los datos. No hay un perfil de examen aplicado por el programa:
esta exclusión es una decisión operativa del candidato, no un bloqueo técnico. Si no se puede
asegurar la procedencia de un archivo o cumplir la obligación de documentación, no importarlo.
No se prescribe ninguna secuencia de escaneo. Para una propuesta menos restrictiva es necesaria
una aclaración escrita sobre las funciones concretas y una nueva revisión del comportamiento real.

**Laboratorio:** el catálogo existente y `scripts/lab/` pueden evaluarse en un entorno desechable,
aislado y autorizado, separado de los datos y la configuración del examen. Su resultado no demuestra
admisibilidad en el examen. No usar el laboratorio contra objetivos del examen.

### Evaluación de una variante exclusivamente local

No se ha producido una distribución local separada. El punto de entrada actual registra comandos
de enumeración y funciones locales en la misma aplicación, que conserva módulos de sockets y de
ejecución de herramientas externas. Ocultar comandos, usar `--dry-run` o una variable de entorno
no constituye una frontera de aislamiento. Las pruebas simuladas bloquean conexiones durante
las pruebas, no en una instalación normal. Sin una distribución separada, inspección de sus
dependencias y una barrera de ejecución verificable frente a acceso a red, no puede garantizarse
que la variante sea exclusivamente local. Por el criterio del usuario, **no usar ZeroScope durante
el examen**, tampoco como organizador local. El proyecto de laboratorio sigue separado de esa
recomendación y conserva sus demás capacidades; estos bloqueos también se aplican al programa
compartido que usa el laboratorio.

### Clasificación de funciones y efectos

| Categoría | Función y argumentos relevantes | Efectos y criterio | Código |
| --- | --- | --- | --- |
| 1 | Herramientas propias de enumeración; desarrollo previo asistido por IA | Respaldo **general y condicionado** del ticket aportado, siempre sin IA/LLM en la herramienta y cumpliendo las restricciones y la documentación completa. No es aprobación de ZeroScope ni de una operación concreta. | [Catálogo](../src/zeroscope/cli/enumeration.py), [declaración del proyecto](../pyproject.toml) |
| 2 | `--help`, `--version`, `doctor`, `--dry-run` | Inspección local de ayuda, versiones o planes; `doctor` puede ejecutar herramientas locales para consultar versiones. `--dry-run` no ejecuta herramientas ni conexiones, pero con un workspace existente la auditoría puede escribir eventos y capturas locales. No demuestra qué responderá un objetivo. | [CLI](../src/zeroscope/cli/main.py), [enumeración](../src/zeroscope/cli/enumeration.py), [auditoría](../src/zeroscope/reporting/audit.py) |
| 2 | `init`, `status`, vistas `targets`, `services`, `resources`, `imports`, `import-info`, `summary`, `inventory`, `windows`, `map`, `dashboard`, `target show`, `findings` | Tratamiento local; varias operaciones registran comandos y pueden escribir auditoría. `analyze` y `findings review` actualizan datos locales; sus hallazgos son interpretación, no pruebas independientes ni verificación automática de vulnerabilidades. | [CLI principal](../src/zeroscope/cli/main.py), [resúmenes](../src/zeroscope/cli/summary.py), [motor local](../src/zeroscope/findings/engine.py) |
| 2 | Importación de Nmap, Gobuster, curl, HAR, Burp, LDAP y DNS; `--omit-body` cuando disponible | Lee y procesa archivos existentes, sin ejecutar las operaciones de origen. La admisibilidad de su obtención, contenido y conservación debe comprobarse por separado. Omitir cuerpos no borra el original externo ni garantiza la eliminación de secretos de metadatos o cabeceras. | [Importación](../src/zeroscope/cli/main.py), [almacenamiento](../src/zeroscope/storage/database.py) |
| 2 | `evidence`, `audit check`, `audit permissions`, `audit reconcile`, `audit export`, `report`, `report export`, `retention`, `sanitize-workspace` | Funciones locales con efectos distintos: comprobación, restauración o exportación de archivos, adición de eventos de reconciliación y creación de una copia saneada que omite datos, sin borrar el original. `audit check` solo verifica referencias externas indicadas explícitamente. Las exportaciones privadas pueden contener datos sensibles y la redacción es limitada. Verificar permisos y destinos y valorar documentación y conservación antes de usarlos. | [CLI](../src/zeroscope/cli/main.py), [reconciliación](../src/zeroscope/reporting/reconciliation.py), [paquetes](../src/zeroscope/reporting/package.py) |
| 3 | Inventario TCP Nmap: `tcp-basic`, `tcp-common`, `tcp-full`, `--ports-only`, `--no-service-detection` | Nmap usa conexión TCP, `-n`, `-Pn`, `--disable-arp-ping`, `-sT` y límites de tasa/paralelismo. Los perfiles cubren 16, 1.000 o 65.535 puertos; el predeterminado es el completo. La guía y el ticket respaldan la enumeración en general, sin confirmar cada combinación de ZeroScope. Incluso conectar puede afectar servicios; excluir hasta aclaración escrita según el criterio adoptado. | [Plan Nmap](../src/zeroscope/execution/nmap.py), [descubrimiento](../src/zeroscope/cli/discovery.py) |
| 3 | Lectura de saludo `banner`; sondeos TLS `tls` | Abren conexiones; la lectura de banner no envía datos de aplicación, TLS negocia y obtiene certificado sin validar confianza. No hay confirmación individual; excluir por prudencia. | [Sondas](../src/zeroscope/execution/probes.py), [TLS](../src/zeroscope/execution/tls.py) |
| 3 | DNS `dns`, `--domain`, `--ad-srv`; LDAP `ldap` | `dig` consulta al objetivo con `+norecurse`, `+nosearch`, `+tcp` y reintentos limitados; puede solicitar reverso, SOA/NS y SRV fijos. `ldapsearch -x` consulta rootDSE anónimamente y no valida el certificado en LDAPS. No son consultas pasivas y no están confirmadas individualmente. | [Protocolos](../src/zeroscope/execution/protocols.py), [CLI](../src/zeroscope/cli/enumeration.py) |
| 3 | SMTP/POP3/IMAP/FTP y STARTTLS; `smb`, SMB2 y NetBIOS | Las consultas automáticas solicitan capacidades o negocian protocolos; SMB2 negocia sin iniciar sesión, NetBIOS realiza una consulta UDP. Sus posibles efectos y categorías concretas no tienen confirmación escrita individual. | [Selección](../src/zeroscope/execution/selection.py), [metadatos](../src/zeroscope/execution/metadata.py), [sondas](../src/zeroscope/execution/probes.py) |
| 3 | RDP, RPC y NFS; SNMPv3 | RDP negocia y puede iniciar TLS; RPC consulta el portmapper; si aparece mountd, se puede solicitar la lista de exportaciones NFS sin montarlas. Tras UDP puede solicitarse descubrimiento SNMPv3. No se ha confirmado cada operación; excluir. La advertencia del programa que declara deshabilitada la lista NFS **contradice el código**. | [Mensaje](../src/zeroscope/cli/enumeration.py), [encadenamiento](../src/zeroscope/cli/session.py), [sondas](../src/zeroscope/execution/probes.py) |
| 3 | HTTP `HEAD`; `--metadata-only` | Solicita cabeceras activamente; no garantiza que un servidor se comporte sin efectos secundarios. En `scan`, restringe operaciones web y desactiva detección de servicios, pero no desactiva todos los demás seguimientos de protocolo. No confirma admisibilidad ni elimina datos sensibles de cabeceras. | [Ejecución web](../src/zeroscope/execution/web.py), [sesión](../src/zeroscope/cli/session.py), [CLI](../src/zeroscope/cli/enumeration.py) |
| 4 | `scan` predeterminado, secuencias automáticas, `--resume`, `--skip` | Combina inventario completo, identificación y seguimientos seleccionados por puertos o etiquetas, sin confirmación por etapa; también puede hacer conexiones de salud. La reanudación conserva pasos anteriores y avisa si cambiaron opciones. `--skip` afecta tipos seleccionados, no es una política general verificada. Excluido por amplitud y efectos condicionados. | [Flujo](../src/zeroscope/cli/enumeration.py), [selección](../src/zeroscope/execution/selection.py), [salud](../src/zeroscope/execution/health.py) |
| 4 | Detección Nmap `--service-detection`, `-sV`, `--datadir` | Envía sondas activas, incluidas consultas de protocolo, HTTP y sondas relacionadas con Kerberos y LDAP. El programa limita sondas y comprueba la ausencia de scripts de versión; ello no convierte cada sonda en aprobada por OffSec. Excluida hasta aclaración y revisión de bytes y herramientas efectivamente instaladas. | [Nmap](../src/zeroscope/execution/nmap.py), [datos](../src/zeroscope/execution/nmapdata.py) |
| 4 | `udp`, `--udp`, Nmap `-sU` | 22 puertos seleccionados y posibles sondeos dependientes de protocolo; requiere privilegios apropiados. La procedencia de la base de cargas de UDP no queda demostrada por la lista de sondas de versión. Excluido por la incertidumbre documentada más abajo. | [Nmap](../src/zeroscope/execution/nmap.py), [datos](../src/zeroscope/execution/nmapdata.py) |
| 4 | `web`, `--get`, `--check-references`, `--max-references`, `--web-url` | Puede solicitar raíz, robots, OPTIONS, sitemap, security.txt, rutas de prueba y referencias del mismo origen, incluidos scripts y mapas fuente. Puede conservar contenido y cabeceras. No hay redirecciones automáticas de curl; las referencias pueden provocar solicitudes posteriores. Excluido por la duda sobre contenido descargado y alcance. | [Web](../src/zeroscope/execution/web.py), [sesión](../src/zeroscope/cli/session.py) |
| 4 | Gobuster, `--wordlist`, `--no-wordlist`, `--gobuster-method`, `--threads`, `--delay`, `--extensions`, `--max-requests` | Enumeración de rutas con HEAD o GET; si está disponible puede usarse una lista predeterminada. Límites y filtros reducen carga o alcance, pero no prueban admisibilidad ni ausencia de efectos. `--no-wordlist` no desactiva las demás solicitudes web. Excluido por prudencia. | [Web](../src/zeroscope/execution/web.py), [listas](../src/zeroscope/execution/wordlist.py), [CLI](../src/zeroscope/cli/enumeration.py) |
| 4 | `scripts/lab/` y evaluador | Los servicios ficticios y su evaluación son para laboratorio; no son una configuración de examen. Su uso activo puede generar tráfico local y debe quedar aislado. | [Laboratorio](../scripts/lab/) |

El catálogo revisado no expone argumentos arbitrarios a herramientas externas ni una función
integrada de explotación automática, ataques de credenciales, escáner de vulnerabilidades,
spoofing, poisoning o IA/LLM. Es una conclusión limitada a la revisión estática, no una prueba
exhaustiva de todas las dependencias, bibliotecas y estados de ejecución. La guía regula las
funciones reales, no solo el nombre de la herramienta.

Las opciones de carga `--load`, `--max-rate`, `--max-parallelism`, `--max-connections`,
`--threads`, `--delay` y `--gobuster-timeout` ajustan límites o esperas; ninguna sustituye una
evaluación de efectos o autorización. Los filtros `--exclude-status`, `--exclude-length`,
`--strict-wordlist` y `--skip-unsafe-words` afectan selección o presentación y no convierten una
enumeración en pasiva. `--workspace` selecciona almacenamiento, `--create-workspace` se acepta por
compatibilidad y la creación puede ser automática, y `--verbose` modifica detalle de presentación.
Una ejecución real puede guardar resultados parciales y actualizar automáticamente el análisis
local incluso después de una interrupción; un resumen no sustituye los comandos y salidas originales.
Los scripts auxiliares de distribución y manifiestos son preparación local, no una operación de
examen aprobada; cualquier descarga de dependencias requiere considerar su propia conexión y el
entorno. Los scripts de benchmark y laboratorio no forman parte de la configuración de examen.

### Hallazgos que requieren atención

1. **NFS contradice el mensaje de desactivación.** `DISABLED` en
   [enumeration.py](../src/zeroscope/cli/enumeration.py) declara deshabilitada la enumeración de
   exportaciones NFS, pero [session.py](../src/zeroscope/cli/session.py) puede solicitarla tras
   identificar mountd mediante RPC, salvo que se omita NFS. La tabla histórica de operaciones ya
   describe esa consulta. No confiar en el mensaje para decidir el alcance. La corrección del
   mensaje o del comportamiento queda pendiente y fuera de esta revisión de documentación.
2. **`--ports-only` no es una barrera global.** En el flujo de `scan`, la identificación de
   servicios explícitamente solicitada, `--web-url` y `--tls-port` se procesan antes de omitir
   seguimientos; `--udp` puede añadir UDP después. `--metadata-only` también permite otros
   protocolos. No combinar opciones suponiendo que estos nombres imponen un perfil seguro.
3. **La garantía histórica sobre UDP necesita verificarse.** La lista y hashes de
   [nmapdata.py](../src/zeroscope/execution/nmapdata.py) filtran `nmap-service-probes`, pero no
   incluyen explícitamente `nmap-payloads` entre los datos de las versiones declaradas en
   [nmapreleases.py](../src/zeroscope/execution/nmapreleases.py). El inventario también detecta
   archivos `nmap-*` adicionales en el directorio de instalación y puede rechazar una instalación
   diferente: no se afirma que los acepte sin verificar. Nmap documenta que
   [`nmap-payloads` contiene cargas de algunas sondas UDP](https://nmap.org/book/nmap-payloads.html)
   y que [busca datos fuera de `--datadir` cuando faltan](https://nmap.org/book/man-misc-options.html).
   La ruta realmente consultada para ese archivo y los bytes emitidos por las compilaciones
   concretas no se han comprobado en esta revisión; por ello no se puede asegurar que todas las
   cargas UDP efectivas estén cubiertas por el filtro. Excluir UDP, sin afirmar que se haya
   observado una carga concreta ni que su presencia demuestre un incumplimiento.
4. **Contenido del examen.** La guía restringe descargar aplicaciones, archivos y código fuente
   del entorno del examen, con una excepción condicionada a la necesidad para comprometer una
   máquina y a su eliminación posterior. No se deduce de ello una prohibición automática de cada
   respuesta HTTP, pero la conservación de páginas, scripts y otros archivos requiere una
   aclaración específica. Excluir la recuperación y conservación automática de esos contenidos
   mientras exista duda; respetar además las instrucciones particulares del examen.
5. **Herramientas y TLS.** ZeroScope llama a Nmap, curl, Gobuster, dig y ldapsearch y utiliza
   sockets/TLS de Python. La versión y opciones reales importan. Las consultas HTTPS y LDAPS
   indicadas no validan la confianza del certificado; no se debe interpretar el resultado como
   autenticación del servidor. Los controles de datos de Nmap no verifican íntegramente el sistema,
   bibliotecas compartidas ni todas las reglas de identificación.

### Trazabilidad y entrega

El ticket exige código, comandos y salidas completos. La auditoría conserva eventos y evidencias,
pero puede haber interrupciones, fallos de escritura, límites de captura, omisiones intencionadas,
datos externos no registrados o salidas anteriores a la auditoría. La captura de código toma los
archivos Python instalados y, si están disponibles, la declaración y los metadatos de distribución;
no demuestra por sí sola el código completo de todas las herramientas externas o del entorno.
La reconciliación registra discrepancias, no reconstruye lo que nunca se guardó. Los hashes
detectan algunas alteraciones con una referencia fiable, pero no prueban autenticidad frente a
quien pueda modificar simultáneamente registros y hashes. `audit` no se audita a sí mismo del
mismo modo que otros comandos. Una exportación redactada puede omitir información necesaria y
también retener secretos; una privada puede incluir evidencias y rutas sensibles.

El candidato debe revisar manualmente la integridad y completitud frente a la obligación escrita,
conservar los originales permitidos, añadir al informe código, comandos y salidas completos según
las instrucciones vigentes, y seguir el formato y procedimiento oficiales de entrega. Un paquete
de auditoría local no sustituye automáticamente el informe exigido ni demuestra cumplimiento.
No usar ningún chatbot durante el examen ni la fase de redacción del informe.

### Consultas pendientes a OffSec

Pedir aclaración escrita sobre los efectos concretos de sondas TCP y de protocolo, las consultas
anónimas LDAP/SMB/RPC/NFS/NetBIOS/SNMPv3, las cargas UDP efectivas y la conservación de respuestas
HTTP, scripts y mapas fuente. Describir la automatización y herramientas externas sin presentar
una respuesta general como aprobación individual. Confirmar qué archivos, evidencias y código
pueden retenerse y cómo documentar salidas truncadas o omitidas. Hasta recibir una aclaración
aplicable, mantener las exclusiones propuestas.
