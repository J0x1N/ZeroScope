# Ejemplos de presentación en terminal

Estos fragmentos proceden del workspace sintético `tests/overview_data.py`. Se generaron a partir
de los registros locales del fixture. La recomendación vigente para el OSCP+ es no usar ZeroScope
durante el examen.

## Comparación del rediseño

Se generó la vista predeterminada con la misma evidencia antes y después, con la salida
redirigida y sin color. El número de líneas incluye encabezados y separadores.

| Salida | Antes | Después |
| --- | ---: | ---: |
| Consola de 34 columnas | 370 | 146 |
| Consola de 80 columnas | 173 | 90 |
| Consola de 118 columnas | 143 | 77 |
| Informe Markdown | 178 | 135 |

Las cifras comparan la versión anterior con el rediseño inicial. Los ejemplos de color
de esta página usan la jerarquía actual.

### Consola de 80 columnas

Antes, el panel, las advertencias y las tarjetas repetían el inventario y los límites.
Fragmento del panel anterior.

```text
│ Open       21 FTP · 22 SSH · 80 http · 443 https · 445 smb2 · 3389           │
│            ms-wbt-server?                                                    │
│ Coverage   incomplete: the run was partial; 1 step did not finish; 1 open    │
│            port without an identified service                                │
╰──────────────────────────────────────────────────────────────────────────────╯
╭─ INCOMPLETE COVERAGE ────────────────────────────────────────────────────────╮
│ ▲ tcp-basic examined 16 of 65535 TCP ports; the state of the others is       │
│   unknown, not closed.                                                       │
```

Después, el resumen precede a los hallazgos y al inventario. Los pasos se agrupan por
estado y motivo. Se muestran extractos de ambas secciones.

```text
ZEROSCOPE                              v0.1.0 · ● recorded · coverage incomplete
OSCP+: compliance not confirmed. Do not use ZeroScope during the exam.

EXECUTIVE SUMMARY ──────────────────────────────────────────────────────────────
Target    192.0.2.10
Run       2026-12-06 18:22 UTC · 1m 42s · partial
Profile   tcp-basic
6 recorded open ports · 5 protocols confirmed
Still unknown: 1 step did not finish. 1 open port without an identified service

OPERATIONS ─────────────────────────────────────────────────────────────────────
Recorded steps: completed 3 | partial 1 | skipped 1
Partial (1)  gobuster http://192.0.2.10:80 (3 failed requests)
Skipped (1)  greeting tcp/3389 (not selected)
```

En una terminal estrecha la tabla se convierte en filas apiladas. El estado escrito distingue
el protocolo observado de una etiqueta convencional incluso con el color desactivado.

```text
21/tcp open  FTP
  vsFTPd 3.0.5  Protocol confirmed
  | declared by banner #3 | #1
```

`summary --all` conserva la cobertura paso a paso, otros protocolos y detalles web.
`inventory`, `map` y `target show --verbose` permiten consultar el inventario y las
observaciones originales que respaldan el resumen.

### Informe Markdown

Antes, el informe presentaba las respuestas brutas al principio y los identificadores de
importación eran texto. Fragmento de esa tabla.

```markdown
| Target | Port | Query | Attribute | Value | Import |
| --- | --- | --- | --- | --- | --- |
| 192\.0\.2\.10 | 22 | greeting | protocol\_from\_greeting | SSH | 2 |
| 192\.0\.2\.10 | 22 | greeting | bytes | 42 | 2 |
```

Después, el servicio y el producto se separan: la fila de servicio dice cómo se confirmó el
protocolo y la de producto dice quién declara la versión. Los enlaces numéricos llevan a las
anclas del manifiesto de evidencias (en un archivo Markdown suelto, a la tabla de importaciones
del propio informe). Los originales conservados siguen disponibles mediante `evidence`.
Extracto del informe actual sobre el mismo workspace sintético:

```markdown
| Puerto | Estado | Servicio | Identificación | Fuente | Evidencia |
| --- | --- | --- | --- | --- | --- |
| 22/tcp | abierto | SSH | Protocolo confirmado | banner | [#1](#evidence-1), [#2](#evidence-2) |

| Puerto | Producto | Versión | Procedencia | Evidencia |
| --- | --- | --- | --- | --- |
| 22/tcp | OpenSSH | 9\.6p1 | producto/versión declarados: banner \#2 | [#2](#evidence-2) |
```

El orden de capítulos actual y las diferencias con el informe de Obsidian están en
[Informes de Obsidian](#informes-de-obsidian).

## Color de terminal

Verde indica confirmación, ejecución completada o integridad verificada. Amarillo señala
indicios tentativos, advertencias o cobertura incompleta. Rojo marca errores. Cian destaca
estructura e información técnica. El gris acompaña referencias y otros metadatos.

Extracto del mismo workspace sintético, con color a 96 columnas.

![Consola ZeroScope con cobertura incompleta en amarillo, protocolo confirmado en verde y procedencia en gris](assets/terminal-color.svg)

El recuento de operaciones conserva las etiquetas en la versión sin color.

```text
OPERATIONS ─────────────────────────────────────────────────────────────────────────────────────
Recorded steps: completed 3 | partial 1 | skipped 1
Partial (1)  gobuster http://192.0.2.10:80 (3 failed requests)
Skipped (1)  greeting tcp/3389 (not selected)
```

`--color` y `--tee` van antes del subcomando. `auto` detecta la terminal y es el valor
predeterminado. `never` produce salida plana. `always` emite color incluso si stdout pasa por
una tubería. Un `NO_COLOR` con valor o `TERM=dumb` desactiva el color en los tres modos,
incluido `always`. Si `TERM` no está definido, como ocurre en PowerShell, `auto` decide por
la terminal. Cada terminal determina los tonos concretos. El color nunca es el único
indicador: cada estado conserva su palabra o su símbolo.

```bash
zeroscope --color auto summary -w "$WORKSPACE"
zeroscope --color never summary -w "$WORKSPACE" > resumen.txt
NO_COLOR=1 zeroscope --color always summary -w "$WORKSPACE"      # sin color
```

### Pantalla con color y copia limpia: `--tee`

Una tubería de shell (`| tee`) solo ve lo que recibe: con `--color auto` stdout deja de ser
una terminal y la pantalla pierde el color, y con `--color always` la copia guarda los códigos
ANSI. Para tener las dos cosas, `--tee ARCHIVO` copia lo que se escribe en la consola, stdout
y stderr en su orden, sin códigos ANSI, mientras la pantalla conserva el color que permita el
modo. El archivo **debe ser nuevo**: se crea privado (0600) con el mecanismo de archivos
privados del workspace y se rechaza —sin ejecutar nada— si ya existe (no se sobrescribe ni se
le añade texto), si es un enlace simbólico, si hay un enlace en la ruta o si no es un archivo
regular. Con un workspace, la auditoría registra su ruta y, al terminar el comando, su tamaño
y su SHA-256 (el texto hasta ese registro). Es una copia derivada, no evidencia original, y
queda fuera de `retention`, `sanitize-workspace` y `audit export`: bórrela a mano.

```bash
zeroscope --tee resumen-1.txt summary -w "$WORKSPACE"
zeroscope --color always --tee sesion-2.log scan 192.0.2.10 -w "$WORKSPACE"
```

Comprobado con el binario real en un pseudo-terminal: la pantalla recibe color, el archivo no
contiene ningún `ESC`, y su contenido es idéntico al de la pantalla sin los códigos. `NO_COLOR`
y `TERM=dumb` siguen prevaleciendo, y entonces pantalla y archivo coinciden.

| Caso | Pantalla | Archivo de `--tee` |
| --- | --- | --- |
| Terminal compatible, `auto` | color | texto plano |
| Terminal compatible, `NO_COLOR=1` o `TERM=dumb` | texto plano | texto plano |
| Tubería, `--color always` | color | texto plano |
| Tubería, `auto` | texto plano | texto plano |

Los campos `stdout` y `stderr` de la auditoría de la CLI se guardan en texto plano con o sin
`--tee`, y también en el modo forzado. `zeroscope report` imprime el Markdown exacto, sin
códigos ANSI ni saltos de línea añadidos por el ancho de la terminal, de modo que
`zeroscope report > informe.md` produce un archivo válido. Las salidas originales de
herramientas externas siguen conservándose según la política de evidencias del workspace.

Si prefiere el `tee` de su shell, `--color always` guarda los códigos tal como los recibe.
En Bash o Zsh este filtro los separa; muestra la salida original por stderr y entrega a `tee`
el texto sin formato.

```bash
zeroscope --color always summary -w "$WORKSPACE" |
  python3 -u -c '
import re, sys
for line in sys.stdin.buffer:
    sys.stderr.buffer.write(line)
    sys.stdout.buffer.write(re.sub(rb"\x1b\[[0-9;]*m", b"", line))
' | tee resumen.txt >/dev/null
```

En Windows PowerShell y en la terminal integrada de VS Code, `--tee` evita el filtro:
`zeroscope --tee resumen-3.txt summary -w $workspace`. `Tee-Object` guarda los códigos si se
fuerza el color, y con `--color never` guarda texto plano sin color en pantalla. La
detección de PowerShell, Kali y VS Code usa la de Rich; en este repositorio solo se ha
validado con pseudo-terminales POSIX y las pruebas sintéticas, no en un Windows real.

### Terminales estrechas

Con 24, 32 y 40 columnas ninguna línea de `summary`, `target show` o `map` supera el ancho,
con y sin color. Con 24 columnas el resumen ocupa 190 líneas. Las tablas pasan a filas apiladas.

## Informes de Obsidian

`report export --format obsidian --vault RUTA` genera notas con callouts nativos. Los informes
Markdown convencionales conservan el formato habitual. Fuera de Obsidian los callouts se leen
como citas Markdown con su etiqueta de tipo, y las tablas siguen siendo tablas.
[Sintaxis de callouts de Obsidian](https://obsidian.md/help/callouts)

### Estructura de carpetas

Cada workspace tiene su carpeta, con el nombre de su único objetivo. Tres workspaces
sintéticos del mismo objetivo, exportados en este orden, dan:

```text
ZeroScope/
└── Workspaces/
    ├── 192.0.2.10/
    │   ├── Evidence/manifest.md
    │   ├── Findings/
    │   ├── Targets/
    │   └── Overview.md
    ├── 192.0.2.10 (2)/
    │   └── …
    └── 192.0.2.10 (3)/
        └── …
```

- **Cómo se nombra.** Se deduce de lo registrado, no de los argumentos del comando. Un workspace
  con **un solo objetivo** lleva su nombre. Con **varios objetivos** no hay uno «principal»: se
  usa el nombre neutral y determinista `multi-target` (`multi-target (2)`, …), sin comparar
  puertos abiertos ni ningún otro dato. Sin objetivos se usa el identificador interno. Si un
  workspace gana un objetivo después, conserva su carpeta (se reconoce por el marcador); no se
  renombra sola.
- **Numeración por workspace, no por exportación (diferencia importante).**
  - Un workspace *distinto* con el mismo nombre toma el siguiente número libre
    (`192.0.2.10 (2)`, `(3)`…). Dos escaneos distintos no se mezclan nunca.
  - *Reexportar el mismo* workspace actualiza **su propia carpeta** y conserva las notas del
    usuario fuera del bloque gestionado; no crea carpetas nuevas ni numera.
  - Por tanto, un número en el nombre indica «otro workspace con este objetivo», no «otra
    ejecución del mismo».
- **Identificador interno.** No cambia: sigue siendo los 12 primeros hex del SHA-256 de la ruta
  del workspace. Está en `Evidence/manifest.md` y en el marcador oculto
  `.zeroscope-workspace.json` de cada carpeta, que dice a qué workspace pertenece. SQLite, la
  auditoría y los hashes no se tocan; la exportación solo lee.
- **Renombrar es seguro.** El marcador viaja con la carpeta: si la renombra a «Laboratorio
  principal», la siguiente exportación la reconoce y no crea otra. Una carpeta sin marcador
  válido nunca se adopta ni se sobrescribe; si su nombre estaba libre para nosotros, se salta.
- **Simultaneidad.** Las exportaciones a una misma bóveda se serializan con un bloqueo del
  sistema operativo (`.zeroscope-folders.lock`, oculto), y además la carpeta se reserva con
  `mkdir`, que es atómico. Seis exportaciones simultáneas de workspaces distintos del mismo
  objetivo reciben `192.0.2.10` y `192.0.2.10 (2)` … `(6)`; cinco del mismo workspace usan una
  sola carpeta.
- **Nombres válidos en cualquier sistema.** El nombre se reconstruye con `A-Z a-z 0-9 . _ -`.
  `::1` se convierte en `__1`; `2001:db8::7`, en `2001_db8__7`; la zona `%eth0` se descarta
  y `../../x` pierde sus separadores. Se evitan los nombres reservados de Windows (`con`,
  `nul`, `lpt1`…), los puntos o espacios finales y el punto inicial que oculta la carpeta en
  Obsidian. Si no queda nada utilizable se usa el identificador.
- **Enlaces.** Todos los enlaces entre `Overview.md`, `Targets/`, `Findings/` y `Evidence/`
  son relativos dentro de la carpeta, así que no dependen de su nombre. Las pruebas recorren
  todos los enlaces y anclas de cada nota.

### Workspaces con carpeta antigua (nombre hash)

Las versiones anteriores creaban `Workspaces/632d988f126c/`. La migración se ha diseñado para
no perder nada:

1. **Por defecto no se toca.** Si existe la carpeta antigua de ese workspace y aún no tiene
   marcador, se sigue usando tal cual y la exportación solo actualiza sus bloques marcados. La
   CLI avisa de que puede migrarla.
2. **`--migrate-legacy` es opt-in y reversible.** Renombra la carpeta (una única operación
   atómica `rename`, sin copiar ni borrar) al nombre legible o, si está ocupado, al siguiente
   libre. Escribe el marcador con `previous_folder`, y antes de renombrar comprueba que el
   destino no existe. Si el marcador no puede escribirse, devuelve el nombre antiguo. Las
   notas propias fuera de los bloques marcados, los identificadores y los enlaces internos
   no cambian.
3. **Deshacer.** Vuelva a renombrar la carpeta a su `previous_folder` y borre el marcador.
4. **Limitación.** Un enlace que *otra nota suya* apunte a `ZeroScope/Workspaces/632d988f126c/…`
   se rompe al renombrar por fuera de Obsidian. Si tiene enlaces así, renombre la carpeta desde
   Obsidian (que actualiza los enlaces) en lugar de usar `--migrate-legacy`; el marcador no es
   necesario para que siga funcionando.

```bash
zeroscope report export --format obsidian --vault ~/Vault -w "$WORKSPACE"                  # carpeta antigua: se conserva
zeroscope report export --format obsidian --vault ~/Vault -w "$WORKSPACE" --migrate-legacy # renombra, reversible
```

### Estructura del informe

El mismo orden en el informe Markdown y en el de Obsidian; los capítulos sin contenido se
omiten, igual que las filas y columnas vacías.

| N.º | Capítulo | Contenido |
| ---: | --- | --- |
| 1 | Resumen ejecutivo | callouts de confirmado, incompleto y errores; solo cifras |
| 2 | Alcance y cobertura | alcance, perfil, ejecución y lo sin determinar |
| 3 | Puertos y servicios | estado, servicio, identificación y fuente; TLS y consultas |
| 4 | Productos y versiones | producto y versión con su procedencia |
| 5 | Hallazgos importantes | observaciones, diferencias entre fuentes, Windows y directorio |
| 6 | Enumeración web | respuestas agrupadas, información declarada, cabeceras |
| 7 | Evidencias y referencias | resumen por tipo y enlace al manifiesto |
| 8 | Operaciones incompletas | solo las que no terminaron bien |
| 9 | Limitaciones | lectura del informe |

Los callouts siguen un único criterio, sin CSS ni plugins:

| Callout | Uso |
| --- | --- |
| `success` | resultados confirmados |
| `warning` | indicios, cobertura incompleta, original omitido |
| `danger` | errores de integridad y operaciones fallidas |
| `info` | contexto, metodología y referencias técnicas |
| `note` | limitaciones |

Extracto del resumen ejecutivo generado desde el workspace sintético:

```markdown
> [!success] Confirmado
> - 5 de 6 puertos abiertos con protocolo confirmado por la respuesta del servidor.
> - 11/11 importaciones verificadas por SHA-256.
> - 3 operaciones completadas: nmap (1), greeting (1), TLS (1).

> [!warning] Incompleto o tentativo
> - Cobertura incompleta; el detalle está en «Alcance y cobertura».
> - 2 operaciones sin completar.
> - Análisis de observaciones: sin analizar.
```

El mismo resumen con un original alterado y un paso fallido (copia sintética para probar la
detección). Los dos rojos llevan además su palabra:

```markdown
> [!danger] Errores e incidencias
> - 1 importación con error de integridad.
> - 1 operación fallida.
```

La enumeración web agrupa las respuestas idénticas. Antes, cada página repetida era una fila:

```markdown
| http://192\.0\.2\.10:80/page00 | — | 200 | 4242 | — | ambiguous | [#11](#evidence-11) |
| http://192\.0\.2\.10:80/page01 | — | 200 | 4242 | — | ambiguous | [#11](#evidence-11) |
…  (8 filas)
```

Ahora es una, con el estado traducido y la evidencia enlazada al manifiesto:

```markdown
| Resultado | Rutas | Estado | Evidencia |
| --- | --- | --- | --- |
| HTTP 403 · 277 bytes | 2 rutas: /backup, /\.htaccess | inaccesible | [#11](Evidence/manifest.md#evidence-11) |
| HTTP 200 · 4242 bytes | 8 rutas: /page00, /page01, /page02, /page03, /page04, /page05, /page06, /page07 | ambiguo | [#11](Evidence/manifest.md#evidence-11) |
| Referenciado, sin consultar | 2 rutas: /admin/, /sitemap\.xml | pendiente | — |
```

Qué agrupa y qué nunca hace (verificado con pruebas en `tests/test_reporting.py`):

- Solo se agrupan registros con el **mismo resultado visible y las mismas importaciones de
  origen**. Dos importaciones distintas nunca comparten fila, así que cada ruta se enlaza con la
  importación que la aportó (no con la unión de varias).
- Método, código, tamaño, redirección y estado forman parte de la clave: la misma ruta con otro
  resultado va en otra fila.
- Nada se oculta. Con más de ocho valores, el grupo se parte en varias filas de ocho con las
  mismas referencias; ya no hay «… (y N más)».
- Las consultas y fragmentos de URL no se muestran (pueden contener secretos). Si varios
  registros se ven igual por eso, se cuentan: `/item ×2`, en lugar de parecer uno solo.
- Lo mismo se aplica a cabeceras, respuestas a consultas y hechos web declarados
  (tecnologías, formularios, cookies, `robots.txt`…).

El cuerpo ya no incluye los
SHA-256 de las importaciones; solo una tabla por tipo con enlaces. Los hashes completos, las
fechas y la integridad de cada importación, y los hashes de certificados, están en el
manifiesto:

```markdown
| Tipo | Importaciones | Integridad |
| --- | --- | --- |
| nmap | [#1](Evidence/manifest.md#evidence-1) | 🟢 verificada |
| greeting | [#2](Evidence/manifest.md#evidence-2), [#3](Evidence/manifest.md#evidence-3) | 🟢 verificada |
| tls | [#4](Evidence/manifest.md#evidence-4) | 🔴 ERROR |
```

La integridad se muestra con 🟢/🔴 y con la palabra. Los estados de presentación están en
español (`abierto`, `verificado`, `ambiguo`, `pendiente`, `parcial`, `incompleta`) y los nombres
técnicos (`tcp-basic`, `HTTP`, `content-type`, productos) no se traducen.

Medido con el mismo workspace sintético, `Overview.md` de Obsidian, antes y después:

| Medida | Antes | Después |
| --- | ---: | ---: |
| Tamaño | 10 628 bytes | 8 673 bytes |
| Filas de tabla | 81 | 65 |
| SHA-256 completos en el cuerpo | 13 | 0 |
| Capítulos (`##`) | 14 | 9 |
| Callouts | 4 | 6 |

El número de líneas apenas baja (151 → 144) porque los callouts añaden líneas; la reducción
está en filas repetidas, hashes y capítulos.

Quedan en inglés las frases de observaciones generadas por el modelo de correlación que no
tienen traducción fija (por ejemplo, el texto de «Hallazgos importantes» para un banner
concreto); se traducen los títulos y contextos conocidos y, si una frase no se reconoce,
se muestra el original en lugar de adivinar.

## Ejemplos anteriores de seguridad de presentación

### Cobertura, terminal de 80 columnas

Antes, un salto de línea creado por la interfaz se mostraba como un carácter escapado:

```text
│ Coverage   incomplete: the run was partial; 1 step did not finish; 1 open    │
│            port without an identified service\x0aNot requested: TCP: 16 of   │
│            65535 ports; UDP not scanned; ...                                 │
```

Después, el separador creado por la interfaz ocupa su propia línea y se muestra la recomendación
vigente sobre el examen:

```text
ZEROSCOPE                              v0.1.0 · ● recorded · coverage incomplete
────────────────────────────────────────────────────────────────────────────────
OSCP+: compliance not confirmed. Do not use ZeroScope during the exam.
│ Coverage   incomplete: the run was partial; 1 step did not finish; 1 open    │
│            port without an identified service                                │
│            Not requested: TCP: 16 of 65535 ports; UDP not scanned; ...        │
```

El tratamiento de los datos de origen es distinto: un carácter de control recibido de una
evidencia se sigue representando de forma visible, por ejemplo `\x1b`, sin ejecutarlo en la
terminal. La presentación no modifica la evidencia almacenada ni interpreta secuencias de escape
textuales como instrucciones.

### Auditoría de una referencia externa no verificada

Antes, la referencia y la incidencia se repetían como dos objetos JSON:

```text
{"category": "external-generated", "event_id": "fictional", "path": "/tmp/report.md", "sha256": "0000000000000000000000000000000000000000000000000000000000000000", "status": "unverified"}
{"category": "external-generated", "event_id": "fictional", "kind": "unverified-file-reference", "path": "/tmp/report.md", "sha256": "0000000000000000000000000000000000000000000000000000000000000000", "status": "unverified"}
```

Después, se muestran una vez todos los campos asociados a la incidencia:

```text
Audit: discrepancies
Audit cannot guarantee that all original outputs were captured or retained;
review the evidence and documentation manually.
Issues (1)
- kind: unverified-file-reference
  status: unverified
  category: external-generated
  event_id: fictional
  path: /tmp/report.md
  sha256: 0000000000000000000000000000000000000000000000000000000000000000
```

Una referencia no verificada no se presenta como ausente o dañada. Los colores refuerzan los
estados cuando están disponibles; sus nombres también aparecen en terminales sin color.
